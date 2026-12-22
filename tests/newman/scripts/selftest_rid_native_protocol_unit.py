#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure subprocess/pipe controls, never Kaname/API/public acceptance."""
import hashlib
import importlib.util
import json
import tempfile
import os
from pathlib import Path
import re
import selectors
import sys
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("rid_bridge_driver", Path(__file__).with_name("selftest_rid_native_bridge.py"))
DRIVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DRIVER)

PREFIX = "import os,sys,json,time; data=json.loads(sys.stdin.buffer.read()); os.write(1,b'OUT-before-ACK'); os.write(2,b'ERR-before-ACK'); "
BAD = PREFIX + "os.write(3,b'not-json'); os.close(3); os.read(4,64)"

class ProtocolAdapterControls(unittest.TestCase):
    def run_client(self, script, timeout=2, secrets=()):
        return DRIVER.run_protocol_client([sys.executable,"-c",script,"case"], {"runId":"run"}, dict(os.environ), timeout=timeout, audit_secrets=secrets)

    def assert_retained(self, error):
        self.assertIn(b"OUT-before-ACK", error.result.stdout)
        self.assertIn(b"ERR-before-ACK", error.result.stderr)
        self.assertTrue(error.audit["stdoutEOF"])
        self.assertTrue(error.audit["stderrEOF"])
        self.assertTrue(error.audit["reaped"])
        self.assertFalse(error.audit["permitSent"])
        self.assertEqual(error.audit["remainingFDs"], 0)

    def test_malformed_ack_retains_both_streams(self):
        with self.assertRaises(DRIVER.ProtocolClientFailure) as raised:
            self.run_client(BAD)
        self.assert_retained(raised.exception)
        self.assertIsNotNone(raised.exception.primary)

    def test_empty_ack_early_exit_retains_both_streams(self):
        with self.assertRaises(DRIVER.ProtocolClientFailure) as raised:
            self.run_client(PREFIX + "os.close(3); sys.exit(1)")
        self.assert_retained(raised.exception)

    def test_ack_timeout_retains_both_streams(self):
        with self.assertRaises(DRIVER.ProtocolClientFailure) as raised:
            self.run_client(PREFIX + "time.sleep(5)", timeout=0.1)
        self.assert_retained(raised.exception)

    def test_secret_audit_runs_on_invalid_ack(self):
        with self.assertRaises(DRIVER.ProtocolClientFailure) as raised:
            self.run_client(PREFIX + "os.write(1,b'unit-secret'); os.write(3,b'bad'); os.close(3); os.read(4,64)", secrets=(b"unit-secret",))
        self.assert_retained(raised.exception)
        self.assertTrue(raised.exception.audit["secretFound"])
        self.assertGreater(raised.exception.audit["secretChecks"], 0)

    def test_partial_pipe_allocation_closes_every_fd(self):
        allocated = []
        actual_pipe = os.pipe
        def allocate():
            if len(allocated) == 4:
                raise OSError("injected allocation failure")
            pair = actual_pipe()
            allocated.extend(pair)
            return pair
        with mock.patch.object(DRIVER.os, "pipe", side_effect=allocate):
            with self.assertRaises(DRIVER.ProtocolClientFailure) as raised:
                self.run_client(BAD)
        self.assertEqual(raised.exception.audit["remainingFDs"], 0)
        for fd in allocated:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_original_and_cleanup_errors_both_retained(self):
        actual_selector = selectors.DefaultSelector
        class CloseFailure:
            def __init__(self):
                self.inner = actual_selector()
            def __getattr__(self, name):
                return getattr(self.inner, name)
            def close(self):
                self.inner.close()
                raise OSError("injected selector cleanup failure")
        with mock.patch.object(DRIVER.selectors, "DefaultSelector", side_effect=CloseFailure):
            with self.assertRaises(DRIVER.ProtocolClientFailure) as raised:
                self.run_client(BAD)
        self.assert_retained(raised.exception)
        self.assertIsNotNone(raised.exception.primary)
        self.assertTrue(raised.exception.cleanup)

    def test_first_register_failure_after_spawn_closes_unused_ends(self):
        actual_selector = selectors.DefaultSelector
        actual_spawn = os.posix_spawn
        spawned = []
        allocated = []
        actual_pipe = os.pipe
        sentinel = OSError("injected first register failure")
        class FirstRegisterFailure:
            def __init__(self):
                self.inner = actual_selector()
            def __getattr__(self, name):
                return getattr(self.inner, name)
            def register(self, *args, **kwargs):
                raise sentinel
        def spawn(*args, **kwargs):
            pid = actual_spawn(*args, **kwargs)
            spawned.append(pid)
            return pid
        def pipe():
            pair = actual_pipe()
            allocated.extend(pair)
            return pair
        with mock.patch.object(DRIVER.selectors, "DefaultSelector", side_effect=FirstRegisterFailure), \
             mock.patch.object(DRIVER.os, "posix_spawn", side_effect=spawn), \
             mock.patch.object(DRIVER.os, "pipe", side_effect=pipe):
            with self.assertRaises(DRIVER.ProtocolClientFailure) as raised:
                self.run_client(BAD)
        error = raised.exception
        self.assertEqual(len(spawned), 1)
        self.assertIs(error.primary, sentinel)
        self.assertFalse(error.cleanup)
        self.assertTrue(error.audit["reaped"])
        self.assertTrue(error.audit["stdoutEOF"])
        self.assertTrue(error.audit["stderrEOF"])
        self.assertFalse(error.audit["ackValid"])
        self.assertFalse(error.audit["permitSent"])
        self.assertEqual(error.audit["remainingFDs"], 0)
        with self.assertRaises(ChildProcessError):
            os.waitpid(spawned[0], os.WNOHANG)
        for fd in allocated:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def assert_invalid_ack(self, changes=None, raw=None):
        script = PREFIX + "ack={'version':1,'pid':os.getpid(),'caseId':sys.argv[-1],'runId':data['runId']}; "
        if changes:
            script += changes + "; "
        script += "wire=" + (raw if raw else "json.dumps(ack)") + "; "
        script += "os.write(3,(wire+'\\n').encode()); os.close(3); os.read(4,64)"
        with self.assertRaises(DRIVER.ProtocolClientFailure) as raised:
            self.run_client(script, secrets=(b"unit-absent-secret",))
        self.assert_retained(raised.exception)
        self.assertFalse(raised.exception.audit["ackValid"])
        self.assertGreaterEqual(raised.exception.audit["secretChecks"], 2)
        self.assertIsNotNone(raised.exception.primary)

    def test_ack_boolean_version_rejected(self):
        self.assert_invalid_ack("ack['version']=True")

    def test_ack_float_version_rejected(self):
        self.assert_invalid_ack("ack['version']=1.0")

    def test_ack_float_pid_rejected(self):
        self.assert_invalid_ack("ack['pid']=float(os.getpid())")

    def test_ack_boolean_pid_rejected(self):
        self.assert_invalid_ack("ack['pid']=True")

    def test_ack_nonstring_case_rejected(self):
        self.assert_invalid_ack("ack['caseId']=1")

    def test_ack_nonstring_run_rejected(self):
        self.assert_invalid_ack("ack['runId']=1")

    def test_ack_extra_field_rejected(self):
        self.assert_invalid_ack("ack['extra']=1")

    def test_ack_duplicate_field_rejected(self):
        self.assert_invalid_ack(raw="json.dumps(ack)[:-1]+', \"version\": 1}'")

    def test_valid_ack_permit_and_both_streams(self):
        script = PREFIX + "os.write(3,(json.dumps({'version':1,'pid':os.getpid(),'caseId':sys.argv[-1],'runId':data['runId']})+'\\n').encode()); os.close(3); permit=b''; "
        script += "\nwhile True:\n chunk=os.read(4,64)\n if not chunk: break\n permit+=chunk\n"
        script += "assert permit==b'RID_NEWMAN_PERMIT_V1\\n'; os.write(1,b'OUT-after-permit'); os.write(2,b'ERR-after-permit')"
        result = self.run_client(script)
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"OUT-after-permit", result.stdout)
        self.assertIn(b"ERR-after-permit", result.stderr)
        self.assertTrue(result.protocol_audit["ackValid"])
        self.assertTrue(result.protocol_audit["permitSent"])
        self.assertTrue(result.protocol_audit["stdoutEOF"])
        self.assertTrue(result.protocol_audit["stderrEOF"])
        self.assertEqual(result.protocol_audit["remainingFDs"], 0)

class HostedDiffDiagnosticsControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            "rid_hosted_driver", Path(__file__).resolve().parents[3] / ".github/scripts/run-rid-native.py")
        cls.hosted = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.hosted)

    def payload(self, rid):
        if rid == "03":
            return {"caseId": "registry-installation-rid03-S2-ROLE-DENIED-VERIFY",
                    "fields": ["operations", "raw"]}
        return {"missing": False, "columns": ["modified_at"], "beforeDone": "pending",
                "afterDone": "done", "kind": "service-account-key"}

    def diagnostics(self, rid, *, outputs=None, end="fail", source=None, before_run=False,
                    after_end=False, root_run=True, assertion=True, scan_suffix="", unknown=False):
        h = self.hosted
        root, predicates, _ = h.CASES["registry-installation-rid" + rid]
        leaf = root + "/" + sorted(h.RID_MATRIX_NESTED[root])[0]
        if unknown:
            leaf += "/unknown"
        kind = "RID03_READ_ONLY_DIFF" if rid == "03" else "RID05_OLD_OPERATION_DIFF"
        expected_source = h.DIFF_MARKER_SOURCES[kind]
        source = source or expected_source
        outputs = outputs if outputs is not None else [json.dumps(self.payload(rid))]
        marker_outputs = ["    " + Path(source).name + ":1: " + kind + " " + value + "\n"
                          for value in outputs]
        rows = []
        def add(action, name, output=None):
            row = {"Package": h.PACKAGE, "Test": name, "Action": action}
            if output is not None:
                row["Output"] = output
            rows.append(json.dumps(row) + "\n")
        if root_run:
            add("run", root)
        if before_run:
            for output in marker_outputs:
                add("output", leaf, output)
        add("run", leaf)
        if not before_run and not after_end:
            for output in marker_outputs:
                add("output", leaf, output)
        if assertion:
            add("output", leaf, "    Error Trace: " + str(h.ROOT / expected_source) + ":1\n")
        add(end, leaf)
        if after_end:
            for output in marker_outputs:
                add("output", leaf, output)
        add(end, root)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text("".join(rows) + scan_suffix)
            return h.test_diagnostics(path, root, predicates), leaf

    def diagnose_role_markers(self, suite, outputs, *, trace, trace_line=1, case=None, end="fail",
                              active=True, suffix="", selected_predicates=None, after_end=False):
        h = self.hosted
        root, predicates, _ = h.CASES[suite]
        leaf = root + "/" + (case if case is not None else sorted(h.RID_MATRIX_NESTED[root])[0])
        rows = [{"Action": "run", "Test": root}]
        if active:
            rows.append({"Action": "run", "Test": leaf})
        observations = [{"Action": "output", "Test": leaf, "Output": value} for value in outputs]
        if not after_end:
            rows.extend(observations)
        if trace is not None:
            rows.append({"Action": "output", "Test": leaf, "Output": f"    Error Trace: {h.ROOT / trace}:{trace_line}\n"})
        rows.append({"Action": end, "Test": leaf})
        if after_end:
            rows.extend(observations)
        rows.append({"Action": end, "Test": root})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text("".join(json.dumps(dict(row, Package=h.PACKAGE)) + "\n" for row in rows) + suffix)
            return h.test_diagnostics(path, root, predicates if selected_predicates is None else selected_predicates,
                                      timeout_seconds=1200)

    def test_native_fixture_failure_markers_bind_to_source_and_drop_untrusted_fields(self):
        h = self.hosted
        examples = (
            (h.RID_BINDING_CONVERGENCE_MARKER, "phase=rid11-before reason=deadline census=observed "
             "examined=5 reconciled=4 failed=1",
             {"phase": "rid11-before", "reason": "deadline", "census": "observed",
              "examined": 5, "reconciled": 4, "failed": 1}),
            (h.RID_STANDING_CREATOR_MARKER, "stage=sa-key-issue class=operation code=10",
             {"stage": "sa-key-issue", "class": "operation", "code": 10}),
        )
        for kind, form, expected in examples:
            source, assertion, field, _ = h.RID_FIXTURE_FAILURES[kind]
            lines = (h.ROOT / source).read_text().splitlines()
            producer_line = next(i for i, line in enumerate(lines, 1)
                                 if line.strip().startswith(f't.Logf("{kind} ')
                                 and (kind != h.RID_BINDING_CONVERGENCE_MARKER or "census=observed" in line))
            assertion_line = next(i for i, line in enumerate(lines, 1) if line.strip() == assertion)
            good = f"    {Path(source).name}:{producer_line}: {kind} {form}\n"
            rid12 = good.replace("rid11-before", "before-fixture")
            rid12_expected = dict(expected, phase="before-fixture") if "phase" in expected else expected
            cases = (
                ("registry-installation-rid05", [rid12], source, assertion_line, rid12_expected),
                ("registry-installation-rid05", [rid12, rid12], source, assertion_line, None),
                ("registry-installation-rid05", [rid12], source, assertion_line + 1, None),
                ("registry-installation-rid12", [rid12], source, assertion_line, rid12_expected),
                ("registry-installation-rid12", [rid12, rid12], source, assertion_line, None),
                ("registry-installation-rid12", [rid12], source, assertion_line + 1, None),
                ("registry-installation-rid12", [rid12.rstrip() + " private=unit-secret\n"],
                 source, assertion_line, None),
                ("registry-installation-rid11", [good], source, assertion_line, expected),
                ("registry-installation-rid11", [good, good], source, assertion_line, None),
                ("registry-installation-rid11", [good], source, assertion_line + 1, None),
                ("registry-installation-rid11", [good.rstrip() + " private=unit-secret\n"],
                 source, assertion_line, None),
                ("registry-installation-rid11", [good.replace("sa-key-issue", "unit-secret")
                                                 .replace("failed=1", "failed=2")],
                 source, assertion_line, None),
            )
            if kind == h.RID_BINDING_CONVERGENCE_MARKER:
                cases += (("registry-installation-rid05", [good], source, assertion_line, None),
                          ("registry-installation-rid12", [good], source, assertion_line, None),
                          ("registry-installation-rid09", [good], source, assertion_line, None),
                          ("registry-installation-rid09", [good.replace("rid11-before", "rid09-before")],
                           source, assertion_line, dict(expected, phase="rid09-before")))
            for suite, outputs, trace, line, verdict in cases:
                with self.subTest(kind=kind, suite=suite, outputs=outputs):
                    result = self.diagnose_role_markers(suite, outputs, trace=trace, trace_line=line)
                    self.assertEqual(result.get(field), verdict)
                    self.assertNotIn("unit-secret", json.dumps(result))

    def check_role_readiness_marker(self, suite):
        source = "cmd/kaname/installation_whole_delivery_native_test.go"
        good = "    installation_whole_delivery_native_test.go:1: RID_ROLE_READINESS reason=deadline verbs=ready refs=failed\n"
        def diagnose(outputs, *, trace=source, **options):
            return self.diagnose_role_markers(suite, outputs, trace=trace, **options)
        for phase in ("initial-delivery", "restored-base", "unspecified"):
            with self.subTest(phase=phase):
                observed = diagnose([good.rstrip() + " phase=" + phase + "\n"])
                self.assertEqual(observed["roleReadiness"]["phase"], phase)
        self.assertEqual(diagnose([good])["roleReadiness"],
                         {"reason": "deadline", "verbs": "ready", "refs": "failed"})
        variants = [([good, good], {}), ([good.replace("deadline", "unit-secret")], {}),
                    ([good.replace("refs=failed", "refs=unit-secret")], {}),
                    ([good.rstrip() + " phase=unit-secret\n"], {}),
                    ([good.rstrip() + " secret=unit-secret\n"], {}),
                    ([good + "unit-secret\n"], {}), ([good], {"end": "pass"}),
                    ([good], {"end": "skip"}), ([good], {"active": False}),
                    ([good], {"trace": "cmd/kaname/installation_native_fixture_test.go"}),
                    ([good], {"suffix": "invalid-json"})]
        for outputs, options in variants:
            with self.subTest(outputs=outputs, options=options):
                result = diagnose(outputs, **options)
                self.assertNotIn("roleReadiness", result)
                self.assertNotIn("unit-secret", json.dumps(result))

    def test_failed_verb_census_keeps_closed_fields_and_consistent_counts(self):
        source = "cmd/kaname/installation_whole_delivery_native_test.go"
        record = ("    installation_whole_delivery_native_test.go:1: RID_ROLE_READINESS reason=deadline"
                  " verbs=failed refs=ready phase=initial-delivery examined=9 reseeded=7 failed=2"
                  " completed=true stage=replace-verbs class=deadlock\n")
        def diagnose(outputs):
            return self.diagnose_role_markers("registry-installation-rid11", outputs, trace=source)
        self.assertEqual(diagnose([record])["roleReadiness"]["verbCensus"], {
            "examined": 9, "reseeded": 7, "failed": 2, "completed": True,
            "firstFailureStage": "replace-verbs", "firstFailureClass": "deadlock"})
        partial = record.replace("examined=9", "examined=10").replace("completed=true", "completed=false")
        self.assertFalse(diagnose([partial])["roleReadiness"]["verbCensus"]["completed"])
        for before, after in (("examined=9", "examined=8"), ("examined=9", "examined=10"),
                              ("examined=9", "examined=1000000"), ("failed=2", "failed=0"),
                              ("verbs=failed", "verbs=ready"), ("replace-verbs", "fixture-secret"),
                              ("deadlock", "fixture-secret")):
            result = diagnose([record.replace(before, after)])
            self.assertNotIn("roleReadiness", result)
            self.assertNotIn("fixture-secret", json.dumps(result))
        self.assertNotIn("roleReadiness", diagnose([record, record]))
        for stage, cause in (("open-begin", "connection-open"), ("open-enter-v2", "sql-lock-unavailable"),
                             ("open-enter-v3", "sql-query-canceled"), ("open-abi-mismatch", "semantic-identity"),
                             ("open-input", "invalid-fence"), ("open-context", "Canceled"),
                             ("open-confirm-publication", "source-unconfirmed"),
                             ("open-confirm-publication", "sql-undefined-table")):
            with self.subTest(stage=stage, cause=cause):
                classified = record.replace("replace-verbs", stage).replace("deadlock", cause)
                census = diagnose([classified])["roleReadiness"]["verbCensus"]
                self.assertEqual((census["firstFailureStage"], census["firstFailureClass"]), (stage, cause))
        canceled = record.replace("stage=replace-verbs class=deadlock", "stage=open-enter-v2 class=sql-query-canceled").rstrip("\n")
        for reason, ctx, site in (("statement-timeout", "active", "global-coordinator"),
                                  ("user-request", "deadline", "consumer-admission"),
                                  ("other", "canceled", "unclassified")):
            with self.subTest(reason=reason, ctx=ctx, site=site):
                marker = f"{canceled} cancel={reason} context={ctx} site={site}\n"
                census = diagnose([marker])["roleReadiness"]["verbCensus"]
                self.assertEqual(census["firstFailureClass"], "sql-query-canceled")
                self.assertEqual(census["firstQueryCancel"], {"reason": reason, "context": ctx, "site": site})
        marker = canceled + " cancel=other context=active site=unclassified\n"
        for original, invalid in (("open-enter-v2", "commit"), ("sql-query-canceled", "deadlock"),
                                  ("cancel=other", "cancel=fixture-secret"), ("context=active", "context=fixture-secret"),
                                  ("site=unclassified", "site=fixture-secret"), (" context=active", "")):
            observed = diagnose([marker.replace(original, invalid)])
            self.assertNotIn("roleReadiness", observed)
            self.assertNotIn("fixture-secret", json.dumps(observed))
        open_record = record.replace("replace-verbs", "open-enter-v3")
        for unsafe_class in ("57014", "sql-secret-detail", "sql-query-canceled secret=value"):
            result = diagnose([open_record.replace("deadlock", unsafe_class)])
            self.assertNotIn("roleReadiness", result)
            self.assertNotIn(unsafe_class, json.dumps(result))

    def test_consumer_admission_observation_is_closed_and_matches_exact_failure(self):
        source = "cmd/kaname/installation_whole_delivery_native_test.go"
        prefix = (
            "    installation_whole_delivery_native_test.go:1: RID_ROLE_READINESS reason=deadline"
            " verbs=failed refs=ready phase=initial-delivery examined=56 reseeded=54 failed=2"
            " completed=true stage=open-enter-v2 class=sql-query-canceled"
            " cancel=statement-timeout context=active site=consumer-admission"
        )

        def diagnose(marker, **options):
            return self.diagnose_role_markers("registry-installation-rid11", [marker + "\n"], trace=source, **options)

        valid = prefix + " blocker=fixture waits=1 transaction-age=30s-to-60s"
        cases = (
            "every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/census/S2/ACTIVE/negative",
            "every_accepted_result-table_input_authn_authority_backend_row_on_absent_and_ACTIVE_pair/authority/S1/ACTIVE/negative",
            "each_fact-only_legal_twin_succeeds_and_converges;_missing_S1_A_before_writes/revoked-key/S1/ACTIVE/lawful-control",
        )
        for case in cases:
            with self.subTest(case=case):
                self.assertEqual(diagnose(valid, case=case)["roleReadiness"]["consumerAdmission"],
                                 {"blocker": "fixture", "waits": 1, "transactionAge": "30s-to-60s"})
                self.assertNotIn("roleReadiness", diagnose(valid, case=case, end="pass"))
        empty = prefix + " blocker=unknown waits=0 transaction-age=unknown"
        self.assertEqual(diagnose(empty)["roleReadiness"]["consumerAdmission"],
                         {"blocker": "unknown", "waits": 0, "transactionAge": "unknown"})
        self.assertNotIn("consumerAdmission", diagnose(prefix)["roleReadiness"])

        invalid = (
            ("blocker=fixture", "blocker=fixture-secret"),
            ("waits=1", "waits=65"),
            ("waits=1", "waits=0"),
            ("transaction-age=30s-to-60s", "transaction-age=fixture-secret"),
            ("phase=initial-delivery", "phase=restored-base"),
            ("stage=open-enter-v2", "stage=open-enter-v3"),
            ("cancel=statement-timeout", "cancel=user-request"),
            ("context=active", "context=deadline"),
            ("site=consumer-admission", "site=global-coordinator"),
        )
        for before, after in invalid:
            with self.subTest(before=before):
                observed = diagnose(valid.replace(before, after))
                self.assertNotIn("roleReadiness", observed)
                self.assertNotIn("fixture-secret", json.dumps(observed))

    def test_role_delta_on_matched_roles_projection_rejects_other_content(self):
        source = "cmd/kaname/installation_newman_retirement_test.go"
        prefix = "    installation_newman_whole_projection_test.go:1: "
        projection = prefix + ("RID_PROJECTION accounts=false service_accounts=false groups=false members=false "
                               "roles=true bindings=false delegations=false catalog=false materialization=false\n")
        delta = prefix + "RID_ROLE_DELTA fields=health,rule_states,updated_at\n"
        def diagnose(outputs, **options):
            return self.diagnose_role_markers("registry-installation-rid06", outputs, trace=source, **options)
        result = diagnose([projection, delta])
        self.assertEqual(result["changedProjectionFields"], ["roles"])
        self.assertEqual(result["changedRoleFields"], ["health", "rule_states", "updated_at"])
        for outputs in ([delta], [projection, delta, delta], [projection, delta.replace("health", "unit-secret")],
                        [projection, delta.replace("health", "updated_at")],
                        [projection.replace("roles=true", "roles=false"), delta]):
            result = diagnose(outputs)
            self.assertNotIn("changedRoleFields", result)
            self.assertNotIn("unit-secret", json.dumps(result))

    def test_rid04_native_boundary_reports_only_closed_matched_projection(self):
        h = self.hosted
        source = h.RID04_NATIVE_BOUNDARY_SOURCE
        lines = (h.ROOT / source).read_text(encoding="utf-8").splitlines()
        producer = next(i for i, line in enumerate(lines, 1) if h.RID04_NATIVE_BOUNDARY_MARKER in line)
        assertion = next(i for i, line in enumerate(lines, 1) if line.strip() == "require.Equal(t, a.Projection, b.Projection)")
        emitted = re.findall(r'rid04LogNativeBoundaryDiff\(t, "([A-Z-]+)",', "\n".join(lines))
        self.assertEqual(set(emitted), {phase for phases in h.RID04_NATIVE_BOUNDARY_PHASES.values() for phase in phases})
        phase = "RESTORED-REAPPLY"
        marker = f"    {Path(source).name}:{producer}: {h.RID04_NATIVE_BOUNDARY_MARKER} phase={phase}\n"
        prefix = "    installation_newman_whole_projection_test.go:1: "
        projection = prefix + ("RID_PROJECTION accounts=false service_accounts=false groups=false members=false "
                               "roles=true bindings=false delegations=false catalog=false materialization=false\n")
        role = prefix + "RID_ROLE_DELTA fields=health,updated_at\n"

        def diagnose(outputs, *, trace=source, trace_line=assertion, case=h.RID04_RECOVERY_CASE + "/S1", **options):
            return self.diagnose_role_markers("registry-installation-rid04", outputs, trace=trace,
                                              trace_line=trace_line, case=case, **options)

        for case, phases in h.RID04_NATIVE_BOUNDARY_PHASES.items():
            for mode in ("S1", "S2"):
                for expected_phase in phases:
                    with self.subTest(case=case, mode=mode, phase=expected_phase):
                        result = diagnose([marker.replace(phase, expected_phase), projection, role], case=case + "/" + mode)
                        self.assertEqual(result["nativeBoundaryPhase"], expected_phase)
                        self.assertEqual(result["changedProjectionFields"], ["roles"])
                        self.assertEqual(result["changedRoleFields"], ["health", "updated_at"])

        good = [marker, projection, role]
        variants = (
            ([marker.replace(phase, "unit-secret"), projection], {}),
            ([marker.replace(Path(source).name, "installation_newman_revoke_test.go"), projection], {}),
            ([marker.replace(f":{producer}:", f":{producer - 1}:"), projection], {}),
            ([marker, projection.replace("roles=true", "roles=unit-secret")], {}),
            ([marker, projection.replace("roles=true", "roles=false")], {}),
            ([marker, projection, projection], {}),
            (good + [marker], {}),
            (good, {"trace_line": assertion - 1}),
            (good, {"trace": "cmd/kaname/installation_newman_revoke_test.go"}),
            (good, {"case": h.RID04_REFUSAL_CASE + "/S1"}),
            (good, {"end": "pass"}),
            (good, {"active": False}),
            (good, {"suffix": "invalid-json"}),
        )
        for outputs, options in variants:
            with self.subTest(options=options):
                result = diagnose(outputs, **options)
                for field in ("nativeBoundaryPhase", "changedProjectionFields", "changedRoleFields"):
                    self.assertNotIn(field, result)
                self.assertNotIn("unit-secret", json.dumps(result))
        invalid_role = diagnose([marker, projection, role.replace("health", "unit-secret")])
        self.assertEqual(invalid_role["nativeBoundaryPhase"], phase)
        self.assertNotIn("changedRoleFields", invalid_role)
        self.assertNotIn("unit-secret", json.dumps(invalid_role))

    def test_rid06_failed_startup_reports_only_closed_matched_refusal(self):
        h = self.hosted
        source = h.RID06_FAILED_STARTUP_SOURCE
        lines = (h.ROOT / source).read_text(encoding="utf-8").splitlines()
        producer = next(i for i, line in enumerate(lines, 1) if h.RID06_FAILED_STARTUP_MARKER in line)
        assertion = next(i for i, line in enumerate(lines, 1) if "proof required before restoration" in line)
        reason = "RID06_TENANT_FAILURE_CLOSURE"
        good = f"    {Path(source).name}:{producer}: {h.RID06_FAILED_STARTUP_MARKER}{reason}\n"
        overlap = "overlap_and_sequential_reinstall_refuse;_old_G_and_GD_revoked;_replacement_zero"

        def diagnose(outputs, *, trace=source, trace_line=assertion, case=overlap + "/S1", **options):
            return self.diagnose_role_markers("registry-installation-rid06", outputs, trace=trace,
                                              trace_line=trace_line, case=case, **options)

        for mode in ("S1", "S2"):
            self.assertEqual(diagnose([good], case=overlap + "/" + mode)["failedStartupRejection"], reason)
        variants = (
            ([good, good], {}),
            ([good.replace(reason, "RID06_UNIT_SECRET")], {}),
            ([good.rstrip() + " unit-secret\n"], {}),
            ([good.replace(f":{producer}:", f":{producer - 1}:")], {}),
            ([good], {"trace_line": assertion - 1}),
            ([good], {"trace": "cmd/kaname/installation_native_fixture_test.go"}),
            ([good], {"case": "no-revoke_overlap_twin_preserves_original_ID/S1"}),
            ([good], {"end": "pass"}),
            ([good], {"active": False}),
            ([good], {"suffix": "invalid-json"}),
        )
        for outputs, options in variants:
            with self.subTest(options=options):
                observed = diagnose(outputs, **options)
                self.assertNotIn("failedStartupRejection", observed)
                self.assertNotIn("unit-secret", json.dumps(observed).lower())
                self.assertNotIn("unit_secret", json.dumps(observed).lower())

        producer_source = h.ROOT / "cmd/kaname/installation_revoke_failed_startup_test.go"
        emitted = re.findall(r'return fail\("(RID06_[A-Z_]+)"\)', producer_source.read_text(encoding="utf-8"))
        self.assertEqual(set(emitted), h.RID06_FAILED_STARTUP_REASONS)

    def test_rid06_native_history_reports_only_closed_matched_delta(self):
        h = self.hosted
        source = h.RID06_FAILED_STARTUP_SOURCE
        lines = (h.ROOT / source).read_text(encoding="utf-8").splitlines()
        producer = next(i for i, line in enumerate(lines, 1) if h.RID06_NATIVE_HISTORY_MARKER in line)
        assertion = next(i for i, line in enumerate(lines, 1) if "full primary GD/G history must survive" in line)
        fields = ["access_binding_emitted_tuples", "binding_projection"]
        good = f"    {Path(source).name}:{producer}: {h.RID06_NATIVE_HISTORY_MARKER} fields={','.join(fields)}\n"
        twin = "no-revoke_overlap_twin_preserves_original_ID"

        def diagnose(outputs, *, trace=source, trace_line=assertion, case=twin + "/S1", **options):
            return self.diagnose_role_markers("registry-installation-rid06", outputs, trace=trace,
                                              trace_line=trace_line, case=case, **options)

        for mode in ("S1", "S2"):
            self.assertEqual(diagnose([good], case=twin + "/" + mode)["changedNativeHistoryFields"], fields)
        variants = (
            ([good, good], {}),
            ([good.replace(fields[0], "unit_secret")], {}),
            ([good.replace(",".join(fields), ",".join(reversed(fields)))], {}),
            ([good.replace(f":{producer}:", f":{producer - 1}:")], {}),
            ([good], {"trace_line": assertion - 1}),
            ([good], {"case": "overlap_and_sequential_reinstall_refuse;_old_G_and_GD_revoked;_replacement_zero/S1"}),
            ([good], {"end": "pass"}),
            ([good], {"active": False}),
        )
        for outputs, options in variants:
            with self.subTest(options=options):
                observed = diagnose(outputs, **options)
                self.assertNotIn("changedNativeHistoryFields", observed)
                self.assertNotIn("unit_secret", json.dumps(observed).lower())

    def test_rid10_snapshot_phase_reports_only_closed_matched_failure(self):
        h = self.hosted
        source = h.RID10_SNAPSHOT_SOURCE
        lines = (h.ROOT / source).read_text(encoding="utf-8").splitlines()
        producer = next(i for i, line in enumerate(lines, 1) if h.RID10_PHASE_MARKER in line)
        assertion = next(i for i, line in enumerate(lines, 1)
                         if line.strip().startswith("require.Equal(t, e.Snapshot, after, "))
        fault = next(case for case in h.RID10_NESTED if case.endswith("/fault"))
        twin = next(case for case in h.RID10_NESTED if case.endswith("/fault-lawful-twin"))
        marker = f"    {Path(source).name}:{producer}: {h.RID10_PHASE_MARKER} phase=recovered\n"
        changes = ("    installation_newman_midrun_test.go:1: RID10_SNAPSHOT pull_role=false "
                   "public_operations=false raw_delegations=false raw_bindings=false raw_operations=false\n")

        def diagnose(outputs, *, trace=source, trace_line=assertion, case=fault, **options):
            return self.diagnose_role_markers("registry-installation-rid10", outputs, trace=trace,
                                              trace_line=trace_line, case=case, **options)

        for phase, case in (("partial", fault), ("recovered", fault), ("twin", twin)):
            with self.subTest(phase=phase):
                result = diagnose([changes, marker.replace("recovered", phase)], case=case)
                self.assertEqual(result["snapshotPhase"], phase)
                self.assertEqual(result["snapshotChanges"], diagnose([changes], case=case)["snapshotChanges"])
        variants = (
            ([marker.replace("recovered", "unit-secret")], {}),
            ([marker.rstrip() + " unit-secret\n"], {}),
            ([marker.replace(Path(source).name, "installation_newman_retirement_test.go")], {}),
            ([marker.replace(f":{producer}:", f":{producer - 1}:")], {}),
            ([marker, marker], {}),
            ([marker], {"trace_line": assertion - 1}),
            ([marker], {"trace": "cmd/kaname/installation_newman_retirement_test.go"}),
            ([marker], {"case": twin}),
            ([marker.replace("recovered", "twin")], {}),
            ([marker], {"end": "pass"}),
            ([marker], {"active": False}),
            ([marker], {"suffix": "invalid-json"}),
        )
        for outputs, options in variants:
            with self.subTest(outputs=outputs, options=options):
                result = diagnose(outputs, **options)
                self.assertNotIn("snapshotPhase", result)
                self.assertNotIn("unit-secret", json.dumps(result))

    def test_rid11_creator_deletion_reports_only_ordered_bound_preparation(self):
        h = self.hosted
        suite = "registry-installation-rid11"
        source, phases = h.RID11_PHASE_SOURCE, h.RID11_CREATOR_PREPARATION_PHASES
        lines = (h.ROOT / source).read_text(encoding="utf-8").splitlines()

        def marker(phase):
            producer = next(i for i, line in enumerate(lines, 1) if line.strip() == f't.Log("RID11_PHASE {phase}")')
            return f"    {Path(source).name}:{producer}: RID11_PHASE {phase}\n"

        leaves = sorted(h.RID11_CREATOR_DELETION_LEAVES)
        self.assertEqual(len(leaves), 2)
        previous = [marker(phase) for phase in phases]

        def diagnose(outputs, *, case=leaves[0], **options):
            return self.diagnose_role_markers(suite, outputs, case=case, trace=None, **options)

        for leaf in leaves:
            for i, phase in enumerate(phases, 1):
                with self.subTest(leaf=leaf, phase=phase):
                    result = diagnose(previous[:i], case=leaf)
                    self.assertEqual(result["firstFailureSite"]["status"], "not-observed")
                    self.assertEqual(result["lastCompletedRID11Phase"], phase)
            result = diagnose(previous + [marker("fixture-prepared")], case=leaf)
            self.assertEqual(result["lastCompletedRID11Phase"], "fixture-prepared")

        absent = leaves[0].replace("/ACTIVE/", "/absent/")
        self.assertEqual(diagnose([marker("fixture-prepared")], case=absent)["lastCompletedRID11Phase"],
                         "fixture-prepared")
        variants = (
            (previous[1:], {}),
            (previous[:1] * 2, {}),
            ([previous[0].replace(phases[0], "unit-secret")], {}),
            ([previous[0].replace(Path(source).name, "untrusted.go")], {}),
            ([re.sub(r":\d+:", ":1:", previous[0], count=1)], {}),
            (previous, {"case": absent}),
            (previous, {"end": "pass"}),
            (previous, {"active": False}),
            (previous, {"suffix": "invalid-json"}),
        )
        for output, options in variants:
            with self.subTest(options=options):
                result = diagnose(output, **options)
                self.assertNotIn("lastCompletedRID11Phase", result)
                self.assertNotIn("unit-secret", json.dumps(result))

    def test_rid11_materialization_query_failure_is_bound_to_s1_after_creator_deletion(self):
        h = self.hosted
        suite = "registry-installation-rid11"
        s1, s2 = sorted(h.RID11_CREATOR_DELETION_LEAVES)
        phase_source = h.ROOT / h.RID11_PHASE_SOURCE
        phase_lines = phase_source.read_text(encoding="utf-8").splitlines()
        last = h.RID11_CREATOR_PREPARATION_PHASES.index("identity-delete-confirmed")
        phases = []
        for phase in h.RID11_CREATOR_PREPARATION_PHASES[:last + 2]:
            line = next(i for i, text in enumerate(phase_lines, 1)
                        if text.strip() == f't.Log("RID11_PHASE {phase}")')
            phases.append(f"    {phase_source.name}:{line}: RID11_PHASE {phase}\n")
        preparation, later = phases[:-1], phases[-1]
        source = h.ROOT / h.RID11_MATERIALIZATION_FAILURE_SOURCE
        kind = h.RID11_MATERIALIZATION_FAILURE_MARKER
        producer = next(i for i, text in enumerate(source.read_text(encoding="utf-8").splitlines(), 1)
                        if text.strip().startswith(f't.Logf("{kind} '))
        marker = f"    {source.name}:{producer}: {kind} class=57014 context=active\n"
        field = "materializationQueryFailure"

        def diagnose(outputs, *, case=s1, **options):
            return self.diagnose_role_markers(suite, outputs, case=case, trace=None, **options)

        result = diagnose(preparation + [marker, "    Error Trace:\nunit-secret\n"])
        self.assertEqual(result["firstFailureSite"]["status"], "fragmented-output")
        self.assertEqual(result[field], {"class": "database", "sqlstate": "57014", "context": "active"})
        self.assertNotIn("unit-secret", json.dumps(result))
        for state in ("deadline", "canceled"):
            failure = marker.replace("57014", state).replace("active", state)
            self.assertEqual(diagnose(preparation + [failure])[field], {"class": state, "context": state})

        variants = (
            (preparation + [marker], {"case": s2}),
            (preparation + [marker], {"case": s1.replace("/ACTIVE/", "/absent/")}),
            (preparation + [marker], {"end": "pass"}),
            (preparation + [marker], {"active": False}),
            (preparation + [marker], {"selected_predicates": ()}),
            (preparation + [marker], {"suffix": "invalid-json"}),
            (preparation[:-1] + [marker, preparation[-1]], {}),
            (preparation + [later, marker], {}),
            (preparation + [marker, later], {}),
            (preparation + [marker, marker], {}),
            (preparation + [marker.replace("57014", "unit-secret")], {}),
            (preparation + [marker, marker.replace("57014", "unit-secret")], {}),
            (preparation + [marker.replace("active", "unit-secret")], {}),
            (preparation + [marker.replace(f":{producer}:", f":{producer - 1}:")], {}),
            (preparation + [marker.replace(source.name, "/unit-secret/" + source.name)], {}),
            (preparation + [f"    Error Trace: {source}:{producer}\n"], {}),
        )
        for outputs, options in variants:
            with self.subTest(outputs=outputs, options=options):
                result = diagnose(outputs, **options)
                self.assertNotIn(field, result)
                self.assertNotIn("unit-secret", json.dumps(result))

    def test_rid11_binding_premise_reports_only_closed_clock_reasons(self):
        h = self.hosted
        source = "cmd/kaname/installation_newman_input_authn_restore_test.go"
        lines = (h.ROOT / source).read_text(encoding="utf-8").splitlines()
        producer = next(i for i, line in enumerate(lines, 1)
                        if line.strip().startswith('t.Logf("RID11_BINDING_PREMISE '))
        assertion = next(i for i, line in enumerate(lines, 1)
                         if 'FIXTURE_NOT_ACCEPTED: closed BEFORE binding restoration premise' in line)
        case = f"{h.RID11_INPUT_AUTHN_MATRIX_CASE}/census/S2/ACTIVE/negative"
        field = "bindingRestorationPremise"

        def diagnose(reason):
            marker = f"    {Path(source).name}:{producer}: RID11_BINDING_PREMISE reason={reason}\n"
            return self.diagnose_role_markers("registry-installation-rid11", [marker], trace=source,
                                              trace_line=assertion, case=case)

        for reason in ("member-clock-invalid", "member-clock-reversed", "member-clock-after-finish"):
            with self.subTest(reason=reason):
                self.assertEqual(diagnose(reason)[field], reason)
        for reason in ("member-clock", "unit-secret", "member-clock-reversed clock=unit-secret"):
            with self.subTest(reason=reason):
                result = diagnose(reason)
                self.assertNotIn(field, result)
                self.assertNotIn("unit-secret", json.dumps(result))

    def test_role_readiness_keeps_only_closed_active_first_failure_marker(self):
        for suite in ("registry-installation-rid07", "registry-installation-rid11"):
            with self.subTest(suite=suite):
                self.check_role_readiness_marker(suite)

    def test_valid_red_markers_keep_only_safe_schema(self):
        for rid, field in (("03", "readOnlyDiffs"), ("05", "oldOperationDiffs")):
            with self.subTest(rid=rid):
                result, leaf = self.diagnostics(rid)
                self.assertEqual(result[field], [{"test": leaf, "diffs": [self.payload(rid)]}])

    def test_rid03_anonymous_failure_sites_exclude_raw_and_unaccepted_locations(self):
        h = self.hosted
        root, predicates, _ = h.CASES["registry-installation-rid03"]
        first = root + "/out-of-axis_role_denial_and_same-subject_legal_role_twin/S1"
        anonymous = root + "/allowed_anonymous_system-class_succeeds;_authenticated_refused"
        s1, s2 = f"{anonymous}/S1", f"{anonymous}/S2"
        source = "cmd/kaname/installation_newman_delegated_grant_test.go"
        trace = f"    Error Trace: {h.ROOT / source}:150\n"

        def leaf_events(name, output, end="fail"):
            return [
                {"Action": "run", "Test": name},
                {"Action": "output", "Test": name, "Output": "    Error: fixture-secret\n"},
                {"Action": "output", "Test": name, "Output": output},
                {"Action": end, "Test": name},
            ]

        variants = (
            (trace, "fail", [s1, s2]),
            ("    Error Trace: /private/fixture-secret.go:150\n", "fail", [s1]),
            (f"    Error Trace: {h.ROOT / source}:9999999\n", "fail", [s1]),
            (trace + "fixture-secret\n", "fail", [s1]),
            (trace, "pass", [s1]),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            for s2_trace, s2_end, expected in variants:
                rows = [{"Action": "run", "Test": root}]
                rows += leaf_events(first, trace)
                rows += leaf_events(s2, s2_trace, s2_end)
                rows += leaf_events(s1 + "/fixture-secret", trace)
                rows += leaf_events(s1, trace)
                rows.append({"Action": "fail", "Test": root})
                path.write_text("".join(json.dumps(dict(row, Package=h.PACKAGE)) + "\n" for row in rows))
                result = h.test_diagnostics(path, root, predicates)
                with self.subTest(s2_trace=s2_trace, s2_end=s2_end):
                    self.assertEqual(result["firstFailureSite"],
                                     {"test": first, "status": "matched", "file": source, "line": 150})
                    self.assertEqual(result["anonymousFailureSites"],
                                     [{"test": name, "file": source, "line": 150} for name in expected])
                    self.assertNotIn("fixture-secret", json.dumps(result))

    def test_lifecycle_operation_failure_is_bounded_to_the_first_matching_failed_leaf(self):
        h = self.hosted
        marker, source = h.RID_LIFECYCLE_OPERATION_FAILURE_MARKER, h.RID_LIFECYCLE_OPERATION_FAILURE_SOURCE
        lines = (h.ROOT / source).read_text().splitlines()
        producer = next(i for i, line in enumerate(lines, 1)
                        if line.strip().startswith(f't.Logf("{marker} '))
        assertion = next(i for i, line in enumerate(lines, 1) if line.strip() == "require.Nil(t, op.Error)")

        def line(family, code=10, rollback="true"):
            return f"    {Path(source).name}:{producer}: {marker} family={family} code={code} rollback={rollback}\n"

        for rid, case, family in (
                ("03", h.RID03_ROLE_CASE + "/S1", "access-binding-create"),
                ("03", h.RID03_ROLE_CASE + "/S2", "grant-delegation-create"),
                ("05", "old_creator_credentials_unauthenticated;_new_same-name_C2_does_not_resurrect_GD/S1",
                 "service-account-delete"),
                ("05", "old_creator_credentials_unauthenticated;_new_same-name_C2_does_not_resurrect_GD/S2",
                 "service-account-key-revoke"),
                ("06", h.RID06_RECOVERY_CASE + "/S1", "project-create"),
                ("06", h.RID06_RECOVERY_CASE + "/S1", "service-account-create"),
                ("06", h.RID06_RECOVERY_CASE + "/S2", "access-binding-create"),
                ("07", "independent_lawful_role_target_subject_creator_conflicts_each_FAILED_PRECONDITION/target/S2",
                 "grant-delegation-revoke"),
                ("07", "one-axis-only_twin_for_each_conflict_is_idempotent_exact_match/role/S1",
                 "grant-delegation-create")):
            suite = "registry-installation-rid" + rid
            good = line(family)

            def diagnose(output, **changes):
                return self.diagnose_role_markers(
                    suite, output, **{"trace": source, "trace_line": assertion, "case": case, **changes})

            self.assertEqual(diagnose([good])["operationFailure"],
                             {"family": family, "grpcCode": 10, "rollback": True})
            self.assertEqual(diagnose([line(family, 7, "false")])["operationFailure"],
                             {"family": family, "grpcCode": 7, "rollback": False})
            variants = (
                ([good, good], {}),
                ([good.replace(Path(source).name, "untrusted.go")], {}),
                ([good.replace(f":{producer}:", f":{producer + 1}:")], {}),
                ([good], {"trace": h.RID03_ANONYMOUS_SOURCE}),
                ([good], {"trace_line": assertion + 1}),
                ([good], {"case": case + "/unit-secret"}),
                ([good], {"selected_predicates": frozenset()}),
                ([good], {"end": "pass"}),
                ([good], {"end": "skip"}),
                ([good], {"active": False}),
                ([good], {"after_end": True}),
                ([good], {"suffix": "invalid-json"}),
                ([good.rstrip() + " id=unit-secret\n"], {}),
                ([line("unit-secret")], {}),
                ([line(family, 17)], {}),
                ([line(family, 0)], {}),
                ([line(family, 7)], {}),
                ([line(family, 10, "TRUE")], {}),
            )
            if rid != "05":
                variants += tuple(([line(delete_family)], {}) for delete_family in h.RID05_OPERATION_DELETE_FAMILIES)
            if rid != "07":
                variants += (([line("grant-delegation-revoke")], {}),)
            if rid == "06":
                variants += (([good], {"case": "no-revoke_overlap_twin_preserves_original_ID/S1"}),
                             ([line("grant-delegation-create")], {}))
            for output, changes in variants:
                with self.subTest(suite=suite, case=case, output=output, changes=changes):
                    result = diagnose(output, **changes)
                    self.assertNotIn("operationFailure", result)
                    self.assertNotIn("unit-secret", json.dumps(result))

            root, predicates, _ = h.CASES[suite]
            first = root + "/" + case
            sibling_case = case[:-1] + ("1" if case.endswith("2") else "2")
            sibling = root + "/" + sibling_case
            trace = f"    Error Trace: {h.ROOT / source}:{assertion}\n"
            rows = [{"Action": "run", "Test": root},
                    {"Action": "run", "Test": sibling},
                    {"Action": "output", "Test": sibling, "Output": good},
                    {"Action": "fail", "Test": sibling},
                    {"Action": "run", "Test": first},
                    {"Action": "output", "Test": first, "Output": good},
                    {"Action": "output", "Test": first, "Output": trace},
                    {"Action": "fail", "Test": first}]
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "events.jsonl"
                path.write_text("".join(json.dumps(dict(row, Package=h.PACKAGE)) + "\n" for row in rows))
                result = h.test_diagnostics(path, root, predicates)
                self.assertEqual(result["firstFailureSite"]["test"], sibling)
                self.assertNotIn("operationFailure", result)

    def test_rid07_newman_phase_still_requires_its_own_assertion(self):
        h = self.hosted
        marker, source = h.RID07_NEWMAN_PHASE_MARKER, h.RID07_NEWMAN_SOURCE
        lines = (h.ROOT / source).read_text().splitlines()
        producer = next(i for i, line in enumerate(lines, 1)
                        if line.strip() == f't.Logf("{marker} phase=%s", phase)')
        assertion = next(i for i, line in enumerate(lines, 1)
                         if line.strip() == 'require.Equal(t, a.Projection, b.Projection, '
                         '"complete projection and materializedAt preserved during one public phase")')
        output = f"    {Path(source).name}:{producer}: {marker} phase=before\n"
        suite = "registry-installation-rid07"
        case = "independent_lawful_role_target_subject_creator_conflicts_each_FAILED_PRECONDITION/target/S2"

        result = self.diagnose_role_markers(suite, [output], case=case, trace=source, trace_line=assertion)
        self.assertEqual(result["newmanPhase"], "before")
        for trace, line in ((source, assertion + 1), (h.RID_LIFECYCLE_OPERATION_FAILURE_SOURCE, 1)):
            with self.subTest(trace=trace, line=line):
                result = self.diagnose_role_markers(suite, [output], case=case, trace=trace, trace_line=line)
                self.assertNotIn("newmanPhase", result)
                self.assertNotIn("operationFailure", result)

    def test_rid07_catalog_only_startup_requires_the_owned_restart_and_observed_exit(self):
        h = self.hosted
        suite = "registry-installation-rid07"
        root, predicates, _ = h.CASES[suite]
        conflict = "independent_lawful_role_target_subject_creator_conflicts_each_FAILED_PRECONDITION"
        case = conflict + "/creator/S2"
        identity = root + "/" + case
        source = h.RID07_CATALOG_ONLY_SOURCE
        lines = (h.ROOT / source).read_text(encoding="utf-8").splitlines()
        assertion = next(i + 1 for i, line in enumerate(lines, 1)
                         if line.strip().startswith("p, err := w.f.session.StartMountedCatalogOnly("))
        self.assertEqual(lines[assertion - 1].strip(), "require.NoError(t, err)")
        origin_source = "cmd/kaname/serve.go"
        origin_line = next(i + 2 for i, line in enumerate((h.ROOT / origin_source).read_text().splitlines(), 1)
                           if line.strip() == 'listener, err := net.Listen("tcp", publicAddr)')
        digest = "a" * 64
        config = b"private-config: unit-secret\n"
        process_receipt = {"pid": 404, "binarySHA256": digest, "configSHA256": hashlib.sha256(config).hexdigest()}
        terminal_receipt = {"pid": 404, "exited": True, "exitCode": 1}
        wait_receipt = {"pid": 404, "outcome": "process-exited", "stage": "tls"}
        boot = {"time": "fixture", "level": "ERROR", "msg": "kaname exited with error", "err": "unit-secret"}
        origin = {"time": "fixture", "level": "ERROR", "msg": "kaname startup error origin",
                  "source": origin_source, "line": origin_line, "class": "address-in-use"}

        def write(path, *records):
            path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")

        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            fixture = evidence / ("case-" + hashlib.sha256(identity.encode()).hexdigest())
            refusal = fixture / "serve-003" / "process"
            refusal.mkdir(parents=True)
            identity_path = fixture / "test-identity.json"
            write(identity_path, {"testIdentity": identity})
            (refusal.parent / "config.yaml").write_bytes(config)
            write(refusal / "process.json", dict(process_receipt, pid=303))
            write(refusal / "terminal.json", dict(terminal_receipt, pid=303))
            write(refusal / "stderr.jsonl", {**origin, "class": "other"}, boot)

            def diagnose(*, selected=predicates, **changes):
                arguments = {"trace": source, "trace_line": assertion, "case": case, **changes}
                events = self.diagnose_role_markers(suite, [], selected_predicates=selected, **arguments)
                result = h.startup_diagnostics(evidence, root, selected, events, digest)
                self.assertNotIn("unit-secret", json.dumps(result))
                return result

            observed = diagnose()
            self.assertEqual(observed["phase"], "catalog-only")
            self.assertEqual(observed["process"], "receipt-absent")
            self.assertNotIn("startupOrigin", observed)

            restart = fixture / "serve-004" / "process"
            restart.mkdir(parents=True)
            (restart.parent / "config.yaml").write_bytes(config)
            write(restart / "process.json", process_receipt)
            write(restart / "terminal.json", terminal_receipt)
            write(restart / "stderr.jsonl", origin, boot)
            wait_path = restart / "catalog-only-await.json"
            for wait in (None, dict(wait_receipt, outcome="deadline"), dict(wait_receipt, outcome="canceled")):
                if wait is not None:
                    write(wait_path, wait)
                observed = diagnose()
                self.assertEqual(observed["terminal"], "matched-process")
                expected_wait = ({"status": "receipt-absent"} if wait is None else
                                 {"status": "matched-process", "outcome": wait["outcome"], "stage": "tls"})
                self.assertEqual(observed["readinessWait"], expected_wait)
                self.assertNotIn("startupOrigin", observed)

            write(wait_path, wait_receipt)
            observed = diagnose()
            self.assertEqual(observed["readinessWait"],
                             {"status": "matched-process", "outcome": "process-exited", "stage": "tls"})
            self.assertEqual(observed["startupOrigin"], {"status": "matched-return", "source": origin_source,
                                                         "line": origin_line, "class": "address-in-use"})
            self.assertEqual(observed["bootstrap"]["status"], "fatal-exit-matched")

            for path, valid, invalid in (
                    (identity_path, {"testIdentity": identity}, {"testIdentity": identity + "/unit-secret"}),
                    (wait_path, wait_receipt, dict(wait_receipt, pid=303)),
                    (wait_path, wait_receipt, dict(wait_receipt, stage="unit-secret")),
                    (restart / "terminal.json", terminal_receipt, dict(terminal_receipt, pid=303)),
                    (restart / "process.json", process_receipt, dict(process_receipt, binarySHA256="b" * 64)),
                    (restart / "process.json", process_receipt, dict(process_receipt, configSHA256="b" * 64))):
                with self.subTest(path=path.name, invalid=invalid):
                    write(path, invalid)
                    self.assertEqual(diagnose(), {"status": "invalid-or-unavailable"})
                    write(path, valid)
            for changes in ({"trace_line": assertion + 1}, {"active": False}, {"end": "pass"},
                            {"selected": predicates - {conflict}},
                            {"case": "one-axis-only_twin_for_each_conflict_is_idempotent_exact_match/creator/S2"}):
                with self.subTest(changes=changes):
                    self.assertNotIn("startupOrigin", diagnose(**changes))

    def test_rid05_primary_rows_failure_is_bounded_to_the_first_matching_failed_leaf(self):
        h = self.hosted
        marker, source = h.RID05_PRIMARY_ROWS_MARKER, h.RID05_PRIMARY_ROWS_SOURCE
        lines = (h.ROOT / source).read_text().splitlines()
        producer = next(i for i, line in enumerate(lines, 1)
                        if line.strip().startswith(f't.Logf("{marker} '))
        assertion = next(i for i, line in enumerate(lines, 1)
                         if line.strip() == 'require.NoError(t, rowsErr, "primary row iteration")')
        suite = "registry-installation-rid05"
        case = "active_delegate_reference_blocks_Delete;_revoke-only_twin_permits_Delete/S2"

        def line(relation, category):
            return f"    {Path(source).name}:{producer}: {marker} relation={relation} class={category}\n"

        def diagnose(output, **changes):
            return self.diagnose_role_markers(
                suite, output, **{"trace": source, "trace_line": assertion, "case": case, **changes})

        good = line("role_verb", "57014")
        self.assertEqual(diagnose([good])["primaryRowsFailure"],
                         {"relation": "role_verb", "stage": "rows", "class": "database", "sqlstate": "57014"})
        self.assertEqual(diagnose([line("access_binding_target_members", "deadline")])["primaryRowsFailure"],
                         {"relation": "access_binding_target_members", "stage": "rows", "class": "deadline"})
        for output, changes in (
                ([good, good], {}),
                ([good.replace(Path(source).name, "untrusted.go")], {}),
                ([good.replace(f":{producer}:", f":{producer + 1}:")], {}),
                ([good], {"trace_line": assertion + 1}),
                ([good], {"case": case + "/unit-secret"}),
                ([good], {"selected_predicates": frozenset()}),
                ([good], {"end": "pass"}),
                ([good], {"active": False}),
                ([good], {"suffix": "invalid-json"}),
                ([good.rstrip() + " id=unit-secret\n"], {}),
                ([line("unit-secret", "57014")], {}),
                ([line("role_verb", "23505")], {}),
                ([line("role_verb", "unit-secret")], {})):
            with self.subTest(output=output, changes=changes):
                result = diagnose(output, **changes)
                self.assertNotIn("primaryRowsFailure", result)
                self.assertNotIn("unit-secret", json.dumps(result))

        root, predicates, _ = h.CASES[suite]
        first = root + "/" + case.removesuffix("S2") + "S1"
        second = root + "/" + case
        rows = [{"Action": "run", "Test": root}, {"Action": "run", "Test": first},
                {"Action": "fail", "Test": first}, {"Action": "run", "Test": second},
                {"Action": "output", "Test": second, "Output": good},
                {"Action": "output", "Test": second, "Output": f"    Error Trace: {h.ROOT / source}:{assertion}\n"},
                {"Action": "fail", "Test": second}]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text("".join(json.dumps(dict(row, Package=h.PACKAGE)) + "\n" for row in rows))
            result = h.test_diagnostics(path, root, predicates)
            self.assertEqual(result["firstFailureSite"]["test"], first)
            self.assertNotIn("primaryRowsFailure", result)

    def test_rid05_recovery_read_only_diff_is_bounded_to_its_exact_failed_phase(self):
        h = self.hosted
        marker, source = h.RID05_RECOVERY_READ_ONLY_MARKER, h.RID05_RECOVERY_READ_ONLY_SOURCE
        lines = (h.ROOT / source).read_text().splitlines()
        producer = next(i for i, line in enumerate(lines, 1)
                        if line.strip().startswith(f't.Logf("{marker} '))
        assertion = next(i for i, line in enumerate(lines, 1)
                         if line.strip() == 'require.True(t, equal, "full primary/read/credential/business history changed within public phase")')
        suite = "registry-installation-rid05"
        case = h.RID05_RECOVERY_CASE + "/S1"

        def line(fields, tables, phase="RECOVERY-REAPPLY"):
            return f"    {Path(source).name}:{producer}: {marker} phase={phase} fields={fields} tables={tables}\n"

        def diagnose(output, **changes):
            return self.diagnose_role_markers(
                suite, output, **{"trace": source, "trace_line": assertion, "case": case, **changes})

        field = "recoveryReadOnlyDiff"
        good = line("delivery,raw", "access_bindings,resource_reconcile_outbox")
        for mode in ("S1", "S2"):
            self.assertEqual(diagnose([good], case=h.RID05_RECOVERY_CASE + "/" + mode)[field],
                             {"phase": "RECOVERY-REAPPLY", "fields": ["delivery", "raw"],
                              "tables": ["access_bindings", "resource_reconcile_outbox"]})
        self.assertEqual(diagnose([line("deleted_audit", "-")])[field]["tables"], [])
        fields, tables = sorted(h.RID05_RECOVERY_FIELDS), sorted(h.RID05_RECOVERY_RELATIONS)
        self.assertEqual(diagnose([line(",".join(fields), ",".join(tables))])[field]["tables"], tables)
        for output, changes in (
                ([good, good], {}),
                ([good.replace(Path(source).name, "untrusted.go")], {}),
                ([good.replace(f":{producer}:", f":{producer + 1}:")], {}),
                ([good], {"trace_line": assertion + 1}),
                ([good], {"case": "active_delegate_reference_blocks_Delete;_revoke-only_twin_permits_Delete/S1"}),
                ([good], {"end": "pass"}),
                ([good], {"active": False}),
                ([good], {"suffix": "invalid-json"}),
                ([line("delivery,unit-secret", "-")], {}),
                ([line("raw", "unit-secret")], {}),
                ([line("raw", "roles,roles")], {}),
                ([line("raw,delivery", "roles")], {}),
                ([line("raw", "roles,operations")], {}),
                ([line("raw", "roles", "EXPLICIT-C2-RECOVERY-ACT")], {})):
            with self.subTest(output=output, changes=changes):
                result = diagnose(output, **changes)
                self.assertNotIn(field, result)
                self.assertNotIn("unit-secret", json.dumps(result))

    def test_rid05_recovery_verify_diff_requires_its_exact_phase_and_assertion(self):
        h = self.hosted
        marker, source = h.RID05_RECOVERY_VERIFY_MARKER, h.RID05_RECOVERY_READ_ONLY_SOURCE
        lines = (h.ROOT / source).read_text().splitlines()
        producer = next(i for i, line in enumerate(lines, 1)
                        if line.strip().startswith(f't.Logf("{marker} '))
        assertion = next(i for i, line in enumerate(lines, 1)
                         if line.strip() == 'require.True(t, equal, "full VERIFY primary ledger changed")')
        reapply_assertion = next(i for i, line in enumerate(lines, 1)
                                 if line.strip() == 'require.True(t, equal, "full primary/read/credential/business history changed within public phase")')
        suite = "registry-installation-rid05"
        case = h.RID05_RECOVERY_CASE + "/S2"

        def line(phase, fields="delivery,raw", tables="access_binding_target_members,relation_fact"):
            return f"    {Path(source).name}:{producer}: {marker} phase={phase} fields={fields} tables={tables}\n"

        def diagnose(output, **changes):
            return self.diagnose_role_markers(
                suite, output, **{"trace": source, "trace_line": assertion, "case": case, **changes})

        denied, positive = h.RID05_RECOVERY_VERIFY_PHASES
        field = "recoveryVerifyDiff"
        for mode, phase in (("S1", denied), ("S2", positive)):
            self.assertEqual(diagnose([line(phase)], case=h.RID05_RECOVERY_CASE + "/" + mode)[field],
                             {"phase": phase, "fields": ["delivery", "raw"],
                              "tables": ["access_binding_target_members", "relation_fact"]})
        fields, tables = sorted(h.RID05_RECOVERY_FIELDS), sorted(h.RID05_RECOVERY_RELATIONS)
        self.assertEqual(diagnose([line(positive, ",".join(fields), ",".join(tables))])[field]["tables"], tables)
        good = line(positive)
        for output, changes in (
                ([good, good], {}),
                ([good.replace(Path(source).name, "untrusted.go")], {}),
                ([good.replace(f":{producer}:", f":{producer + 1}:")], {}),
                ([good], {"trace_line": reapply_assertion}),
                ([good], {"trace_line": assertion + 1}),
                ([good], {"case": "active_delegate_reference_blocks_Delete;_revoke-only_twin_permits_Delete/S2"}),
                ([good], {"end": "pass"}),
                ([good], {"active": False}),
                ([good], {"suffix": "invalid-json"}),
                ([line("RECOVERY-REAPPLY")], {}),
                ([line("EXPLICIT-C2-RECOVERY-ACT")], {}),
                ([line("unit-secret")], {}),
                ([line(positive, tables="unit-secret")], {}),
                ([line(positive, fields="raw,raw")], {})):
            with self.subTest(output=output, changes=changes):
                result = diagnose(output, **changes)
                self.assertNotIn(field, result)
                self.assertNotIn("recoveryReadOnlyDiff", result)
                self.assertNotIn("unit-secret", json.dumps(result))

    def test_rid05_recovery_failure_phase_requires_its_active_failed_leaf_and_producer(self):
        h = self.hosted
        self.check_rid05_failure_phase(h.RID05_RECOVERY_FAILURE_PHASE_MARKER, h.RID05_RECOVERY_CASE,
                                       h.RID05_RECOVERY_FAILURE_PHASES, "recoveryFailurePhase",
                                       "ridNativeCreatorExplicitReplacement", h.RID05_SAME_NAME_CASE)

    def test_rid05_same_name_failure_phase_requires_its_active_failed_leaf_and_producer(self):
        h = self.hosted
        self.check_rid05_failure_phase("RID05_SAME_NAME_FAILURE_PHASE", h.RID05_SAME_NAME_CASE,
                                       h.RID05_SAME_NAME_PHASES, "sameNameFailurePhase",
                                       "ridNativeSameNameDoesNotRestore", h.RID05_RECOVERY_CASE)

    def check_rid05_failure_phase(self, marker, predicate, phases, field, function, other):
        h = self.hosted
        source = h.RID05_RECOVERY_FAILURE_PHASE_SOURCE
        go_source = (h.ROOT / source).read_text()
        producer = [i for i, line in enumerate(go_source.splitlines(), 1)
                    if line.strip() == f't.Logf("{marker} phase=%s", phase)']
        self.assertEqual(len(producer), 1)
        body = go_source.split("func " + function + "(", 1)[1].split("\nfunc ", 1)[0]
        declared_phases = re.findall(r'^\t+phase (?::=|=) "([a-z-]+)"$', body, re.MULTILINE)
        self.assertEqual(tuple(declared_phases), phases)
        suite = "registry-installation-rid05"
        case = predicate + "/S1"

        def line(phase):
            return f"    {Path(source).name}:{producer[0]}: {marker} phase={phase}\n"

        def diagnose(outputs, **changes):
            return self.diagnose_role_markers(suite, outputs, **{"trace": None, "case": case, **changes})

        for mode in ("S1", "S2"):
            for phase in phases:
                with self.subTest(mode=mode, phase=phase):
                    result = diagnose([line(phase)], case=predicate + "/" + mode)
                    self.assertEqual(result["firstFailureSite"]["status"], "not-observed")
                    self.assertEqual(result[field], phase)

        good = line(phases[0])
        for outputs, changes in (
                ([good], {"case": other + "/S1"}),
                ([good, good], {}),
                ([good, line("unit-secret")], {}),
                ([good.replace(Path(source).name, "untrusted.go")], {}),
                ([good.replace(f":{producer[0]}:", f":{producer[0] + 1}:")], {}),
                ([good], {"case": "active_delegate_reference_blocks_Delete;_revoke-only_twin_permits_Delete/S1"}),
                ([good], {"selected_predicates": frozenset()}),
                ([good], {"active": False}),
                ([good], {"after_end": True}),
                ([good], {"end": "pass"}),
                ([good], {"end": "skip"}),
                ([good], {"suffix": "invalid-json"}),
                ([line("unit-secret")], {}),
                ([good.rstrip() + " id=unit-secret\n"], {})):
            with self.subTest(outputs=outputs, changes=changes):
                result = diagnose(outputs, **changes)
                self.assertNotIn(field, result)
                self.assertNotIn("unit-secret", json.dumps(result))

    def test_non_red_or_inactive_or_unrecognized_markers_are_omitted(self):
        variants = ({"end": "pass"}, {"end": "skip"}, {"before_run": True},
                    {"after_end": True}, {"root_run": False}, {"assertion": False},
                    {"unknown": True}, {"scan_suffix": "invalid-json"},
                    {"source": "cmd/kaname/installation_native_fixture_test.go"})
        for rid, field in (("03", "readOnlyDiffs"), ("05", "oldOperationDiffs")):
            for variant in variants:
                with self.subTest(rid=rid, variant=variant):
                    result, _ = self.diagnostics(rid, **variant)
                    self.assertNotIn(field, result)

    def test_duplicate_malformed_and_overflow_invalidate_leaf(self):
        for rid, field in (("03", "readOnlyDiffs"), ("05", "oldOperationDiffs")):
            good = json.dumps(self.payload(rid))
            for outputs in ([good, good], [good, "{}"], ["{}", good],
                            [good, good.replace("{", '{"extra":"secret",', 1)],
                            [good] * (self.hosted.RID03_OPERATION_MARKER_LIMIT + 1)):
                with self.subTest(rid=rid, outputs=outputs):
                    result, _ = self.diagnostics(rid, outputs=outputs)
                    self.assertNotIn(field, result)
                    self.assertNotIn("secret", json.dumps(result))

    def test_read_only_parser_rejects_unbounded_or_noncanonical_values(self):
        h = self.hosted
        good = self.payload("03")
        invalid = [dict(good, caseId="registry-installation-rid03-S3-ROLE-DENIED-VERIFY"),
                   dict(good, caseId="registry-installation-rid03-S2-UNKNOWN-VERIFY"),
                   dict(good, fields=[]), dict(good, fields=["raw", "operations"]),
                   dict(good, fields=["raw", "raw"]), dict(good, fields=["secret"]),
                   dict(good, fields=[{}]), dict(good, extra="secret")]
        prefix = "    installation_newman_delegated_grant_test.go:1: RID03_READ_ONLY_DIFF "
        for value in invalid:
            with self.subTest(value=value):
                self.assertIsNone(h.rid03_read_only_diff(prefix + json.dumps(value) + "\n", 1))
        raw = json.dumps(good)
        for output, limit in ((prefix + raw + "\n", 0), (prefix + raw, 1),
                              (prefix + raw + "\nextra\n", 1),
                              (prefix + raw.replace("{", '{"fields":[],', 1) + "\n", 1),
                              (prefix + " " * 2048 + raw + "\n", 1)):
            self.assertIsNone(h.rid03_read_only_diff(output, limit))

    def test_rid05_reuses_strict_old_operation_schema(self):
        h = self.hosted
        good = self.payload("05")
        prefix = "    installation_newman_deletion_delta_test.go:1: RID05_OLD_OPERATION_DIFF "
        for value in (dict(good, columns=["secret"]), dict(good, missing=1),
                      dict(good, beforeDone="secret"), dict(good, kind="secret"),
                      dict(good, columns=["modified_at", "modified_at"])):
            self.assertIsNone(h.rid03_old_operation_diff(
                prefix + json.dumps(value) + "\n", 1, marker="RID05_OLD_OPERATION_DIFF"))
        duplicate = json.dumps(good).replace("{", '{"missing":true,', 1)
        self.assertIsNone(h.rid03_old_operation_diff(
            prefix + duplicate + "\n", 1, marker="RID05_OLD_OPERATION_DIFF"))

    def test_rid05_recovery_reports_only_closed_timeout_markers(self):
        h = self.hosted
        suite = "registry-installation-rid05"
        root, predicates, _ = h.CASES[suite]
        leaf = root + "/O_explicitly_grants_C2;_old_GD_revoked;_explicit_new_Create_restores_issuance/S2"
        extra = h.NATIVE_EXTRA_SECONDS.get(suite, 0)
        timeout_seconds = h.TEST_SECONDS + extra
        self.assertEqual((timeout_seconds, h.OUTER_SECONDS + extra), (1200, 1320))
        header = "panic: test timed out after 20m0s\n"
        alarm = "testing.(*M).startAlarm.func1()\n"
        variants = (
            (leaf, header, alarm, "go-timeout", "configured-deadline-and-alarm"),
            (leaf, header, "synthetic-private-frame\n", "unknown", "timeout-without-alarm"),
            (leaf, "panic: test timed out after 19m59s\n", alarm, "unknown", "ambiguous-output"),
            (leaf + "/synthetic-private-leaf", header, alarm, "unknown", "no-recognized-marker"),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            for name, timeout_header, alarm_frame, kind, reason in variants:
                with self.subTest(kind=kind, reason=reason):
                    rows = [{"Action": "run", "Test": root}, {"Action": "run", "Test": name}]
                    rows += [{"Action": "output", "Test": name, "Output": line}
                             for line in (timeout_header, alarm_frame)]
                    rows.append({"Action": "fail", "Test": name})
                    path.write_text("".join(json.dumps(dict(row, Package=h.PACKAGE)) + "\n" for row in rows))
                    result = h.test_diagnostics(path, root, predicates, timeout_seconds=timeout_seconds)
                    self.assertEqual(result["failureMarker"], {"kind": kind, "reason": reason})
                    if name == leaf:
                        self.assertEqual(result["firstFailureSite"], {"test": leaf, "status": "not-observed"})
                    self.assertNotIn("synthetic-private", json.dumps(result))

    def test_native_partitions_cover_every_predicate_and_phase_once(self):
        h = self.hosted
        for suite, groups in h.NATIVE_PARTITIONS.items():
            with self.subTest(suite=suite):
                path = h.ROOT / "tests/newman/collections" / (suite + ".postman_collection.json")
                collection = json.loads(path.read_bytes())
                observed = [h.native_partition(suite, group, collection) for group in groups]
                self.assertEqual(sum(len(predicates) for predicates, _ in observed), len(h.CASES[suite][1]))
                self.assertEqual(sum(len(phases) for _, phases in observed), h.CASES[suite][2])
                with self.assertRaises(h.Rejected):
                    h.native_partition(suite, next(iter(groups)), {"item": collection["item"][1:]})

    def test_rid05_partitions_match_their_go_phase_owners(self):
        h = self.hosted
        suite = "registry-installation-rid05"
        path = h.ROOT / "tests/newman/collections" / (suite + ".postman_collection.json")
        collection = json.loads(path.read_bytes())
        producer = (h.ROOT / "cmd/kaname/installation_newman_deletion_test.go").read_text()
        owner_function = producer.split("func rid05OwnedSuffixes(", 1)[1].split("\nfunc ", 1)[0]
        suffixes = {
            owner: json.loads("[" + literals + "]")
            for owner, literals in re.findall(r'case "([a-z-]+)":\s+return \[\]string\{([^{}]+)\}', owner_function)
        }
        owners = {"retirement": ("deleted", "same-name"), "recovery": ("delete-guard", "recovery")}
        self.assertEqual(set(suffixes), {owner for group in owners.values() for owner in group})
        for partition, group in owners.items():
            with self.subTest(partition=partition):
                _, phases = h.native_partition(suite, partition, collection)
                expected = {f"{suite}-{mode}-{suffix}" for owner in group for suffix in suffixes[owner]
                            for mode in ("S1", "S2")}
                self.assertEqual(phases, expected)

    def test_original_rid03_old_operation_parser_is_preserved(self):
        h = self.hosted
        value = self.payload("05")
        output = "    installation_newman_delegated_grant_test.go:1: RID03_OLD_OPERATION_DIFF "
        self.assertEqual(h.rid03_old_operation_diff(output + json.dumps(value) + "\n", 1), value)

if __name__ == "__main__":
    unittest.main()
