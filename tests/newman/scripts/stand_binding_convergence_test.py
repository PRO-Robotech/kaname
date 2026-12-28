#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Positive and negative observations of the own entry binding gate."""

import contextlib
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
spec = spec_from_file_location("stand_binding_convergence", ROOT / ".github/scripts/stand-binding-convergence.py")
gate = module_from_spec(spec)
sys.modules[spec.name] = gate
spec.loader.exec_module(gate)

BASELINE_TIME = "2026-12-24T02:58:00.000000Z"
PASS_START = "2026-12-24T03:00:00.371900031Z"
PASS_END = "2026-12-24T03:00:03.657663870Z"
AFTER_TIME = "2026-12-24T03:00:05.000000Z"
ACTIVE = 138
BASELINE = gate.Snapshot(gate.timestamp(BASELINE_TIME), ACTIVE, "a" * 64)
SERIALIZATION_FAILURE = "could not serialize access due to concurrent update (SQLSTATE 40001)"
RETRY_EXHAUSTED = "binding stage retry exhausted: " + SERIALIZATION_FAILURE
SWEEP_BINDING_FAILED = "reconcile sweep: reconcile binding failed"
PROCESS = {"metadata": {"uid": "pod-1"}, "status": {"containerStatuses": [
    {"name": "kaname", "ready": True, "containerID": "containerd://container-1"},
]}}


def census(**overrides):
    row = {
        "component": "p8_backfill", "trigger": "periodic", "msg": gate.CENSUS, "level": "INFO",
        "time": PASS_END, "started_at": PASS_START, "chunks": 1, "failed_bindings": None,
        "bindings_examined": ACTIVE, "bindings_reconciled": ACTIVE, "bindings_failed": 0, "bindings_deferred": 0,
        "bindings_fingerprint": BASELINE.fingerprint,
    }
    row.update(overrides)
    return json.dumps(row)


BOOT = json.dumps({"msg": "boot security posture"})
STARTUP_REPORT = {
    "pass_id": "01234567-0123-4567-89ab-0123456789ab",
    "trigger": "startup",
    "started_at": "2026-12-24T02:30:00.123456Z",
    "finished_at": "2026-12-24T02:30:03.654321Z",
    "size": 14,
    "fingerprint": "b" * 64,
    "origin": "c" * 64,
}
STARTUP_BASELINE = gate.Snapshot(BASELINE.sampled_at, ACTIVE, BASELINE.fingerprint, {
    STARTUP_REPORT["pass_id"]: gate.StartupReport(
        gate.timestamp(STARTUP_REPORT["started_at"]), gate.timestamp(STARTUP_REPORT["finished_at"]),
        STARTUP_REPORT["size"], STARTUP_REPORT["fingerprint"], STARTUP_REPORT["origin"],
    ),
})


def startup_fields():
    return {
        "trigger": "startup", "observer_trigger": "startup", "startup_origin": STARTUP_REPORT["origin"],
        "pass_id": STARTUP_REPORT["pass_id"], "started_at": STARTUP_REPORT["started_at"],
        "time": "2026-12-24T02:30:03.654321001Z",
        "bindings_examined": STARTUP_REPORT["size"], "bindings_reconciled": STARTUP_REPORT["size"],
        "bindings_failed": 0, "bindings_deferred": 0, "bindings_fingerprint": STARTUP_REPORT["fingerprint"],
    }


def startup_census(**overrides):
    return census(**(startup_fields() | overrides))


STARTUP = startup_census()
STARTUP_LOG = BOOT + "\n" + STARTUP


def shared_startup(**overrides):
    return json.dumps({
        "component": "p8_backfill", "msg": gate.SHARED_STARTUP, "level": "INFO",
    } | startup_fields() | overrides)


def snapshot_value(at=BASELINE_TIME, active=ACTIVE, fingerprint=BASELINE.fingerprint,
                   startup_reports=(STARTUP_REPORT,)):
    return json.dumps({"time": at, "active": active, "fingerprint": fingerprint,
                       "startup_reports": startup_reports})


def audit_event(event_type, event_id, created, delivered):
    return json.dumps({
        "time": delivered,
        "audit": {"event_type": event_type, "id": event_id, "created_at": created},
    })


class CensusTests(unittest.TestCase):
    def test_accepts_only_fresh_periodic_pass(self):
        log = "\n".join([
            "plain boot notice",
            census(trigger="startup"),
            census(started_at="2026-12-24T02:57:59.999999Z"),
            census(component="rsab_reconciler"),
            census(),
        ])
        self.assertEqual(gate.find_census(log, BASELINE), (gate.timestamp(PASS_START), gate.timestamp(PASS_END)))

    def test_absent_or_stale_pass_is_pending(self):
        for log in (
            "", "{", '"not an object"', census(trigger="startup"), census(started_at=BASELINE_TIME),
            census(time="2026-12-24T02:57:59.999999Z", started_at=None), census(component="p8_verify_gate"),
        ):
            with self.subTest(log=log):
                self.assertIsNone(gate.find_census(log, BASELINE))

    def test_history_requires_startup_and_rejects_earlier_resource_errors(self):
        gate.check_history(STARTUP_LOG + "\n" + census(), STARTUP_BASELINE)
        with self.assertRaisesRegex(gate.VerificationError, "начальный проход"):
            gate.check_history(census(), STARTUP_BASELINE)
        for component in ("p8_backfill", "rsab_reconciler"):
            warning = json.dumps({"component": component, "err": "binding source reads exceeded (SQLSTATE 54000)"})
            with self.subTest(component=component), self.assertRaisesRegex(gate.VerificationError, "54000"):
                gate.check_history("\n".join([STARTUP_LOG, warning, census()]), STARTUP_BASELINE)

    def test_startup_needs_a_complete_successful_census(self):
        for invalid in (
            {"bindings_examined": 0, "bindings_reconciled": 0},
            {"bindings_reconciled": ACTIVE - 1},
            {"bindings_failed": 1},
            {"bindings_deferred": 1},
            {"chunks": 0},
            {"started_at": AFTER_TIME},
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(gate.VerificationError, "начальный проход"):
                    gate.check_history("\n".join([BOOT, startup_census(**invalid), STARTUP]), STARTUP_BASELINE)

    def test_periodic_observer_or_inherited_origin_cannot_establish_local_startup(self):
        for fields in (
            {"observer_trigger": "periodic"}, {"startup_origin": ""},
            {"observer_trigger": "periodic", "startup_origin": ""},
        ):
            with self.subTest(fields=fields):
                borrowed = startup_census(**fields)
                with self.assertRaisesRegex(gate.VerificationError, "отсутствует успешный начальный проход"):
                    gate.check_history("\n".join([BOOT, borrowed, census()]), STARTUP_BASELINE)
                gate.check_history("\n".join([BOOT, borrowed, shared_startup()]), STARTUP_BASELINE)
                damaged = startup_census(**fields, bindings_failed=1)
                with self.assertRaisesRegex(gate.VerificationError, "не подтвердил успешную перепись"):
                    gate.check_history("\n".join([BOOT, damaged, shared_startup()]), STARTUP_BASELINE)

    def test_incomplete_or_false_publisher_origin_has_no_later_fallback(self):
        for fields in (
            {"observer_trigger": None}, {"observer_trigger": "invalid"}, {"pass_id": None},
            {"startup_origin": None}, {"startup_origin": "invalid"}, {"startup_origin": "d" * 64},
            {"observer_trigger": "periodic", "startup_origin": "d" * 64},
        ):
            with self.subTest(fields=fields), self.assertRaises(gate.VerificationError):
                gate.check_history("\n".join([BOOT, startup_census(**fields), shared_startup()]), STARTUP_BASELINE)

    def test_history_rejects_terminal_unblock_reservation_conflict(self):
        for message in ("signed user unblock unavailable", "signed user unblock conflict",
                        "signed user unblock reservation contention"):
            row = {"msg": message, "stage": "effect_reservation", "sqlstate": "55P03"}
            with self.assertRaisesRegex(gate.VerificationError, "55P03"):
                gate.check_history("\n".join([STARTUP_LOG, json.dumps(row), census()]), STARTUP_BASELINE)
            for override in ({"msg": "other writer"}, {"sqlstate": "other"}, {"stage": "other"}):
                gate.check_history("\n".join([STARTUP_LOG, json.dumps(row | override), census()]), STARTUP_BASELINE)

    def test_history_rejects_pass_failure_before_binding_scan(self):
        failure = json.dumps(dict(component="p8_backfill", level="ERROR", msg=gate.PASS_FAILED,
                                  err=SERIALIZATION_FAILURE))
        with self.assertRaisesRegex(gate.VerificationError, "p8_backfill.+40001"):
            gate.check_history("\n".join([STARTUP_LOG, failure, census()]), STARTUP_BASELINE)

    def test_history_rejects_failed_census_when_first_error_has_no_sqlstate(self):
        failure = census(
            msg=gate.CENSUS_FAILED, level="ERROR", started_at="2026-12-24T02:52:00Z", time=PASS_START,
            bindings_examined=152, bindings_reconciled=150, bindings_failed=2, err="context deadline exceeded",
        )
        with self.assertRaisesRegex(gate.VerificationError, "неуспешный проход p8_backfill"):
            gate.check_history("\n".join([STARTUP_LOG, failure, census()]), STARTUP_BASELINE)

    def test_history_keeps_worker_and_pass_diagnostics_across_replicas(self):
        worker = json.dumps(dict(component="rsab_reconciler", msg=SWEEP_BINDING_FAILED,
                                 err="private-fixture (SQLSTATE 40P01)"))
        failed = json.dumps(dict(component="p8_backfill", msg=gate.PASS_FAILED,
                                 err="binding pass report inconsistent: private-fixture (SQLSTATE 23514)"))
        logs = STARTUP_LOG + "\n" + worker, failed
        details = []
        for first, second in (logs, logs[::-1]):
            with self.assertRaises(gate.VerificationError) as exc:
                gate.check_history(first, STARTUP_BASELINE, other_logs=(second,))
            detail = str(exc.exception)
            self.assertIn("rsab_reconciler", detail)
            self.assertIn("SQLSTATE 40P01", detail)
            self.assertIn("event=pass, reason=pass_report_inconsistent, SQLSTATE 23514", detail)
            self.assertNotIn("private-fixture", detail)
            details.append(detail)
        self.assertEqual(*details)

    def test_history_keeps_first_failure_of_each_kind_with_malformed_rows(self):
        earliest = census(msg=gate.CENSUS_FAILED, time=PASS_START, bindings_failed=1)
        later = census(msg=gate.CENSUS_FAILED, time=PASS_END, bindings_failed=81)
        duplicate = census(msg=gate.CENSUS_FAILED, time=AFTER_TIME, bindings_failed=91)
        observed = census(msg=gate.OBSERVED_CENSUS_FAILED, time="0001-01-01T00:00:00+01:00",
                          bindings_failed=2, err={"SQLSTATE 54000": "private-fixture"})
        previous = census(msg=gate.PREVIOUS_CENSUS_FAILED, time=[], bindings_failed=3)
        malformed = census(msg=["private-fixture"], err={"text": "SQLSTATE 54000"})
        logs = "\n".join([STARTUP_LOG, malformed, later, previous]), "\n".join([earliest, duplicate, observed])
        details = []
        for first, second in (logs, logs[::-1]):
            with self.assertRaises(gate.VerificationError) as exc:
                gate.check_history(first, STARTUP_BASELINE, other_logs=(second,))
            detail = str(exc.exception)
            for event in ("census", "previous_census", "observed_census"):
                self.assertEqual(detail.count(f"event={event},"), 1)
            for count in (1, 2, 3):
                self.assertIn(f"bindings_failed={count},", detail)
            for excluded in ("bindings_failed=81", "bindings_failed=91", "SQLSTATE 54000", "private-fixture"):
                self.assertNotIn(excluded, detail)
            details.append(detail)
        self.assertEqual(*details)

    def test_periodic_poll_reports_the_safe_failure_class(self):
        failed_pass = census(msg=gate.PASS_FAILED, err="binding pass inventory changed: private-fixture")
        failed_census = census(msg=gate.CENSUS_FAILED, observer_trigger="periodic",
                               err="binding census incomplete after publication: private-fixture")
        for event, reason, log in (
                ("pass", "pass_inventory_changed", failed_pass),
                ("census", "census_incomplete_after_publication", failed_census)):
            with self.subTest(event=event), self.assertRaises(gate.VerificationError) as exc:
                gate.find_census(log, BASELINE)
            self.assertIn(f"event={event}, reason={reason}", str(exc.exception))
            self.assertNotIn("private-fixture", str(exc.exception))

    def test_history_rejects_every_failed_sweep_even_without_database_details(self):
        # A later pass can succeed after a genuine failure. Only intermediate
        # retries are allowed, regardless of how much error text was retained.
        for fields in ({}, {"err": None}, {"err": "binding stage retry exhausted: epoch changed"},
                       {"err": "context deadline exceeded"}, {"err": "deadlock detected (SQLSTATE 40P01)"}):
            failure = json.dumps(dict(component="rsab_reconciler", msg=SWEEP_BINDING_FAILED,
                                      binding_id="private-fixture-binding", **fields))
            with self.subTest(fields=fields):
                with self.assertRaisesRegex(gate.VerificationError, "rsab_reconciler") as exc:
                    gate.check_history("\n".join([STARTUP_LOG, failure, census()]), STARTUP_BASELINE)
                self.assertNotIn("private-fixture-binding", str(exc.exception))

    def test_confirmed_failure_reports_only_a_known_kind_and_stage_together(self):
        message = "обход rsab_reconciler завершился ошибкой SQLSTATE 40001"
        for kind, stage, report in (
                ("p8", "epoch_lock", True), ("sweep", "rebase_publication_v4", True),
                ("sweep", "private-fixture-binding", False), ("private", "epoch_lock", False),
                ("sweep", {}, False), ([], "epoch_lock", False), (None, None, False)):
            with self.subTest(kind=kind, stage=stage):
                failure = json.dumps(dict(component="rsab_reconciler", msg=SWEEP_BINDING_FAILED,
                                          work_kind=kind, conflict_stage=stage, err=RETRY_EXHAUSTED,
                                          binding_id="private-fixture-binding"))
                with self.assertRaises(gate.VerificationError) as exc:
                    gate.check_history("\n".join([STARTUP_LOG, failure, census()]), STARTUP_BASELINE)
                suffix = f" (work_kind={kind}, conflict_stage={stage})" if report else ""
                self.assertEqual(message + suffix, str(exc.exception))

    def test_history_accepts_recovered_retries_and_errors_outside_the_failed_sweep(self):
        records = [
            ("p8_backfill", "binding stage retry scheduled", SERIALIZATION_FAILURE),
            ("rsab_reconciler", "reconcile event failed, will retry", RETRY_EXHAUSTED),
            ("rsab_reconciler", "binding stage retry scheduled", "binding stage changed (SQLSTATE 40001)"),
            ("other_component", gate.CENSUS_FAILED, RETRY_EXHAUSTED),
            ("other_component", SWEEP_BINDING_FAILED, RETRY_EXHAUSTED),
            ("other_component", SWEEP_BINDING_FAILED, "statement too complex (SQLSTATE 54000)"),
        ]
        diagnostics = [
            json.dumps(dict(component=component, msg=message, err=error))
            for component, message, error in records
        ]
        bigger = gate.Snapshot(BASELINE.sampled_at, 178, BASELINE.fingerprint, STARTUP_BASELINE.startup_reports)
        gate.check_history("\n".join([STARTUP_LOG, *diagnostics, census(bindings_examined=178, bindings_reconciled=178)]),
                           bigger)

    def test_registration_overlap_requires_an_audit_delivered_inside_a_successful_periodic_pass(self):
        created = "2026-12-24T03:00:01Z"
        delivered = "2026-12-24T03:00:02Z"
        registration = audit_event(gate.USER_REGISTERED, "registration", created, delivered)
        log = "\n".join([
            STARTUP,
            census(msg=gate.CENSUS_FAILED, started_at="2026-12-24T02:40:00Z", time="2026-12-24T02:41:00Z"),
            audit_event(gate.USER_REGISTERED, "during-startup", "2026-12-24T02:30:01Z", "2026-12-24T02:30:02Z"),
            audit_event(gate.USER_REGISTERED, "during-failed-pass", "2026-12-24T02:40:01Z", "2026-12-24T02:40:02Z"),
            audit_event(gate.USER_REGISTERED, "before-start", "2026-12-24T02:59:59Z", delivered),
            audit_event(gate.USER_REGISTERED, "after-end", created, AFTER_TIME),
            audit_event(gate.USER_REGISTERED, "invalid-timestamp", None, delivered),
            audit_event(gate.USER_REGISTERED, "", created, delivered),
            audit_event(gate.USER_REGISTERED, "reversed", delivered, created),
            registration,
            registration,
            audit_event(gate.USER_EMAIL_VERIFIED, "confirmation", created, delivered),
            census(),
        ])
        self.assertEqual(gate.registration_overlap_counts(log), (1, 1))

    def test_accepts_all_extra_bindings_beyond_the_regression_floor(self):
        bigger = gate.Snapshot(BASELINE.sampled_at, 178, BASELINE.fingerprint)
        self.assertIsNotNone(gate.find_census(census(bindings_examined=178, bindings_reconciled=178), bigger))
        with self.assertRaises(gate.VerificationError):
            gate.find_census(census(), bigger)

    def test_rejects_incomplete_or_invalid_evidence(self):
        for overrides in (
            {"bindings_examined": 0, "bindings_reconciled": 0},
            {"bindings_fingerprint": None}, {"bindings_fingerprint": "b" * 64},
            {"bindings_examined": 137, "bindings_reconciled": 137},
            {"bindings_examined": 139, "bindings_reconciled": 139},
            {"bindings_reconciled": 76, "bindings_failed": 62, "msg": gate.CENSUS_FAILED, "level": "ERROR"},
            {"bindings_reconciled": 137, "bindings_deferred": 1},
            {"bindings_reconciled": 137}, {"bindings_failed": None}, {"bindings_failed": False},
            {"level": "ERROR", "err": "context deadline exceeded"}, {"chunks": 0}, {"time": None},
            {"started_at": None}, {"started_at": "2026-12-24T03:01:00Z"}, {"trigger": None},
            {"msg": gate.PASS_FAILED},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(gate.VerificationError):
                    gate.find_census(census(**overrides) + "\n" + census(), BASELINE)


class OperatorCensusTests(unittest.TestCase):
    # Exercise the shell collectors used on installation and on the restored
    # database. These are the two observed rollout shapes, including the one
    # where neither current pod was the original publisher.
    SCRIPT = r"""
set -euo pipefail
repo=$PWD
fixtures=$repo/operator/test/kind
source "$fixtures/pg-checks.sh"
source "$fixtures/pg-restore.sh"
api_replicas=2
stamp() { printf '%s\n' "$1"; }
sleep() {
  [[ -n $LATER ]] || exit 91
  FIRST+=$'\n'"$LATER"
  LATER=
  printf 'waiting for startup\n' >&2
}
api_pods_for_current_revision() {
  test "$1" = fixture
  jq -nc '{items:[("one","two") as $name | {metadata:{name:$name},
    status:{containerStatuses:[{name:"kaname",ready:true}]}}]}'
}
kn() {
  case "$*" in
    '--request-timeout=15s logs one -c kaname --tail=-1') printf '%s\n' "$FIRST" ;;
    '--request-timeout=15s logs two -c kaname --tail=-1') printf '%s\n' "$SECOND" ;;
    *) return 92 ;;
  esac
}
check_query() {
  test "$1" = "$(cat "$repo/.github/scripts/stand-binding-snapshot.sql")" || return 93
  printf '%s\n' "$REPORT"
  return "$SQL_STATUS"
}
case "$MODE" in
  install)
    pg_admin() { check_query "$1"; }
    pg_verify_binding_convergence fixture ;;
  restore)
    pg_restore_sql() { test "$1" = restored || return 94; check_query "$2"; }
    pg_wait_binding_census pg_binding_pod_records one pg_restore_sql restored ;;
esac
"""

    def collect(self, first, second="", *, mode="install", reports=(STARTUP_REPORT,), status=0, later=""):
        result = subprocess.run(
            ["bash", "-c", self.SCRIPT], cwd=ROOT, text=True, capture_output=True, timeout=10,
            env={**os.environ, "FIRST": first, "SECOND": second, "MODE": mode, "LATER": later,
                 "REPORT": snapshot_value(startup_reports=reports), "SQL_STATUS": str(status)},
        )
        self.assertNotIn("PRIVATE-FIXTURE", result.stdout + result.stderr)
        self.assertNotIn(STARTUP_REPORT["pass_id"], result.stdout + result.stderr)
        self.assertNotIn(result.returncode, (91, 92, 93, 94), result.stderr)
        return result

    def test_current_publisher_and_observer_or_two_observers(self):
        shared = BOOT + "\n" + shared_startup(extra="PRIVATE-FIXTURE")
        for first, second, published, observers in (
                (STARTUP_LOG, shared, 1, 1), (shared, STARTUP_LOG, 1, 1), (shared, shared, 0, 2)):
            with self.subTest(published=published, observers=observers):
                result = self.collect(first, second)
                self.assertEqual(result.returncode, 0, result.stderr)
                summary = json.loads(result.stdout.partition(": ")[2])
                self.assertEqual(summary, {"published": published, "shared_startup": observers,
                                           "published_bindings": published * STARTUP_REPORT["size"]})

    def test_restore_uses_the_target_database(self):
        shared = BOOT + "\n" + shared_startup()
        result = self.collect(shared, mode="restore")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["shared_startup"], 1)
        for options in (dict(reports=()), dict(status=42)):
            self.assertNotEqual(self.collect(shared, mode="restore", **options).returncode, 0)

    def test_kind_explains_failed_publication_without_exporting_worker_errors(self):
        failed = census(msg=gate.CENSUS_FAILED, bindings_examined=28, bindings_reconciled=27,
                        bindings_failed=1, failed_bindings=["PRIVATE-FIXTURE"], err="PRIVATE-FIXTURE")
        for mode in ("install", "restore"):
            result = self.collect(STARTUP_LOG + "\n" + failed, BOOT, mode=mode)
            self.assertEqual(result.returncode, 1)
            self.assertIn("bindings_examined=28, bindings_reconciled=27, bindings_failed=1", result.stderr)
            for cause, expected in (
                    ("SQLSTATE 40001", "work_kind=p8, conflict_stage=rebase_publication_v5"),
                    ("SQLSTATE 54000", "SQLSTATE 54000"), ("SQLSTATE 40P01", "SQLSTATE 40P01"),
                    ("context deadline exceeded", "deadline"), ("invalid data", "rsab_reconciler")):
                with self.subTest(mode=mode, cause=cause):
                    warning = json.dumps(dict(component="rsab_reconciler", msg=SWEEP_BINDING_FAILED,
                                              binding_id="PRIVATE-FIXTURE", err="PRIVATE-FIXTURE " + cause,
                                              work_kind="p8", conflict_stage="rebase_publication_v5"))
                    result = self.collect("\n".join([STARTUP_LOG, warning, failed]), BOOT, mode=mode)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(expected, result.stderr)
            for bad in ("PRIVATE-FIXTURE", {}, [], None):
                warning = json.dumps(dict(component="rsab_reconciler", msg=SWEEP_BINDING_FAILED,
                                          err="SQLSTATE 40001", work_kind="p8", conflict_stage=bad))
                result = self.collect("\n".join([STARTUP_LOG, warning, failed]), BOOT, mode=mode)
                self.assertEqual(result.returncode, 1)
                self.assertIn("rsab_reconciler", result.stderr)
                self.assertNotIn("conflict_stage", result.stderr)

    def test_kind_reports_terminal_p8_after_an_earlier_worker_failure(self):
        worker = json.dumps(dict(component="rsab_reconciler", msg=SWEEP_BINDING_FAILED,
                                 err="PRIVATE-FIXTURE (SQLSTATE 40001)", work_kind="p8",
                                 conflict_stage="rebase_publication_v5"))
        cases = (
            (gate.PASS_FAILED, "binding pass inventory changed: expected 28, found 27", "pass_inventory_changed"),
            (gate.PASS_FAILED, "binding census incomplete after publication", "census_incomplete_after_publication"),
            (gate.PASS_FAILED, "binding pass report inconsistent (SQLSTATE 23514)", "pass_report_inconsistent"),
            (gate.CENSUS_FAILED, "check constraint violated (SQLSTATE 23514)", None),
        )
        for mode in ("install", "restore"):
            for msg, err, reason in cases:
                row = json.dumps(dict(component="p8_backfill", msg=msg, err=f"PRIVATE-FIXTURE: {err}",
                                      observer_trigger="startup", trigger="PRIVATE-FIXTURE",
                                      bindings_examined=28, bindings_reconciled=27, bindings_failed=True,
                                      bindings_deferred=-1, chunks=2**31, pass_id="PRIVATE-FIXTURE"))
                logs = [("\n".join([STARTUP_LOG, worker, row]), BOOT)]
                if mode == "install":
                    logs.extend([
                        (STARTUP_LOG + "\n" + worker, BOOT + "\n" + row),
                        (STARTUP_LOG + "\n" + row, BOOT + "\n" + worker),
                    ])
                else:
                    logs.append(("\n".join([STARTUP_LOG, row, worker]), BOOT))
                for order, (first, second) in enumerate(logs):
                    with self.subTest(mode=mode, msg=msg, reason=reason, order=order):
                        result = self.collect(first, second, mode=mode)
                        self.assertEqual(result.returncode, 1)
                        self.assertIn("work_kind=p8, conflict_stage=rebase_publication_v5", result.stderr)
                        self.assertIn("event=" + ("pass" if msg == gate.PASS_FAILED else "census"), result.stderr)
                        self.assertIn("observer_trigger=startup, bindings_examined=28, bindings_reconciled=27", result.stderr)
                        for forbidden in ("bindings_failed=", "bindings_deferred=", "chunks=", "expected 28", "found 27"):
                            self.assertNotIn(forbidden, result.stderr)
                        if reason:
                            self.assertIn("reason=" + reason, result.stderr)
                        if "SQLSTATE 23514" in err:
                            self.assertIn("SQLSTATE 23514", result.stderr)

    def test_kind_redacted_pass_failure_keeps_only_its_event(self):
        failed = json.dumps(dict(component="p8_backfill", msg=gate.PASS_FAILED, err=True,
                                 observer_trigger="PRIVATE-FIXTURE", bindings_failed="PRIVATE-FIXTURE"))
        result = self.collect(STARTUP_LOG + "\n" + failed, BOOT)
        self.assertEqual(result.returncode, 1)
        self.assertIn("p8_backfill (event=pass)", result.stderr)
        for forbidden in ("observer_trigger", "bindings_failed", "reason=", "SQLSTATE"):
            self.assertNotIn(forbidden, result.stderr)

    def test_inherited_failure_survives_later_success(self):
        for message, event in ((gate.PREVIOUS_CENSUS_FAILED, "previous_census"),
                               (gate.OBSERVED_CENSUS_FAILED, "observed_census")):
            failed = json.dumps(dict(component="p8_backfill", level="WARN", msg=message,
                                     bindings_examined=28, bindings_reconciled=27, bindings_failed=1,
                                     bindings_deferred=0))
            for mode in ("install", "restore"):
                with self.subTest(mode=mode, event=event):
                    result = self.collect("\n".join([BOOT, failed, STARTUP]), BOOT, mode=mode)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(f"event={event}", result.stderr)
                    self.assertIn("bindings_failed=1", result.stderr)
                    self.assertNotIn("waiting for startup", result.stderr)
            with self.assertRaisesRegex(gate.VerificationError, f"event={event}"):
                gate.find_census(failed + "\n" + census(), STARTUP_BASELINE)

    def test_same_origin_failure_survives_replica_replacement(self):
        # The original publisher is absent. Only its observer and the
        # publisher of the subsequent successful startup are available.
        failure = json.dumps(dict(component="p8_backfill", level="WARN", msg=gate.OBSERVED_CENSUS_FAILED,
                                  bindings_examined=28, bindings_reconciled=27, bindings_failed=1))
        logs = (BOOT + "\n" + failure, STARTUP_LOG)
        for first, second in (logs, logs[::-1]):
            result = self.collect(first, second)
            self.assertEqual(result.returncode, 1)
            self.assertIn("event=observed_census", result.stderr)
            self.assertIn("bindings_failed=1", result.stderr)

    def test_wait_for_local_startup_after_finishing_inherited_work(self):
        for mode in ("install", "restore"):
            previous = "11234567-0123-4567-89ab-0123456789ab"
            for row in (startup_census(startup_origin="", pass_id=previous), census(pass_id=previous), ""):
                with self.subTest(mode=mode, row=row[:20]):
                    result = self.collect(BOOT + "\n" + row, BOOT, mode=mode, later=shared_startup())
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr.count("waiting for startup"), 1)
            for row in (shared_startup(chunks=1), startup_census(bindings_failed=1),
                        shared_startup(startup_origin="c" * 63)):
                result = self.collect(BOOT + "\n" + row, BOOT, mode=mode, later=shared_startup())
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("waiting for startup", result.stderr)

    def test_one_valid_replica_cannot_hide_an_invalid_observation(self):
        for row in (shared_startup(chunks=None), shared_startup(chunks=1), shared_startup(bindings_failed=1),
                    shared_startup(startup_origin="d" * 64), shared_startup(observer_trigger="periodic"),
                    startup_census(chunks=0), startup_census(chunks=None), census(chunks=0),
                    census(bindings_deferred=1), census(bindings_examined=0), census(bindings_reconciled=False),
                    census(msg=gate.CENSUS_FAILED, err="PRIVATE-FIXTURE")):
            with self.subTest(row=json.loads(row).get("msg")):
                self.assertNotEqual(self.collect(STARTUP_LOG, BOOT + "\n" + row).returncode, 0)
        self.assertNotEqual(self.collect(STARTUP_LOG, shared_startup()).returncode, 0)
        self.assertNotEqual(self.collect(STARTUP_LOG, STARTUP_LOG).returncode, 0)
        self.assertNotEqual(self.collect(STARTUP_LOG, BOOT + "\n" + census()).returncode, 0)
        periodic = census(pass_id="21234567-0123-4567-89ab-0123456789ab")
        self.assertEqual(self.collect(STARTUP_LOG, BOOT + "\n" + periodic).returncode, 0)
        self.assertNotEqual(self.collect(STARTUP_LOG + "\n" + periodic, BOOT + "\n" + periodic).returncode, 0)
        self.assertNotEqual(self.collect(STARTUP_LOG, BOOT, status=42).returncode, 0)
        self.assertNotEqual(self.collect(BOOT + "\n" + shared_startup(), BOOT, reports=()).returncode, 0)
        self.assertNotEqual(self.collect(STARTUP_LOG, BOOT, status=75).returncode, 0)


class StandTests(unittest.TestCase):
    def run_gate(self, returns, history_only=False):
        with patch.object(gate, "kubectl", side_effect=returns) as runner, patch.object(gate.time, "sleep"):
            with contextlib.redirect_stdout(StringIO()) as out:
                gate.verify("kind-kaname-own-entry", "api-pod", "kaname-pg-1", history_only)
        return runner.call_args_list, out.getvalue()

    def test_keys_checks_full_history_without_entry_population_or_wait(self):
        process = json.dumps(PROCESS)
        steps = [process, snapshot_value(active=77)]
        calls, out = self.run_gate([*steps, STARTUP_LOG, process], history_only=True)
        self.assertEqual([call.args[2] for call in calls], ["get", "exec", "logs", "get"])
        self.assertNotIn("Фоновая сверка свела", out)
        failure = json.dumps(dict(component="rsab_reconciler", msg=SWEEP_BINDING_FAILED, err=SERIALIZATION_FAILURE))
        with self.assertRaisesRegex(gate.VerificationError, "rsab_reconciler.+40001"):
            self.run_gate([*steps, STARTUP_LOG + "\n" + failure], history_only=True)
        cleanup = json.dumps(dict(component="rsab_reconciler", msg="binding claim cleanup unconfirmed"))
        with self.assertRaisesRegex(gate.VerificationError, "не подтверждён откат"):
            self.run_gate([*steps, STARTUP_LOG + "\n" + cleanup], history_only=True)

    def test_rechecks_population_and_process_after_success(self):
        process = json.dumps(PROCESS)
        calls, out = self.run_gate([
            process, snapshot_value(), census(trigger="startup"), census(), snapshot_value(AFTER_TIME), STARTUP_LOG + "\n" + census(), process,
        ])
        self.assertEqual([call.args[2] for call in calls], ["get", "exec", "logs", "logs", "exec", "logs", "get"])
        self.assertIn("--since-time=" + BASELINE.sampled_at.isoformat(), calls[2].args)
        self.assertNotIn("--since-time=" + BASELINE.sampled_at.isoformat(), calls[5].args)
        self.assertEqual(calls[1].kwargs["sql"], gate.SNAPSHOT_SQL)
        self.assertEqual(calls[4].kwargs["sql"], gate.SNAPSHOT_SQL)
        self.assertIn("регистраций — 0, подтверждений адреса — 0", out)
        self.assertIn("138 из 138", out)
        self.assertNotIn(BASELINE.fingerprint, out)

    def test_shared_startup_reuses_postgresql_evidence_from_the_original_snapshot(self):
        process = json.dumps(PROCESS)
        startup_log = "\n".join([BOOT, shared_startup()])
        calls, out = self.run_gate([
            process, snapshot_value(active=77, startup_reports=[STARTUP_REPORT]), startup_log, process,
        ], history_only=True)
        self.assertEqual([call.args[2] for call in calls], ["get", "exec", "logs", "get"])
        self.assertIn("Журнал содержит стартовый проход", out)
        self.assertNotIn(STARTUP_REPORT["pass_id"], out)
        self.assertNotIn(STARTUP_REPORT["fingerprint"], out)
        calls, out = self.run_gate([
            process, snapshot_value(startup_reports=[STARTUP_REPORT]), census(),
            snapshot_value(AFTER_TIME, startup_reports=[]), startup_log + "\n" + census(), process,
        ])
        self.assertEqual([call.args[2] for call in calls], ["get", "exec", "logs", "exec", "logs", "get"])
        self.assertIn("138 из 138", out)
        with self.assertRaisesRegex(gate.VerificationError, "не подтверждена снимком CNPG"):
            self.run_gate([
                process, snapshot_value(startup_reports=[]), census(), snapshot_value(AFTER_TIME),
                startup_log + "\n" + census(), process,
            ])

    def test_startup_rejects_missing_or_mismatched_postgresql_evidence(self):
        process = json.dumps(PROCESS)
        mismatches = (
            {"pass_id": "11234567-0123-4567-89ab-0123456789ab"},
            {"started_at": "2026-12-24T02:30:00.123455Z"},
            {"finished_at": STARTUP_REPORT["started_at"]},
            {"finished_at": "2026-12-24T02:30:03.654322Z"},
            {"size": 15},
            {"fingerprint": "c" * 64},
            {"origin": "d" * 64},
        )
        mismatched_reports = [[STARTUP_REPORT | invalid] for invalid in mismatches]
        for event in (STARTUP, shared_startup()):
            startup_log = "\n".join([BOOT, event])
            for reports in [[], *mismatched_reports]:
                with self.subTest(reports=reports, event=event):
                    with self.assertRaisesRegex(gate.VerificationError, "не подтверждена снимком CNPG"):
                        self.run_gate([process, snapshot_value(startup_reports=reports), startup_log], history_only=True)
        for reports in ({}, [None], [STARTUP_REPORT, STARTUP_REPORT], [STARTUP_REPORT | {"trigger": "periodic"}],
                        [STARTUP_REPORT | {"origin": None}], [STARTUP_REPORT | {"origin": ""}]):
            with self.subTest(reports=reports):
                with self.assertRaises(gate.VerificationError):
                    self.run_gate([process, snapshot_value(startup_reports=reports)], history_only=True)

    def test_shared_startup_rejects_damaged_events_even_with_an_executed_startup(self):
        process = json.dumps(PROCESS)
        snapshot = snapshot_value(startup_reports=[STARTUP_REPORT])
        for damage in (
            {"trigger": "periodic"}, {"trigger": None}, {"pass_id": "invalid"}, {"pass_id": None},
            {"observer_trigger": "periodic"}, {"observer_trigger": None}, {"startup_origin": ""},
            {"startup_origin": None}, {"startup_origin": "invalid"}, {"startup_origin": "d" * 64},
            {"level": "ERROR"}, {"err": None}, {"chunks": 1}, {"bindings_failed": False},
            {"bindings_failed": 1}, {"bindings_deferred": 1}, {"bindings_reconciled": 13},
            {"bindings_examined": 0, "bindings_reconciled": 0}, {"bindings_fingerprint": None},
            {"failed_bindings": ["private-fixture-binding"]}, {"started_at": None}, {"time": None},
            {"started_at": "2026-12-24T02:30:00.123456001Z"},
            {"time": "2026-12-24T02:30:03.654320999Z"}, {"time": "2026-12-24T02:58:00.000000001Z"},
            {"time": "2026-12-24 02:58:00.000000001Z"},
        ):
            with self.subTest(damage=damage):
                with self.assertRaises(gate.VerificationError) as failure:
                    self.run_gate([process, snapshot, "\n".join([BOOT, STARTUP, shared_startup(**damage)])],
                                  history_only=True)
                self.assertNotIn("private-fixture-binding", str(failure.exception))

    def test_startup_requires_the_observers_own_boot_record(self):
        process = json.dumps(PROCESS)
        for event in (STARTUP, shared_startup()):
            with self.subTest(event=event):
                with self.assertRaisesRegex(gate.VerificationError, "не содержит запись запуска"):
                    self.run_gate([process, snapshot_value(), event], history_only=True)
                with self.assertRaisesRegex(gate.VerificationError, "не содержит запись запуска"):
                    gate.check_history(BOOT, STARTUP_BASELINE, other_logs=[event])

    def test_periodic_census_does_not_use_a_shared_startup_record(self):
        self.assertIsNone(gate.find_census(shared_startup(time=PASS_END), BASELINE))
        audit = audit_event(gate.USER_REGISTERED, "registration", "2026-12-24T02:30:01Z",
                            "2026-12-24T02:30:02Z")
        self.assertEqual(gate.registration_overlap_counts("\n".join([BOOT, shared_startup(), audit])), (0, 0))

    def test_later_full_pass_does_not_hide_earlier_serialization_failure(self):
        periodic = census(bindings_examined=178, bindings_reconciled=178)
        failed_pass = census(
            msg=gate.CENSUS_FAILED, level="ERROR", started_at="2026-12-24T02:41:00Z",
            time="2026-12-24T02:54:00Z", bindings_examined=138, bindings_reconciled=137,
            bindings_failed=1, failed_bindings=["private-fixture-binding"], err=RETRY_EXHAUSTED,
        )
        failed_sweep = json.dumps(dict(
            component="rsab_reconciler", level="WARN", msg=SWEEP_BINDING_FAILED, err=RETRY_EXHAUSTED,
            time="2026-12-24T02:47:00Z", binding_id="private-fixture-binding",
        ))
        process = json.dumps(PROCESS)
        for component, failed in (("p8_backfill", failed_pass), ("rsab_reconciler", failed_sweep)):
            with self.subTest(component=component):
                with self.assertRaisesRegex(gate.VerificationError, component + ".+40001") as failure:
                    self.run_gate([
                        process, snapshot_value(active=178), periodic,
                        snapshot_value(AFTER_TIME, active=178), "\n".join([STARTUP_LOG, failed, periodic]), process,
                    ])
                self.assertNotIn("private-fixture-binding", str(failure.exception))

    def test_floor_rejects_small_fixture_before_logs(self):
        for count in (0, 14, 137):
            with self.subTest(count=count):
                with self.assertRaisesRegex(gate.VerificationError, "требуется не менее 138"):
                    self.run_gate([json.dumps(PROCESS), snapshot_value(active=count)])

    def test_rejects_equal_count_with_changed_members(self):
        with self.assertRaisesRegex(gate.VerificationError, "состав активных выдач"):
            self.run_gate([json.dumps(PROCESS), snapshot_value(), census(), snapshot_value(AFTER_TIME, fingerprint="b" * 64)])

    def test_rejects_restarted_process(self):
        process = json.dumps(PROCESS)
        with self.assertRaisesRegex(gate.VerificationError, "процесс Kaname сменился"):
            self.run_gate([
                process, snapshot_value(), census(), snapshot_value(AFTER_TIME), STARTUP_LOG, process.replace("container-1", "container-2"),
            ])

    def test_empty_log_does_not_succeed_by_timeout(self):
        with patch.object(gate.time, "monotonic", side_effect=[0, 1, 2, gate.WAIT_SECONDS]):
            with self.assertRaisesRegex(gate.VerificationError, "не завершился ни один подтверждённый проход"):
                self.run_gate([json.dumps(PROCESS), snapshot_value(), ""])

    def test_kubectl_failure_does_not_print_private_output(self):
        private = "private-log-payload"
        result = subprocess.CompletedProcess(["kubectl"], 1, private, private)
        with patch.object(gate.subprocess, "run", return_value=result):
            with self.assertRaises(gate.VerificationError) as failure:
                gate.kubectl("kind-kaname-own-entry", "чтение журнала API", "logs", "api-pod")
        self.assertNotIn(private, str(failure.exception))


class EarlyHistoryTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory()))
        self.archive = self.work / "binding-early-history"
        self.pods = [f"kaname-api-early-{index}" for index in range(7)]
        self.uids = {name: f"12345678-1234-1234-1234-{index:012d}" for index, name in enumerate(self.pods)}
        self.set_live_pod(self.pods[-1])
        cohorts = self.pods[:1], self.pods[1:4], self.pods[1:6], [self.current]
        logs = {pod: BOOT for pod in self.pods[:-1]}
        logs[self.pods[0]] += "\n" + STARTUP
        self.write_series(self.work, cohorts, logs)

    def set_live_pod(self, name, history=BOOT):
        self.current = name
        self.live_history = history
        self.process = json.dumps({"metadata": {"uid": self.uids[self.current]}, "status": {
            "containerStatuses": [PROCESS["status"]["containerStatuses"][0] | {"restartCount": 0}],
        }})

    def write_series(self, work, cohorts, logs):
        archive = work / "binding-early-history"
        archive.mkdir(parents=True, exist_ok=True)
        for (old, count), members in zip(gate.EARLY_STAGES, cohorts, strict=True):
            (work / f"binding-early-ready-{old}-{count}.json").write_text(
                json.dumps({pod: self.uids[pod] for pod in members}), encoding="utf-8")
        for pod, history in logs.items():
            (archive / f"{pod}.log").write_text(history, encoding="utf-8")
        (archive / "complete").write_text("\n".join(logs), encoding="utf-8")

    def cpu_series(self, startup=STARTUP):
        cpu = self.work / "binding-cpu"
        cpu.mkdir()
        (cpu / "plan.json").write_text("{}", encoding="utf-8")
        roots = [self.work, *(cpu / name / "private" for name in ("before", "expanded", "restored"))]
        self.shared_pod = self.pods[0]
        self.registration = audit_event(gate.USER_REGISTERED, "cpu-fixture-registration",
                                        "2026-12-24T03:00:01Z", "2026-12-24T03:00:02Z")
        for path in self.archive.glob("*.log"):
            path.unlink()
        histories = {self.shared_pod: "\n".join((BOOT, startup, self.registration))}
        for index, root in enumerate(roots):
            added = self.pods[1:5] if not index else [f"kaname-api-series-{index}{n}" for n in range(4)]
            for pod in added:
                if pod not in self.uids:
                    self.uids[pod] = f"12345678-1234-1234-1234-{len(self.uids):012d}"
            five = [self.shared_pod, *added]
            for pod in five:
                histories[pod] = histories.get(pod, BOOT) + f"\nmeasurement {index} for {pod}"
            self.write_series(root, (five[:1], five[:3], five, five[:1]), {pod: histories[pod] for pod in five})
        self.set_live_pod(self.shared_pod, histories[self.shared_pod])
        return roots

    def run_history(self, live=None, *, first_process=None, api_pod=None, startup_reports=(STARTUP_REPORT,)):
        history = self.live_history + "\n" + (census() if live is None else live)
        steps = [first_process or self.process, snapshot_value(active=77, startup_reports=startup_reports),
                 history, self.process]
        with patch.object(gate, "kubectl", side_effect=steps) as runner, contextlib.redirect_stdout(StringIO()) as out:
            gate.verify("kind-kaname-own-keys", api_pod or self.current, "kaname-pg-1", True, self.work)
        return [call.args[2] for call in runner.call_args_list], out.getvalue()

    def test_uses_the_initial_startup_even_when_the_live_pod_did_not_run_one(self):
        calls, output = self.run_history()
        self.assertEqual(calls, ["get", "exec", "logs", "get"])
        self.assertIn("ранних реплик — 6", output)
        self.assertNotIn(self.pods[0], output)

    def test_rejects_terminal_errors_on_a_removed_pod(self):
        private = "private-early-log-payload"
        for component, message, reason in (
            ("rsab_reconciler", SWEEP_BINDING_FAILED, "rsab_reconciler"),
            ("p8_backfill", gate.CENSUS_FAILED, "p8_backfill"),
        ):
            with self.subTest(component=component):
                retired = self.archive / f"{self.pods[2]}.log"
                failure = json.dumps({"component": component, "msg": message, "err": private})
                retired.write_text(BOOT + "\n" + failure, encoding="utf-8")
                with self.assertRaisesRegex(gate.VerificationError, reason) as failure:
                    self.run_history()
                self.assertNotIn(private, str(failure.exception))

    def test_a_later_startup_cannot_replace_the_initial_startup(self):
        first = self.archive / f"{self.pods[0]}.log"
        first.write_text(BOOT + "\n" + census(), encoding="utf-8")
        with self.assertRaisesRegex(gate.VerificationError, "начальный проход"):
            self.run_history(live=STARTUP)
        with self.assertRaisesRegex(gate.VerificationError, "начальный проход"):
            self.run_history(live=shared_startup(), startup_reports=[STARTUP_REPORT])
        (self.archive / f"{self.pods[1]}.log").write_text(BOOT + "\n" + shared_startup(), encoding="utf-8")
        with self.assertRaisesRegex(gate.VerificationError, "начальный проход"):
            self.run_history(startup_reports=[STARTUP_REPORT])
        for borrowed in (startup_census(observer_trigger="periodic"), startup_census(startup_origin="")):
            first.write_text(BOOT + "\n" + borrowed, encoding="utf-8")
            with self.assertRaisesRegex(gate.VerificationError, "начальный проход"):
                self.run_history(live=shared_startup())

    def test_first_replica_can_observe_a_shared_startup_in_the_complete_archive(self):
        _, before, _, _ = self.cpu_series(startup=shared_startup())
        calls, out = self.run_history(startup_reports=[STARTUP_REPORT])
        self.assertEqual(calls, ["get", "exec", "logs", "get"])
        self.assertIn("ранних реплик — 17", out)
        with self.assertRaisesRegex(gate.VerificationError, "не подтверждена снимком CNPG"):
            self.run_history(startup_reports=[])
        retired = before / "binding-early-history/kaname-api-series-10.log"
        failure = json.dumps({"component": "p8_backfill", "msg": gate.PASS_FAILED, "err": SERIALIZATION_FAILURE})
        with retired.open("a", encoding="utf-8") as stream:
            stream.write("\n" + failure)
        with self.assertRaisesRegex(gate.VerificationError, "p8_backfill.+40001"):
            self.run_history(startup_reports=[STARTUP_REPORT])

    def test_rejects_missing_repeated_or_empty_pod_history(self):
        complete = self.archive / "complete"
        archived = self.pods[:-1]
        for names in (archived[:-1], archived + [archived[0]], archived[:-1] + [self.current]):
            with self.subTest(names=names):
                complete.write_text("\n".join(names), encoding="utf-8")
                with self.assertRaisesRegex(gate.VerificationError, "не все реплики"):
                    self.run_history()
        complete.write_text("\n".join(archived), encoding="utf-8")
        missing = self.archive / f"{archived[-1]}.log"
        missing.unlink()
        with self.assertRaisesRegex(gate.VerificationError, "не удалось прочитать"):
            self.run_history()
        missing.touch()
        with self.assertRaisesRegex(gate.VerificationError, "журнал ранней реплики пуст"):
            self.run_history()
        missing.write_text(census(), encoding="utf-8")
        with self.assertRaisesRegex(gate.VerificationError, "не содержит запись запуска"):
            self.run_history()

    def test_rejects_a_different_or_restarted_live_replica(self):
        first = json.loads(self.process)
        first["status"]["containerStatuses"][0]["restartCount"] = 1
        with self.assertRaisesRegex(gate.VerificationError, "готовый процесс"):
            self.run_history(first_process=json.dumps(first))
        first["status"]["containerStatuses"][0]["restartCount"] = 0
        first["metadata"]["uid"] = self.uids[self.pods[1]]
        with self.assertRaisesRegex(gate.VerificationError, "не совпал с репликой"):
            self.run_history(first_process=json.dumps(first))

    def test_cpu_series_keep_full_history_once_per_pod(self):
        self.cpu_series()
        with patch.object(gate, "registration_overlap_counts", wraps=gate.registration_overlap_counts) as overlap:
            calls, output = self.run_history()
        self.assertEqual(calls, ["get", "exec", "logs", "get"])
        self.assertIn("ранних реплик — 17", output)
        self.assertIn("регистраций — 1, подтверждений адреса — 0", output)
        self.assertNotIn(self.shared_pod, output)
        rows = overlap.call_args.args[0].splitlines()
        self.assertEqual(rows.count(self.registration), 1)
        self.assertEqual(rows.count(f"measurement 2 for {self.current}"), 1)
        self.assertEqual(rows.count(f"measurement 3 for {self.current}"), 1)
        self.assertEqual(rows.count(STARTUP), 1)

    def test_cpu_series_reject_unplanned_partial_files(self):
        partial = self.work / "binding-cpu/before/private/binding-population.json"
        partial.parent.mkdir(parents=True)
        partial.touch()
        with self.assertRaisesRegex(gate.VerificationError, "отсутствует файл плана"):
            self.run_history()

    def test_cpu_plan_requires_all_three_series_and_no_unplanned_series(self):
        roots = self.cpu_series()
        plan = self.work / "binding-cpu/plan.json"
        plan.unlink()
        with self.assertRaisesRegex(gate.VerificationError, "отсутствует файл плана"):
            self.run_history()
        plan.write_text("{}", encoding="utf-8")
        for root in roots[1:]:
            with self.subTest(arm=root.parent.name):
                parked = root.with_name("parked")
                root.rename(parked)
                try:
                    with self.assertRaisesRegex(gate.VerificationError, "три полные серии"):
                        self.run_history()
                finally:
                    parked.rename(root)

    def test_interrupted_cpu_control_still_requires_complete_histories(self):
        roots = self.cpu_series()
        marker = self.work / "binding-cpu/interrupted.json"
        marker.write_text(json.dumps({"arm": "restored", "phase": "psi_after"}), encoding="utf-8")
        calls, _ = self.run_history()
        self.assertEqual(calls, ["get", "exec", "logs", "get"])

        complete = roots[-1] / "binding-early-history/complete"
        complete.unlink()
        with self.assertRaisesRegex(gate.VerificationError, "не удалось прочитать"):
            self.run_history()

    def test_cpu_series_requires_complete_archives_with_boot_per_pod(self):
        roots = self.cpu_series()
        for root in roots[1:]:
            with self.subTest(arm=root.parent.name):
                archive = root / "binding-early-history"
                complete = archive / "complete"
                contents = complete.read_text(encoding="utf-8")
                pod = contents.splitlines()[-1]
                complete.write_text("\n".join(contents.splitlines()[:-1]), encoding="utf-8")
                with self.assertRaisesRegex(gate.VerificationError, "не все реплики"):
                    self.run_history()
                complete.write_text(contents, encoding="utf-8")
                log = archive / f"{pod}.log"
                contents = log.read_text(encoding="utf-8")
                log.unlink()
                with self.assertRaisesRegex(gate.VerificationError, "не удалось прочитать"):
                    self.run_history()
                log.write_text(census(), encoding="utf-8")
                with self.assertRaisesRegex(gate.VerificationError, "не содержит запись запуска"):
                    self.run_history()
                log.write_text(contents, encoding="utf-8")

    def test_cpu_series_require_same_name_and_uid_at_each_boundary(self):
        roots = self.cpu_series()
        other_uid = self.uids[self.pods[-1]]
        for root in roots[1:]:
            ready = root / "binding-early-ready-1-1.json"
            contents = ready.read_text(encoding="utf-8")
            ((pod, uid),) = json.loads(contents).items()
            for wrong in ({pod: other_uid}, {self.pods[-1]: uid}):
                with self.subTest(arm=root.parent.name, ready=wrong):
                    ready.write_text(json.dumps(wrong), encoding="utf-8")
                    with self.assertRaisesRegex(gate.VerificationError, "на границе ранних замеров"):
                        self.run_history()
            ready.write_text(contents, encoding="utf-8")

    def test_cpu_series_require_the_final_replica_to_be_one_of_the_five(self):
        for root in self.cpu_series():
            with self.subTest(series=root.name, arm=root.parent.name):
                ready = root / "binding-early-ready-5-1.json"
                contents = ready.read_text(encoding="utf-8")
                unexpected = self.pods[-1]
                for pod in (unexpected, self.shared_pod):
                    ready.write_text(json.dumps({pod: self.uids[unexpected]}), encoding="utf-8")
                    with self.assertRaisesRegex(gate.VerificationError, "состав оставшихся реплик"):
                        self.run_history()
                ready.write_text(contents, encoding="utf-8")

    def test_cpu_series_reject_a_different_survivor_even_if_it_was_one_of_the_five(self):
        *_, restored = self.cpu_series()
        ready = restored / "binding-early-ready-5-1.json"
        five = json.loads((restored / "binding-early-ready-3-5.json").read_text(encoding="utf-8"))
        replacement = next(pod for pod in five if pod != self.shared_pod)
        ready.write_text(json.dumps({replacement: five[replacement]}), encoding="utf-8")
        log = restored / "binding-early-history" / f"{replacement}.log"
        self.set_live_pod(replacement, log.read_text(encoding="utf-8"))
        with self.assertRaisesRegex(gate.VerificationError, "не сохранилась исходная реплика"):
            self.run_history()

    def test_cpu_series_use_the_restored_replica_to_check_newman(self):
        self.cpu_series()
        different = self.pods[-1]
        for pod, uid in ((different, self.uids[self.current]), (self.current, self.uids[different])):
            with self.subTest(pod=pod):
                process = json.loads(self.process)
                process["metadata"]["uid"] = uid
                with self.assertRaisesRegex(gate.VerificationError, "Newman не совпал"):
                    self.run_history(first_process=json.dumps(process), api_pod=pod)

    def test_cpu_series_reject_lost_archived_and_live_rows(self):
        _, before, _, _ = self.cpu_series()
        log = before / "binding-early-history" / f"{self.shared_pod}.log"
        contents = log.read_text(encoding="utf-8")
        for invalid in (contents.replace(self.registration + "\n", ""), contents.replace("\nmeasurement 1", " measurement 1")):
            with self.subTest(archive=invalid):
                log.write_text(invalid, encoding="utf-8")
                with self.assertRaisesRegex(gate.VerificationError, "потеряны подтверждённые строки"):
                    self.run_history()
        log.write_text(contents, encoding="utf-8")
        self.live_history = self.live_history.rsplit("\n", 1)[0]
        with self.assertRaisesRegex(gate.VerificationError, "потеряны подтверждённые строки"):
            self.run_history()

    def test_cpu_series_check_failures_on_removed_pods(self):
        _, before, _, _ = self.cpu_series()
        retired = before / "binding-early-history/kaname-api-series-10.log"
        failure = json.dumps({"component": "p8_backfill", "msg": gate.PASS_FAILED, "err": SERIALIZATION_FAILURE})
        with retired.open("a", encoding="utf-8") as stream:
            stream.write("\n" + failure)
        with self.assertRaisesRegex(gate.VerificationError, "p8_backfill.+40001"):
            self.run_history()


class ProcessLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory()))
        fake = self.work / "kubectl"
        fake.write_text(r"""#!/usr/bin/env bash
set -euo pipefail
while (($#)); do
  case "$1" in
    port-forward)
      printf '%s\n' "$$" > "$MOCK_WORK/forward-pid"
      printf 'Forwarding from 127.0.0.1:31234 -> 9098\n'
      exec sleep 20
      ;;
    get) cat "$MOCK_WORK/pods.json"; exit ;;
    logs)
      pod=$2
      if [[ " $* " != *" --follow "* ]]; then
        cat "$MOCK_WORK/snapshot"
        exit "$(cat "$MOCK_WORK/snapshot-code")"
      fi
      if [[ -f $MOCK_WORK/term-code ]]; then
        trap 'exit "$(cat "$MOCK_WORK/term-code")"' TERM
      fi
      printf 'booted\n'
      while [[ ! -e $MOCK_WORK/retire-$pod ]]; do sleep 0.05; done
      printf 'terminal receipt\n'
      exit "$(cat "$MOCK_WORK/retire-$pod")"
      ;;
  esac
  shift
done
exit 2
""", encoding="utf-8")
        fake.chmod(0o700)
        self.environment = os.environ | {
            "MOCK_WORK": str(self.work), "MOCK_FIXTURES": str(ROOT / "operator/test/kind"),
            "PATH": str(self.work) + os.pathsep + os.environ["PATH"],
        }

    def run_functions(self, script):
        setup = """
set -euo pipefail
work=$MOCK_WORK
fixtures=$MOCK_FIXTURES
cluster=kaname-synthetic
config=$work/fake
k() { kubectl --context "kind-$cluster" --kubeconfig "$config" "$@"; }
kn() { k -n kaname "$@"; }
source "$fixtures/binding-distribution.sh"
"""
        return subprocess.run(["bash", "-c", setup + script], env=self.environment, text=True, capture_output=True,
                              timeout=8, check=False)

    def test_forward_cleanup_stops_kubectl_and_ignores_a_foreign_process(self):
        result = self.run_functions(r"""
declare -A binding_forwards=()
trap 'if [[ -s $work/forward-pid ]]; then kill "$(cat "$work/forward-pid")" 2>/dev/null || true; fi
  if [[ -n ${foreign:-} ]]; then kill "$foreign" 2>/dev/null || true; fi' EXIT
binding_distribution_forward service/synthetic 9098
[[ $binding_port = 31234 ]]
pid=$(cat "$work/forward-pid")
sleep 20 > "$work/foreign.log" &
foreign=$!
: > "$work/unrelated.log"
binding_forwards[$foreign]=$work/unrelated.log
binding_close_forwards
if kill -0 "$pid" 2>/dev/null; then exit 9; fi
kill -0 "$foreign" 2>/dev/null
""")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_live_stream_stop_is_backed_by_a_complete_snapshot_of_the_same_process(self):
        pod = "kaname-api-still-ready"
        uid = "12345678-1234-1234-1234-123456789123"
        (self.work / "binding-early-ready-5-1.json").write_text(json.dumps({pod: uid}), encoding="utf-8")
        full = "booted\nlater observation\n"
        for term_code, snapshot, read_code, restarts, changed_uid, ok in [
            (1, full, 0, 0, False, True),  # kubectl handles TERM itself
            (143, full, 0, 0, False, True),
            (0, full, 0, 0, False, True),
            (7, full, 0, 0, False, False),
            (1, full, 1, 0, False, False),
            (1, "", 0, 0, False, False),
            (1, "boot", 0, 0, False, False),
            (1, "unrelated\n", 0, 0, False, False),
            (1, full, 0, 1, False, False),
            (1, full, 0, 0, True, False),
        ]:
            with self.subTest(term_code=term_code, snapshot=snapshot, read_code=read_code,
                              restarts=restarts, changed_uid=changed_uid):
                def pods(identity, count):
                    return json.dumps({"items": [{
                        "metadata": {"name": pod, "uid": identity},
                        "status": {"containerStatuses": [{"name": "kaname", "ready": True, "restartCount": count}]},
                    }]})

                (self.work / "term-code").write_text(str(term_code))
                (self.work / "snapshot-code").write_text(str(read_code))
                (self.work / "snapshot").write_text(snapshot)
                (self.work / "pods.json").write_text(pods(uid, 0))
                (self.work / "final.json").write_text(pods("2" + uid[1:] if changed_uid else uid, restarts))
                result = self.run_functions(r"""
declare -A binding_history_pids=()
declare -a binding_pods=(kaname-api-still-ready)
binding_history=$(mktemp -d "$work/archive.XXXXXXXX")
trap 'binding_history_stop' EXIT
binding_history_follow "$work/binding-early-ready-5-1.json"
mv "$work/final.json" "$work/pods.json"
if binding_history_finish; then
  test -s "$binding_history/complete"
  cmp "$work/snapshot" "$binding_history/kaname-api-still-ready.log"
else
  test ! -e "$binding_history/complete"
  exit 7
fi
""")
                self.assertEqual(result.returncode, 0 if ok else 7, result.stderr)
                self.assertNotIn("later observation", result.stdout + result.stderr)

    def test_archive_stream_runs_until_rollout_and_requires_a_clean_exit(self):
        pod = "kaname-api-early-synthetic"
        uid = "12345678-1234-1234-1234-123456789123"
        (self.work / "ready.json").write_text(json.dumps({pod: uid}), encoding="utf-8")
        (self.work / "pods.json").write_text(json.dumps({"items": [{
            "metadata": {"name": pod, "uid": uid},
            "status": {"containerStatuses": [{"name": "kaname", "ready": True, "restartCount": 0}]},
        }]}), encoding="utf-8")
        for code in (0, 1, 7):
            with self.subTest(code=code):
                (self.work / "status").write_text(f"{code}\n", encoding="ascii")
                result = self.run_functions(r"""
declare -A binding_history_pids=()
declare -a binding_pods=(kaname-api-early-synthetic)
binding_history=$(mktemp -d "$work/archive.XXXXXXXX")
trap 'binding_history_stop' EXIT
rm -f "$work/retire-kaname-api-early-synthetic"
binding_history_follow "$work/ready.json"
binding_pods=(kaname-api-early-replacement)
cp "$work/status" "$work/exit-code"
mv "$work/exit-code" "$work/retire-kaname-api-early-synthetic"
if binding_history_finish; then
  test -s "$binding_history/complete"
  grep -qx 'terminal receipt' "$binding_history/kaname-api-early-synthetic.log"
else
  test ! -e "$binding_history/complete"
  exit 7
fi
""")
                self.assertEqual(result.returncode, 7 if code else 0, result.stderr)
                self.assertNotIn("terminal receipt", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
