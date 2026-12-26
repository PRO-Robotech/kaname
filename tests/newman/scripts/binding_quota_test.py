# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Negative controls for the isolated Kind OAuth quota report."""

from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = spec_from_file_location("quota_active", ROOT / "operator/test/kind/quota-active.py")
quota = module_from_spec(spec)
spec.loader.exec_module(quota)


def good_pace(rate, accepted, pods):
    statuses = [[] for _ in range(pods)]
    for index in range(2 * rate):
        statuses[index % pods].append(accepted if index < rate else 429)
    return quota.pace_evidence(statuses, 99, rate, accepted, pods, accepted, accepted)


def good_phases():
    phases = []
    for name, count in quota.STAGES:
        phase = {"phase": name, "replicas": count}
        if name in ("one", "three", "five", "before-replacement"):
            phase["proofs"] = {"failed_proofs_per_pod": [50 // count + int(i < 50 % count) for i in range(count)],
                               "blocked_pods": count, "neighbor": 400,
                               "minimum_retry_after": 898, "maximum_retry_after": 900}
        if name in ("one", "three", "five", "after-replacement"):
            phase.update(client=good_pace(5, 200, count), authorize=good_pace(10, 302, count))
        if name == "one":
            phase["active_key_delete"] = {"http": 200, "error_code": 9, "keys_after_refusal": 2}
        if name == "after-replacement":
            phase.update(change={"surviving_pods": 2, "new_pods": 1}, same_window_blocked_pods=3,
                         closed_session={"logout": 200, "previous_cookie": 401},
                         empty_account_delete={"operation_http": 200, "read_back": 404})
        if name == "restored":
            phase["refilled_proof_windows"] = [400] * 4
        phases.append(phase)
    return phases


class BindingQuotaTests(unittest.TestCase):
    def test_published_quotas_require_exact_revision_and_only_aggregate_data(self):
        spec = spec_from_file_location("report", ROOT / ".github/scripts/active-active-report.py")
        publish = module_from_spec(spec)
        spec.loader.exec_module(publish)
        revision = "a" * 40
        document = quota.report(revision, good_phases(), 2)
        self.assertEqual(document, publish.public_quotas(revision, document))
        for invalid in ({}, dict(document, revision="b" * 40), dict(document, schema=True),
                        dict(document, phases=[]), dict(document, private="private"),
                        dict(document, revoked_client_keys=1)):
            with self.assertRaises(ValueError):
                publish.public_quotas(revision, invalid)
        document["phases"][0]["proofs"]["private"] = "private"
        with self.assertRaises(ValueError):
            publish.public_quotas(revision, document)

    def test_local_buckets_cannot_pass_the_common_burst(self):
        for rate, accepted in ((5, 200), (10, 302)):
            for pods in (3, 5):
                local = [[] for _ in range(pods)]
                for index in range(2 * rate):
                    local[index % pods].append(accepted)
                with self.subTest(rate=rate, pods=pods), self.assertRaises(quota.Failed):
                    quota.pace_evidence(local, 99, rate, accepted, pods, accepted, accepted)

    def test_pace_checks_clock_bound_and_excludes_service_failure(self):
        response = [[200, 200, 429, 429], [200, 200, 429], [200, 200, 429]]
        with self.assertRaises(quota.Failed):
            quota.pace_evidence(response, 199, 5, 200, 3, 200, 200)
        self.assertEqual(6, quota.pace_evidence(response, 200, 5, 200, 3, 200, 200)["admitted"])
        response[0][2] = 503
        with self.assertRaises(quota.Failed):
            quota.pace_evidence(response, 200, 5, 200, 3, 200, 200)

    def test_safe_source_probe_never_records_a_failure(self):
        before = (b'kaname_issuing_source_fallbacks_total{point="token",reason="forwarded-from-non-edge"} 0\n'
                  b'kaname_issuing_source_fallbacks_total{point="token",reason="edge-without-address"} 0\n')
        after = before.replace(b'edge"} 0', b'edge"} 1')
        with patch.object(quota, "ask", side_effect=[
            (200, None, None, before), (400, None, None, b'{"error":"invalid_request"}'), (200, None, None, after)
        ]) as ask, self.assertRaises(quota.Failed):
            quota.assert_forwarding(object(), object())
        kwargs = ask.call_args_list[1].kwargs
        self.assertEqual(quota.PROOF_GATE, kwargs["form"])
        self.assertNotIn("client_assertion", kwargs["form"])

    def test_replacement_preserves_two_peers_and_proves_one_new_uid(self):
        before = {"p1": "id1", "p2": "id2", "p3": "id3"}
        self.assertEqual({"surviving_pods": 2, "new_pods": 1},
                         quota.wait_replacement(before, {"p1": "id1", "p2": "id2", "p4": "id4"}))
        for invalid in (before, {"p1": "id1", "p4": "id4", "p5": "id5"}, {"p1": "id1", "p2": "id2", "p4": "id3"}):
            with self.subTest(invalid=invalid), self.assertRaises(quota.Failed):
                quota.wait_replacement(before, invalid)

    def test_proof_window_cannot_pass_by_resetting_early(self):
        window = object.__new__(quota.ProofWindow)
        window.key = quota.source()
        window.started = time.monotonic() - 1
        peer = SimpleNamespace(channels=[object()])
        with patch.object(quota, "ask", return_value=(400, None, None, b'{"error":"invalid_request"}')):
            with self.assertRaises(quota.Failed):
                window.check_refilled(peer)
            window.started = time.monotonic() - quota.PROOF_SECONDS - 1
            self.assertEqual(400, window.check_refilled(peer))

    def test_report_rejects_fields_or_values_that_could_leak_data(self):
        phases = good_phases()
        self.assertEqual(2, quota.report("b" * 40, phases, 2)["schema"])
        for index, change in (
            (0, lambda row: row.update(source="private")),
            (0, lambda row: row["active_key_delete"].update(key_id="private")),
            (1, lambda row: row["proofs"].update(email="private")),
            (2, lambda row: row["authorize"]["per_pod"][0].update(pod="private")),
            (3, lambda row: row["proofs"]["failed_proofs_per_pod"].__setitem__(0, "private")),
            (4, lambda row: row["change"].update(uid="private")),
            (4, lambda row: row["empty_account_delete"].update(operation_id="private")),
            (5, lambda row: row["refilled_proof_windows"].__setitem__(0, "private")),
        ):
            invalid = deepcopy(phases)
            change(invalid[index])
            with self.subTest(index=index), self.assertRaises(quota.Failed):
                quota.report("b" * 40, invalid, 2)

    def test_report_requires_each_cohort_window_and_cleanup(self):
        phases = good_phases()
        for index, change in (
            (0, lambda row: row["active_key_delete"].update(error_code=13)),
            (0, lambda row: row["active_key_delete"].update(keys_after_refusal=1)),
            (1, lambda row: row["proofs"].update(blocked_pods=2)),
            (2, lambda row: row["client"].update(neighbor=429)),
            (4, lambda row: row.update(same_window_blocked_pods=2)),
            (4, lambda row: row["closed_session"].update(previous_cookie=200)),
            (4, lambda row: row["empty_account_delete"].update(read_back=403)),
            (5, lambda row: row.update(refilled_proof_windows=[400, 400, 400, 429])),
        ):
            invalid = deepcopy(phases)
            change(invalid[index])
            with self.subTest(index=index), self.assertRaises(quota.Failed):
                quota.report("b" * 40, invalid, 2)
        with self.assertRaises(quota.Failed):
            quota.report("b" * 40, phases[:-1], 2)
        with self.assertRaises(quota.Failed):
            quota.report("b" * 40, phases, 1)

    def test_schema_one_receipt_cannot_confirm_the_service_account_lifecycle(self):
        phases = good_phases()
        del phases[0]["active_key_delete"]
        del phases[4]["empty_account_delete"]
        with self.assertRaises(quota.Failed):
            quota.report("b" * 40, phases, 2)

    def test_active_key_deletion_requires_precondition_and_same_key_pair(self):
        fixture = quota.ClientFixtures(None, None)
        fixture.service = "synthetic-account"
        fixture.keys = [("first-key", None, None), ("second-key", None, None)]
        target = {"id": fixture.service}
        listing = {"keys": [{"id": key[0], "svaId": fixture.service} for key in fixture.keys]}
        for http, response, receipt in (
            (400, {"code": 9}, []),
            (200, {"id": "iopcontrolled"}, [{"id": "iopcontrolled", "done": True, "error": {"code": 9}}]),
        ):
            front = SimpleNamespace(json=lambda *args: (http, response))
            with patch.object(quota.kit.rights, "get", side_effect=[*receipt, target, listing]):
                self.assertEqual({"http": http, "error_code": 9, "keys_after_refusal": 2},
                                 fixture.check_active_key_delete(front))
            with patch.object(quota.kit.rights, "get", side_effect=[*receipt, target, {"keys": listing["keys"][:1]}]):
                with self.assertRaises(quota.Failed):
                    fixture.check_active_key_delete(front)

    def test_account_is_deleted_after_both_key_revocations_and_read_back(self):
        fixture = quota.ClientFixtures(None, None)
        fixture.service = "synthetic-account"
        keys = ["soc" + "1" * 17, "soc" + "2" * 17]
        listing = {"keys": [{"id": key, "svaId": fixture.service} for key in keys]}
        path = fixture.path
        replies = iter([(200, listing), (404, {"code": 5})])
        transport = SimpleNamespace(json=lambda *args: next(replies))
        forwards = SimpleNamespace(open=lambda *args: 9098)
        receipt = ("iopcontrolled", {"@type": "type.googleapis.com/google.protobuf.Empty"})
        fixture.pki = ROOT
        with patch.object(quota.kit.rights, "PublicFront", return_value=transport), \
             patch.object(quota.kit.rights, "get", return_value={}), \
             patch.object(quota.kit.rights, "operation", return_value=receipt) as operation:
            self.assertEqual({"operation_http": 200, "read_back": 404},
                             fixture.clear(forwards, "synthetic-pod", 9096, {}, delete_account=True))
        self.assertEqual([path + "/keys/" + key for key in keys] + [path],
                         [call.args[2] for call in operation.call_args_list])

    def test_existing_registration_window_does_not_wait_for_post_replacement_quota_work(self):
        body = (ROOT / "operator/test/kind/binding-distribution.sh").read_text().split("binding_distribution() (", 1)[1]
        order = ("binding_quota_signal before-replacement", "binding_quota_wait before-replacement",
                 "binding_clients_start", "replacement=$(binding_active interrupt)",
                 "binding_quota_signal after-replacement", "binding_clients_wait", "wait \"$binding_observer\"",
                 "binding_quota_wait after-replacement", "binding_scale 1", "binding_quota_signal restored")
        positions = [body.index(call) for call in order]
        self.assertEqual(positions, sorted(positions))


if __name__ == "__main__":
    unittest.main()
