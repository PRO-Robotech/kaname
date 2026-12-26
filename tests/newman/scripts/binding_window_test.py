# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Acceptance and negative controls for the AA-11 observation window."""

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from unittest.mock import Mock

SCRIPT = Path(__file__).resolve().parents[3] / "operator/test/kind/binding-window.py"
SPEC = importlib.util.spec_from_file_location("binding_window", SCRIPT)
window = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(window)


class BindingWindowTest(TestCase):
    def setUp(self):
        ns = window.NS
        self.start = 1000 * ns
        self.end = self.start + window.DURATION
        self.load = {
            "start_at_unix_ns": self.start, "end_at_unix_ns": self.end,
            "registrations": [{"invited": False, "post_started_at_unix_ns": self.start + (i + 5) * ns,
                               "response_received_at_unix_ns": self.start + (i + 6) * ns}
                              for i in range(0, 900, 90)],
        }
        self.pods = [f"kaname-api-check-pod{i}" for i in range(4)]
        self.uids = [f"{index:08x}-0000-0000-0000-000000000000" for index in range(4)]
        before = dict(zip(self.pods[:3], self.uids[:3], strict=True))
        after = {self.pods[i]: self.uids[i] for i in (0, 1, 3)}
        self.topology = {"initial_pods": before, "final_pods": after,
                         "initial_ready_at_ns": self.start + ns, "final_ready_at_ns": self.end + 3 * ns}
        self.binding = "acb" + "a" * 17
        self.recovery = {
            "before": before, "after": after, "lost": self.pods[2], "binding": self.binding,
            "prior_recoveries": 1, "claimed_at_ns": self.start + 199 * ns,
            "selected_at_ns": self.start + 200 * ns, "lease_until_ns": self.start + 212 * ns,
            "delete_started_at_ns": self.start + 201 * ns, "delete_returned_at_ns": self.start + 202 * ns,
            "ready_at_ns": self.start + 220 * ns, "claimed_generation": 11, "completed_generation": 11,
            "recovered": True, "recovery_seconds": 15,
        }
        p8_binding = "acb" + "b" * 17
        pass_id = "10000001-0000-0000-0000-000000000000"
        crossing_id = "10000002-0000-0000-0000-000000000000"
        report = {
            "pass_id": pass_id,
            "started_ns": self.start + 50 * ns, "finished_ns": self.start + 65 * ns,
            "expected": 1, "examined": 1, "converged": 1, "failed": 0, "deferred": 0, "witnessed": 1,
            "fingerprint": window.sha256(json.dumps([p8_binding]).encode("ascii")).hexdigest(),
            "members": [{"binding": p8_binding, "generation": 9, "observed_generation": 10,
                         "outcome": "converged", "finished_ns": self.start + 56 * ns,
                         "receipt_first": 8, "receipt_generation": 10, "receipt_outcome": "converged",
                         "receipt_claimed_ns": self.start + 54 * ns, "receipt_completed_ns": self.start + 57 * ns,
                         "receipt_observations": 1, "receipt_matching": 1, "receipt_same_transaction": 1,
                         "receipt_census_same_transaction": True}],
        }
        ack_times = (25, 35, 57, 110, 216, 222, 280, 375, 470, 555, 640, 735, 820)
        acks = [self.ack(f"acb{i:017d}", 1, i % 2, at - 2, at) for i, at in enumerate(ack_times)]
        acks[1] = self.ack(acks[1]["binding"], 1, 2, 31, 35)
        acks[2] = self.ack(p8_binding, 10, 0, 54, 57)
        acks[4] = self.ack(self.binding, 11, 1, 214, 216, recoveries=2)
        acks[5] = self.ack(acks[5]["binding"], 1, 3, 219, 222, replayed=1)
        crossing = {"pass_id": crossing_id, "started_ns": self.start + 880 * ns, "expected": 2,
                    "bindings": [p8_binding, self.binding]}
        self.census = {
            "activated_ns": self.start - 10 * ns,
            "plans": [
                {"pass_id": pass_id, "started_ns": report["started_ns"],
                 "planned_ns": self.start + 51 * ns, "bindings": [p8_binding]},
                {"pass_id": crossing_id, "started_ns": crossing["started_ns"],
                 "planned_ns": self.start + 881 * ns, "bindings": [self.binding, p8_binding]},
            ],
            "reports": [report], "crossing": [crossing], "failed_members": 0, "acks": acks,
        }
        pass_sample = {"started": report["started_ns"] // ns, "finished": report["finished_ns"] // ns,
                       "expected": 1, "examined": 1, "converged": 1, "witnessed": 1}
        self.samples = [{"at": self.start // ns + i, "active": 100, "pending": 92, "busy": 3,
                         "root_revision": 100 + i // 20, "completed": sum(t < i for t in ack_times),
                         "oldest": 21, "failed_pass": 0, "pass": pass_sample if i >= 65 else None}
                        for i in range(2, 901, 2)]
        self.samples[10]["pending"] = 103
        self.metrics = {"duration_seconds": 900, "samples": len(self.samples), "max_pending": 103,
                        "max_busy": 3, "max_oldest_seconds": 21, "completed_during_load": len(acks),
                        "root_revision_increase": self.samples[-2]["root_revision"] - self.samples[0]["root_revision"],
                        "fresh": len(self.load["registrations"]), "recovery_seconds": 15}
        self.database = {"confirmed": len(acks), "distinct_receipts": len(acks), "workers": 4, "recovered_receipts": 1}

    def ack(self, binding, generation, pod, claimed, completed, recoveries=0, replayed=0):
        return {"binding": binding, "generation": generation, "worker": self.pods[pod], "outcome": "converged",
                "claimed_ns": self.start + claimed * window.NS, "completed_ns": self.start + completed * window.NS,
                "recoveries": recoveries, "observations": 1, "matching": 1, "same_transaction": 1, "replayed": replayed}

    def summarize(self):
        return window.summarize(self.load, self.samples, self.recovery, self.topology, self.census)

    def kind_site(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        site = Mock()
        site.work = Path(directory.name)
        (site.work / "binding-run-id").write_text("0123456789ab\n", encoding="ascii")
        return site

    def test_observer_uses_planner_snapshot_and_scoped_lifecycle(self):
        site = self.kind_site()
        window.install(site)
        sql, = site.query.call_args.args
        self.assertIn("CREATE SCHEMA kaname_kind_aa11_0123456789ab", sql)
        self.assertIn("STABLE SECURITY DEFINER", sql)
        self.assertIn("LANGUAGE plpgsql VOLATILE", sql)
        self.assertIn("s.xmin=pg_current_xact_id_if_assigned()::xid", sql)
        self.assertIn("FROM kaname.access_bindings b WHERE b.status='ACTIVE'", sql)
        self.assertIn("BEFORE INSERT ON kaname.binding_reconcile_work", sql)
        self.assertIn("FOR EACH STATEMENT", sql)
        self.assertNotIn("FOR UPDATE", sql)
        self.assertNotIn("created_at", sql)
        self.assertLess(sql.index("COMMIT;"), sql.index("SET activated_at="))
        synthetic = window.render_observer_sql(window.INSTALL_SQL, "synthetic_observer", "synthetic_sources")
        self.assertIn("FROM synthetic_sources.access_bindings", synthetic)
        self.assertIn("BEFORE INSERT ON synthetic_sources.binding_reconcile_work", synthetic)
        self.assertNotIn("kaname.", synthetic)
        with self.assertRaisesRegex(ValueError, "observer schema"):
            window.render_observer_sql(window.CLEANUP_SQL, "synthetic_observer", "other.schema")
        window.cleanup(site)
        sql, = site.query.call_args.args
        self.assertIn("obj_description(observer::oid, 'pg_namespace')", sql)
        self.assertIn("'kaname_kind_aa11_0123456789ab.capture_plan()'", sql)
        self.assertIn("DROP TRIGGER kaname_kind_aa11_0123456789ab ON kaname.binding_reconcile_work", sql)
        self.assertNotIn("CASCADE", sql)
        site.query.reset_mock()
        (site.work / "binding-run-id").write_text("0123456789ab;\n", encoding="ascii")
        for operation in (window.install, window.cleanup):
            with self.assertRaisesRegex(ValueError, "observer run marker"):
                operation(site)
        site.query.assert_not_called()

    def test_read_only_collection_exports_reconciled_counts_and_relative_bounds(self):
        site = self.kind_site()
        site.query.return_value = self.census
        result = window.collect(site, self.load, self.samples, self.recovery, self.topology)
        self.assertEqual(window.validate(result, self.metrics, self.database), result)
        sql, = site.query.call_args.args
        self.assertTrue(sql.strip().startswith("BEGIN READ ONLY;"))
        self.assertIn("kaname_kind_aa11_0123456789ab.plans", sql)
        self.assertIn("a.generation=c.observed_generation", sql)
        self.assertIn("(o.binding_id,o.generation)=(a.binding_id,a.generation)", sql)
        self.assertIn("o.xmin=a.ack_xid OR (o.worker,o.claimed_at)=(a.worker,a.claimed_at) OR o.outcome<>'failed'", sql)
        self.assertIn("FILTER (WHERE o.xmin=a.ack_xid)", sql)
        self.assertIn("c.xmin=a.ack_xid", sql)
        self.assertNotIn("$LEFT", sql)
        queue = result["queue"]
        self.assertEqual(queue["samples_in_window"], len(self.samples) - 1)
        self.assertEqual(queue["start_edge_gap_ns"], 2 * window.NS)
        self.assertEqual(queue["end_inside_gap_ns"], 2 * window.NS)
        self.assertEqual(queue["end_after_gap_ns"], 0)
        self.assertEqual(queue["max_pending_minus_active_in_window"], 3)
        self.assertEqual(len(queue["intervals"]), 10)
        self.assertEqual(result["p8"]["completed_passes"][0]["exact_generation_pairs"], 1)
        self.assertEqual(result["p8"]["completed_passes"][0]["planned_bindings"], 1)
        self.assertEqual(result["p8"]["crossing_end"][0]["started_offset_ns"], 880 * window.NS)
        self.assertEqual(result["p8"]["crossing_end"][0]["planned_bindings"], 2)
        self.assertEqual(result["p8"]["observer_activation_offset_ns"], -10 * window.NS)
        self.assertEqual(result["replacement"]["ack_worker"], 2)
        self.assertEqual(result["replacement"]["generation_delta"], 0)
        self.assertEqual(result["replacement"]["lost_pod"], 3)
        self.assertEqual(result["replacement"]["replacement_pod"], 4)
        self.assertEqual(result["replacement"]["workers"][1]["during_replacement"]["acks"], 1)
        self.assertEqual(result["replacement"]["workers"][3]["after_ready"]["replayed"], 1)
        output = json.dumps(result)
        for private in (*self.pods, *self.uids, self.binding, str(self.start), "generation\": 11",
                        self.census["plans"][0]["pass_id"], self.census["plans"][0]["bindings"][0]):
            self.assertNotIn(private, output)

    def test_exact_generation_edges_and_fingerprint_are_required(self):
        original = deepcopy(self.census)
        for change, value in (
            ("receipt_first", 10), ("receipt_generation", 11), ("observed_generation", None),
            ("receipt_completed_ns", self.start + 51 * window.NS), ("outcome", "failed"),
            ("receipt_observations", 2), ("receipt_same_transaction", 0), ("receipt_census_same_transaction", False),
        ):
            with self.subTest(change=change):
                self.census = deepcopy(original)
                self.census["reports"][0]["members"][0][change] = value
                with self.assertRaisesRegex(ValueError, "exact, successful generation"):
                    self.summarize()
        self.census = deepcopy(original)
        self.census["reports"][0]["fingerprint"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            self.summarize()
        self.census = deepcopy(original)
        self.census["reports"][0]["members"] *= 2
        with self.assertRaisesRegex(ValueError, "duplicated binding"):
            self.summarize()

    def test_plan_inventory_detects_omissions_and_substitutions_with_consistent_report(self):
        alternate = "acb" + "c" * 17
        original = deepcopy(self.census)
        self.census["plans"][0]["bindings"].append(alternate)
        with self.assertRaisesRegex(ValueError, "independently observed active bindings"):
            self.summarize()
        self.census = deepcopy(original)
        report = self.census["reports"][0]
        report["members"][0]["binding"] = self.census["acks"][2]["binding"] = alternate
        report["fingerprint"] = window.sha256(json.dumps([alternate]).encode("ascii")).hexdigest()
        with self.assertRaisesRegex(ValueError, "independently observed active bindings"):
            self.summarize()
        self.census = original
        self.census["crossing"][0]["bindings"][0] = alternate
        with self.assertRaisesRegex(ValueError, "independently observed active bindings"):
            self.summarize()

    def test_plans_must_be_observed_before_window_and_match_unique_archive_passes(self):
        original = deepcopy(self.census)
        extra = original["plans"][0] | {"pass_id": "10000003-0000-0000-0000-000000000000"}
        for changes, message in (
            ({"activated_ns": self.start + 1}, "observer was not active"),
            ({"plans": original["plans"][1:]}, "no independent plan"),
            ({"plans": original["plans"] + original["plans"][:1]}, "duplicated or invalid independent P8 plan"),
            ({"plans": original["plans"] + [extra]}, "independently observed P8 plan is absent"),
            ({"reports": original["reports"] * 2}, "duplicated P8 archive pass identity"),
        ):
            with self.subTest(message=message):
                self.census = original | changes
                with self.assertRaisesRegex(ValueError, message):
                    self.summarize()
        self.census = deepcopy(original)
        self.census["plans"][0]["started_ns"] += 1000
        with self.assertRaisesRegex(ValueError, "different start times"):
            self.summarize()
        self.census = original
        self.census["plans"][0]["planned_ns"] = self.start + 55 * window.NS
        with self.assertRaisesRegex(ValueError, "exact, successful generation"):
            self.summarize()

    def test_pass_started_before_installation_retains_per_generation_ack_checks(self):
        prior = deepcopy(self.census["reports"][0])
        prior.update(pass_id="10000003-0000-0000-0000-000000000000", started_ns=self.start - 20 * window.NS,
                     finished_ns=self.start + 10 * window.NS)
        member = prior["members"][0]
        member.update(receipt_claimed_ns=self.start - 15 * window.NS, finished_ns=self.start - 14 * window.NS,
                      receipt_completed_ns=self.start - 13 * window.NS)
        self.census["reports"].insert(0, prior)
        rows = self.summarize()["p8"]["completed_passes"]
        self.assertEqual([row["planned_bindings"] for row in rows], [0, 1])
        member["receipt_same_transaction"] = 0
        with self.assertRaisesRegex(ValueError, "one ACK transaction"):
            self.summarize()

    def test_window_must_contain_a_full_pass_and_no_failed_members(self):
        for field, replacement in (("reports", []), ("failed_members", 1)):
            with self.subTest(field=field):
                original, self.census[field] = self.census[field], replacement
                with self.assertRaises(ValueError):
                    self.summarize()
                self.census[field] = original
        self.census["reports"][0]["started_ns"] = self.start - window.NS
        self.census["reports"][0]["members"][0]["receipt_claimed_ns"] = self.start - window.NS
        self.census["plans"][0].update(started_ns=self.start - window.NS, planned_ns=self.start - window.NS)
        for sample in self.samples:
            if sample["pass"]:
                sample["pass"]["started"] = 999
        with self.assertRaisesRegex(ValueError, "started and finished inside"):
            self.summarize()

    def test_recovery_cannot_substitute_a_generation_owner_or_unexpired_lease(self):
        original = deepcopy(self.census["acks"][4])
        for changes in (
            {"generation": 12}, {"worker": self.pods[2]}, {"recoveries": 1},
            {"claimed_ns": self.start + 211 * window.NS}, {"completed_ns": self.end},
        ):
            with self.subTest(changes=changes):
                self.census["acks"][4] = original | changes
                with self.assertRaises(ValueError):
                    self.summarize()

    def test_missing_and_duplicate_receipts_and_wrong_uid_are_rejected(self):
        original = deepcopy(self.census["acks"])
        for rows in (original + [original[0]], original[:4] + original[5:],
                     [row for row in original if row["worker"] != self.pods[3]]):
            with self.subTest(size=len(rows)):
                self.census["acks"] = rows
                with self.assertRaises(ValueError):
                    self.summarize()
        self.census["acks"] = original
        self.topology["final_pods"] = self.recovery["after"] | {self.pods[3]: self.uids[2]}
        with self.assertRaisesRegex(ValueError, "pod identity"):
            self.summarize()

    def test_window_receipts_must_have_one_observation_from_the_same_ack(self):
        original = self.census["acks"][0]
        for changes in ({"same_transaction": 0}, {"observations": 2}, {"matching": 0}):
            with self.subTest(changes=changes):
                self.census["acks"][0] = original | changes
                with self.assertRaisesRegex(ValueError, "duplicated or unmatched useful binding receipt"):
                    self.summarize()

    def test_queue_gaps_at_both_edges_and_between_samples_are_rejected(self):
        original = deepcopy(self.samples)
        for changed in (
            original[7:], original[:20] + original[28:], original[:-8] + original[-1:],
            original[:-1] + [original[-1] | {"at": self.end // window.NS + 15}],
        ):
            with self.subTest(size=len(changed)):
                self.samples = changed
                with self.assertRaisesRegex(ValueError, "missing an edge or has a gap"):
                    self.summarize()
        self.samples = original
        self.samples[20]["pending"] = 106
        with self.assertRaisesRegex(ValueError, "Invalid queue measurement"):
            self.summarize()

    def test_public_report_rejects_missing_fields_and_unverified_data(self):
        original = self.summarize()
        for path, value in (
            (("duration_ns",), window.DURATION - 1),
            (("queue", "max_pending_minus_active_in_window"), -3),
            (("queue", "max_gap_ns"), 15 * window.NS),
            (("queue", "intervals"), []),
            (("p8", "failed_members"), True),
            (("p8", "observer_activation_offset_ns"), 1),
            (("p8", "crossing_end"), [{"started_offset_ns": 10, "expected": 2}]),
            (("replacement", "actual_pod"), self.pods[0]),
            (("replacement", "ack_worker"), 3),
            (("replacement", "generation_delta"), 1),
            (("replacement", "initial_ready_offset_ns"), 3 * window.NS),
            (("replacement", "replayed_acks"), float("nan")),
        ):
            with self.subTest(path=path):
                report = deepcopy(original)
                section = report if len(path) == 1 else report[path[0]]
                section[path[-1]] = value
                with self.assertRaises(ValueError):
                    window.validate(report, self.metrics, self.database)
        with self.assertRaisesRegex(ValueError, "database receipt"):
            window.validate(original, self.metrics, self.database | {"workers": 3})
        with self.assertRaisesRegex(ValueError, "existing AA-11"):
            window.validate(original, self.metrics | {"samples": 1}, self.database)
        old = deepcopy(original)
        del old["p8"]["completed_passes"][0]["planned_bindings"]
        with self.assertRaisesRegex(ValueError, "P8 boundaries or exact generation totals"):
            window.validate(old, self.metrics, self.database)
        original["p8"]["completed_passes"][0]["planned_bindings"] = 0
        with self.assertRaisesRegex(ValueError, "P8 boundaries or exact generation totals"):
            window.validate(original, self.metrics, self.database)
        del original["p8"]
        with self.assertRaises(ValueError):
            window.validate(original, self.metrics, self.database)


if __name__ == "__main__":
    main()
