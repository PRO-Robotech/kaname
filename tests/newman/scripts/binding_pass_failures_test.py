# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Synthetic inputs for the Kind registration-window P8 diagnostics."""

import re
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "operator" / "test" / "kind" / "binding-pass-failures.py"
SPEC = spec_from_file_location("binding_pass_failures", SCRIPT)
failures = module_from_spec(SPEC)
SPEC.loader.exec_module(failures)


class BindingPassFailuresTest(TestCase):
    def setUp(self):
        self.site = Mock()
        self.sample = {"at": 1099.125, "failed_pass": 1, "other": "private fixture"}
        self.counts = dict.fromkeys(failures.SQL_COUNTS, 0)
        self.site.query.return_value = self.counts

    def collect(self):
        return failures.collect(self.site, 1000, self.sample)

    def test_one_failed_pass_and_one_confirmed_terminal_conflict(self):
        self.counts.update(
            matched=1, failed_members=1, converged_mismatch=1, witnessed_mismatch=1, scope_conflict=1,
            retry_exhausted=1,
        )
        self.assertEqual(self.collect(), {
            "sampled": 1, "matched": 1, "missing": 0, "ambiguous": 0, "unavailable": 0,
            "failed_members": 1, "converged_mismatch": 1, "witnessed_mismatch": 1,
            "scope_conflict": 1, "retry_exhausted": 1,
        })
        self.site.query.assert_called_once()
        sql, = self.site.query.call_args.args
        self.assertTrue(sql.strip().startswith("BEGIN READ ONLY;"))
        self.assertIn("finished_at >= to_timestamp(1000) AND finished_at <= to_timestamp(1099.125)", sql)
        self.assertIn("finished_at < to_timestamp(1000 + 900)", sql)
        self.assertIn("deadline", self.site.query.call_args.kwargs)
        self.assertIn("OR converged<>expected OR witnessed<>expected", sql)
        self.assertIn("JOIN reports r USING (pass_id)", sql)
        for component in ("o.binding_id=c.binding_id", "o.generation=c.observed_generation",
                          "o.outcome=c.result", "o.xmin=c.ack_xid"):
            self.assertIn(component, sql)
        self.assertIn("WHEN a.observations<>1 OR a.matching<>1 THEN 'observation_ambiguous'", sql)
        self.assertIn("WHERE NOT pg_is_in_recovery()", sql)
        self.assertNotIn("private fixture", sql)

    def test_report_count_mismatch_leaves_missing_and_ambiguous_distinct(self):
        self.sample["failed_pass"] = 2
        for matched, missing, ambiguous in ((0, 2, 0), (1, 1, 0), (2, 0, 0), (3, 0, 1)):
            with self.subTest(matched=matched):
                self.counts["matched"] = matched
                self.assertEqual(self.collect(), {
                    "sampled": 2, "matched": matched, "missing": missing, "ambiguous": ambiguous, "unavailable": 0,
                })

    def test_evidence_and_outcomes_remain_distinct(self):
        self.sample["failed_pass"] = 2
        self.counts.update(
            matched=2, failed_members=8, deferred_members=1, census_missing=1, census_ambiguous=1,
            observation_missing=1, observation_ambiguous=1, deferred_confirmed=1,
            attempt_missing=1, attempt_ambiguous=1, snapshot_conflict=1, retry_stop_unknown=1,
            scope_superseded=1, capacity_failure=1, deadline_failure=1,
        )
        result = self.collect()
        for name, count in self.counts.items():
            if count:
                self.assertEqual(result[name], count)
            else:
                self.assertNotIn(name, result)

    def test_snapshot_stage_allowlist_matches_go(self):
        source = (ROOT / "internal" / "apps" / "kaname" / "seed" / "binding_work.go").read_text()
        names = re.search(r"^var bindingConflictStageNames = \[\.\.\.\]string\{\n(.*?)^\}", source, re.M | re.S)
        self.assertIsNotNone(names)
        stages = re.findall(r'"([^"]*)"', names[1])
        self.assertCountEqual(failures.SNAPSHOT_STAGES, stages)
        timings = SCRIPT.with_name("binding-observations.sql").read_text()
        allowed = re.search(r"entry->>'conflict_stage' IN \(([^)]+)\)", timings)
        self.assertIsNotNone(allowed)
        self.assertCountEqual(re.findall(r"'([^']*)'", allowed[1]), stages)
        self.assertEqual(
            {name for name in failures.SQL_COUNTS if name.startswith("snapshot_stage_")},
            {f"snapshot_stage_{stage}" for stage in (*stages, "unknown")},
        )

    def test_snapshot_stage_counts_use_only_the_exhausted_terminal_conflict(self):
        self.counts.update(matched=1, failed_members=3, snapshot_conflict=3, retry_stop_unknown=1,
                           retry_exhausted=2, snapshot_stage_epoch_recheck=1, snapshot_stage_unknown=1)
        self.assertEqual(self.collect(), {
            "sampled": 1, "matched": 1, "missing": 0, "ambiguous": 0, "unavailable": 0,
            "failed_members": 3, "snapshot_conflict": 3, "retry_stop_unknown": 1, "retry_exhausted": 2,
            "snapshot_stage_epoch_recheck": 1, "snapshot_stage_unknown": 1,
        })
        self.site.query.assert_called_once()
        sql, = self.site.query.call_args.args
        self.assertIn("WHEN a.recovered THEN 'attempt_ambiguous'", sql)
        self.assertIn("SELECT p.attempts->-1 AS entry", sql)
        self.assertIn("ON c.entry->'conflict_stage'=s.value", sql)
        self.assertEqual(sql.count("'conflict_stage'"), 1)
        for counter in failures.SNAPSHOT_STAGE_COUNTS:
            self.assertIn(
                "count(*) FILTER (WHERE c.label='snapshot_conflict' AND k.is_conflict AND k.exhausted "
                f"AND coalesce(s.counter,'snapshot_stage_unknown')='{counter}') AS {counter}", sql,
            )

    def test_raw_stage_labels_and_malformed_counters_are_unavailable(self):
        for payload in (
            self.counts | {"snapshot_stage_private fixture": 1},
            self.counts | {"snapshot_stage_unknown": {"conflict_stage": "private fixture"}},
            self.counts | {"snapshot_stage_epoch_recheck": "private fixture"},
            self.counts | {"snapshot_stage_unknown": -1},
        ):
            with self.subTest(payload=payload):
                self.site.query.return_value = payload
                self.assertEqual(self.collect(), {
                    "sampled": 1, "matched": 0, "missing": 1, "ambiguous": 0, "unavailable": 1,
                })

    def test_missing_or_malformed_payload_is_unavailable(self):
        for payload in (None, {}, self.counts | {"raw": "private"}, self.counts | {"matched": True},
                        self.counts | {"matched": -1}, self.counts | {"matched": "private"}):
            with self.subTest(payload=payload):
                self.site.query.return_value = payload
                self.assertEqual(self.collect(), {
                    "sampled": 1, "matched": 0, "missing": 1, "ambiguous": 0, "unavailable": 1,
                })
        self.site.query.side_effect = RuntimeError("private database error")
        self.assertEqual(self.collect(), {
            "sampled": 1, "matched": 0, "missing": 1, "ambiguous": 0, "unavailable": 1,
        })

    def test_missing_and_invalid_samples_skip_the_query(self):
        for sample in (None, {}, {"failed_pass": True}, {"failed_pass": -1},
                       {"at": "1099); private", "failed_pass": 1}, {"at": float("nan"), "failed_pass": 1},
                       {"at": float("inf"), "failed_pass": 1}, {"at": True, "failed_pass": 1},
                       {"at": 999, "failed_pass": 1}):
            with self.subTest(sample=sample):
                self.assertEqual(failures.collect(self.site, 1000, sample)["unavailable"], 1)
        self.assertEqual(failures.collect(self.site, "1000", self.sample)["unavailable"], 1)
        self.site.query.assert_not_called()

    def test_clean_sample_skips_the_query(self):
        self.sample["failed_pass"] = 0
        self.assertEqual(self.collect(), {
            "sampled": 0, "matched": 0, "missing": 0, "ambiguous": 0, "unavailable": 0,
        })
        self.site.query.assert_not_called()
