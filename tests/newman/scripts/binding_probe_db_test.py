#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the synthetic, read-only binding monitor without a cluster."""

import importlib.util
from pathlib import Path
import unittest

DB = Path(__file__).resolve().parents[3] / "operator/test/kind/binding_probe_db.py"
SPEC = importlib.util.spec_from_file_location("probe_db", DB)
db = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(db)
ABSENT = [0, None, False, None, False, False]
BINDING = "acb" + "1" * 17
PRESENT = [0, BINDING, True, True, False, False]


def fixture(i=0):
    return {
        "project_id": f"prj{i:017}", "account_id": "acc" + "0" * 17, "role_id": "rol" + "1" * 17,
        "reader_id": "usr" + "8" * 17, "owner_id": "usr" + "7" * 17, "body": {}, "owner_token": "never-copy",
    }


class DatabaseTest(unittest.TestCase):
    def test_only_closed_ids_reach_the_prepared_query(self):
        sql = db.prepare_sql([fixture(), fixture(1)])
        self.assertEqual(sql.count("PREPARE probe AS"), 1)
        self.assertEqual(sql.count(";"), 1)
        self.assertNotIn("never-copy", sql)
        self.assertNotIn("/* PROBE_PAIRS */", sql)
        self.assertIn("b.xmin = s.xmin", sql)
        self.assertIn("t.binding_id = b.id", sql)
        self.assertIn("obj.member_object_id = b.id", sql)
        for bad in ([], [fixture(), fixture()], [dict(fixture(), owner_id=fixture()["reader_id"])],
                    [dict(fixture(), role_id=" " * 20)], [dict(fixture(), reader_id=23)],
                    [dict(fixture(), account_id="acc" + "A" * 17)], [fixture(i) for i in range(257)]):
            with self.subTest(size=len(bad)), self.assertRaises(db.ObservationError):
                db.prepare_sql(bad)

    def test_visibility_uses_previous_start_not_end(self):
        obs = db.Observations(1)
        for row, start, end in (
                (ABSENT, 5, 8), (ABSENT, 10, 19), (PRESENT, 20, 26),
                (PRESENT[:4] + [False, True], 27, 30), (PRESENT[:4] + [True, True], 41, 52),
                (PRESENT[:4] + [True, True], 65, 66)):
            obs.observe([row], start, end)
        self.assertEqual(obs.states, [dict(binding=(10, 26), subject=(10, 26), same_subject=True,
                                           object=(20, 30), ledger=(27, 52))])
        self.assertEqual(obs.binding_ids, [BINDING])
        self.assertNotIn(BINDING, repr(obs.states))
        self.assertEqual((obs.count, obs.max_query_ns), (6, 11))

    def test_never_combine_incomplete_or_contradictory_evidence(self):
        for rows in ([], [ABSENT, ABSENT], [[1, *ABSENT[1:]]], [[False, *ABSENT[1:]]],
                     [[0, "invalid", True, True, False, False]], [[0, BINDING, False, True, False, False]],
                     [[0, BINDING, True, False, False, False]], [[0, None, False, None, False, True]],
                     [[0, None, False, None, True, False]], [[0, None, False, False, False, False]],
                     [[0, None, False, None, 0, False]]):
            obs = db.Observations(1)
            obs.observe([ABSENT], 5, 9)
            with self.subTest(shape=len(rows)), self.assertRaises(db.ObservationError):
                obs.observe(rows, 13, 19)
        obs = db.Observations(2)
        obs.observe([ABSENT, [1, *ABSENT[1:]]], 4, 5)
        with self.assertRaises(db.ObservationError):
            obs.observe([PRESENT, [1, *PRESENT[1:]]], 7, 8)

    def test_replacement_and_stale_evidence_are_not_progress(self):
        with self.assertRaises(db.ObservationError):
            db.Observations(1).observe([PRESENT], 3, 5)
        for row, lo, hi in ((ABSENT, 15, 20), (PRESENT, 8, 12), (PRESENT, 22, 21),
                            ([0, "acb" + "2" * 17, *PRESENT[2:]], 12, 13)):
            obs = db.Observations(1)
            obs.observe([ABSENT], 1, 2)
            obs.observe([PRESENT], 3, 10)
            with self.assertRaises(db.ObservationError):
                obs.observe([row], lo, hi)

    def test_monitor_requires_read_only_connection(self):
        class Site:
            def database_command(self):
                return ["env", "PGOPTIONS=-c statement_timeout=15000", "psql"]
        monitor = db.Monitor(Site(), [fixture()])
        self.assertIn("default_transaction_read_only=on", monitor.command[1])


if __name__ == "__main__":
    unittest.main()
