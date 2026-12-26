#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Guard the original P8 populations against partial or repeated evidence."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

SCRIPT = Path(__file__).resolve().parents[3] / "operator/test/kind/binding-baseline.py"
SPEC = importlib.util.spec_from_file_location("baseline", SCRIPT)
baseline = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(baseline)


class BaselineTest(unittest.TestCase):
    def test_two_disjoint_passes_are_required(self):
        complete = dict(passes=2, valid=2, distinct_starts=2, overlap=False)
        self.assertEqual(baseline.verified(complete, 2), complete)
        for n in (0, 1):
            self.assertIsNone(baseline.verified(dict(passes=n, valid=n, distinct_starts=n, overlap=False), 2))
        for fault in (dict(valid=1), dict(distinct_starts=1), dict(overlap=True),
                      dict(passes=True, valid=True, distinct_starts=True)):
            with self.subTest(fault=fault), self.assertRaises(baseline.active.Failed):
                baseline.verified({**complete, **fault}, 2)

    def test_all_three_negative_controls_use_the_actual_census_statement(self):
        for size in (28, 138):
            site = Mock()
            site.query.return_value = dict(passes=2, valid=0)
            sql = baseline.pass_sql(size)
            baseline.check_receipt_controls(site, sql)
            self.assertEqual(len({call.args[0] for call in site.query.call_args_list}), 3)
            site.query.return_value = dict(passes=2, valid=1)
            with self.assertRaises(baseline.active.Failed):
                baseline.check_receipt_controls(site, sql)

    def test_exact_source_requires_every_intended_invitation(self):
        with tempfile.TemporaryDirectory() as path:
            work = Path(path)
            run = "123456789abc"
            (work / "binding-run-id").write_text(run, encoding="ascii")
            plan = {str(slot): f"usr{run}{slot:05}" for slot in range(450) if slot % 15}
            target = work / "binding-invitations.json"
            target.write_text(json.dumps(plan), encoding="ascii")
            self.assertEqual(len(plan), 420)
            self.assertEqual(baseline.invitation_slots(work)[1], run)
            del plan["2"]
            target.write_text(json.dumps(plan), encoding="ascii")
            with self.assertRaises(baseline.active.Failed):
                baseline.invitation_slots(work)
