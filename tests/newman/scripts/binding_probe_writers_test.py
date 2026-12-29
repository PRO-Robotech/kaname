# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Replay project writer provenance using ordinary synthetic P12 windows."""

from copy import deepcopy
from importlib import import_module
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from binding_probe_report_test import _attempt, _limits, _replay
import binding_probe_verify_test as samples

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[3] / "operator/test/kind"), *sys.path]):
    writers = import_module("binding_p12_writers")
    bounds = import_module("binding_p12_bounds")

MS = samples.MS


def _bindings(step):
    return ["acb" + f"{i:017d}" for i in range(step["size"])]


def _event(step, index, source="queue", *, retry=1):
    post = step["p12"]["requests"][index]["start"]
    # The synthetic observer reports a ledger insert in [46,120] ms.
    # A queue worker can commit it before the grant's 180 ms COMMIT ACK.
    times = [0, 0, 0, 58, 60, 61, 76, 86, 88, 92, 96, 101, 107, 111]
    if source == "post_commit":
        times = [180, 181, 185, 186, 191, 192, 195, 197, 198, 199, 200, 210, 215, 220]
    route = index % step["replicas"] if source == "post_commit" else (index + 1) % step["replicas"]
    entry = {"source": source, "attempt": retry,
             "binding_sha256": samples.digest("binding", _bindings(step)[index])}
    entry.update({key: post + t * MS if t else 0
                  for key, t in zip(writers.MATERIALIZATION_CLOCKS, times, strict=True)})
    return route, entry


def _attach(step, *events):
    evidence = SimpleNamespace(complete=True, clock_verified=True, materializations_complete=True,
                               materializations=events)
    items = writers.attribute_writers(step, evidence, _bindings(step))
    if items is not None:
        step["materialization_writers"] = items
    return items


class ProjectLedgerWriterTest(unittest.TestCase):
    def test_join_by_binding_not_route_or_arrival_and_keep_the_observer_bracket(self):
        fixture = _attempt()
        step = fixture[1]["measurements"][2]
        before = deepcopy(step["p12"])
        events = [_event(step, 2, "sweep"), _event(step, 0, retry=2), _event(step, 1)]
        attached = _attach(step, *events)
        self.assertEqual([item["source"] for item in attached[:3]], ["queue", "queue", "sweep"])
        self.assertEqual(step["p12"], before)
        replay = _replay(fixture)
        timing = _limits(replay)["attempts"][0]["windows"][0]["latency"]
        summary = timing["materialization_writers"]
        self.assertEqual(summary["unattributed"], 7)
        queued = summary["sources"]["queue"]
        self.assertEqual(queued["count"], 2)
        self.assertEqual(queued["retried"], 1)
        self.assertEqual(queued["per_replica"], [0, 1, 1])
        durations = queued["durations_ms"]
        self.assertEqual(durations["verify_to_verified"]["p50"], 10)
        self.assertEqual(durations["grant_ack_to_reconcile"]["p50"], -122)
        self.assertEqual(durations["grant_ack_to_writer_ack"]["max"], -69)
        self.assertNotIn("scheduled_to_started", durations)
        self.assertEqual(timing["metrics"]["own_v_get"]["upper_ms"]["max"], 120)
        for output in (attached, replay):
            text = json.dumps(output)
            for _, event in events:
                self.assertNotIn(event["binding_sha256"], text)
            self.assertNotIn("binding_sha256", text)
            self.assertNotIn(_bindings(step)[0], text)

    def test_detached_writer_requires_the_creating_replica_and_already_confirmed_commit(self):
        original = samples._sample

        def later(*args):
            row, state, *rest = original(*args)
            state["ledger"] = [row["start"] + t * MS for t in (212, 230)]
            return row, state, *rest

        with patch.object(samples, "_sample", side_effect=later):
            step = samples._report()
        event = _event(step, 0, "post_commit")
        _attach(step, event)
        self.assertTrue(samples.verifier.verify_window(step, plan=samples.THREE, **samples.WINDOW))
        summary = bounds.window_latency(step)["materialization_writers"]["sources"]["post_commit"]
        self.assertEqual(summary["durations_ms"]["started_to_receipt"]["max"], 4)
        self.assertEqual(summary["durations_ms"]["grant_ack_to_writer_ack"]["max"], 40)
        self.assertIsNone(_attach(step, (1, event[1]))[0])
        event[1]["scheduled_ns"] -= 1
        self.assertIsNone(_attach(step, event)[0])

    def test_missing_ambiguous_unlinked_and_nonoverlapping_events_do_not_invent_a_winner(self):
        step = samples._report()
        first, second = _event(step, 0), _event(step, 1)
        self.assertIsNone(_attach(step))
        attached = _attach(step, first, first, second)
        self.assertIsNone(attached[0])
        self.assertIsNotNone(attached[1])
        first[1]["send_ns"] = first[1]["ack_ns"] = step["p12"]["requests"][0]["start"] + 120 * MS + 1
        self.assertIsNone(_attach(step, first)[0])
        first[1]["binding_sha256"] = "f" * 64
        self.assertIsNone(_attach(step, first))
        matched = _attach(step, first, second)
        self.assertIsNone(matched[0])
        self.assertEqual(matched[1]["source"], "queue")
        step["backend"]["clock_verified"] = False
        self.assertIsNone(_attach(step, second))

    def test_unrelated_writers_have_bounded_headroom_even_for_a_single_creation(self):
        step = samples._report()
        step["size"] = step["replicas"] = 1
        late, first = _event(step, 0), _event(step, 0)
        late[1]["binding_sha256"] = "f" * 64
        self.assertEqual(_attach(step, late, first)[0]["source"], "queue")
        self.assertIsNone(_attach(step, late, first, late))

    def test_invalid_supplement_keeps_all_original_rate_and_latency_results(self):
        fixture = _attempt()
        original = _replay(fixture)
        step = fixture[1]["measurements"][2]
        _attach(step, _event(step, 0))[0]["source"] = "unverified"
        replay = _replay(fixture)
        window = _limits(replay)["attempts"][0]["windows"][0]
        self.assertEqual(window["latency"].pop("materialization_writers"),
                         {"status": "invalid", "unattributed": 10, "sources": {}})
        self.assertEqual(replay, original)

    def test_replay_rejects_unsound_attribution_even_if_the_original_verdict_was_unchanged(self):
        step = samples._report()
        item = _attach(step, _event(step, 0))[0]
        self.assertIsNotNone(item)
        for patch_fields in (
            {"route": 3}, {"route": False}, {"ordinal": True}, {"source": "unknown"},
            {"attempt": False}, {"attempt": 33}, {"binding_sha256": "a" * 64},
            {"offsets_ns_from_post": {**item["offsets_ns_from_post"], "private": 1}},
            *({"offsets_ns_from_post": {**item["offsets_ns_from_post"], key: t}}
              for key, t in (("reconcile_ns", 1), ("receipt_ns", 1), ("send_ns", 112 * MS),
                             ("verify_ns", True), ("inserted_ns", 0), ("ack_ns", 1 << 64))),
        ):
            with self.subTest(field=next(iter(patch_fields))):
                step["materialization_writers"][0] = item | patch_fields
                self.assertFalse(writers.verify_writers(step))
                self.assertTrue(samples.verifier.verify_window(step, plan=samples.THREE, **samples.WINDOW))
                self.assertEqual(bounds.window_latency(step)["materialization_writers"],
                                 {"status": "invalid", "unattributed": 10, "sources": {}})
        del step["materialization_writers"]
        self.assertTrue(samples.verifier.verify_window(step, plan=samples.THREE, **samples.WINDOW))
