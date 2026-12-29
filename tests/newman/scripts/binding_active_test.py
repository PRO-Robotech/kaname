#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Rejection cases for the Kind active-active evidence gate."""

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

import binding_cohort_test
import binding_drain_test

SCRIPT = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind" / "binding-active.py"
SPEC = importlib.util.spec_from_file_location("binding_active", SCRIPT)
active = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(active)


class BindingWaitTest(unittest.TestCase):
    def test_both_observers_retry_only_busy_cleanup_in_dependency_order(self):
        with mock.patch.object(active, "tooling") as tooling:
            commit, window = mock.Mock(), mock.Mock()
            tooling.side_effect = [commit, window]
            busy = active.Failed("CNPG observation failed with SQLSTATE 55P03")
            commit.cleanup.side_effect = [busy, None]
            window.cleanup.side_effect = [busy, busy, None]
            active.stop_census(mock.sentinel.site)
            self.assertEqual(commit.cleanup.call_count, 2)
            self.assertEqual(window.cleanup.call_count, 3)
        for error, tries in [(busy, 3), (active.Failed("different observer"), 1)]:
            with mock.patch.object(active, "tooling") as tooling, self.assertRaises(active.Failed):
                commit, window = mock.Mock(), mock.Mock()
                tooling.side_effect = [commit, window]
                commit.cleanup.side_effect = error
                active.stop_census(mock.sentinel.site)
            self.assertEqual(commit.cleanup.call_count, tries)
            window.cleanup.assert_not_called()

    def test_final_p8_timing_diagnostics_are_bounded_and_leave_the_failed_sample_intact(self):
        start = 1000
        sample = {"at": start + active.DURATION, "failed_pass": 1}
        with TemporaryDirectory() as directory, mock.patch.object(active.time, "sleep"), \
                mock.patch.object(active.time, "time", return_value=start), \
                mock.patch("builtins.print"), mock.patch.object(active, "tooling") as tooling:
            site = mock.Mock(work=Path(directory))
            site.ready.return_value = ["a", "b", "c"]
            site.sample.return_value = sample
            tooling.return_value.collect.return_value = {"sampled": 1, "unavailable": 1}
            active.Installation.observe(site, start)
            self.assertEqual(active.read(site.work / "binding-queue.json"), [sample])
            self.assertEqual(tooling.return_value.collect.call_count, 3)

    def test_observe_retries_incomplete_census_and_preserves_all_failed_samples(self):
        start = 1000
        samples = [{"at": start + offset, "failed_pass": failed}
                   for offset, failed in [(0, 0), (10, 1), (20, 1), (active.DURATION, 2)]]
        root_waits = {"shared_waiters": 4, "exclusive_waiters": 1, "oldest_wait_ms": 250, "blocking_holders": 1}
        root_attribution = {
            "granted_shared_holders": 2, "granted_exclusive_holders": 0,
            "blocking_shared_holders": 1, "blocking_exclusive_holders": 0,
            "snapshot_barrier_or_legacy_fence_waiters": 1, "writer_admission_waiters": 0,
            "other_exclusive_waiters": 0,
        }
        polled = [sample | {"root_advisory_waits": root_waits,
                            "root_advisory_attribution": root_attribution | {"query": "private fixture"}}
                  for sample in samples]
        with TemporaryDirectory() as directory, mock.patch.object(active.time, "sleep"), \
                mock.patch.object(active.time, "time", return_value=start), \
                mock.patch("builtins.print") as emit, mock.patch.object(active, "tooling") as tooling:
            site = mock.Mock(work=Path(directory))
            site.ready.return_value = ["a", "b", "c"]
            site.sample.side_effect = polled
            diagnostics = tooling.return_value.collect
            diagnostics.side_effect = [{"sampled": 1, "unavailable": 1}, {"sampled": 1, "matched": 1},
                                       {"sampled": 2, "matched": 2}]
            active.Installation.observe(site, start)
            self.assertEqual(active.read(site.work / "binding-queue.json"), samples)
            self.assertEqual(tooling.call_args_list, [mock.call("pass-failures")] * 3)
            self.assertEqual(diagnostics.call_args_list,
                             [mock.call(site, start, samples[i]) for i in (1, 2, 3)])
            lines = [json.loads(call.args[0]) for call in emit.call_args_list]
            self.assertEqual(lines[:3], [samples[0], {"p8_failures": {"sampled": 1, "unavailable": 1}},
                                         {"p8_failures": {"sampled": 1, "matched": 1}}])
            self.assertEqual(lines[3]["root_advisory_wait_minutes"][0],
                             {"minute": 0, "samples": 3, **{f"max_{field}": value for field, value in root_waits.items()}})
            self.assertEqual(lines[4]["root_advisory_attribution_minutes"][0],
                             {"minute": 0, "samples": 3,
                              **{f"max_{field}": value for field, value in root_attribution.items()}})
            self.assertEqual(lines[5:], [{"p8_failures": {"sampled": 2, "matched": 2}}])
            self.assertTrue(emit.call_args_list[3].kwargs["flush"])
            self.assertTrue(emit.call_args_list[4].kwargs["flush"])
            self.assertEqual(site.sample.call_count, len(samples))

    def test_p8_cutoff_tracks_the_statement_and_excludes_the_right_edge(self):
        site = mock.Mock()
        active.Installation.sample(site, 1000)
        sql, = site.query.call_args.args
        self.assertIn("finished_at>=to_timestamp(1000)", sql)
        self.assertIn("finished_at<=statement_timestamp() AND finished_at<to_timestamp(1900)", sql)

    def test_root_advisory_waits_use_the_current_database_and_one_poll(self):
        site = mock.Mock()
        self.assertIs(active.Installation.sample(site, 1000), site.query.return_value)
        site.query.assert_called_once()
        sql, = site.query.call_args.args
        self.assertEqual(sql.count("FROM pg_locks"), 1)
        self.assertEqual(sql.count("FROM pg_stat_activity"), 1)
        self.assertIn("database=(SELECT oid FROM pg_database WHERE datname=current_database())", sql)
        self.assertIn("classid=1262569283::oid AND objid=0 AND objsubid=2", sql)
        self.assertIn("min(w.waitstart)", sql)
        self.assertIn("h.granted", sql)
        self.assertIn("NOT w.granted AND w.pid IS DISTINCT FROM h.pid", sql)
        self.assertIn("h.mode='ExclusiveLock' OR w.mode='ExclusiveLock'", sql)
        self.assertIn("count(DISTINCT (pid,virtualtransaction)) FILTER (WHERE blocking) AS blocking_holders", sql)
        for mode in ("ShareLock", "ExclusiveLock"):
            self.assertIn(f"WHERE mode='{mode}' AND blocking", sql)
        self.assertIn("FROM pg_stat_activity a WHERE a.datname=current_database()", sql)
        self.assertIn("a.state='active' AND a.wait_event_type='Lock' AND a.wait_event='advisory'", sql)
        self.assertIn("NOT w.granted AND w.mode='ExclusiveLock'", sql)
        self.assertIn("w.pid=a.pid AND a.query_start<=w.waitstart", sql)
        self.assertIn('a.query COLLATE "C"=\'SELECT pg_catalog.pg_advisory_xact_lock($1::int, $2::int)\'', sql)
        self.assertIn("THEN 'snapshot_barrier_or_legacy_fence'", sql)
        self.assertIn('a.query COLLATE "C" IN (', sql)
        self.assertIn("THEN 'writer_admission'", sql)
        self.assertIn("w.mode='ExclusiveLock' AND a.root_exclusive_kind IS NULL", sql)
        self.assertNotRegex(sql.split("SELECT json_build_object(", 1)[1],
                            r"\b(pid|virtualtransaction|query|client_addr|application_name|usename)\b")

    def test_root_advisory_minutes_use_the_half_open_window_and_only_fixed_numeric_fields(self):
        start = 1000
        empty = {"shared_waiters": 0, "exclusive_waiters": 0, "oldest_wait_ms": 0, "blocking_holders": 0}
        congested = empty | {"shared_waiters": 5, "exclusive_waiters": 1,
                             "oldest_wait_ms": 250, "blocking_holders": 2, "query": "private fixture"}
        minutes = active.root_wait_minutes(start, [
            (start - 0.01, congested | {"shared_waiters": 100}),
            (start, congested),
            (start + 59.99, empty | {"exclusive_waiters": 3}),
            (start + 60, empty),
            (start + 65, None),
            (start + 66, congested | {"oldest_wait_ms": True}),
            (start + 899.99, congested),
            (start + 900, congested | {"shared_waiters": 100}),
        ])
        self.assertEqual(len(minutes), 15)
        self.assertEqual(minutes[0], {"minute": 0, "samples": 2, "max_shared_waiters": 5,
                                      "max_exclusive_waiters": 3, "max_oldest_wait_ms": 250,
                                      "max_blocking_holders": 2})
        self.assertEqual(minutes[1:14], [{"minute": minute, "samples": int(minute == 1),
                                          **{f"max_{field}": 0 for field in empty}} for minute in range(1, 14)])
        self.assertEqual(minutes[14], minutes[0] | {"minute": 14, "samples": 1, "max_exclusive_waiters": 1})

    def test_root_attribution_minutes_omit_invalid_samples_and_extra_fields(self):
        start = 1000
        empty = dict.fromkeys(active.ROOT_ATTRIBUTION_FIELDS, 0)
        direct = empty | {"granted_shared_holders": 3, "blocking_shared_holders": 3,
                          "snapshot_barrier_or_legacy_fence_waiters": 1}
        known = empty | {"writer_admission_waiters": 2, "query": "private fixture", "pid": 83}
        unknown = empty | {"granted_exclusive_holders": 1, "blocking_exclusive_holders": 1,
                           "other_exclusive_waiters": 3}
        minutes = active.root_wait_minutes(start, [
            (start - 1, direct | {"snapshot_barrier_or_legacy_fence_waiters": 99}),
            (start, direct),
            (start + 59, known),
            (start + 60, unknown),
            (start + 61, unknown | {"other_exclusive_waiters": -1}),
            (start + 900, unknown | {"other_exclusive_waiters": 99}),
        ], active.ROOT_ATTRIBUTION_FIELDS)
        self.assertEqual(minutes[0], {
            "minute": 0, "samples": 2, "max_granted_shared_holders": 3, "max_granted_exclusive_holders": 0,
            "max_blocking_shared_holders": 3, "max_blocking_exclusive_holders": 0,
            "max_snapshot_barrier_or_legacy_fence_waiters": 1, "max_writer_admission_waiters": 2,
            "max_other_exclusive_waiters": 0,
        })
        self.assertEqual(minutes[1], {"minute": 1, "samples": 1,
                                      **{f"max_{field}": value for field, value in unknown.items()}})
        self.assertEqual(minutes[14], {"minute": 14, "samples": 0, **{f"max_{field}": 0 for field in empty}})

    def test_wait_for_accepts_only_a_response_before_the_deadline(self):
        for elapsed in (89.75, 90, 91):
            with self.subTest(elapsed=elapsed), mock.patch.object(active.time, "monotonic", return_value=100) as clock:
                def respond():
                    clock.return_value += elapsed
                    return mock.sentinel.ready

                check = mock.Mock(side_effect=respond)
                if elapsed < 90:
                    self.assertIs(active.wait_for("readiness", 90, check), mock.sentinel.ready)
                else:
                    with self.assertRaisesRegex(active.Failed, "Timeout waiting for readiness"):
                        active.wait_for("readiness", 90, check)
                check.assert_called_once_with()

    def test_wait_for_caps_sleep_and_does_not_check_at_the_deadline(self):
        with (mock.patch.object(active.time, "monotonic", return_value=100) as clock,
              mock.patch.object(active.time, "sleep") as sleep):
            def advance(seconds):
                clock.return_value += seconds

            def respond():
                advance(89.75)
                return False

            check = mock.Mock(side_effect=respond)
            sleep.side_effect = advance
            with self.assertRaisesRegex(active.Failed, "Timeout waiting for readiness"):
                active.wait_for("readiness", 90, check)
            check.assert_called_once_with()
            sleep.assert_called_once_with(0.25)


class ReplicaScaleTest(unittest.TestCase):
    def test_scale_preserves_exact_pod_subset_and_revision(self):
        revision = ("deployment", "revision", "replicaset")
        pods = {f"pod-{i}": f"uid-{i}" for i in range(5)}
        few = dict(list(pods.items())[:3])
        for a, b in ((few, pods), (pods, few), (pods, pods)):
            active.verify_scale(len(a), len(b), (revision, a), (revision, b))
            for ix in range(3):
                changed = list(revision)
                changed[ix] = "replaced"
                with self.assertRaisesRegex(active.Failed, "ReplicaSet"):
                    active.verify_scale(len(a), len(b), (revision, a), (tuple(changed), b))
            for uid in ("new-uid", "uid-1"):
                changed = {**b, "pod-0": uid}
                with self.assertRaises(active.Failed):
                    active.verify_scale(len(a), len(b), (revision, a), (revision, changed))

    def test_capacity_is_explicit_and_checked_before_patch(self):
        site = active.Installation.__new__(active.Installation)
        site.ready = mock.Mock(return_value={"pod": "uid"})
        site.ready_revision = ("deployment", "revision", "replicaset")
        for spec in ({}, {"maxReplicas": 4}, {"maxReplicas": 6}):
            site.resource = mock.Mock(return_value={"spec": spec})
            with self.assertRaisesRegex(active.Failed, "planned capacity"):
                site.scale_baseline(1)
        site.ready.assert_not_called()
        site.resource = mock.Mock(return_value={"spec": {"maxReplicas": 5}})
        self.assertEqual(site.scale_baseline(1), (site.ready_revision, {"pod": "uid"}))


class ThroughputPlacementTest(unittest.TestCase):
    def fresh_site(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        site = self.site = object.__new__(active.Installation)
        site.work, site.uid = Path(work.name), "installation"
        self.five = {f"kaname-api-r-{i}": f"uid-{i}" for i in range(5)}
        self.name = "kaname-api-r-1"
        self.one = {self.name: self.five[self.name]}
        for stage, pods in (("1-1", self.one), ("3-5", self.five)):
            active.write(site.work / f"binding-early-installation-{stage}.json", site.uid)
            active.write(site.work / f"binding-early-served-{stage}.json", pods)
        self.meta = {key: {"uid": uid, "name": key, "resourceVersion": "42",
                           "annotations": {active.REVISION: "revision"}} for key, uid in self.five.items()}
        site.api_pods = lambda: [{"metadata": deepcopy(doc)} for doc in self.meta.values()]
        site.k = mock.Mock(side_effect=self.patch_pod)
        site.scale = mock.Mock(side_effect=self.scale)

    def patch_pod(self, *args):
        self.assertEqual(args[:4], ("patch", "pod/" + self.name, "--type=json", "--patch"))
        check, guard, change = json.loads(args[4])
        target = self.meta[self.name]
        path = "/metadata/annotations/controller.kubernetes.io~1pod-deletion-cost"
        self.assertEqual(check, {"op": "test", "path": "/metadata/uid", "value": target["uid"]})
        notes = target["annotations"]
        if change["op"] == "add":
            self.assertNotIn(active.DELETION_COST, notes)
            self.assertEqual(guard, {"op": "test", "path": "/metadata/resourceVersion", "value": "42"})
            self.assertEqual(change["path"], path)
            self.assertTrue(0 < int(change["value"]) < 2 ** 31)
            notes[active.DELETION_COST] = change["value"]
            target["resourceVersion"] = "43"
        else:
            self.assertEqual(guard, {"op": "test", "path": path, "value": notes[active.DELETION_COST]})
            self.assertEqual(change, {"op": "remove", "path": path})
            del notes[active.DELETION_COST]

    def scale(self, old, new):
        self.assertEqual((old, new), (5, 1))
        self.assertEqual([k for k, v in self.meta.items() if active.DELETION_COST in v["annotations"]], [self.name])
        self.meta = {self.name: self.meta[self.name]}
        self.meta[self.name]["annotations"]["kept"] = "value"
        return self.one

    def test_cli_retains_original_only_during_the_throughput_return(self):
        self.fresh_site()
        self.site.ready_revision = ("deployment", "revision", "replicaset")
        self.site.scale_baseline = mock.Mock(return_value=(self.site.ready_revision, self.five))
        with (mock.patch.object(active, "Installation", return_value=self.site),
              mock.patch.dict(active.os.environ, KANAME_BINDING_MEASUREMENT="throughput"),
              mock.patch.object(active.sys, "argv", ["binding-active.py", "scale", "5", "1"]),
              mock.patch("builtins.print")):
            active.main()
        self.assertEqual(active.read(self.site.work / "binding-early-ready-5-1.json"), self.one)
        self.assertEqual(self.meta[self.name]["annotations"], {active.REVISION: "revision", "kept": "value"})
        self.assertEqual(self.site.k.call_count, 2)

    def test_refuse_changed_series_or_existing_cost_before_patch(self):
        for case in ("installation", "one", "five", "replaced", "deleting", "cost"):
            with self.subTest(case=case):
                self.fresh_site()
                target = self.meta["kaname-api-r-0"]
                if case == "installation":
                    active.write(self.site.work / "binding-early-installation-3-5.json", "other")
                elif case == "one":
                    active.write(self.site.work / "binding-early-served-1-1.json", {self.name: "replaced"})
                elif case == "five":
                    active.write(self.site.work / "binding-early-served-3-5.json", self.one)
                elif case == "replaced":
                    target["uid"] = "new"
                elif case == "deleting":
                    target["deletionTimestamp"] = "now"
                else:
                    target["annotations"][active.DELETION_COST] = "0"
                with self.assertRaises(active.Failed):
                    self.site.return_to_measured_pod(self.five)
                self.site.k.assert_not_called()
                self.site.scale.assert_not_called()

    def test_partial_failures_unwind_on_the_original_pod(self):
        for case in ("lost-patch", "termination", "wrong-survivor", "scale-error"):
            with self.subTest(case=case):
                self.fresh_site()
                def missing_reply(*args):
                    self.patch_pod(*args)
                    if self.site.k.call_count == 1:
                        raise active.Failed("lost response")

                if case == "lost-patch":
                    self.site.k.side_effect = missing_reply
                elif case == "wrong-survivor":
                    self.site.scale.side_effect = None
                    self.site.scale.return_value = {"kaname-api-r-0": "uid-0"}
                else:
                    self.site.scale.side_effect = SystemExit(143) if case == "termination" else active.Failed("scale")
                with self.assertRaises(SystemExit if case == "termination" else active.Failed):
                    self.site.return_to_measured_pod(self.five)
                self.assertEqual(self.site.k.call_count, 2)
                self.assertNotIn(active.DELETION_COST, self.meta[self.name]["annotations"])

    def test_cleanup_observes_late_add_and_lost_remove_after_transient_failure(self):
        self.fresh_site()
        pending = []
        listed = self.site.api_pods
        observed = []

        def delayed(*args):
            if not pending:
                pending.append(args)
                raise active.Failed("unknown add")
            self.patch_pod(*args)
            raise active.Failed("unknown remove")

        def observe():
            observed.append(True)
            if len(observed) == 3:
                raise active.Failed("temporary list failure")
            if len(observed) == 4:
                self.patch_pod(*pending[0])
            return listed()

        self.site.k.side_effect = delayed
        self.site.api_pods = observe
        with mock.patch.object(active.time, "sleep"), self.assertRaisesRegex(active.Failed, "unknown add"):
            self.site.return_to_measured_pod(self.five)
        self.assertEqual(len(observed), 5)
        self.assertNotIn(active.DELETION_COST, self.meta[self.name]["annotations"])
        self.assertFalse((self.site.work / active.PREFERENCE).exists())

    def test_restore_resumes_unconfirmed_cleanup_only_for_the_same_series(self):
        self.fresh_site()
        self.site.scale.side_effect = active.Failed("interrupted")
        with (mock.patch.object(active, "wait_for", side_effect=active.Failed("cleanup timeout")),
              self.assertRaisesRegex(active.Failed, "cleanup timeout") as error):
            self.site.return_to_measured_pod(self.five)
        self.assertEqual(str(error.exception.__context__), "interrupted")
        marker = self.site.work / active.PREFERENCE
        self.assertTrue(marker.is_file())
        self.site.uid = "other"
        with self.assertRaisesRegex(active.Failed, "different installation"):
            self.site.clear_preference()
        self.site.k.assert_called_once()
        self.site.uid = "installation"
        self.site.resource = mock.Mock(return_value={"spec": {"replicas": 1}})
        self.site.scale.side_effect = None
        with (mock.patch.object(active, "Installation", return_value=self.site),
              mock.patch.dict(active.os.environ, KANAME_BINDING_MEASUREMENT="throughput"),
              mock.patch.object(active.sys, "argv", ["binding-active.py", "restore"])):
            active.main()
        self.assertFalse(marker.exists())
        self.assertNotIn(active.DELETION_COST, self.meta[self.name]["annotations"])

    def test_cleanup_never_patches_replacement_or_changed_preference(self):
        for field in ("uid", "cost"):
            with self.subTest(field=field):
                self.fresh_site()
                def replaced(*_):
                    if field == "uid":
                        self.meta[self.name]["uid"] = "replacement"
                    else:
                        self.meta[self.name]["annotations"][active.DELETION_COST] = "-1"
                    raise active.Failed("interrupted")
                self.site.scale.side_effect = replaced
                with self.assertRaisesRegex(active.Failed, "interrupted"):
                    self.site.return_to_measured_pod(self.five)
                self.site.k.assert_called_once()


class ReadinessRoutesTest(unittest.TestCase):
    def setUp(self):
        self.site = object.__new__(active.Installation)
        self.site.uid = "installation"
        revision = {active.REVISION: "revision"}
        self.pods = {f"kaname-api-r-{index}": f"pod-{index}" for index in range(3)}
        self.site.resource = mock.Mock(return_value={
            "metadata": {"uid": "installation", "generation": 2},
            "spec": {"replicas": 3},
            "status": {"desiredReplicas": 3, "readyReplicas": 3, "observedGeneration": 2,
                       "conditions": [{"type": name, "status": "True", "observedGeneration": 2}
                                      for name in ("DatabaseReady", "MigrationsReady", "Ready")]},
        })
        self.deployment = {
            "metadata": {"uid": "deployment", "generation": 1,
                         "ownerReferences": [{"uid": "installation", "controller": True}]},
            "spec": {"template": {"metadata": {"annotations": revision}}},
            "status": {"observedGeneration": 1, "replicas": 3, "updatedReplicas": 3,
                       "readyReplicas": 3, "availableReplicas": 3},
        }
        self.items = [
            {"metadata": {"name": name, "uid": uid, "annotations": revision,
                          "ownerReferences": [{"uid": "rs", "kind": "ReplicaSet", "controller": True}]},
             "status": {"conditions": [{"type": "Ready", "status": "True"}],
                        "containerStatuses": [{"name": "kaname", "ready": True}],
                        "initContainerStatuses": [{"name": init, "state": {"terminated": {"exitCode": 0}}}
                                                  for init in ("install-launcher", "db-check", "initialize-db")]}}
            for name, uid in self.pods.items()
        ]
        self.site.api_pods = mock.Mock(return_value=self.items)

    def slices(self):
        return [
            {"metadata": {"labels": {"kubernetes.io/service-name": service}},
             "ports": [{"name": name, "port": port, "protocol": "TCP"}],
             "endpoints": [{"conditions": {"ready": True, "terminating": False},
                            "targetRef": {"kind": "Pod", "name": pod, "uid": uid}}
                           for pod, uid in self.pods.items()]}
            for service, name, port in (("kaname-api", "http-rest", 9098), ("kaname-internal", "http-login-lane", 9100))
        ]

    def ready(self, *slices):
        self.site.k = mock.Mock(side_effect=[json.dumps(self.deployment), json.dumps({"items": slices})])
        result = self.site.ready(3)
        self.assertEqual(self.site.k.call_args_list, [
            mock.call("get", "deployment.apps/kaname-api", "-o", "json"),
            mock.call("get", "endpointslice.discovery.k8s.io", "-l",
                      "kubernetes.io/service-name in (kaname-api,kaname-internal)", "-o", "json"),
        ])
        return result

    def test_needs_both_service_inventories_and_joins_split_slices(self):
        api, internal = self.slices()
        self.assertIsNone(self.ready(api))
        self.assertIsNone(self.ready(internal))
        self.assertEqual(self.ready(api, {**internal, "endpoints": internal["endpoints"][:1]},
                                    {**internal, "endpoints": internal["endpoints"][1:]}), self.pods)

    def test_waits_for_each_service_to_publish_the_replacement_uid(self):
        api, internal = self.slices()
        self.assertEqual(self.ready(api, internal), self.pods)
        replaced = self.items[0]["metadata"]
        replaced["uid"] = "replacement"
        self.pods[replaced["name"]] = replaced["uid"]
        new_api, new_internal = self.slices()
        self.assertIsNone(self.ready(api, new_internal))
        self.assertIsNone(self.ready(new_api, internal))
        self.assertEqual(self.ready(new_api, new_internal), self.pods)

    def test_requires_the_named_tcp_port_for_each_ready_service_slice(self):
        slices = self.slices()
        for index, item in enumerate(slices):
            port = item["ports"][0]
            for ports in ([], [port | {"port": 9097}], [port | {"protocol": "UDP"}], [port | {"name": "other"}]):
                with self.subTest(port=port, published=ports):
                    self.assertIsNone(self.ready(slices[1 - index], {**item, "ports": ports}))

    def test_rejects_unidentified_and_unconfirmed_targets(self):
        api, internal = self.slices()
        extra = {"kind": "Pod", "name": "kaname-api-r-old", "uid": "old"}
        for endpoint in ({"conditions": {"ready": True}}, {"conditions": {}, "targetRef": extra},
                         {"conditions": {"ready": True}, "targetRef": extra}):
            with self.subTest(endpoint=endpoint):
                self.assertIsNone(self.ready(api, {**internal, "endpoints": [*internal["endpoints"], endpoint]}))

    def test_ignores_nonready_and_terminating_targets(self):
        api, internal = self.slices()
        extra = {"kind": "Pod", "name": "kaname-api-r-old", "uid": "old"}
        for conditions in ({"ready": False}, {"ready": True, "terminating": True}):
            with self.subTest(conditions=conditions):
                inactive = {"conditions": conditions, "targetRef": extra}
                self.assertEqual(self.ready(api, {**internal, "endpoints": [*internal["endpoints"], inactive]}), self.pods)
                self.assertIsNone(self.ready(api, {**internal, "endpoints": [*internal["endpoints"][1:], inactive]}))


class ReadinessDiagnosticsTest(unittest.TestCase):
    def test_report_before_restore_uses_only_known_state_labels(self):
        pod = {"metadata": {"name": "private", "deletionTimestamp": "private"},
               "status": {"conditions": [{"type": "PodScheduled", "status": "True"}],
                          "initContainerStatuses": [
                              {"name": "db-check", "state": {"terminated": {"exitCode": 0}}},
                              {"name": "initialize-db", "state": {"waiting": {
                                  "reason": "CrashLoopBackOff", "message": "private"}}, "restartCount": 3,
                               "lastState": {"terminated": {"reason": "OOMKilled", "message": "private"}}}],
                          "containerStatuses": [
                              {"name": "kaname", "state": {"waiting": {"reason": "PodInitializing"}}},
                              {"name": "private", "state": {"waiting": {"reason": "private"}}}]}}
        ready = {"metadata": {}, "status": {"conditions": [{"type": name, "status": "True"}
                                                           for name in ("PodScheduled", "Ready")],
                                           "containerStatuses": [{"name": "kaname", "ready": True,
                                                                  "state": {"running": {}}}]}}
        self.assertEqual(active.readiness_counts([pod, ready, {"metadata": {}, "status": {}}]), {
            "pods": 3, "ready": 1, "terminating": 1, "unscheduled": 1, "db-check.completed": 1,
            "initialize-db.CrashLoopBackOff": 1, "initialize-db.restarted": 1, "initialize-db.oom": 1,
            "kaname.PodInitializing": 1, "kaname.ready": 1, "other.waiting": 1,
        })

    def test_snapshot_cannot_replace_or_retry_the_failed_check(self):
        for failure in (None, active.Failed("private"), ValueError("private")):
            with self.subTest(failure=failure), mock.patch.object(active, "wait_for") as wait, \
                    mock.patch("builtins.print") as diagnostic:
                site = object.__new__(active.Installation)
                site.api_pods = mock.Mock(return_value=[], side_effect=failure)
                wait.side_effect = active.Failed("original readiness failure")
                with self.assertRaisesRegex(active.Failed, "^original readiness failure$"):
                    site.wait_ready(5)
                wait.assert_called_once()
                self.assertEqual(wait.call_args.args[1], 300)
                site.api_pods.assert_called_once_with()
                diagnostic.assert_called_once()
                self.assertEqual(json.loads(diagnostic.call_args.args[1]), {
                    "desired": 5, "stage": "installation", "counts": None if failure else {"pods": 0}
                })


class BindingAdmissionTest(unittest.TestCase):
    def test_late_database_answer_cannot_release_a_cohort(self):
        site = object.__new__(active.Installation)
        site.work = Path("/unused")
        site.uid = "synthetic-installation"
        site.wait_ready = mock.Mock(return_value={"kaname-api-a-b": "synthetic-pod"})
        site._db = ["kubectl", "exec", "PGOPTIONS=-c statement_timeout=15000", "psql"]
        checker, trial = active.tooling("cohort"), active.tooling("trial")
        ids = [f"acb{i:017d}" for i in range(12)]

        with (mock.patch.dict(active.os.environ, {"GITHUB_SHA": "synthetic-sha"}),
              mock.patch.object(active, "tooling", side_effect={"cohort": checker, "trial": trial}.__getitem__),
              mock.patch.object(active, "read", side_effect=[ids, {}, {}, {}]),
              mock.patch.object(active, "write") as write,
              mock.patch.object(checker, "check_baseline"),
              mock.patch.object(checker, "enqueue_trial") as enqueue,
              mock.patch.object(trial, "TrialDiagnostics") as diagnostics,
              mock.patch.object(active.time, "monotonic", return_value=100) as clock,
              mock.patch.object(active.time, "sleep") as sleep,
              mock.patch.object(active.subprocess, "run") as run):
            def respond(command, **kwargs):
                if run.call_count == 1:
                    self.assertEqual(kwargs["timeout"], 25)
                    self.assertIn("PGOPTIONS=-c statement_timeout=15000", command)
                    return mock.Mock(stdout="false", returncode=0)
                self.assertEqual(kwargs["timeout"], 0.75)
                self.assertIn("PGOPTIONS=-c statement_timeout=750", command)
                clock.return_value = 191
                return mock.Mock(stdout="true", returncode=0)

            def resume_after_delay(_):
                clock.return_value = 189.25

            run.side_effect = respond
            sleep.side_effect = resume_after_delay
            with self.assertRaisesRegex(active.Failed, "Timeout waiting for a comparable scheduled sweep boundary") as failure:
                site.benchmark(3)
            self.assertIn('replicas=3, iteration=0, blocked={"missing_or_invalid":1,"samples":1}', str(failure.exception))
            self.assertEqual(run.call_count, 2)
            sleep.assert_called_once_with(1)
            diagnostics.return_value.__enter__.return_value.start.assert_not_called()
            enqueue.assert_not_called()
            write.assert_called_once_with(site.work / "binding-trial-admissions-3.json", [])

    def synthetic_benchmark(self):
        site = object.__new__(active.Installation)
        site.work = Path("/unused")
        site.uid = "synthetic-installation"
        pods = [f"kaname-api-a-{i}" for i in range(3)]
        site.ready = site.wait_ready = mock.Mock(return_value=dict.fromkeys(pods, "synthetic-pod"))
        site.query = mock.Mock()
        checker, trial = active.tooling("cohort"), active.tooling("trial")
        ids = [f"acb{i:017x}" for i in range(12)]
        fixture = [binding_cohort_test.fixture(key, i) for i, key in enumerate(ids)]
        batches = [binding_cohort_test.batch(ids, fixture, pods, 500_000, ordinal, warmup=index == 0)
                   for index, ordinal in enumerate((4, 8, 9, 10))]
        baseline = {"at_us": batches[0]["enqueued_us"] - 1, "authority": batches[0]["initial_revision"],
                    "population": batches[0]["initial_population"], "invitations": batches[0]["initial_invitations"]}
        submitted = [{name: batch[name] for name in checker.SUBMISSION_FIELDS} for batch in batches]
        captured = [{name: batch[name] for name in checker.TRIAL_FIELDS if name not in checker.SUBMISSION_FIELDS}
                    for batch in batches]
        acked = [max(row["ack_us"] for row in batch["receipts"]) for batch in batches]
        refused = deepcopy(submitted[0])
        refused["enqueued_us"] = refused["background_start"]["at_us"] = (
            refused["background_start"]["sweep_us"] + 16_580_438)
        refused["jobs"] = None
        refused["admission_refusal"] = dict.fromkeys(checker.ADMISSION_CHECKS, False) | {"sweep_margin": True}

        mocks = [
            mock.patch.dict(active.os.environ, {"GITHUB_SHA": "synthetic-sha"}),
            mock.patch.object(active, "tooling", side_effect={"cohort": checker, "trial": trial}.__getitem__),
            mock.patch.object(active, "read", side_effect=[ids, baseline, {}, {}]),
            mock.patch.object(active, "write"),
            mock.patch.object(checker, "check_baseline"),
            mock.patch.object(checker, "originals", return_value="'synthetic'"),
            mock.patch.object(trial, "TrialDiagnostics"),
            mock.patch.object(active.time, "monotonic", return_value=100),
            mock.patch("builtins.print"),
        ]
        for patcher in mocks:
            patcher.start()
            self.addCleanup(patcher.stop)
        observer = trial.TrialDiagnostics.return_value.__enter__.return_value
        observer.finish.side_effect = [batch["resources"] for batch in batches[1:]]
        steps = [[True, start, finish | {"last_us": end}]
                 for start, end, finish in zip(submitted, acked, captured, strict=True)]
        return site, observer, steps, refused, batches

    @staticmethod
    def first_eleven(batch):
        return [[r["id"], r["target"], r["last"], r["outcome"], r["ack_us"]]
                for r in batch["receipts"][:-1]]

    def test_receipts_and_background_are_checked_in_one_snapshot(self):
        site, observer, steps, _, batches = self.synthetic_benchmark()
        steps[1].insert(2, {"pending": self.first_eleven(batches[1])})
        site.query.side_effect = [deepcopy(item) for step in steps for item in step]
        with mock.patch.object(active.time, "sleep") as sleep:
            site.benchmark(3)
        sleep.assert_called_once_with(0.35)
        self.assertEqual(site.query.call_count, 13)
        polls = [call for call in site.query.call_args_list if "WITH targets(id,requested)" in call.args[0]]
        self.assertEqual(len(polls), 5)
        for call in polls:
            self.assertEqual(call.kwargs["deadline"], 400)
            sql, = call.args
            self.assertEqual(sql.count(";"), 1)
            self.assertEqual(sql.count("clock_timestamp()"), 1)
            self.assertIn("WITH marker AS MATERIALIZED (SELECT clock_timestamp() AS observed)", sql)
            self.assertIn("max(completed_at)", sql)
            self.assertIn("'background_end'", sql)
            self.assertIn("'other_attempts'", sql)
        self.assertEqual(observer.finish.call_count, 3)
        self.assertEqual(active.write.call_args_list[-2].args[1]["trials"], batches[1:])

    def test_late_or_changed_last_poll_cannot_replace_eleven_timely_receipts(self):
        for cause in ("at_deadline", "after_deadline", "during_validation", "changed", "missing", "query_failure"):
            with self.subTest(cause=cause):
                site, observer, steps, _, batches = self.synthetic_benchmark()
                previous = self.first_eleven(batches[1])
                responses = iter([*steps[0], *steps[1][:2], {"pending": previous}, steps[1][2]])

                def respond(sql, *, deadline=None):
                    result = deepcopy(next(responses))
                    if site.query.call_count == 5:
                        active.time.monotonic.return_value = 103
                    if site.query.call_count >= 6:
                        self.assertEqual(deadline, 400)
                    if site.query.call_count == 7:
                        if cause in ("at_deadline", "after_deadline"):
                            active.time.monotonic.return_value = 400 if cause == "at_deadline" else 401
                        elif cause == "during_validation":
                            # The database returned before the deadline. Receipt validation finished too late.
                            active.time.monotonic.side_effect = iter((399.99, 400, 400))
                        elif cause == "changed":
                            result["receipts"][0]["ack_us"] += 1
                        elif cause == "missing":
                            result["receipts"].pop(0)
                        else:
                            raise active.Failed("CNPG observation failed")
                    return result

                site.query.side_effect = respond
                timeout = cause in ("at_deadline", "after_deadline", "during_validation")
                reason = ("Timeout waiting" if timeout else "CNPG observation failed" if cause == "query_failure"
                          else "Cohort receipt disappeared or changed")
                with mock.patch.object(active.time, "sleep"), self.assertRaisesRegex(active.Failed, reason):
                    site.benchmark(3)
                observer.finish.assert_not_called()
                self.assertEqual(site.query.call_count, 7)
                file, evidence = active.write.call_args.args
                self.assertEqual(file.name, "binding-trials-3.json")
                saved = evidence["trials"][-1]["incomplete"]
                self.assertEqual(evidence["trials"][-1], steps[1][1] | {"incomplete": saved})
                missing = batches[1]["receipts"][-1]
                self.assertEqual(saved, {"receipts": {row[0]: row for row in previous},
                                         "unconfirmed": {missing["id"]: missing["target"]},
                                         "reason": "deadline" if timeout else "observation_failed"})
                self.doCleanups()

    def test_clean_run_resets_the_admission_log_for_its_topology(self):
        site, _, steps, _, _ = self.synthetic_benchmark()
        site.query.side_effect = [deepcopy(item) for step in steps for item in step]
        site.benchmark(3)
        records = [call.args[1] for call in active.write.call_args_list
                   if call.args[0].name == "binding-trial-admissions-3.json"]
        self.assertEqual(records, [[]])

    def test_invalid_repeat_reports_the_check_and_stops_without_replacement(self):
        site, observer, steps, _, _ = self.synthetic_benchmark()
        steps[1][2]["outside_work_end"] = "synthetic-private-value"
        site.query.side_effect = [deepcopy(item) for step in steps for item in step]
        with self.assertRaises(active.Failed) as failure:
            site.benchmark(3)
        self.assertRegex(str(failure.exception),
                         r"^Invalid trial evidence \(replicas=3, iteration=1, check=cohort\.comparable_background:\d+\)$")
        self.assertEqual(observer.finish.call_count, 1)
        self.assertEqual(site.query.call_count, 6)

    def test_unknown_observer_value_error_does_not_disclose_its_message(self):
        site, observer, steps, _, _ = self.synthetic_benchmark()
        site.query.side_effect = [deepcopy(item) for step in steps for item in step]
        observer.finish.side_effect = ValueError("synthetic-private-value")
        with self.assertRaises(active.Failed) as failure:
            site.benchmark(3)
        self.assertEqual(str(failure.exception),
                         "Invalid trial evidence (replicas=3, iteration=1, check=benchmark)")
        self.assertEqual(observer.finish.call_count, 1)

    def test_background_failures_have_distinct_public_check_locations(self):
        checker, trial = active.tooling("cohort"), active.tooling("trial")
        _, _, _, _, batches = self.synthetic_benchmark()
        locations = set()
        for key in ("other_acks", "other_attempts", "other_resource_work"):
            batch = batches[1] | {key: 1}
            with self.subTest(key=key):
                try:
                    checker.comparable_background(batch, batch["enqueued_us"],
                                                  max(row["ack_us"] for row in batch["receipts"]))
                except ValueError as exc:
                    locations.add(active.trial_check_location(exc, checker, trial))
                else:
                    self.fail("background interference was accepted")
        self.assertEqual(len(locations), 3)

    def test_sweep_window_closes_during_snapshot_then_one_group_is_submitted(self):
        site, observer, steps, refused, batches = self.synthetic_benchmark()
        events = []

        def close_sweep_window(*, deadline):
            events.append("start")
            self.assertEqual(deadline, 190 if len(events) <= 5 else 190.1)
            active.time.monotonic.return_value = 100.1

        observer.start.side_effect = close_sweep_window
        observer.discard_unenqueued.side_effect = lambda: events.append("discard")
        responses = iter([*steps[0], True, refused, *steps[1], *steps[2], *steps[3]])
        submission_deadlines = []

        def respond(sql, *, deadline=None):
            if sql.lstrip().startswith("WITH cohort(id)"):
                events.append("submit")
                submission_deadlines.append(deadline)
            return deepcopy(next(responses))

        site.query.side_effect = respond
        site.benchmark(3)
        self.assertEqual(events, ["submit", "start", "submit", "discard", "start", "submit",
                                  "start", "submit", "start", "submit"])
        self.assertEqual(submission_deadlines, [190, 190, 190, 190.1, 190.1])
        self.assertEqual(observer.finish.call_args_list, [
            mock.call(batch["enqueued_us"] / 1e6, max(row["ack_us"] for row in batch["receipts"]) / 1e6)
            for batch in batches[1:]
        ])
        artifacts = {call.args[0].name: call.args[1] for call in active.write.call_args_list}
        self.assertEqual(artifacts["binding-trial-admissions-3.json"], [{"iteration": 1, "snapshot": refused}])
        self.assertEqual(artifacts["binding-trials-3.json"]["warmup"], batches[0])
        self.assertEqual(artifacts["binding-trials-3.json"]["trials"], batches[1:])

    def test_enqueue_response_at_deadline_is_recorded_and_never_retried(self):
        site, observer, steps, _, _ = self.synthetic_benchmark()

        def accept_at_deadline():
            active.time.monotonic.return_value = 190
            return steps[1][1]

        responses = iter([*steps[0], True, accept_at_deadline])

        def respond(*_, **__):
            value = next(responses)
            return deepcopy(value() if callable(value) else value)

        site.query.side_effect = respond
        with self.assertRaisesRegex(active.Failed, "Cohort submission answered after the admission deadline"):
            site.benchmark(3)
        self.assertEqual(site.query.call_count, 5)
        observer.start.assert_called_once_with(deadline=190)
        observer.discard_unenqueued.assert_not_called()
        observer.finish.assert_not_called()
        path, evidence = active.write.call_args.args
        self.assertEqual(path.name, "binding-trials-3.json")
        self.assertEqual(evidence["trials"], [steps[1][1]])

    def test_measured_cohort_is_never_submitted_if_snapshot_uses_the_remaining_budget(self):
        site, observer, steps, _, batches = self.synthetic_benchmark()

        def start_at_deadline(*, deadline):
            active.time.monotonic.return_value = deadline

        observer.start.side_effect = start_at_deadline
        site.query.side_effect = [*steps[0], True]
        with self.assertRaisesRegex(active.Failed, "Cohort admission expired before submission"):
            site.benchmark(3)
        self.assertEqual(site.query.call_count, 4)
        observer.start.assert_called_once_with(deadline=190)
        observer.finish.assert_not_called()
        _, evidence = active.write.call_args.args
        self.assertEqual(evidence["warmup"], batches[0])
        self.assertEqual(evidence["trials"], [])

    def test_other_enqueue_failures_stop_without_another_submission(self):
        for outcome in ("unknown", "zero", "partial", "error", "inventory", "fixture", "contradictory"):
            with self.subTest(outcome=outcome):
                site, observer, steps, refused, _ = self.synthetic_benchmark()
                accepted = steps[1][1]
                if outcome == "partial":
                    response = accepted | {"jobs": dict(list(accepted["jobs"].items())[:-1])}
                elif outcome in ("inventory", "fixture"):
                    response = deepcopy(refused)
                    if outcome == "inventory":
                        response["initial_population"].pop()
                    else:
                        response["initial_fixture"][0][-1]["binding_labels"]["different"] = "value"
                else:
                    response = {
                        "unknown": None, "zero": accepted | {"jobs": None},
                        "error": active.Failed("CNPG observation failed with SQLSTATE 55P03"),
                        "contradictory": refused | {"jobs": accepted["jobs"]},
                    }[outcome]
                site.query.side_effect = [*steps[0], True, response]
                with self.assertRaises(active.Failed):
                    site.benchmark(3)
                self.assertEqual(site.query.call_count, 5)
                observer.start.assert_called_once_with(deadline=190)
                observer.discard_unenqueued.assert_not_called()
                observer.finish.assert_not_called()
                self.doCleanups()


class BindingActiveTest(unittest.TestCase):
    def setUp(self):
        self.start = 1_000
        ns = active.NS
        registrations = [
            {"invited": slot % 15 != 0, "post_started_at_unix_ns": (self.start + slot * 2) * ns,
             "response_received_at_unix_ns": (self.start + slot * 2) * ns + 100_000_000}
            for slot in range(450)
        ]
        self.load = {"start_at_unix_ns": self.start * ns, "end_at_unix_ns": (self.start + 900) * ns,
                     "passed": True, "max_commit_gap_upper_bound_ns": 2_100_000_000,
                     "fresh_registered": 30, "invited_registered": 420, "registrations": registrations}
        self.rights = {name: {"started_at_unix_ns": (self.start + offset) * ns,
                              "operation_done_at_unix_ns": (self.start + offset) * ns + 2_000_000,
                              "observed_at_unix_ns": (self.start + offset) * ns + 5_000_000,
                              "latency_ms": 5, "observed_replicas": 3}
                       for name, offset in [("allow", 20), ("deny", 21)]}
        self.recovery = {"recovered": True, "started": self.start + 22, "finished": self.start + 40,
                         "recovery_seconds": 16, "claimed_generation": 10, "completed_generation": 10}
        self.samples = [{"at": self.start + offset, "root_revision": offset // 30, "completed": offset,
                         "active": 100, "pending": 10, "oldest": 25, "busy": 3, "failed_pass": 0,
                         "pass": {"started": self.start + 100, "finished": self.start + 200, "expected": 100,
                                  "examined": 100, "converged": 100, "witnessed": 100} if offset >= 200 else None}
                        for offset in range(0, 901, 2)]
        self.benchmarks = [{"replicas": n, "bindings": 14, "workers": n, "concurrent": n, "median_per_second": n * 2,
                            "ids": [f"acb{i:017d}" for i in range(14)], "rates": [n, n * 2, n * 3]}
                           for n in [1, 3, 5]]
        self.stages = [1, 3, 5, 3, 1]
        self.drained = {"registrations": 450, "personal": 30, "invited": 420, "invalid": 0, "inventory": 200}

    def evaluate(self):
        return active.evaluate(self.load, self.rights, self.recovery, self.samples,
                               self.benchmarks, self.stages, self.drained)

    def test_exports_aggregate_results_for_all_topologies(self):
        report = self.evaluate()
        self.assertEqual(report["scale"], [1, 3, 5, 3, 1])
        self.assertEqual(report["five_per_second"], 10)
        self.assertEqual(report["speedup"], 3)
        self.assertEqual(report["five_vs_one_speedup"], 5)
        self.assertAlmostEqual(report["five_vs_three_speedup"], 5/3)
        self.assertEqual(report["duration_seconds"], 900)
        self.assertTrue(all(isinstance(value, (int, float)) or key == "scale" for key, value in report.items()))

    def test_verify_collects_a_slow_window_only_with_the_diagnostic_flag(self):
        self.benchmarks[1].update(rates=[1, 1, 1], median_per_second=1)
        site = mock.Mock(work=Path("/unused"))
        site.complete.return_value = self.drained
        census = mock.Mock()
        documents = {"binding-load.json": self.load, "binding-queue.json": self.samples,
                     "binding-rights.json": self.rights, "binding-recovery.json": self.recovery,
                     "binding-scale.json": self.stages, "binding-window-topology.json": {}}
        documents.update({f"binding-rate-{bench['replicas']}.json": bench for bench in self.benchmarks})
        args = ["binding-active.py", "verify"]
        with (mock.patch.object(active.sys, "argv", args),
              mock.patch.object(active, "Installation", return_value=site),
              mock.patch.object(active, "read", side_effect=lambda path: documents[path.name]),
              mock.patch.object(active, "tooling", return_value=census),
              mock.patch.object(active, "write") as write, mock.patch("builtins.print")):
            with self.assertRaisesRegex(active.Failed, "did not improve measured throughput"):
                self.evaluate()
            with self.assertRaisesRegex(active.Failed, "did not improve measured throughput"):
                active.main()
            write.assert_not_called()
            census.collect.assert_not_called()

            args.append("--collect-performance-diagnostics")
            active.main()
            census.collect.assert_called_once_with(site, self.load, self.samples, self.recovery, {})
            site.diagnostics.assert_called_once_with(self.load, self.samples)
            internal = {call.args[0].name: call.args[1] for call in write.call_args_list}
            self.assertEqual(set(internal), {"binding-window.json", "binding-diagnostics.json", "binding-results.json"})
            self.assertEqual(internal["binding-results.json"]["scale"], self.stages)
            self.assertEqual(internal["binding-results.json"]["speedup"], 0.5)

            write.reset_mock()
            census.collect.reset_mock()
            self.rights["deny"]["observed_replicas"] = 2
            with self.assertRaisesRegex(active.Failed, "Access change"):
                active.main()
            write.assert_not_called()
            census.collect.assert_not_called()

    def test_final_scale_requires_the_confirmed_private_deletion_coordinates(self):
        drain = active.tooling("drain")
        coordinates = {"binding_id": binding_drain_test.B, "project_id": binding_drain_test.PROBE_PROJECT,
                       "reader_id": binding_drain_test.PROBE_READER}
        with TemporaryDirectory() as work:
            path = Path(work) / "deletion"
            path.write_text(json.dumps({"binding_id": coordinates["binding_id"]}), encoding="utf-8")
            path.chmod(0o600)
            site = mock.Mock(work=Path(work))
            site.scale.return_value = {binding_drain_test.POD: binding_drain_test.POD_UID}
            site.ready_revision = ("deployment", "revision", "replicaset")
            site.scale_baseline.return_value = (site.ready_revision, {**site.scale.return_value, "two": "2", "three": "3"})
            argv = ["binding-active.py", "scale", "3", "1", "--deleted-binding-state", str(path)]
            with (mock.patch.object(active.sys, "argv", argv),
                  mock.patch.dict(active.os.environ, {"KANAME_BINDING_MEASUREMENT": ""}),
                  mock.patch.object(active, "Installation", return_value=site),
                  mock.patch.object(active, "tooling", return_value=drain),
                  mock.patch.object(active, "write"), mock.patch("builtins.print"),
                  mock.patch.object(drain, "before_scale", return_value=mock.sentinel.marker) as before,
                  mock.patch.object(drain, "capture") as capture,
                  mock.patch.object(drain, "clock_ns", return_value=10)):
                with self.assertRaisesRegex(drain.DrainRejected, "handoff is incomplete"):
                    active.main()
                site.scale.assert_not_called()
                before.assert_not_called()
                path.write_text(json.dumps(coordinates), encoding="utf-8")
                active.main()
            before.assert_called_once_with(site, deleted_binding=coordinates["binding_id"],
                                           project_id=coordinates["project_id"], reader_id=coordinates["reader_id"])
            site.scale.assert_called_once_with(3, 1)
            capture.assert_called_once_with(site, 10, site.scale.return_value, mock.sentinel.marker)

    def test_generation_check_waits_for_json_true_on_the_same_inventory(self):
        site = object.__new__(active.Installation)
        drain = active.tooling("drain")
        fixture = binding_drain_test.BindingDrainTest()
        fixture.setUp()
        fixture.add_deletion()
        snapshot, completed = fixture.snapshot, fixture.observation
        inventory, events = drain.validate_snapshot(snapshot)
        pending = deepcopy(completed)
        pending["deletion"]["outbox"][1][-1] = None
        pending["deletion"]["delete_attempt"] = True
        site.query = mock.Mock(side_effect=[pending, completed])
        site.confirm_registrations = mock.Mock(return_value={"invalid": 0})
        with TemporaryDirectory() as work, mock.patch.object(active, "tooling", return_value=drain), \
                mock.patch.object(drain, "clock_ns", return_value=snapshot["capture_ns"] + 1), \
                mock.patch.object(drain, "load_snapshot", return_value=(snapshot, inventory, events)), \
                mock.patch.object(drain, "verify_stage"), mock.patch.object(active.time, "sleep") as sleep:
            site.work = Path(work)
            self.assertEqual(site.complete(self.load), {"invalid": 0, "inventory": len(inventory)})
            sleep.assert_called_once_with(4)
            first, second = site.query.call_args_list
            self.assertEqual(first, second)
            self.assertIn("BEGIN READ ONLY", first.args[0])
            self.assertIn("',3::bigint)", first.args[0])
            for malformed in ("f", "t", "false", 1, None):
                site.query = mock.Mock(return_value=dict(completed,
                    work=[[*completed["work"][0], malformed, True], completed["work"][1]]))
                with self.assertRaisesRegex(drain.DrainRejected, "invalid drain work row"):
                    site.complete(self.load)
        site.confirm_registrations.assert_called_once_with(self.load)

    def test_registration_receipts_bind_one_person_to_one_slot_and_lane(self):
        site = object.__new__(active.Installation)
        statements = []
        site.query = statements.append
        fresh = dict(user_id="usr" + "a" * 17, slot=0, invited=False)
        pending = dict(user_id="usr" + "b" * 17, slot=1, invited=True)
        for wrong in (dict(pending, user_id=fresh["user_id"]), dict(pending, slot=0, invited=False),
                      dict(pending, invited=False), dict(pending, slot=451)):
            with self.assertRaisesRegex(active.Failed, "registration inventory"):
                site.confirm_registrations({"run_id": "abc123def456", "registrations": [fresh, wrong]})
        self.assertEqual(statements, [])
        site.confirm_registrations({"run_id": "abc123def456", "registrations": [fresh, pending]})
        self.assertIn("iam.user.registered", statements[0])
        self.assertIn("m.state='PENDING'", statements[0])
        self.assertIn("m.state='ACTIVE'", statements[0])

    def test_cohort_advances_even_when_prior_generations_are_busy(self):
        site = object.__new__(active.Installation)
        statements = []
        site.query = statements.append
        site.enqueue("('sample')")
        self.assertEqual(len(statements), 1)
        self.assertNotIn("WHERE NOT EXISTS", statements[0])
        self.assertIn("requested=w.requested+1", statements[0])
        self.assertIn("ELSE w.queued_at", statements[0])
        self.assertNotIn("lease_token=", statements[0])

    def test_diagnostics_requires_a_bounded_window_and_connection_samples(self):
        site = object.__new__(active.Installation)
        statements = []
        site.query = lambda sql: statements.append(sql) or {}
        samples = [{"connections": dict(open=27, active=10, waiting=1, available_slots=125)} for _ in range(151)]
        result = site.diagnostics(self.load, samples)
        self.assertIn("kaname.binding_reconcile_observation", statements[0])
        self.assertNotIn("$1", statements[0])
        self.assertEqual(result["connections"]["samples"], 151)
        samples[7]["connections"]["waiting"] = 11
        with self.assertRaisesRegex(active.Failed, "connection samples"):
            site.diagnostics(self.load, samples)
        with self.assertRaisesRegex(active.Failed, "observation window"):
            site.diagnostics({**self.load, "start_at_unix_ns": "0"}, samples)
        self.assertEqual(len(statements), 2)

    def test_busy_worker_recovery_after_the_window_is_rejected(self):
        self.recovery["finished"] = self.start + 900
        with self.assertRaisesRegex(active.Failed, "during traffic"):
            self.evaluate()

    def test_access_on_only_two_replicas_is_rejected(self):
        self.rights["allow"]["observed_replicas"] = 2
        with self.assertRaisesRegex(active.Failed, "Access change"):
            self.evaluate()

    def test_successes_without_root_progress_are_rejected(self):
        for entry in self.samples:
            if 270 <= entry["at"] - self.start < 360:
                entry["root_revision"] = 9
        with self.assertRaisesRegex(active.Failed, "interval 4"):
            self.evaluate()

    def test_preexisting_reconcile_pass_is_rejected(self):
        for entry in self.samples:
            if entry["pass"]:
                entry["pass"]["started"] = self.start - 1
        with self.assertRaisesRegex(active.Failed, "No full pass started and completed"):
            self.evaluate()

    def test_post_window_queue_watermark_is_required(self):
        self.drained["invalid"] = 1
        with self.assertRaisesRegex(active.Failed, "personal grants"):
            self.evaluate()

    def test_zero_or_unwitnessed_census_cannot_pass(self):
        for entry in self.samples:
            if entry["pass"]:
                entry["pass"]["witnessed"] = 0
        with self.assertRaisesRegex(active.Failed, "No full pass"):
            self.evaluate()
        for entry in self.samples:
            if entry["pass"]:
                entry["pass"].update(examined=0, converged=0, expected=0)
        with self.assertRaisesRegex(active.Failed, "No full pass"):
            self.evaluate()

    def test_empty_drain_and_later_generation_cannot_prove_recovery(self):
        self.drained["inventory"] = 0
        with self.assertRaisesRegex(active.Failed, "final inventory"):
            self.evaluate()
        self.drained["inventory"] = 200
        self.recovery["completed_generation"] += 1
        with self.assertRaisesRegex(active.Failed, "during traffic"):
            self.evaluate()

    def test_cohort_and_raw_rates_are_mandatory(self):
        last = self.benchmarks[-1]
        for field, value in (("ids", [f"acb{i:017d}" for i in range(1, 15)]), ("rates", []),
                             ("rates", [1, 1, 1]), ("rates", [10, 10, float("nan")])):
            with self.subTest(field=field):
                old, last[field] = last[field], value
                with self.assertRaisesRegex(active.Failed, "Benchmarks"):
                    self.evaluate()
                last[field] = old

    def test_partial_five_replica_run_is_rejected(self):
        self.benchmarks[-1]["workers"] = 4
        with self.assertRaisesRegex(active.Failed, "all API replicas"):
            self.evaluate()

    def test_five_replica_throughput_must_exceed_single(self):
        self.benchmarks[-1]["median_per_second"] = 2
        self.benchmarks[-1]["rates"] = [1, 2, 3]
        with self.assertRaisesRegex(active.Failed, "did not improve measured throughput"):
            self.evaluate()

    def test_pending_work_and_age_have_bounds(self):
        for field, value in (("pending", 106), ("oldest", 601), ("failed_pass", 1)):
            with self.subTest(field=field):
                self.samples[30][field], old = value, self.samples[30][field]
                with self.assertRaisesRegex(active.Failed, "Queue exceeded its bound"):
                    self.evaluate()
                self.samples[30][field] = old

    def test_rights_must_be_observed_inside_the_registration_window(self):
        self.rights["deny"]["observed_at_unix_ns"] = self.load["end_at_unix_ns"]
        with self.assertRaisesRegex(active.Failed, "Access change was not observed"):
            self.evaluate()

    def test_overlapping_work_on_one_replica_does_not_count_twice(self):
        rows = [{"claimed": 1, "finished": 10, "worker": "one"},
                {"claimed": 2, "finished": 4, "worker": "two"},
                {"claimed": 2, "finished": 5, "worker": "one"},
                {"claimed": 4, "finished": 9, "worker": "three"}]
        self.assertEqual(active.simultaneous_workers(rows), 2)


if __name__ == "__main__":
    unittest.main()
