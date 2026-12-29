#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Test AA-11 recomputation against private cohort and resource evidence."""

from collections import Counter, defaultdict
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest import mock


TOOLS = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind"
EPOCH_US = 1_801_000_000_000_000
COHORT_SIZE = 12
RUN = "123456789abc"


def load(name):
    path = TOOLS / ("binding-" + name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cohort, trial = load("cohort"), load("trial")


def postgres(at, count):
    return {
        "at": at, "epoch": ["private-start", 999, None], "primary": True,
        "io_timing": False, "wal_timing": False, "application_connection_slots": 125,
        "db": dict.fromkeys(trial.DB_COUNTERS + trial.DB_TIMES, count),
        "wal": {"epoch": "private-wal-reset", **dict.fromkeys(trial.WAL_COUNTERS + trial.WAL_TIMES, count)},
        "io": {source: {"epoch": {source: "private-io-reset"},
                        **dict.fromkeys(trial.IO_COUNTERS + trial.IO_BYTES + trial.IO_TIMES, count)}
               for source in trial.IO_SOURCES},
    }


def pool_snapshot(count):
    gauge = {"max_conns": 10, "acquired_conns": 2, "idle_conns": 1,
             "total_conns": 3, "constructing_conns": 0}
    return "private-metrics-epoch", {
        name: {**gauge, "acquire_total": 2 * count, "empty_acquire_total": count,
               "canceled_acquire_total": count, "acquire_duration_seconds": count / 100}
        for name in trial.POOL_NAMES
    }


def resources(size, submitted, ack, pressure=False, sample=True):
    begin, end = submitted / 1e6, ack / 1e6
    before, after = (1.0, 0.01, postgres(begin - 0.05, 10)), (3.0, 0.01, postgres(end + 0.05, 50))
    activity = [(1.0, 0.02, {"at": (begin + end) / 2 if sample else begin - 0.01, "groups": [
        [0, "other", None, 1, 0, 0], [1, "primary", "root_epoch_tuple", 1, 1, 0],
    ], "links": [[1, "primary", "root_epoch_tuple", "same_pod", 1]]})]
    edges = (1.05, 2.95)
    pool = trial.pool_delta((1.0, 0.01, pool_snapshot(0)), (3.0, 0.02, pool_snapshot(50)), edges)
    cpu_a = trial.parse_cgroup("123456|usage_usec 50 nr_periods 2 nr_throttled 0 throttled_usec 0|100000 100000|1,3")
    throttled = 2 if pressure else 0
    cpu_b = trial.parse_cgroup(f"123456|usage_usec 1250 nr_periods 20 nr_throttled {throttled} "
                               "throttled_usec 50|100000 100000|1,3")
    cpu = trial.cgroup_delta((1.0, 0.01, cpu_a), (3.0, 0.02, cpu_b), edges)
    return {
        "schema": 1,
        "cpu": {"kaname": [{"node": 1, "cpu": deepcopy(cpu)} for _ in range(size)],
                "postgres": {"node": 1, "cpu": deepcopy(cpu)}, "nodes": [deepcopy(cpu)],
                "host": {"status": "unavailable"}},
        "postgres": trial.pg_delta(before, after, begin, end),
        "waits": trial.wait_summary(activity, begin, end, size),
        "pools": [deepcopy(pool) for _ in range(size)],
    }


def fixture(binding, ordinal):
    account, user = f"acc{ordinal:017x}", f"usr{ordinal:017x}"
    return [binding, cohort.OWNER, account, user, {"allInScope": True}, "account", "user", "ACTIVE", user, {
        "scope": 2, "deletion_protection": True, "expires_at": None,
        "binding_labels": {}, "account_labels": {"test": "private-label"},
        "subjects": [["user", user, "account", account]],
        "effects": [[f"user:{user}", "owner", f"account:{account}", "binding", "", ""],
                    [f"user:{user}", "admin", f"account:{account}", "member", "iam.account", account]],
    }]


def claim_intervals(count, replica_count, first_claim, last_ack):
    wave_size = 2 * replica_count
    step_us = 1_000
    gap_us = 20_000
    for index in range(count):
        wave = index // wave_size
        claimed = first_claim + wave * gap_us + index * step_us
        # A slot can claim again at its previous ACK. Stagger the two slots
        # on each replica so their claims overlap and finish at different times.
        ack = (claimed + gap_us + wave_size * step_us if index + wave_size < count
               else last_ack - (count - 1 - index) * 2_000)
        yield claimed, ack


def record_stages(attempt):
    attempt["staged_reached"] = sum(cohort.STAGED_PHASE_BITS[name] for name in attempt["staged"])
    return attempt


def batch(ids, state, pods, duration, ordinal, *, warmup, pressure=False):
    sweep = EPOCH_US + (ordinal // 4) * 30_000_000 - 1_000_000
    submitted = sweep + 1_000_000 + (ordinal % 4) * 2_000_000
    first_claim = submitted + 15_000
    last_ack = first_claim + duration
    rows, jobs, completed_jobs = [], {}, {}
    intervals = claim_intervals(len(ids), len(pods), first_claim, last_ack)
    for i, (binding, (claimed, ack)) in enumerate(zip(ids, intervals, strict=True)):
        requested = ordinal + 1
        jobs[binding] = [requested, ordinal, 0, ordinal]
        completed_jobs[binding] = [requested, requested, ordinal + 1, 0]
        attempt = {"path": "accounts", "elapsed_ns": 4_000, "lock_wait_ns": 1_000,
                   "lock_hold_ns": 2_000, "apply_ns": 500, "apply_reached": 31,
                   "apply_phases": {"rejections_ns": 100, "read_commands_ns": 150,
                                    "execute_commands_ns": 0, "receipt_ns": 100, "commit_ns": 150},
                   "staged": dict.fromkeys(cohort.STAGED_WRITER_REQUIRED, 50) | {
                       "rr_capture_ns": 400, "epoch_guard_ns": 1_000, "writer_prepare_ns": 500,
                   }}
        retry = {"path": "snapshot", "elapsed_ns": 100, "conflict": "scope",
                 "staged": dict.fromkeys(cohort.STAGED_WRITER_REQUIRED - {"after_writer_ns"}, 0)
                 | {"rr_capture_ns": 100}}
        attempts = ([retry] if i == 0 else []) + [attempt]
        for sample in attempts:
            record_stages(sample)
        rows.append({
            "id": binding, "target": requested, "first": requested, "last": requested, "outcome": "converged",
            "worker": pods[i % len(pods)], "ack_us": ack, "claimed_us": claimed,
            "queued_us": submitted, "recoveries": 0,
            "match": True, "attempts": attempts, "recovered": False, "pool_capacity": 10,
            "pool_in_use": 1, "waits": i + 100, "wait_ns": i * 100, "cancelled": i,
        })
    background = {"at_us": submitted, "sweep_us": sweep, "p8_started_us": EPOCH_US - 10_000_000,
                  "p8_finished_us": EPOCH_US - 8_000_000, "p8_pass": "77777777-7777-7777-7777-777777777777",
                  "p8_converged": True, "selector_work_fingerprint": "c" * 64,
                  **dict.fromkeys(cohort.BACKGROUND_QUEUES, 0)}
    result = {"jobs": jobs, "completed_jobs": completed_jobs, "receipts": rows, "enqueued_us": submitted,
              "initial_population": [f"acb{i:017x}" for i in range(28)],
              "population": [f"acb{i:017x}" for i in range(28)],
              "initial_invitations": cohort.invitation_digest(RUN), "invitations": cohort.invitation_digest(RUN),
              "background_start": background, "background_end": background | {"at_us": last_ack + 1_000},
              "outside_work_start": "a" * 64, "outside_work_end": "a" * 64,
              "other_acks": 0, "other_attempts": 0, "other_resource_work": 0, "failed_claims": 0,
              "initial_revision": 23, "revision": 23, "initial_fixture": deepcopy(state), "fixture": deepcopy(state)}
    if not warmup:
        result["resources"] = resources(len(pods), submitted, last_ack, pressure=pressure)
    return result


def set_apply(attempt, phases):
    change = sum(phases.values()) - attempt["apply_ns"]
    for key in ("elapsed_ns", "lock_hold_ns", "apply_ns"):
        attempt[key] += change
    attempt["apply_phases"] = phases
    attempt["apply_reached"] = sum(cohort.APPLY_PHASE_BITS[phase] for phase in phases)


def evidence(durations=((600_000, 800_000, 700_000), (400_000, 300_000, 500_000), (200_000, 300_000, 100_000))):
    ids = [f"acb{i:017x}" for i in range(COHORT_SIZE)]
    state = [fixture(binding, i) for i, binding in enumerate(ids)]
    results = []
    for index, (size, times) in enumerate(zip(cohort.SIZES, durations)):
        pods = [f"kaname-api-private-{pod + 1}" for pod in range(size)]
        ordinal = index * (cohort.MEASURED_TRIALS + 1)
        results.append({
            "replicas": size, "ids": list(ids), "pods": list(reversed(pods)), "fixture": deepcopy(state),
            "warmup": batch(ids, state, pods, 600_000, ordinal, warmup=True),
            "trials": [batch(ids, state, pods, duration, ordinal + sample, warmup=False, pressure=size == 5)
                       for sample, duration in enumerate(times, start=1)],
        })
    return results


class BindingCohortTest(unittest.TestCase):
    def test_admission_uses_the_same_deadline_and_requires_json_true(self):
        for response in (True, False, None, 1, "true"):
            with self.subTest(response=response):
                site = mock.Mock()
                site.query.return_value = response
                self.assertIs(cohort.ready_for_trial(site, deadline=190), response is True)
                site.query.assert_called_once_with(mock.ANY, deadline=190)

    def test_admission_counts_every_blocker_in_one_query_without_identifiers(self):
        site = mock.Mock()
        clear = dict.fromkeys(cohort.ADMISSION_CHECKS, False)
        site.query.side_effect = [
            clear | {"binding_pending": True, "binding_claims": True},
            clear | {"binding_pending": True, "sweep_margin": True},
            clear | {"p8_report": True, "selector_pending": True},
            clear | {"private-field": "private-value"}, None, True,
        ]
        refusals = Counter()
        result = [cohort.ready_for_trial(site, deadline=190, refusals=refusals) for _ in range(6)]
        self.assertEqual(result, [False] * 5 + [True])
        self.assertEqual(site.query.call_count, 6)
        self.assertEqual(refusals, {"samples": 5, "binding_pending": 2, "binding_claims": 1,
                                    "binding_pending_with_sweep_margin": 1, "sweep_margin": 1,
                                    "p8_report": 1, "selector_pending": 1, "missing_or_invalid": 2})
        for call in site.query.call_args_list:
            self.assertEqual(call.kwargs, {"deadline": 190})
            self.assertIn(cohort.admission_sql(), call.args[0])

    def test_enqueue_uses_one_bounded_statement_for_admission_and_the_full_cohort(self):
        site = mock.Mock()
        with mock.patch.object(cohort, "originals", return_value="'synthetic'"):
            self.assertIs(cohort.enqueue_trial(site, "('acb00000000000000000')", deadline=190),
                          site.query.return_value)
        site.query.assert_called_once_with(mock.ANY, deadline=190)
        sql = site.query.call_args.args[0]
        self.assertIn(cohort.admission_sql(), sql)
        self.assertIn("WHERE a.ready AND a.complete AND w.requested=w.completed AND w.lease_token IS NULL", sql)
        self.assertIn("ORDER BY w.binding_id FOR UPDATE OF w NOWAIT", sql)
        self.assertIn("(SELECT count(*) FROM targets)=(SELECT count(*) FROM cohort)", sql)
        self.assertIn("CASE WHEN NOT a.ready AND a.complete THEN", sql)
        self.assertIn(cohort.admission_reasons_sql(), sql)

    def test_enqueue_refusal_requires_explicit_proof_of_no_jobs_and_a_valid_reason(self):
        start = evidence()[0]["warmup"]
        ready = {key: start[key] for key in cohort.SUBMISSION_FIELDS}
        clear = dict.fromkeys(cohort.ADMISSION_CHECKS, False)
        refused = ready | {"jobs": None, "admission_refusal": clear | {"sweep_margin": True}}
        refusals = Counter()
        self.assertTrue(cohort.proven_enqueue_refusal(refused, refusals))
        self.assertEqual(refusals, {"samples": 1, "sweep_margin": 1})
        for response in (
            None, ready, ready | {"jobs": None}, refused | {"jobs": {}},
            refused | {"jobs": ready["jobs"]}, refused | {"admission_refusal": clear},
            refused | {"admission_refusal": clear | {"sweep_margin": 1}},
            refused | {"admission_refusal": {"sweep_margin": True}},
            refused | {"background_start": {}}, refused | {"enqueued_us": ready["enqueued_us"] + 1},
        ):
            with self.subTest(response=response):
                self.assertFalse(cohort.proven_enqueue_refusal(response, Counter()))

    def test_recomputes_nine_trials_and_redacts_private_values(self):
        inputs = evidence()
        checked = []

        def validate(report, size):
            trial.validate_trial_diagnostics(report, size)
            checked.append(size)

        result = cohort.comparison(inputs, validate)
        self.assertEqual(checked, [1, 1, 1, 3, 3, 3, 5, 5, 5])
        one, three, five = (1e6 * COHORT_SIZE / us for us in (700_000, 400_000, 200_000))
        self.assertEqual(result["cohort"], COHORT_SIZE)
        self.assertEqual((result["one_per_second"], result["three_per_second"], result["five_per_second"]),
                         (one, three, five))
        self.assertEqual((result["speedup"], result["five_vs_one_speedup"], result["five_vs_three_speedup"]),
                         (three / one, five / one, five / three))
        self.assertAlmostEqual(result["enqueue_to_ack_five_vs_three_speedup"], 415_000 / 215_000)
        self.assertEqual(result["topologies"]["5"]["per_replica"], [9, 9, 6, 6, 6])
        for topology in inputs:
            size = topology["replicas"]
            summary = result["topologies"][str(size)]
            self.assertEqual(summary["concurrent"], size)
            self.assertEqual(summary["warmup_trials"], 1)
            self.assertEqual(summary["warmup"]["confirmed"], COHORT_SIZE)
            self.assertEqual(len(summary["trials"]), 3)
            for raw, public_trial in zip(topology["trials"], summary["trials"], strict=True):
                rows = raw["receipts"]
                first_claim, finishing = rows[0]["claimed_us"], rows[-1]
                self.assertEqual(public_trial["concurrent"], size)
                self.assertEqual(public_trial["enqueue_to_first_claim_us"], first_claim - raw["enqueued_us"])
                self.assertEqual(public_trial["enqueue_to_last_ack_us"], finishing["ack_us"] - raw["enqueued_us"])
                self.assertEqual(public_trial["first_claim_to_last_ack_us"], finishing["ack_us"] - first_claim)
                self.assertEqual(public_trial["finishing_path_ns"]["first_to_finishing_claim"],
                                 (finishing["claimed_us"] - first_claim) * 1_000)
        first = result["topologies"]["3"]["trials"][0]
        self.assertEqual(first["enqueue_to_first_claim_us"], 15_000)
        self.assertEqual(first["enqueue_to_last_ack_us"], 415_000)
        self.assertEqual(first["first_claim_to_last_ack_us"], 400_000)
        self.assertEqual(first["enqueue_to_ack_per_second"], 1e6 * COHORT_SIZE / 415_000)
        self.assertEqual(first["work"]["phases"]["queue_ns"],
                         {"count": 12, "max": 46_000_000, "sum": 366_000_000,
                          "p50": 20_000_000, "p95": 46_000_000, "p99": 46_000_000})
        self.assertEqual(first["work"]["retries"], 1)
        self.assertEqual(first["work"]["conflicts"]["scope"], 1)
        self.assertEqual(first["work"]["staged_phases"]["rr_capture_ns"]["sum"], 4900)
        self.assertIsNone(first["work"]["staged_phases"]["pre_apply_rollback_ns"])
        apply = first["work"]["apply_phases"]
        self.assertEqual(apply["execute_commands_ns"],
                         {"count": COHORT_SIZE, "max": 0, "sum": 0, "p50": 0, "p95": 0, "p99": 0})
        self.assertIsNone(apply["rollback_ns"])
        self.assertEqual(sum(phase["sum"] for phase in apply.values() if phase is not None),
                         first["work"]["phases"]["apply_ns"]["sum"])
        self.assertEqual(first["finishing_attempt"]["apply_phases_ns"]["execute_commands_ns"], 0)
        self.assertNotIn("rollback_ns", first["finishing_attempt"]["apply_phases_ns"])
        self.assertEqual(first["worker_occupancy_ns"], {
            "busy": 1_191_000_000, "capacity_from_first_claim": 1_200_000_000,
            "capacity_from_enqueue": 1_245_000_000, "claim_to_ack_sum": 2_355_000_000,
            "per_replica": [396_000_000, 397_000_000, 398_000_000],
        })
        public = json.dumps(result, allow_nan=False)
        for private in ("kaname-api", "private-", "acb0000", "acc0000", "usr0000",
                        cohort.OWNER, str(EPOCH_US), "77777777-7777", "a" * 64, "c" * 64,
                        '"jobs"', '"receipts"', '"fixture"', '"apply_reached"', '"staged_reached"'):
            self.assertNotIn(private, public)

    def test_two_consumer_slots_allow_ack_boundary_reuse_but_reject_a_third_claim(self):
        for index, size in enumerate((1, 3, 5)):
            for sample in ("warmup", "measured"):
                with self.subTest(size=size, sample=sample):
                    inputs = evidence()
                    cohort.comparison(inputs, trial.validate_trial_diagnostics)
                    topology = inputs[index]
                    batch = topology["warmup"] if sample == "warmup" else topology["trials"][1]
                    first, second, third = batch["receipts"][:2 * size + 1:size]
                    self.assertEqual(first["worker"], second["worker"])
                    self.assertEqual(second["worker"], third["worker"])
                    self.assertLess(second["claimed_us"], first["ack_us"])
                    self.assertEqual(first["ack_us"], third["claimed_us"])
                    self.assertLess(third["claimed_us"], second["ack_us"])
                    third["claimed_us"] -= 1
                    with self.assertRaisesRegex(ValueError, "binding consumer capacity exceeded"):
                        cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_plateau_reports_pressure_and_unsampled_evidence(self):
        durations = ((700_000,) * 3, (250_000,) * 3, (500_000,) * 3)
        inputs = evidence(durations)
        for measured in inputs[2]["trials"]:
            last = measured["receipts"][-1]["attempts"][-1]
            last["elapsed_ns"] += 250_000_000
            last["staged"]["rr_capture_ns"] += 250_000_000
        batch = inputs[2]["trials"][1]
        end = max(row["ack_us"] for row in batch["receipts"])
        batch["resources"] = resources(5, batch["enqueued_us"], end, pressure=True, sample=False)
        result = cohort.comparison(inputs, trial.validate_trial_diagnostics)
        diagnostic = result["saturation"]
        self.assertEqual(result["five_vs_three_speedup"], 0.5)
        self.assertTrue(diagnostic["five_vs_three_plateau"])
        self.assertIn("postgres_cpu_throttling", diagnostic["pressure_candidates"])
        path = diagnostic["median_finishing_paths"]["first_claim_to_last_ack_us"]
        self.assertEqual(path["change_ns"], 250_000_000)
        self.assertEqual(path["change_ns"], sum(path["phase_change_ns"].values()))
        self.assertEqual(path["longer_phases"], ["outside_writer_lock"])
        self.assertTrue(diagnostic["requires_cause_review"])
        self.assertEqual(path["finishing_claim_attempt_change_ns"]["outside_writer_lock_ns"]["rr_capture_ns"],
                         250_000_000)
        self.assertEqual(diagnostic["signals"]["5"]["postgres_root_epoch_tuple_lock"],
                         {"measured_trials": 2, "observed_trials": 2})
        self.assertEqual(diagnostic["signals"]["5"]["host_cpu_at_least_90_percent_busy"],
                         {"measured_trials": 0, "observed_trials": 0})
        self.assertEqual(diagnostic["waits"]["3"]["lock_wait_p95_ns_median"], 1000)
        self.assertIsNone(diagnostic["waits"]["5"]["postgres_wait_connections_per_sample_median"])
        self.assertEqual(diagnostic["waits"]["1"]["postgres_wait_connections_per_sample_median"]
                         ["root_epoch_tuple"], 1)

    def move_enqueue(self, batch, size, earlier):
        batch["enqueued_us"] -= earlier
        batch["background_start"]["at_us"] = batch["enqueued_us"]
        for row in batch["receipts"]:
            row["queued_us"] = batch["enqueued_us"]
        end = max(row["ack_us"] for row in batch["receipts"])
        batch["resources"] = resources(size, batch["enqueued_us"], end)

    def test_plateau_includes_real_enqueue_delay(self):
        inputs = evidence(((700_000,) * 3, (250_000,) * 3, (200_000,) * 3))
        for measured in inputs[2]["trials"]:
            self.move_enqueue(measured, 5, 200_000)
        diagnostic = cohort.comparison(inputs, trial.validate_trial_diagnostics)["saturation"]
        self.assertGreater(diagnostic["five_vs_three_speedup"]["first_claim_to_last_ack"], 1)
        self.assertLess(diagnostic["five_vs_three_speedup"]["enqueue_to_last_ack"], 1)
        self.assertTrue(diagnostic["five_vs_three_plateau"])
        full = diagnostic["median_finishing_paths"]["enqueue_to_last_ack_us"]
        self.assertEqual(full["phase_change_ns"]["queue_to_first_claim"], 200_000_000)
        self.assertEqual(full["change_ns"], 150_000_000)
        self.assertEqual(full["longer_phases"], ["queue_to_first_claim"])

    def test_unexplained_plateau_cannot_be_published_as_a_diagnosis(self):
        from unittest import mock
        inputs = evidence(((700_000,) * 3, (250_000,) * 3, (500_000,) * 3))
        # Even pressure in every measured trial cannot turn a residual
        # into a measured phase of the last acknowledged job.
        for condition in (False, None, True):
            with self.subTest(condition=condition), mock.patch.object(
                    cohort, "pressure", return_value={"postgres_io_wait": condition}):
                with self.assertRaisesRegex(ValueError, "unexplained"):
                    cohort.comparison(inputs, trial.validate_trial_diagnostics)
                details = cohort.measurement_diagnostics(inputs, trial.validate_trial_diagnostics)
                criterion = cohort.performance_criterion(details)
                self.assertIs(criterion["met"], False)
                self.assertIs(criterion["first_claim_to_last_ack"]["met"], True)
                self.assertIs(criterion["enqueue_to_last_ack"]["met"], True)
                self.assertEqual(set(criterion["unexplained_five_vs_three_boundaries"]),
                                 {"first_claim_to_last_ack_us", "enqueue_to_last_ack_us"})
        # A tie has no measured delay to attribute even with resource pressure.
        tied = evidence(((700_000,) * 3, (250_000,) * 3, (250_000,) * 3))
        with self.assertRaisesRegex(ValueError, "unexplained"):
            cohort.comparison(tied, trial.validate_trial_diagnostics)

    def test_missing_cpu_and_unattributed_waits_are_not_negative_measurements(self):
        data = evidence()[1]["trials"][0]["resources"]
        cpu = data["cpu"]
        cpu["kaname"][0]["cpu"]["throttling"] = None
        cpu["postgres"]["cpu"]["throttling"] = None
        cpu["nodes"][0]["throttling"] = None
        waits = data["waits"]
        # The observer has a real sample but all sessions are unattributed.
        waits["groups"][1]["sources"], waits["groups"][0]["sources"] = (
            waits["groups"][0]["sources"], waits["groups"][1]["sources"])
        signals = cohort.pressure(data)
        for field in ("kaname_cpu_throttling", "postgres_cpu_throttling", "kind_node_cpu_throttling",
                      "postgres_root_epoch_tuple_lock", "postgres_other_lock", "postgres_io_wait"):
            self.assertIsNone(signals[field], field)
        cpu["kaname"][1]["cpu"]["throttling"]["nr_throttled"] = 1
        self.assertIs(cohort.pressure(data)["kaname_cpu_throttling"], True)

    def test_omitted_measurements_on_one_success_are_rejected(self):
        for key in ("lock_wait_ns", "lock_hold_ns", "apply_ns"):
            inputs = evidence()
            final = inputs[2]["trials"][1]["receipts"][1]["attempts"][-1]
            del final[key]
            with self.subTest(phase=key), self.assertRaises(ValueError):
                cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_empty_account_requires_a_committed_local_receipt_without_commands(self):
        def sample():
            return evidence()[2]["trials"][1]["receipts"][1]["attempts"][-1] | {"empty_account": True}

        cohort.attempt_timing(sample(), defaultdict(list), Counter(), Counter(), measured=True)
        for change in (lambda a: a.update(empty_account=False), lambda a: a.update(empty_account=1),
                       lambda a: a.update(path="global"), lambda a: a.update(conflict="clock"),
                       lambda a: a["staged"].update(rr_command_spool_ns=0),
                       lambda a: a["apply_phases"].pop("receipt_ns"),
                       lambda a: a["apply_phases"].update(execute_commands_ns=1)):
            attempt = sample()
            change(attempt)
            with self.assertRaisesRegex(ValueError, "empty account receipt"):
                cohort.attempt_timing(attempt, defaultdict(list), Counter(), Counter(), measured=True)

    def test_direct_project_requires_a_committed_typed_coordinate_count(self):
        def validate(**fields):
            attempt = evidence()[2]["trials"][1]["receipts"][1]["attempts"][-1]
            attempt.update(path="global", project_census="target_v1", project_coordinates=2)
            attempt.update(fields)
            cohort.attempt_timing(attempt, defaultdict(list), Counter(), Counter(), measured=True)

        validate()
        for version in ("scoped_v1", "full_v3"):
            validate(project_census=version, project_coordinates=31)
            validate(project_census=version, project_coordinates=0)
        for bad in (dict(path="accounts"), dict(project_census="unknown"), dict(project_coordinates=True),
                    dict(project_coordinates=None), dict(project_coordinates=0), dict(project_coordinates=1),
                    dict(project_coordinates=3), dict(project_census="scoped_v1", project_coordinates=-1),
                    dict(project_verifier="v5"), dict(conflict="snapshot"), dict(skipped_apply=True),
                    dict(empty_account=True), dict(project_census="full_v3", project_coordinates=100001),
                    dict(apply_phases={"commit_ns": 2})):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "invalid committed project census"):
                validate(**bad)

    def test_project_verifier_requires_a_known_version_and_global_writer(self):
        def validate(path, version, *, guard=True):
            attempt = evidence()[2]["trials"][1]["receipts"][1]["attempts"][-1]
            attempt.update(path=path, project_verifier=version)
            if not guard:
                del attempt["staged"]["epoch_guard_ns"]
            # An AA-11 account cohort must still reject a global terminal ACK.
            cohort.attempt_timing(attempt, defaultdict(list), Counter(), Counter(), measured=True)

        for version in ("v2", "v3", "v4", "v5"):
            validate("global", version)
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "invalid project verifier"):
                validate("global", version, guard=False)
            inputs = evidence()
            attempt = inputs[2]["trials"][1]["receipts"][1]["attempts"][-1]
            attempt.update(path="global", project_verifier=version)
            with self.assertRaisesRegex(ValueError, "owner ACK has no terminal accounts apply"):
                cohort.comparison(inputs, trial.validate_trial_diagnostics)
        for path, version in (("accounts", "v3"), ("accounts", "v4"), ("accounts", "v5"),
                              ("global", "v1"), ("global", "v6"),
                              ("global", None), ("global", 4), ("global", {}), ("global", "unknown")):
            with self.subTest(path=path, version=version), self.assertRaisesRegex(ValueError, "invalid project verifier"):
                validate(path, version)

    def test_rejects_missing_invalid_and_unbalanced_staged_timings(self):
        mutations = {
            "missing breakdown": lambda a: a.pop("staged"),
            "missing reached phase": lambda a: a["staged"].pop("spool_hijack_ns"),
            "missing zero phase": lambda a: a["staged"].pop("after_spool_close_ns"),
            "unknown phase": lambda a: a["staged"].update(private_timing=0),
            "negative phase": lambda a: a["staged"].update(rr_verify_ns=-1),
            "wrong elapsed sum": lambda a: a["staged"].update(rr_verify_ns=51),
            "wrong writer hold sum": lambda a: a["staged"].update(rr_verify_ns=51, epoch_guard_ns=999),
            "unused rollback": lambda a: a["staged"].update(pre_apply_rollback_ns=0),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                inputs = evidence()
                attempt = inputs[2]["trials"][1]["receipts"][1]["attempts"][-1]
                attempt["staged"].update(after_spool_close_ns=0, rr_capture_ns=450)
                mutate(attempt)
                with self.assertRaises(ValueError):
                    cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_spool_cleanup_paths_preserve_stage_bits_and_explicit_zeroes(self):
        inputs = evidence()
        rows = inputs[2]["trials"][0]["receipts"]
        reset, fallback = (rows[index]["attempts"][-1] for index in (-1, -2))
        self.assertEqual(reset["staged_reached"], 126911)
        reset["staged"]["spool_reset_ns"] = reset["staged"].pop("spool_hijack_ns")
        fallback["staged"]["spool_reset_ns"] = 0
        self.assertEqual(record_stages(reset)["staged_reached"], 126911 - (1 << 14) + (1 << 17))
        self.assertEqual(record_stages(fallback)["staged_reached"], 126911 + (1 << 17))

        details = cohort.comparison(inputs, trial.validate_trial_diagnostics)
        measured = details["topologies"]["5"]["trials"][0]
        outside = measured["finishing_attempt"]["outside_writer_lock_ns"]
        self.assertEqual(outside["spool_reset_ns"], 50)
        self.assertNotIn("spool_hijack_ns", outside)
        stages = measured["work"]["staged_phases"]
        self.assertEqual(stages["spool_reset_ns"]["count"], 2)
        self.assertEqual(stages["spool_reset_ns"]["sum"], 50)
        self.assertEqual(stages["spool_hijack_ns"]["count"], COHORT_SIZE)
        for phase in ("spool_close_ns", "after_spool_close_ns"):
            self.assertEqual(stages[phase]["count"], COHORT_SIZE + 1)
        self.assertIsNone(details["topologies"]["3"]["trials"][0]["work"]["staged_phases"]["spool_reset_ns"])

        del fallback["staged"]["spool_reset_ns"]
        with self.assertRaisesRegex(ValueError, "stage reachability mask"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_spool_reset_requires_a_successful_writer_commit(self):
        attempts = evidence()[2]["trials"][0]["receipts"][0]["attempts"]
        snapshot, committed = attempts
        skipped = deepcopy(committed)
        skipped["staged"]["pre_apply_rollback_ns"] = skipped.pop("apply_ns")
        for key in ("apply_phases", "apply_reached"):
            skipped.pop(key)
        skipped["skipped_apply"] = True
        conflict = deepcopy(committed)
        conflict["conflict"] = "40001"
        # Entering COMMIT is not proof of success when the writer rolls back.
        set_apply(conflict, conflict["apply_phases"] | {"rollback_ns": 0})

        for base in (snapshot, skipped, conflict):
            with self.subTest(path=base["path"], conflict=base.get("conflict")):
                cohort.attempt_timing(record_stages(base), defaultdict(list), Counter(), Counter(), measured=True)
                base["staged"]["spool_reset_ns"] = 0
                record_stages(base)
                with self.assertRaisesRegex(ValueError, "spool reset without a successful writer commit"):
                    cohort.attempt_timing(base, defaultdict(list), Counter(), Counter(), measured=True)

        committed["staged"]["spool_reset_ns"] = committed["staged"].pop("spool_hijack_ns")
        record_stages(committed)
        set_apply(committed, committed["apply_phases"] | {"commit_ns": 0})
        cohort.attempt_timing(committed, defaultdict(list), Counter(), Counter(), measured=True)
        for mutation, expected in (
                (lambda a: a.pop("apply_phases"), "spool reset without a successful writer commit"),
                (lambda a: a.pop("staged_reached"), "stage reachability mask"),
                (lambda a: a["staged"].pop("spool_close_ns"), "incomplete staged snapshot phases"),
                (lambda a: a["staged"].pop("after_spool_close_ns"), "incomplete staged snapshot phases"),
                (lambda a: set_apply(a, a["apply_phases"] | {"rollback_ns": 0}), "successful writer commit"),
                (lambda a: set_apply(a, {k: v for k, v in a["apply_phases"].items() if k != "execute_commands_ns"}),
                 "incomplete or inconsistent successful apply phases"),
                (lambda a: a.update(failure="cleanup"), "invalid or failed processing attempt")):
            attempt = deepcopy(committed)
            mutation(attempt)
            with self.subTest(attempt=attempt), self.assertRaisesRegex(ValueError, expected):
                cohort.attempt_timing(attempt, defaultdict(list), Counter(), Counter(), measured=False)

    def test_stage_presence_is_preserved_for_the_median_and_its_final_attempt(self):
        inputs = evidence()
        # Five replicas, first measured batch: the median for both boundaries.
        attempts = inputs[2]["trials"][0]["receipts"][-1]["attempts"]
        retry = deepcopy(inputs[2]["trials"][0]["receipts"][0]["attempts"][0])
        retry["staged"]["rr_command_spool_ns"] = 0
        record_stages(retry)
        self.assertEqual(retry["staged_reached"] & 64, 64)
        attempts.insert(0, retry)
        details = cohort.comparison(inputs, trial.validate_trial_diagnostics)
        row = details["topologies"]["5"]["trials"][0]
        self.assertEqual(row["finishing_claim_attempts"]["outside_writer_lock_ns"]["rr_command_spool_ns"], 0)
        self.assertNotIn("rr_command_spool_ns", row["finishing_attempt"]["outside_writer_lock_ns"])
        self.assertNotIn("legacy_ns", row["finishing_attempt"]["outside_writer_lock_ns"])
        for boundary in details["saturation"]["median_finishing_paths"].values():
            self.assertEqual(boundary["five_trial"], 1)
            self.assertEqual(boundary["finishing_claim_attempt_change_ns"]["outside_writer_lock_ns"]["rr_command_spool_ns"], 0)
            self.assertNotIn("rr_command_spool_ns", boundary["finishing_attempt_change_ns"]["outside_writer_lock_ns"])
        del retry["staged"]["rr_command_spool_ns"]
        with self.assertRaisesRegex(ValueError, "stage reachability mask"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_optional_stage_mask_is_strict_in_measurements_and_checked_on_warmup(self):
        for kind in ("trials", "warmup"):
            for mask in (None, False, -1, 0, 1 << 18, 2.0, "7"):
                with self.subTest(kind=kind, mask=mask):
                    inputs = evidence()
                    batch = inputs[0]["trials"][0] if kind == "trials" else inputs[0]["warmup"]
                    batch["receipts"][0]["attempts"][0]["staged_reached"] = mask
                    with self.assertRaisesRegex(ValueError, "stage reachability mask"):
                        cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_snapshot_epoch_conflict_requires_verification_even_if_zero(self):
        inputs = evidence()
        retry = inputs[0]["trials"][0]["receipts"][0]["attempts"][0]
        retry["conflict"] = "snapshot"
        cohort.comparison(inputs, trial.validate_trial_diagnostics)
        self.assertEqual(retry["staged"].pop("rr_verify_ns"), 0)
        record_stages(retry)
        with self.assertRaisesRegex(ValueError, "snapshot conflict"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)
        # A serialization error at capture can happen before verification.
        retry["conflict"] = "40001"
        cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_earlier_stage_formats_only_on_warmup(self):
        inputs = evidence()
        row = inputs[0]["warmup"]["receipts"][-1]
        last = row["attempts"][-1]
        last.pop("staged_reached")
        cohort.comparison(inputs, trial.validate_trial_diagnostics)
        # The oldest form has only the four coarse timings.
        for key in ("staged", "apply_reached", "apply_phases"):
            last.pop(key)
        old = cohort.comparison(inputs, trial.validate_trial_diagnostics)
        final = old["topologies"]["1"]["warmup"]["finishing_attempt"]
        self.assertEqual(final["outside_writer_lock_ns"], {"legacy_ns": 1000})
        self.assertEqual(final["before_apply_ns"], {"legacy_ns": 1500})
        current = inputs[0]["trials"][0]["receipts"][-1]["attempts"]
        current[-1].pop("staged_reached")
        with self.assertRaisesRegex(ValueError, "stage reachability mask"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)
        current[-1] = last
        with self.assertRaisesRegex(ValueError, "invalid staged timing"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_rejects_missing_invalid_and_unbalanced_apply_timings(self):
        mutations = {
            "missing breakdown": lambda a: a.pop("apply_phases"),
            "missing reachability mask": lambda a: a.pop("apply_reached"),
            "null breakdown": lambda a: a.update(apply_phases=None),
            "array breakdown": lambda a: a.update(apply_phases=[]),
            "missing measured zero": lambda a: a["apply_phases"].pop("execute_commands_ns"),
            "unknown phase": lambda a: a["apply_phases"].update(private_timing=0),
            "boolean phase": lambda a: a["apply_phases"].update(execute_commands_ns=False),
            "non-integer phase": lambda a: a["apply_phases"].update(execute_commands_ns=0.0),
            "negative phase": lambda a: a["apply_phases"].update(execute_commands_ns=-1),
            "overflowing phase": lambda a: a["apply_phases"].update(execute_commands_ns=2**63),
            "wrong sum": lambda a: a["apply_phases"].update(execute_commands_ns=1),
            "rollback after success": lambda a: set_apply(a, a["apply_phases"] | {"rollback_ns": 0}),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "apply"):
                inputs = evidence()
                attempt = inputs[2]["trials"][1]["receipts"][1]["attempts"][-1]
                mutate(attempt)
                cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_rejects_malformed_or_mismatched_apply_reachability_mask(self):
        for mask in (True, 31.0, "31", None, -1, 0, 27, 31 | 32, 31 | 64):
            with self.subTest(mask=mask), self.assertRaisesRegex(ValueError, "reachability mask"):
                inputs = evidence()
                inputs[2]["trials"][0]["receipts"][1]["attempts"][-1]["apply_reached"] = mask
                cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_rejects_removing_a_measured_zero_from_a_conflicted_apply(self):
        for missing in ("execute_commands_ns", "rollback_ns"):
            with self.subTest(missing=missing):
                inputs = evidence()
                attempts = inputs[2]["trials"][0]["receipts"][-1]["attempts"]
                retry = deepcopy(attempts[-1]) | {"conflict": "40001"}
                set_apply(retry, {"rejections_ns": 100, "read_commands_ns": 50,
                                  "execute_commands_ns": 0, "rollback_ns": 0})
                self.assertEqual(retry["apply_reached"], 39)
                attempts.insert(0, retry)
                cohort.comparison(inputs, trial.validate_trial_diagnostics)
                del retry["apply_phases"][missing]
                with self.assertRaisesRegex(ValueError, "reachability mask"):
                    cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_rejects_apply_breakdown_when_application_was_never_entered(self):
        inputs = evidence()
        row = inputs[2]["trials"][0]["receipts"][0]
        row["attempts"][0].update(apply_phases=dict.fromkeys(cohort.APPLY_STEPS, 0), apply_reached=31)
        with self.assertRaisesRegex(ValueError, "invalid apply timing"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)
        del row["attempts"][0]["apply_phases"]
        del row["attempts"][0]["apply_reached"]
        skipped = row["attempts"][-1]
        skipped["staged"]["pre_apply_rollback_ns"] = skipped.pop("apply_ns")
        record_stages(skipped)
        skipped["skipped_apply"] = True
        with self.assertRaisesRegex(ValueError, "invalid apply timing"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)
        del skipped["apply_phases"]
        del skipped["apply_reached"]
        with self.assertRaisesRegex(ValueError, "no terminal accounts apply"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)
        skipped["apply_ns"] = 0
        with self.assertRaisesRegex(ValueError, "invalid inactive binding"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_legacy_apply_is_not_a_comparable_measurement(self):
        inputs = evidence()
        attempts = inputs[2]["trials"][0]["receipts"][0]["attempts"]
        legacy = {"path": "legacy", "elapsed_ns": 4000, "lock_wait_ns": 1000,
                  "lock_hold_ns": 2000, "apply_ns": 500, "conflict": "40001"}
        attempts.insert(0, legacy)
        with self.assertRaisesRegex(ValueError, "missing measured apply phases"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)
        set_apply(legacy, {"rejections_ns": 400, "rollback_ns": 100})
        with self.assertRaisesRegex(ValueError, "invalid apply timing"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_conflicted_apply_requires_reached_prefix_and_rollback(self):
        good = (
            {"rejections_ns": 100, "rollback_ns": 0},
            {"rejections_ns": 100, "read_commands_ns": 50, "rollback_ns": 70},
            {"rejections_ns": 100, "read_commands_ns": 50, "execute_commands_ns": 0,
             "receipt_ns": 30, "commit_ns": 90, "rollback_ns": 70},
        )
        bad = (
            {"rollback_ns": 50},
            {"rejections_ns": 100, "execute_commands_ns": 0, "rollback_ns": 50},
            {"rejections_ns": 100, "read_commands_ns": 50, "execute_commands_ns": 0,
             "commit_ns": 50, "rollback_ns": 70},
            dict.fromkeys(cohort.APPLY_STEPS, 100),
        )
        for phases in (*good, *bad, None):
            with self.subTest(phases=phases):
                inputs = evidence()
                attempts = inputs[2]["trials"][0]["receipts"][-1]["attempts"]
                retry = deepcopy(attempts[-1]) | {"conflict": "40001"}
                attempts.insert(0, retry)
                if phases is None:
                    retry.pop("apply_phases")
                    retry.pop("apply_reached")
                else:
                    set_apply(retry, phases)
                if phases in good:
                    result = cohort.comparison(inputs, trial.validate_trial_diagnostics)
                    measured = result["topologies"]["5"]["trials"][0]
                    self.assertEqual(measured["work"]["apply_phases"]["rollback_ns"]["sum"], phases["rollback_ns"])
                    self.assertEqual(measured["work"]["apply_phases"]["rollback_ns"]["count"], 1)
                else:
                    with self.assertRaisesRegex(ValueError, "apply"):
                        cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_old_apply_receipts_are_readable_in_warmups(self):
        inputs = evidence()
        for row in inputs[2]["warmup"]["receipts"]:
            row["attempts"][-1].pop("apply_phases")
            row["attempts"][-1].pop("apply_reached")
        # The stage mask postdates complete apply timings. Losing both
        # apply fields cannot downgrade a modern receipt to the old format.
        with self.assertRaisesRegex(ValueError, "missing measured apply phases"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)
        for row in inputs[2]["warmup"]["receipts"]:
            row["attempts"][-1].pop("staged_reached")
        result = cohort.comparison(inputs, trial.validate_trial_diagnostics)
        warmup = result["topologies"]["5"]["warmup"]
        self.assertTrue(all(phase is None for phase in warmup["work"]["apply_phases"].values()))
        for key in ("finishing_claim_attempts", "finishing_attempt"):
            self.assertEqual(warmup[key]["apply_phases_ns"], {})
            self.assertEqual(warmup[key]["unmeasured_apply_ns"], warmup[key]["apply_ns"])
        # Old receipts have an absent field. A malformed new field is
        # still invalid in a warmup.
        inputs[2]["warmup"]["receipts"][0]["attempts"][-1]["apply_phases"] = {}
        with self.assertRaisesRegex(ValueError, "apply"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_zero_total_apply_has_complete_measured_phases(self):
        inputs = evidence()
        attempt = inputs[2]["trials"][0]["receipts"][-1]["attempts"][-1]
        phases = dict.fromkeys(cohort.APPLY_STEPS, 0)
        set_apply(attempt, phases)
        result = cohort.comparison(inputs, trial.validate_trial_diagnostics)
        measured = result["topologies"]["5"]["trials"][0]
        self.assertEqual(measured["work"]["phases"]["apply_ns"]["count"], COHORT_SIZE)
        self.assertEqual(measured["work"]["phases"]["apply_ns"]["sum"], (COHORT_SIZE - 1) * 500)
        self.assertEqual(measured["finishing_attempt"]["apply_phases_ns"], phases)
        self.assertEqual(measured["finishing_attempt"]["apply_ns"], 0)
        self.assertEqual(measured["finishing_attempt"]["unmeasured_apply_ns"], 0)
        attempt["staged"]["pre_apply_rollback_ns"] = 0
        with self.assertRaisesRegex(ValueError, "staged writer phases"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)
        del attempt["staged"]["pre_apply_rollback_ns"]
        del attempt["apply_phases"]
        del attempt["apply_reached"]
        with self.assertRaisesRegex(ValueError, "missing measured apply phases"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_finishing_breakdowns_follow_each_median_boundary_and_exact_ack(self):
        inputs = evidence()
        # Reorder the median at five only for the enqueue boundary.
        self.move_enqueue(inputs[2]["trials"][0], 5, 150_000)
        for index, batch in enumerate(inputs[2]["trials"], 1):
            tail = batch["receipts"][-1]
            terminal = tail["attempts"][-1]
            retry = deepcopy(terminal) | {"conflict": "40001"}
            set_apply(retry, {"rejections_ns": 20 * index, "rollback_ns": 30 * index})
            terminal["elapsed_ns"] += 1000 * index
            terminal["staged"]["primary_acquire_ns"] += 1000 * index
            phases = terminal["apply_phases"] | {"rejections_ns": 100 + 100 * index, "commit_ns": 150 + 200 * index}
            set_apply(terminal, phases)
            tail["attempts"].insert(0, retry)
            snapshot = dict.fromkeys(cohort.STAGED_WRITER_REQUIRED - {"after_writer_ns"}, 0)
            snapshot["before_primary_acquire_ns"] = 250
            tail["attempts"].insert(0, record_stages({"path": "snapshot", "elapsed_ns": 250,
                                                       "conflict": "scope", "staged": snapshot}))
        comparison = cohort.comparison(inputs, trial.validate_trial_diagnostics)
        paths = comparison["saturation"]["median_finishing_paths"]
        for boundary, selected in (("first_claim_to_last_ack_us", 1), ("enqueue_to_last_ack_us", 2)):
            with self.subTest(boundary=boundary):
                path = paths[boundary]
                self.assertEqual(path["five_trial"], selected)
                all_attempts = path["finishing_claim_attempt_change_ns"]
                terminal = path["finishing_attempt_change_ns"]
                self.assertEqual(terminal["outside_writer_lock_ns"]["primary_acquire_ns"], 1000 * selected)
                self.assertEqual(all_attempts["outside_writer_lock_ns"]["before_primary_acquire_ns"], 300)
                self.assertEqual(terminal["outside_writer_lock_ns"]["before_primary_acquire_ns"], 0)
                self.assertEqual(sum(all_attempts["outside_writer_lock_ns"].values()),
                                 path["phase_change_ns"]["outside_writer_lock"])
                self.assertEqual(all_attempts["apply_phases_ns"]["rejections_ns"], 120 * selected)
                self.assertEqual(all_attempts["apply_phases_ns"]["rollback_ns"], 30 * selected)
                self.assertEqual(terminal["apply_phases_ns"]["rejections_ns"], 100 * selected)
                self.assertEqual(terminal["apply_phases_ns"]["commit_ns"], 200 * selected)
                self.assertNotIn("rollback_ns", terminal["apply_phases_ns"])
                self.assertEqual(sum(all_attempts["apply_phases_ns"].values()), path["phase_change_ns"]["apply"])
                self.assertEqual(sum(terminal["apply_phases_ns"].values()), terminal["apply_ns"])
                for size, trial_key in (("3", "three_trial"), ("5", "five_trial")):
                    row = comparison["topologies"][size]["trials"][path[trial_key] - 1]
                    for key in ("finishing_claim_attempts", "finishing_attempt"):
                        breakdown = row[key]
                        self.assertEqual(sum(breakdown["apply_phases_ns"].values()), breakdown["apply_ns"])
                        self.assertEqual(breakdown["apply_phases_ns"]["execute_commands_ns"], 0)
        inputs[2]["trials"][0]["receipts"][-1]["last"] += 1
        with self.assertRaisesRegex(ValueError, "merged"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_every_owner_ack_requires_a_fresh_terminal_accounts_apply(self):
        def skipped(row):
            attempt = row["attempts"][-1]
            attempt["staged"]["pre_apply_rollback_ns"] = attempt.pop("apply_ns")
            record_stages(attempt)
            attempt.pop("apply_phases")
            attempt.pop("apply_reached")
            attempt["skipped_apply"] = True

        changes = {
            "successful snapshot only": lambda r: r.update(attempts=[{"path": "snapshot", "elapsed_ns": 200}]),
            "global apply": lambda r: r["attempts"][-1].update(path="global"),
            "inactive row": skipped,
            "recovered": lambda r: r.update(recovered=True),
            "writer budget error": lambda r: r["attempts"][0].update(conflict="54000"),
            "unresolved serialization error": lambda r: r["attempts"][-1].update(conflict="40001"),
            "unresolved deadlock": lambda r: r["attempts"][-1].update(conflict="40P01"),
            "recovery after a final deadlock": lambda r: r.update(recovered=True, attempts=[{
                "path": "snapshot", "elapsed_ns": 200, "conflict": "40P01"}]),
        }
        for name, change in changes.items():
            for key, index in (("warmup", None), ("trials", 1)):
                inputs = evidence()
                selected = inputs[2][key]
                measured = selected if index is None else selected[index]
                with self.subTest(name=name, sample=key), self.assertRaises(ValueError):
                    change(measured["receipts"][0])
                    cohort.comparison(inputs, trial.validate_trial_diagnostics)
        for conflict in ("40001", "40P01"):
            inputs = evidence()
            inputs[2]["trials"][0]["receipts"][0]["attempts"][0]["conflict"] = conflict
            work = cohort.comparison(inputs, trial.validate_trial_diagnostics)["topologies"]["5"]["trials"][0]["work"]
            self.assertEqual(work["conflicts"][conflict], 1)

    def test_measurement_compares_background_and_includes_queueing(self):
        bad = evidence()
        bad[2]["trials"][1]["population"].append("acb" + "f" * 17)
        with self.assertRaises(ValueError):
            cohort.comparison(bad, trial.validate_trial_diagnostics)
        bad = evidence()
        for measured in bad[1]["trials"]:
            self.move_enqueue(measured, 3, 500_000)
        with self.assertRaisesRegex(ValueError, "including queueing"):
            cohort.comparison(bad, trial.validate_trial_diagnostics)

    def test_first_claim_growth_is_independent_of_enqueue_growth(self):
        inputs = evidence(((700_000,) * 3, (400_000,) * 3, (800_000,) * 3))
        for measured in inputs[0]["trials"]:
            self.move_enqueue(measured, 1, 500_000)
        details = cohort.measurement_diagnostics(inputs, trial.validate_trial_diagnostics)
        criterion = cohort.performance_criterion(details)
        self.assertIs(criterion["met"], False)
        self.assertIs(criterion["first_claim_to_last_ack"]["met"], False)
        self.assertIs(criterion["enqueue_to_last_ack"]["met"], True)
        with self.assertRaisesRegex(ValueError, "adding ready pods did not improve median throughput$"):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_background_changes_without_acks_invalidate_any_trial(self):
        def late_sweep(batch):
            for boundary in (batch["background_start"], batch["background_end"]):
                boundary["sweep_us"] = batch["enqueued_us"] - 20_000_000

        changes = {
            "already active P8": lambda b: b["background_start"].update(p8_finished_us=0),
            "crossing new P8": lambda b: b["background_end"].update(p8_pass="77777777-7777-7777-7777-777777777778"),
            "unfinished work at release": lambda b: b["background_start"].update(binding_pending=1),
            "outside unfinished claim": lambda b: b["background_end"].update(binding_claims=1),
            "outside generation without an ACK": lambda b: b.update(outside_work_end="b" * 64),
            "outside attempt without an ACK": lambda b: b.update(other_attempts=1),
            "outside ACK": lambda b: b.update(other_acks=1),
            "outside resource work": lambda b: b.update(other_resource_work=1),
            "existing outbox debt": lambda b: b["background_start"].update(resource_pending=1),
            "reconcile outbox claim without an ACK": lambda b: b["background_end"].update(resource_claims=1),
            "role selector work without an ACK": lambda b: b["background_end"].update(selector_work_fingerprint="d" * 64),
            "existing expiry work": lambda b: b["background_start"].update(expiry_due=1),
            "crossing selector sweep": lambda b: b["background_end"].update(sweep_us=b["enqueued_us"] + 1),
            "released near next sweep": late_sweep,
        }
        for name, change in changes.items():
            for key, index in (("warmup", None), ("trials", 1)):
                inputs = evidence()
                selected = inputs[0][key]
                measured = selected if index is None else selected[index]
                change(measured)
                with self.subTest(name=name, sample=key), self.assertRaisesRegex(ValueError, "background"):
                    cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_generation_merges_and_outstanding_generations_are_rejected(self):
        for field in ("target", "first", "last", "followup"):
            inputs = evidence()
            merged = inputs[0]["trials"][0]
            key = inputs[0]["ids"][0]
            if field == "followup":
                merged["completed_jobs"][key][0] += 1
            else:
                merged["receipts"][0][field] += 1
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "merged"):
                cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_fixture_and_private_structure_must_agree(self):
        changes = {
            "missing topology": lambda b: b.pop(),
            "missing warmup": lambda b: b[1].pop("warmup"),
            "short topology": lambda b: b[0]["trials"].pop(),
            "reported aggregate": lambda b: b[2].update(rates=[999] * 3),
            "different cohort": lambda b: b[1]["ids"].pop(),
            "changed starting labels": lambda b: b[2]["trials"][1]["initial_fixture"][0][9].update(account_labels={}),
            "changed post-trial effects": lambda b: b[1]["trials"][1]["fixture"][0][9]["effects"].clear(),
            "changed owner": lambda b: b[2]["fixture"][0].__setitem__(8, b[2]["fixture"][1][3]),
            "duplicate account": lambda b: b[0]["fixture"][0].__setitem__(2, b[0]["fixture"][1][2]),
            "duplicate pod": lambda b: b[2]["pods"].__setitem__(0, b[2]["pods"][1]),
            "missing diagnostics": lambda b: b[2]["trials"][2].pop("resources"),
        }
        for name, change in changes.items():
            with self.subTest(name=name):
                inputs = evidence()
                change(inputs)
                with self.assertRaises(ValueError):
                    cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_release_and_generation_history_must_stay_linked(self):
        def previous_generation(inputs):
            batch = inputs[1]["warmup"]
            row = batch["receipts"][0]
            row.update(first=4, last=4, target=4)
            batch["jobs"][row["id"]] = [4, 3, 0, 3]

        def preceding_time(inputs):
            batch = inputs[2]["warmup"]
            previous = inputs[1]["trials"][-1]
            batch["enqueued_us"] = max(row["ack_us"] for row in previous["receipts"])

        def idle_workers(inputs):
            for batch in inputs[1]["trials"]:
                rows = batch["receipts"]
                intervals = claim_intervals(len(rows), 1, rows[0]["claimed_us"], rows[-1]["ack_us"])
                for row, (claimed, ack) in zip(rows, intervals, strict=True):
                    row.update(worker=inputs[1]["pods"][0], claimed_us=claimed, ack_us=ack)

        def no_overlap(inputs):
            for batch in inputs[2]["trials"]:
                rows = batch["receipts"]
                last = rows[-1]["ack_us"]
                for index, row in enumerate(rows, start=1):
                    row["claimed_us"] = last - (len(rows) + 1 - index) * 2_000
                    row["ack_us"] = row["claimed_us"] + 2_000

        changes = {
            "foreign worker": lambda b: b[1]["trials"][0]["receipts"][0].update(worker=b[2]["pods"][0]),
            "incorrect confirmation": lambda b: b[0]["trials"][0]["receipts"][0].update(match=True + 0),
            "unmatched ACK": lambda b: b[0]["trials"][0]["receipts"][0].update(match=False),
            "missing receipt": lambda b: b[1]["trials"][1]["receipts"].pop(),
            "duplicate receipt": lambda b: b[1]["trials"][1]["receipts"].__setitem__(
                0, b[1]["trials"][1]["receipts"][1]),
            "ordinal reused": previous_generation,
            "regressed successes": lambda b: b[2]["trials"][1]["jobs"][b[2]["ids"][0]].__setitem__(1, 0),
            "cross-stage overlapping window": preceding_time,
            "revision rollback": lambda b: b[1]["warmup"].update(initial_revision=0, revision=0),
            "revision changes across stages": lambda b: b[1]["warmup"].update(initial_revision=24, revision=24),
            "claim before enqueue": lambda b: b[1]["trials"][0]["receipts"][0].update(claimed_us=EPOCH_US),
            "failure": lambda b: b[1]["trials"][1].update(failed_claims=1),
            "false final attempt": lambda b: b[0]["trials"][0]["receipts"][0]["attempts"].pop(),
            "unapproved failure detail": lambda b: b[1]["trials"][1]["receipts"][0]["attempts"][0].update(
                failure="private-error"),
            "worker never contributes": idle_workers,
            "adjacent work has no overlap": no_overlap,
        }
        for name, change in changes.items():
            with self.subTest(name=name):
                inputs = evidence()
                change(inputs)
                with self.assertRaises(ValueError):
                    cohort.comparison(inputs, trial.validate_trial_diagnostics)

    def test_cohort_rates_cannot_skip_scaling_benefit(self):
        for three, five in ((700_000, 250_000), (250_000, 800_000)):
            with self.subTest(three=three, five=five), self.assertRaisesRegex(ValueError, "median throughput"):
                cohort.comparison(evidence(((700_000,) * 3, (three,) * 3, (five,) * 3)),
                                  trial.validate_trial_diagnostics)

    def test_resource_coverage_and_counter_cross_checks(self):
        def resource(inputs):
            return inputs[2]["trials"][2]["resources"]

        changes = {
            "replayed resource evidence": lambda b: b[2]["trials"][2].update(
                resources=b[2]["trials"][1]["resources"]),
            "inconsistent ACK capacity": lambda b: b[2]["trials"][2]["receipts"][0].update(pool_capacity=9),
            "restarted pool counters": lambda b: b[2]["trials"][2]["receipts"][5].update(waits=250),
            "different database capacity": lambda b: resource(b)["postgres"].update(application_connection_slots=300),
            "short resource window": lambda b: resource(b)["pools"][0].update(seconds=0.106),
            "different runner window": lambda b: resource(b)["pools"][0].update(seconds=2.5),
        }
        for name, change in changes.items():
            with self.subTest(name=name):
                inputs = evidence()
                change(inputs)
                with self.assertRaises(ValueError):
                    cohort.comparison(inputs, trial.validate_trial_diagnostics)

        inputs = evidence()
        resource(inputs)["cpu"]["kaname"][0].update(pod="private-pod")
        with self.assertRaises(trial.TrialDiagnosticsError):
            cohort.comparison(inputs, trial.validate_trial_diagnostics)


if __name__ == "__main__":
    unittest.main()
