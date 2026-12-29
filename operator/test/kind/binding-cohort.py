# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Recompute the AA-11 benchmark from private database receipts and resource observations."""

from collections import Counter, defaultdict
import hashlib
import math
import re
from statistics import median


BINDING = re.compile(r"acb[a-z0-9]{17}")
ACCOUNT = re.compile(r"acc[a-z0-9]{17}")
USER = re.compile(r"usr[a-z0-9]{17}")
POD = re.compile(r"kaname-api-[a-z0-9]+-[a-z0-9]+")
OWNER = "rol72122ce96bfec66e2"
SIZES = (1, 3, 5)
# Each consumer holds at most one claim through its ACK. Keep this in
# sync with seed.BindingConsumerSlots in the production worker.
BINDING_CONSUMER_SLOTS = 2
MEASURED_TRIALS = 3
SECONDS_PER_US = 1e-6
MAX_TRIAL_US = 300_000_000
# The regular schedulers can admit work after 95% of their default period.
# Reserve time to collect the first resource snapshot and release a cohort.
SWEEP_PERIOD_US = 28_500_000
P8_PERIOD_US = 285_000_000
RELEASE_MARGIN_US = 12_000_000
PASS = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
FINGERPRINT = re.compile(r"[0-9a-f]{64}")
BACKGROUND_QUEUES = ("binding_pending", "binding_claims", "resource_pending", "resource_claims",
                     "selector_pending", "selector_claims", "expiry_due", "expiry_claims")
SCHEDULE = ("sweep_us", "p8_started_us", "p8_finished_us", "p8_pass", "p8_converged")
BACKGROUND_FIELDS = ("at_us", *SCHEDULE, *BACKGROUND_QUEUES, "selector_work_fingerprint")
PHASES = ("queue_ns", "elapsed_ns", "lock_wait_ns", "lock_hold_ns", "apply_ns")
RR_PHASES = ("rr_begin_ns", "rr_spool_setup_ns", "rr_capture_ns", "rr_command_spool_ns", "rr_verify_ns", "rr_finish_ns")
SPOOL_CLOSE_PHASES = ("spool_close_ns", "after_spool_close_ns")
SPOOL_CLEANUP_PHASES = ("spool_hijack_ns", *SPOOL_CLOSE_PHASES, "spool_reset_ns")
OUTSIDE_WRITER_PHASES = ("before_primary_acquire_ns", "primary_acquire_ns", "before_rr_ns", *RR_PHASES,
                         "before_writer_admission_ns", "after_writer_ns", *SPOOL_CLEANUP_PHASES)
BEFORE_APPLY_PHASES = ("epoch_guard_ns", "writer_prepare_ns", "pre_apply_rollback_ns")
STAGED_PHASES = (*OUTSIDE_WRITER_PHASES, *BEFORE_APPLY_PHASES)
# Persisted order in pg.bindingStagePhase, independent of report groups.
STAGED_PHASE_BITS = {name: 1 << bit for bit, name in enumerate((
    "before_primary_acquire_ns", "primary_acquire_ns", "before_rr_ns", *RR_PHASES,
    "before_writer_admission_ns", *BEFORE_APPLY_PHASES, "after_writer_ns", *SPOOL_CLEANUP_PHASES,
))}
# Keep the required stages for a historical writer that always hijacked the spool.
STAGED_WRITER_REQUIRED = set(OUTSIDE_WRITER_PHASES) - {"rr_command_spool_ns", "spool_reset_ns"}
APPLY_STEPS = ("rejections_ns", "read_commands_ns", "execute_commands_ns", "receipt_ns", "commit_ns")
APPLY_PHASES = (*APPLY_STEPS, "rollback_ns")
APPLY_PHASE_BITS = {phase: 1 << index for index, phase in enumerate(APPLY_PHASES)}
PATHS = ("accounts", "global", "legacy", "snapshot")
CONFLICTS = ("snapshot", "scope", "clock", "40001", "40P01")
POOL_COUNTERS = ("waits", "wait_ns", "cancelled")
SUBMISSION_FIELDS = ("jobs", "enqueued_us", "background_start", "outside_work_start", "initial_revision",
                     "initial_invitations", "initial_population", "initial_fixture")
TRIAL_FIELDS = (*SUBMISSION_FIELDS, "completed_jobs", "receipts", "revision", "population", "invitations",
                "fixture", "background_end", "outside_work_end", "other_acks", "other_attempts",
                "other_resource_work", "failed_claims")
RECEIPT_FIELDS = ("id", "target", "first", "last", "outcome", "worker", "ack_us", "claimed_us",
                  "recoveries", "queued_us", "attempts", "recovered", "pool_in_use", "pool_capacity",
                  *POOL_COUNTERS, "match")


def require(test, reason):
    if not test:
        raise ValueError("Binding cohort: " + reason)


def exact(row, fields):
    require(type(row) is dict and set(row) == set(fields), "missing or unexpected evidence fields")


def natural(n, minimum=0):
    return type(n) is int and minimum <= n < 2**63


def identifier(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def sample(values):
    ordered = sorted(values)
    require(ordered and all(natural(n) for n in ordered), "missing timing")
    return {"count": len(ordered), "max": ordered[-1], "sum": sum(ordered),
            **{f"p{p}": ordered[(len(ordered) * p + 99) // 100 - 1] for p in (50, 95, 99)}}


RUN = re.compile(r"[0-9a-f]{12}")
EXPECTED_FIXTURE = {"bindings": 28, "invitations": 420, "total": 28, "accounts": 20, "clusters": 4,
                    "projects": 4, "owners": 4, "foreign": 12, "rejected_with_audit": 12}


def invitation_plan(run):
    require(identifier(RUN, run), "unknown synthetic invitation plan")
    return {str(slot): f"usr{run}{slot:05}" for slot in range(450) if slot % 15}


def invitation_digest(run):
    return hashlib.sha256(",".join(invitation_plan(run).values()).encode("ascii")).hexdigest()


def invitation_sql(run):
    """Match the original plan, including membership, inviter and expiry, on this snapshot."""
    require(identifier(RUN, run), "unknown invitation run")
    return f"""(SELECT encode(sha256(convert_to(string_agg(u.id,',' ORDER BY p.slot),'UTF8')),'hex')
        FROM generate_series(0,449) p(slot)
        JOIN kaname.users u ON u.id='usr{run}'||lpad(p.slot::text,5,'0')
            AND u.invite_status='PENDING' AND u.invite_expires_at>statement_timestamp()
            AND u.email=format('binding-reg-{run}-%s@kaname.example.test',p.slot)
        JOIN kaname.memberships m ON m.user_id=u.id AND m.account_id=u.account_id
            AND m.invited_by=u.invited_by AND m.state='PENDING'
        JOIN kaname.accounts a ON a.id=u.account_id AND a.owner_user_id=u.invited_by
        WHERE p.slot%15<>0 HAVING count(*)=420 AND count(DISTINCT u.id)=420)"""


def originals(site):
    run = (site.work / "binding-run-id").read_text(encoding="ascii").strip()
    return invitation_sql(run)


def check_baseline(baseline, original, *, installation, revision, plan):
    exact(baseline, ("run", "installation", "revision", "at_us", "population", "authority", "invitations", "passes"))
    exact(original, (*EXPECTED_FIXTURE, "passes", "valid", "distinct_starts", "overlap"))
    require(all(natural(original[k]) and original[k] == v for k, v in EXPECTED_FIXTURE.items())
            and all(natural(original[k], 2) for k in ("passes", "valid", "distinct_starts"))
            and original["passes"] == original["valid"] == original["distinct_starts"] == baseline["passes"]
            and natural(baseline["passes"], 2) and original["overlap"] is False,
            "the original P8 passes were not proved")
    members = baseline["population"]
    require(type(members) is list and len(members) == 28 and all(identifier(BINDING, key) for key in members)
            and sorted(set(members)) == members and natural(baseline["at_us"], 1) and natural(baseline["authority"])
            and baseline["installation"] == installation and baseline["revision"] == revision
            and type(revision) is str and re.fullmatch(r"[a-f0-9]{40}", revision)
            and plan == invitation_plan(baseline["run"]) and baseline["invitations"] == invitation_digest(baseline["run"]),
            "the original population, installation or invitation plan changed")


def matches_initial_baseline(batch, baseline):
    return (batch["enqueued_us"] > baseline["at_us"]
            and batch["initial_revision"] == baseline["authority"]
            and batch["initial_population"] == baseline["population"]
            and batch["initial_invitations"] == baseline["invitations"])


def link_baseline(baseline, measurements):
    for measurement in measurements:
        require(len(measurement["ids"]) == 12, "expected the preselected twelve independent owners")
        for batch in (measurement["warmup"], *measurement["trials"]):
            require(matches_initial_baseline(batch, baseline)
                    and batch["revision"] == baseline["authority"]
                    and batch["population"] == baseline["population"]
                    and batch["invitations"] == baseline["invitations"],
                    "a trial does not match the original P8 population and invitations")


def population_sql():
    return """(SELECT json_agg(id ORDER BY id COLLATE "C")
               FROM kaname.access_bindings WHERE status='ACTIVE')"""


def fixture_sql(values):
    """Snapshot the stable inputs and effective state of the independent owner bindings."""
    return f"""(SELECT json_agg(json_build_array(
        b.id,b.role_id,b.resource_id,b.subject_id,b.target,b.resource_type,b.subject_type,b.status,a.owner_user_id,
        json_build_object('scope',b.scope,'deletion_protection',b.deletion_protection,
           'expires_at',b.expires_at,'binding_labels',b.labels,'account_labels',a.labels,
           'subjects',coalesce((SELECT json_agg(json_build_array(
                  s.subject_type,s.subject_id,s.resource_type,s.resource_id)
                  ORDER BY s.subject_type,s.subject_id,s.resource_type,s.resource_id)
               FROM kaname.access_binding_subjects s WHERE s.binding_id=b.id),'[]'::json),
           'effects',coalesce((SELECT json_agg(json_build_array(
                  t.fga_user,t.relation,t.object,t.source,t.member_object_type,t.member_object_id)
                  ORDER BY t.fga_user,t.relation,t.object,t.source,t.member_object_type,t.member_object_id)
               FROM kaname.access_binding_emitted_tuples t WHERE t.binding_id=b.id),'[]'::json)))
        ORDER BY b.id)
      FROM (VALUES {values}) v(id) JOIN kaname.access_bindings b USING(id)
      JOIN kaname.accounts a ON a.id=b.resource_id)"""


def background_sql(*, capture=False):
    # Selector work rows can outlive their pending role. Such rows cannot be
    # claimed, but changes to them still reveal activity during the trial.
    # At admission the queue and baseline use the same statement time.
    # A finishing ACK may commit while PostgreSQL is acquiring the snapshot
    # for the final poll, after the start of the statement.
    clock = "clock_timestamp()" if capture else "statement_timestamp()"
    return f"""
        WITH marker AS MATERIALIZED (SELECT {clock} AS observed)
        SELECT (extract(epoch FROM marker.observed)*1e6)::bigint AS at_us,
            coalesce((extract(epoch FROM sweep.started_at)*1e6)::bigint,0) AS sweep_us,
            coalesce((extract(epoch FROM p8.started_at)*1e6)::bigint,0) AS p8_started_us,
            coalesce((extract(epoch FROM p8.finished_at)*1e6)::bigint,0) AS p8_finished_us,
            p8.pass_id::text AS p8_pass,
            EXISTS (SELECT FROM kaname.binding_reconcile_report r WHERE r.pass_id=p8.pass_id
                    AND r.expected=p8.size AND r.expected>0 AND r.examined=r.expected
                    AND r.converged=r.expected AND r.witnessed=r.expected AND r.failed=0 AND r.deferred=0)
                AS p8_converged,
            (SELECT count(*) FROM kaname.binding_reconcile_work WHERE completed<requested) AS binding_pending,
            (SELECT count(*) FROM kaname.binding_reconcile_work WHERE lease_token IS NOT NULL) AS binding_claims,
            (SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE sent_at IS NULL) AS resource_pending,
            (SELECT count(*) FROM kaname.resource_reconcile_attempt WHERE token IS NOT NULL) AS resource_claims,
            (SELECT count(*) FROM kaname.role_selector_verbs_pending) AS selector_pending,
            (SELECT count(*) FROM kaname.role_selector_verbs_work
             WHERE lease_token IS NOT NULL AND available_at>marker.observed) AS selector_claims,
            (SELECT encode(sha256(convert_to(coalesce(jsonb_agg(jsonb_build_array(
                        role_id,requested,completed,lease_token,available_at)
                        ORDER BY role_id COLLATE "C")::text,'[]'),'UTF8')),'hex')
             FROM kaname.role_selector_verbs_work) AS selector_work_fingerprint,
            (SELECT count(*) FROM kaname.access_bindings WHERE status='ACTIVE' AND expires_at<=marker.observed)
                AS expiry_due,
            (SELECT count(*) FROM kaname.binding_expiry_attempt WHERE token IS NOT NULL) AS expiry_claims
        FROM marker, kaname.binding_reconcile_schedule p8, kaname.binding_reconcile_schedule sweep
        WHERE p8.kind='converge' AND sweep.kind='sweep'
    """


ADMISSION_CHECKS = {
    "p8_report": "b.p8_converged AND b.p8_started_us>0 AND b.p8_finished_us>b.p8_started_us"
                 " AND b.p8_finished_us<=b.at_us",
    "sweep_clock": "b.sweep_us BETWEEN 1 AND b.at_us",
    "sweep_margin": f"b.at_us+{RELEASE_MARGIN_US}<=b.sweep_us+{SWEEP_PERIOD_US}",
    "p8_margin": f"b.at_us+{RELEASE_MARGIN_US}<=b.p8_started_us+{P8_PERIOD_US}",
    **{key: f"b.{key}=0" for key in BACKGROUND_QUEUES},
}


def admission_sql():
    return " AND ".join(f"({clause})" for clause in ADMISSION_CHECKS.values())


def admission_reasons_sql():
    reasons = ", ".join(f"'{name}', ({clause}) IS NOT TRUE" for name, clause in ADMISSION_CHECKS.items())
    return f"jsonb_build_object({reasons})"


def record_admission_refusal(refusals, reasons):
    refusals["samples"] += 1
    if (type(reasons) is dict and reasons.keys() == ADMISSION_CHECKS.keys()
            and all(type(value) is bool for value in reasons.values()) and any(reasons.values())):
        refusals.update(name for name, blocked in reasons.items() if blocked)
        if not reasons["sweep_margin"] and reasons["binding_pending"]:
            refusals["binding_pending_with_sweep_margin"] += 1
        return True
    refusals["missing_or_invalid"] += 1
    return False


def ready_for_trial(site, *, deadline, refusals=None):
    """Admit a trial near a settled sweep and after the last proven P8."""
    # Compute all reasons in the same statement as admission. Polling again
    # for diagnostics could observe a different sweep and consume the budget.
    response = site.query(f"""SELECT CASE WHEN {admission_sql()} THEN 'true'::jsonb
        ELSE {admission_reasons_sql()} END FROM ({background_sql()}) b;""", deadline=deadline)
    if response is True:
        return True
    if refusals is not None:
        record_admission_refusal(refusals, response)
    return False


def outside_work_sql(values):
    # Keep even changes to a claim without an ACK visible. This digest never
    # leaves the private trial evidence and excludes the explicit cohort.
    return f"""(SELECT encode(sha256(convert_to(coalesce(jsonb_agg(jsonb_build_array(
              w.binding_id,w.requested,w.completed,w.successes,w.recoveries,w.failures,
              w.claimed_at,w.lease_token,w.lease_generation,w.pass_id,w.pass_result,w.applied_generation)
              ORDER BY w.binding_id COLLATE "C")::text,'[]'),'UTF8')),'hex')
        FROM kaname.binding_reconcile_work w WHERE NOT EXISTS (SELECT FROM (VALUES {values}) cohort(id)
                                                                WHERE cohort.id=w.binding_id))"""


def enqueue_trial(site, values, *, deadline):
    # Read the admission boundary in the same snapshot as the enqueue.
    # Lock only the explicit targets and advance them together, without
    # changing schedule rows or making these jobs outrank earlier work.
    return site.query(f"""
        WITH cohort(id) AS (VALUES {values}), background AS MATERIALIZED ({background_sql()}),
        admission AS MATERIALIZED (
            SELECT ({admission_sql()}) IS TRUE AS ready,
                (SELECT count(*) FROM kaname.binding_reconcile_work w JOIN cohort c ON c.id=w.binding_id)
                    =(SELECT count(*) FROM cohort) AS complete
            FROM background b
        ),
        targets AS MATERIALIZED (
            SELECT w.binding_id FROM kaname.binding_reconcile_work w JOIN cohort c ON c.id=w.binding_id
            CROSS JOIN admission a
            WHERE a.ready AND a.complete AND w.requested=w.completed AND w.lease_token IS NULL
            ORDER BY w.binding_id FOR UPDATE OF w NOWAIT
        ), jobs AS (
            UPDATE kaname.binding_reconcile_work w SET requested=w.requested+1,
                queued_at=statement_timestamp(), available_at=statement_timestamp()
            FROM targets t WHERE w.binding_id=t.binding_id
                AND (SELECT count(*) FROM targets)=(SELECT count(*) FROM cohort)
            RETURNING w.binding_id,w.requested,w.successes,w.recoveries,w.completed
        )
        SELECT jsonb_build_object(
            'jobs',(SELECT json_object_agg(binding_id,json_build_array(requested,successes,recoveries,completed)) FROM jobs),
            'enqueued_us',b.at_us,'background_start',row_to_json(b),'outside_work_start',{outside_work_sql(values)},
            'initial_revision',(kaname.authority_binding_epoch_read(ARRAY[]::text[])->>'')::bigint,
            'initial_invitations',{originals(site)},
            'initial_population',{population_sql()},'initial_fixture',{fixture_sql(values)})
            || CASE WHEN NOT a.ready AND a.complete THEN
                jsonb_build_object('admission_refusal',{admission_reasons_sql()})
                ELSE '{{}}'::jsonb END
        FROM background b CROSS JOIN admission a;
    """, deadline=deadline)


def proven_enqueue_refusal(batch, refusals):
    # The marker is emitted only if the UPDATE had no eligible targets
    # because of the background, with every cohort row still present.
    if (type(batch) is not dict or set(batch) != {*SUBMISSION_FIELDS, "admission_refusal"}
            or batch["jobs"] is not None):
        return False
    boundary = batch["background_start"]
    return (type(boundary) is dict and set(boundary) == set(BACKGROUND_FIELDS)
            and natural(batch["enqueued_us"], 1) and batch["enqueued_us"] == boundary["at_us"]
            and record_admission_refusal(refusals, batch["admission_refusal"]))


def capture(site, values, jobs_sql, submitted, *, deadline):
    # Observe the last ACK and check the surrounding work on the same
    # statement snapshot. A second kubectl exec could see the next sweep.
    # Pending polls only return the ACKs already visible to the observer.
    require(natural(submitted, 1), "invalid submission boundary")
    return site.query(f"""
        WITH targets(id,requested) AS (VALUES {jobs_sql}), background AS MATERIALIZED ({background_sql(capture=True)}),
        receipts AS MATERIALIZED (
            SELECT c.*, c.xmin AS tx, t.requested FROM targets t
              JOIN kaname.binding_reconcile_completion c ON c.binding_id=t.id
               AND t.requested BETWEEN c.first_generation AND c.generation
        ), progress AS (
            SELECT count(*)=(SELECT count(*) FROM targets)
               AND count(DISTINCT binding_id)=count(*)
               AND bool_and(outcome='converged' AND completed_at>claimed_at) AS ready,
               (extract(epoch FROM max(completed_at))*1e6)::bigint AS last_us
            FROM receipts
        )
        SELECT CASE WHEN p.ready THEN json_build_object(
          'last_us',p.last_us,
          'receipts',(SELECT json_agg(json_build_object(
            'id',r.binding_id,'target',r.requested,'first',r.first_generation,'last',r.generation,
            'outcome',r.outcome,'worker',r.worker,'ack_us',(extract(epoch FROM r.completed_at)*1e6)::bigint,
            'claimed_us',(extract(epoch FROM r.claimed_at)*1e6)::bigint,'recoveries',r.recoveries,
            'queued_us',(extract(epoch FROM o.queued_at)*1e6)::bigint,'attempts',o.attempts,'recovered',o.recovered,
            'waits',o.pool_waits,'wait_ns',o.pool_wait_ns,'cancelled',o.pool_cancelled,
            'pool_in_use',o.pool_in_use,'pool_capacity',o.pool_capacity,
            'match',o.outcome=r.outcome AND o.xmin=r.tx AND o.finished_at>=r.claimed_at)
            ORDER BY r.binding_id)
            FROM receipts r LEFT JOIN kaname.binding_reconcile_observation o
              ON (r.binding_id,r.generation,r.worker,r.claimed_at)=(o.binding_id,o.generation,o.worker,o.claimed_at)),
          'other_acks',(SELECT count(*) FROM kaname.binding_reconcile_completion c
            WHERE (extract(epoch FROM c.completed_at)*1e6)::bigint >= {submitted}
              AND (extract(epoch FROM c.claimed_at)*1e6)::bigint <= p.last_us
              AND NOT EXISTS(SELECT FROM receipts r WHERE (r.binding_id,r.generation)=(c.binding_id,c.generation))),
          'other_attempts',(SELECT count(*) FROM kaname.binding_reconcile_observation o
            WHERE (extract(epoch FROM o.finished_at)*1e6)::bigint >= {submitted}
              AND (extract(epoch FROM o.claimed_at)*1e6)::bigint <= p.last_us
              AND NOT EXISTS(SELECT FROM receipts r WHERE (r.binding_id,r.generation,r.worker,r.claimed_at)=
                                                         (o.binding_id,o.generation,o.worker,o.claimed_at))),
          'other_resource_work',(
            (SELECT count(*) FROM kaname.resource_reconcile_outbox
              WHERE (extract(epoch FROM created_at)*1e6)::bigint BETWEEN {submitted} AND p.last_us
                 OR (extract(epoch FROM sent_at)*1e6)::bigint BETWEEN {submitted} AND p.last_us)
            + (SELECT count(*) FROM kaname.role_selector_verbs_completion
                 WHERE (extract(epoch FROM finished_at)*1e6)::bigint BETWEEN {submitted} AND p.last_us)),
          'failed_claims',(SELECT count(*) FROM kaname.binding_reconcile_observation o JOIN receipts r
             ON o.binding_id=r.binding_id AND o.generation BETWEEN r.requested AND r.generation
             WHERE o.outcome='failed' AND o.finished_at<=r.completed_at),
          'completed_jobs',(SELECT json_object_agg(w.binding_id,json_build_array(w.requested,w.completed,
                                 w.successes,w.recoveries)) FROM kaname.binding_reconcile_work w
                           JOIN targets t ON t.id=w.binding_id),
          'background_end',(SELECT row_to_json(b) FROM background b),'outside_work_end',{outside_work_sql(values)},
          'revision',(kaname.authority_binding_epoch_read(ARRAY[]::text[])->>'')::bigint,
          'invitations',{originals(site)},
          'population',{population_sql()},'fixture',{fixture_sql(values)})
        ELSE json_build_object('pending',(
            SELECT coalesce(json_agg(json_build_array(binding_id,requested,generation,outcome,
                (extract(epoch FROM completed_at)*1e6)::bigint) ORDER BY binding_id),'[]'::json)
            FROM receipts))
        END FROM progress p;
    """, deadline=deadline)


def aligned_fixture(rows, ids):
    require(type(rows) is list and len(rows) == len(ids)
            and all(type(row) is list and len(row) == 10 for row in rows), "missing owner-binding fixture")
    accounts, users = set(), set()
    for binding, row in zip(ids, rows):
        key, role, account, user, target, resource_type, subject_type, status, owner, state = row
        require(key == binding and role == OWNER and identifier(ACCOUNT, account) and identifier(USER, user)
                and (resource_type, subject_type, status, owner) == ("account", "user", "ACTIVE", user)
                and type(target) is dict and set(target) == {"allInScope"} and target["allInScope"] is True,
                "changed ownership or cohort")
        exact(state, ("scope", "deletion_protection", "expires_at", "binding_labels", "account_labels",
                      "subjects", "effects"))
        require(natural(state["scope"], 1) and type(state["deletion_protection"]) is bool
                and state["expires_at"] is None
                and all(type(state[key]) is dict for key in ("binding_labels", "account_labels"))
                and state["subjects"] == [["user", user, "account", account]]
                and type(state["effects"]) is list
                and [f"user:{user}", "owner", f"account:{account}", "binding", "", ""] in state["effects"]
                and [f"user:{user}", "admin", f"account:{account}", "member", "iam.account", account] in state["effects"]
                and all(type(effect) is list and len(effect) == 6 and all(type(v) is str for v in effect)
                        and effect[3] in ("binding", "member") for effect in state["effects"])
                and len({tuple(effect) for effect in state["effects"]}) == len(state["effects"]),
                "incomplete or non-independent owner-binding state")
        accounts.add(account)
        users.add(user)
    require(len(accounts) == len(users) == len(ids), "owner bindings share an account or a subject")
    return rows


def staged_timing(attempt, elapsed, waiting, held, applied, *, measured):
    path = attempt["path"]
    if path == "legacy":
        require("staged" not in attempt and "staged_reached" not in attempt,
                "legacy attempt recorded staged timings")
        return {}
    if not measured and not {"staged", "staged_reached", "apply_phases"} & attempt.keys():
        # A pre-instrumentation receipt can still be read on warmup. A
        # partially populated modern receipt must pass every check below.
        return {}
    stages = attempt.get("staged")
    require(type(stages) is dict and "before_primary_acquire_ns" in stages and set(stages) <= set(STAGED_PHASES)
            and all(natural(ns) for ns in stages.values()), "missing or invalid staged timing")
    reached = set(stages)
    if path == "snapshot" and "conflict" in attempt:
        # Waiting for a maintenance slot can be cancelled but cannot
        # discover a conflict. A semantic conflict also requires a read.
        require("primary_acquire_ns" in reached
                and (attempt["conflict"] in ("40001", "40P01") or "rr_capture_ns" in reached)
                and (attempt["conflict"] != "snapshot" or "rr_verify_ns" in reached),
                "snapshot conflict without the required staged read")
    reset = "spool_reset_ns" in reached
    require((set(SPOOL_CLOSE_PHASES) <= reached and (reset or "spool_hijack_ns" in reached)
             if "before_rr_ns" in reached else not set(SPOOL_CLEANUP_PHASES) & reached)
            and ("primary_acquire_ns" in reached or "before_rr_ns" not in reached)
            and ("before_rr_ns" in reached or "rr_begin_ns" not in reached)
            and ("rr_begin_ns" in reached or "rr_spool_setup_ns" not in reached)
            and (("rr_spool_setup_ns" in reached) == ("rr_finish_ns" in reached)
                 == ("before_writer_admission_ns" in reached))
            and ("rr_spool_setup_ns" in reached or "rr_capture_ns" not in reached)
            and ("rr_capture_ns" in reached or not {"rr_verify_ns", "rr_command_spool_ns"} & reached),
            "incomplete staged snapshot phases")
    applying = "apply_ns" in attempt
    writer_required = STAGED_WRITER_REQUIRED - {"spool_hijack_ns"}
    require((writer_required <= reached if waiting else "after_writer_ns" not in reached)
            and (("epoch_guard_ns" in reached) == bool(held))
            and ("writer_prepare_ns" in reached if applying or attempt.get("skipped_apply")
                 else "writer_prepare_ns" not in reached or held)
            and (("pre_apply_rollback_ns" in reached) == bool(held and not applying)),
            "missing or inconsistent staged writer phases")
    if reset:
        phases = attempt.get("apply_phases")
        # apply_timing also verifies the full COMMIT prefix, mask and duration.
        require(type(phases) is dict and "commit_ns" in phases and "rollback_ns" not in phases
                and not {"conflict", "failure", "skipped_apply"} & attempt.keys(),
                "spool reset without a successful writer commit")
    if measured or reset or "staged_reached" in attempt:
        mask = attempt.get("staged_reached")
        require(type(mask) is int and mask == sum(STAGED_PHASE_BITS[stage] for stage in reached),
                "stage reachability mask disagrees with measured phases")
    require(sum(stages.values()) + waiting + applied == elapsed
            and sum(stages.get(name, 0) for name in BEFORE_APPLY_PHASES) + applied == held,
            "staged phase sums disagree with elapsed or writer hold")
    return stages


def apply_timing(attempt, applied, *, measured):
    applying = "apply_ns" in attempt
    has_phases = "apply_phases" in attempt
    require(has_phases == ("apply_reached" in attempt), "missing apply phases or reachability mask")
    if not has_phases:
        require(not (applying and (measured or applied == 0 or "staged_reached" in attempt)),
                "missing measured apply phases")
        return {}
    phases = attempt["apply_phases"]
    require(attempt["path"] in ("accounts", "global") and applying
            and type(phases) is dict and set(phases) <= set(APPLY_PHASES)
            and all(natural(ns) for ns in phases.values()), "invalid apply timing")
    mask = attempt["apply_reached"]
    require(type(mask) is int and mask == sum(APPLY_PHASE_BITS[phase] for phase in phases),
            "apply reachability mask disagrees with measured phases")
    reached = set(phases)
    forward = reached - {"rollback_ns"}
    if "conflict" in attempt:
        require(forward and forward == set(APPLY_STEPS[:len(forward)]) and "rollback_ns" in reached,
                "incomplete conflicted apply phases")
    else:
        require(reached == set(APPLY_STEPS), "incomplete or inconsistent successful apply phases")
    require(sum(phases.values()) == applied, "apply phase sum disagrees with apply duration")
    return phases


def attempt_timing(attempt, metrics, paths, conflicts, *, measured):
    require(type(attempt) is dict and {"path", "elapsed_ns"} <= set(attempt)
            and set(attempt) <= {"path", "conflict", "skipped_apply", "staged", "staged_reached",
                                 "apply_phases", "apply_reached", "project_verifier", "empty_account",
                                 "project_census", "project_coordinates", *PHASES[1:]},
            "invalid or failed processing attempt")
    path, elapsed = attempt["path"], attempt["elapsed_ns"]
    require(path in PATHS and natural(elapsed, 1), "invalid processing path or time")
    if {"project_census", "project_coordinates"} & attempt.keys():
        census, count = attempt.get("project_census"), attempt.get("project_coordinates")
        phases = attempt.get("apply_phases")
        require(census in ("target_v1", "scoped_v1", "full_v3") and natural(count) and count <= 100000
                and not {"conflict", "skipped_apply", "empty_account"} & attempt.keys()
                and type(phases) is dict and {"receipt_ns", "commit_ns"} <= phases.keys()
                and "rollback_ns" not in phases
                and (census != "target_v1" or (path == "global" and count == 2 and "project_verifier" not in attempt)),
                "invalid committed project census")
    if "project_verifier" in attempt:
        require(attempt["project_verifier"] in ("v2", "v3", "v4", "v5") and path == "global"
                and type(attempt.get("staged")) is dict and "epoch_guard_ns" in attempt["staged"],
                "invalid project verifier observation")
    if "empty_account" in attempt:
        staged, phases = attempt.get("staged"), attempt.get("apply_phases")
        require(attempt["empty_account"] is True and path == "accounts"
                and not {"conflict", "skipped_apply"} & attempt.keys()
                and type(staged) is dict and "writer_prepare_ns" in staged
                and "rr_command_spool_ns" not in staged and "staged_reached" in attempt
                and type(phases) is dict and phases.get("execute_commands_ns") == 0
                and "receipt_ns" in phases and "commit_ns" in phases and "rollback_ns" not in phases,
                "invalid empty account receipt")
    paths[path] += 1
    if "conflict" in attempt:
        kind = attempt["conflict"]
        require(kind in CONFLICTS, "unexpected conflict")
        conflicts[kind] += 1
    for name in ("lock_wait_ns", "lock_hold_ns", "apply_ns"):
        if name in attempt:
            require(natural(attempt[name], 0 if name == "apply_ns" else 1) and attempt[name] <= elapsed,
                    "invalid phase duration")
            metrics[name].append(attempt[name])
    held, waiting, applied = (attempt.get(name, 0) for name in ("lock_hold_ns", "lock_wait_ns", "apply_ns"))
    applying = "apply_ns" in attempt
    require((not held or waiting > 0) and waiting + held <= elapsed and applied <= held and (not applying or held),
            "inconsistent lock and application intervals")
    if "skipped_apply" in attempt:
        require(attempt["skipped_apply"] is True and path in ("accounts", "global")
                and held and not applying and "conflict" not in attempt,
                "invalid inactive binding observation")
    if path == "snapshot":
        require(not (waiting or held or applying), "snapshot recorded writer phases")
    else:
        require((path == "legacy" or waiting) and (path != "legacy" or not held or applying)
                and ("conflict" in attempt or (held and (applying or attempt.get("skipped_apply")))),
                "missing processing phase")
    for name, ns in staged_timing(attempt, elapsed, waiting, held, applied, measured=measured).items():
        metrics[name].append(ns)
    for name, ns in apply_timing(attempt, applied, measured=measured).items():
        metrics[name].append(ns)
    require(not measured or path != "legacy", "legacy attempt in a measured cohort")
    metrics["elapsed_ns"].append(elapsed)
    return elapsed


def timings(receipts, pods, *, measured):
    metrics, workers = defaultdict(list), defaultdict(list)
    paths, conflicts = Counter(dict.fromkeys(PATHS, 0)), Counter(dict.fromkeys(CONFLICTS, 0))
    retries = recovered = 0
    for row in receipts:
        attempts = row["attempts"]
        require(row["recovered"] is False and type(attempts) is list and attempts,
                "owner ACK has no fresh processing attempt")
        require(all(natural(row[key]) for key in POOL_COUNTERS)
                and natural(row["pool_capacity"], 1) and natural(row["pool_in_use"])
                and row["pool_in_use"] <= row["pool_capacity"], "missing ACK pool measurement")
        recovered += row["recovered"]
        retries += max(len(attempts) - 1, 0)
        metrics["queue_ns"].append((row["claimed_us"] - row["queued_us"]) * 1000)
        workers[row["worker"]].append(row)
        elapsed = sum(attempt_timing(attempt, metrics, paths, conflicts, measured=measured) for attempt in attempts)
        terminal = attempts[-1]
        require(all("conflict" in attempt for attempt in attempts[:-1])
                and terminal["path"] == "accounts" and "conflict" not in terminal
                and "skipped_apply" not in terminal and "apply_ns" in terminal,
                "owner ACK has no terminal accounts apply")
        require(elapsed <= 1000 * (row["ack_us"] - row["claimed_us"] + 1),
                "attempt timings fall outside their claim")

    def lower_bound(rows, key):
        # Cumulative PGX counters can be sampled concurrently before ACK.
        values = [row[key] for row in rows]
        return max(values) - min(values) if values else 0

    per_pod = [{key: lower_bound(workers[pod], key) for key in POOL_COUNTERS} for pod in pods]
    return {"phases": {name: sample(metrics[name]) for name in PHASES}, "attempts_by_path": dict(paths),
            "staged_phases": {name: sample(metrics[name]) if metrics[name] else None for name in STAGED_PHASES},
            "apply_phases": {name: sample(metrics[name]) if metrics[name] else None for name in APPLY_PHASES},
            "conflicts": dict(conflicts), "retries": retries, "recovered": recovered,
            "pool_ack_lower_bounds": {key: sum(row[key] for row in per_pod) for key in POOL_COUNTERS},
            "pool_ack_max_in_use": max(row["pool_in_use"] for row in receipts)}, per_pod


def resource_coverage(resources, pods, receipts, pool_bounds, submitted, last, validate_resources):
    validate_resources(resources, len(pods))
    seconds = (last - submitted) / 1e6
    pg = resources["postgres"]
    observed = pg["seconds"] - pg["before_enqueue_seconds"] - pg["after_ack_seconds"]
    # PostgreSQL boundaries were serialized as double-precision Unix seconds.
    require(math.isclose(observed, seconds, rel_tol=0, abs_tol=SECONDS_PER_US)
            and math.isclose(resources["waits"]["seconds"], seconds, rel_tol=0, abs_tol=SECONDS_PER_US),
            "resource observations cover a different database interval")
    cpu = resources["cpu"]
    observations = [*(row["cpu"] for row in cpu["kaname"]), cpu["postgres"]["cpu"], *cpu["nodes"],
                    *resources["pools"]]
    if cpu["host"]["status"] == "observed":
        observations.append(cpu["host"])
    spans = [row["seconds"] - row["before_runner_enqueue_seconds"] - row["after_runner_receipts_seconds"]
             for row in observations]
    require(spans[0] >= seconds - SECONDS_PER_US
            and all(math.isclose(span, spans[0], rel_tol=1e-9, abs_tol=1e-9) for span in spans),
            "runner resource observations do not share the database trial interval")
    for pod, pool, bounds in zip(pods, resources["pools"], pool_bounds):
        primary = pool["pools"]["primary"]
        delta = primary["delta"]
        require(all(row["pool_capacity"] == primary["before"]["max_conns"]
                    for row in receipts if row["worker"] == pod)
                and bounds["waits"] <= delta["empty_acquire_total"]
                and bounds["cancelled"] <= delta["canceled_acquire_total"]
                and bounds["wait_ns"] / 1e9 <= delta["acquire_duration_seconds"] + 1e-9,
                "pool observations disagree with the cohort ACKs")
    return submitted - pg["before_enqueue_seconds"] * 1e6, last + pg["after_ack_seconds"] * 1e6


def comparable_background(batch, submitted, last):
    start, end = batch["background_start"], batch["background_end"]
    for boundary in (start, end):
        exact(boundary, BACKGROUND_FIELDS)
        require(all(natural(boundary[key], 1) for key in ("at_us", "sweep_us", "p8_started_us", "p8_finished_us"))
                and boundary["p8_started_us"] < boundary["p8_finished_us"] <= boundary["at_us"]
                and boundary["sweep_us"] <= boundary["at_us"], "inconsistent background scheduler timestamps")
        require(identifier(PASS, boundary["p8_pass"]) and boundary["p8_converged"] is True,
                "missing successful background P8 at the trial boundary")
        require(all(natural(boundary[key]) and boundary[key] == 0 for key in BACKGROUND_QUEUES),
                "unsettled background work at a trial boundary")
    require(start["at_us"] == submitted and last <= end["at_us"]
            and submitted + RELEASE_MARGIN_US <= min(start["sweep_us"] + SWEEP_PERIOD_US,
                                                    start["p8_started_us"] + P8_PERIOD_US),
            "trial was released outside its background admission window")
    require(start["sweep_us"] == end["sweep_us"], "background selector sweep overlapped the trial")
    require(all(start[key] == end[key] for key in SCHEDULE if key != "sweep_us"),
            "background P8 overlapped the trial")
    require(identifier(FINGERPRINT, start["selector_work_fingerprint"])
            and start["selector_work_fingerprint"] == end["selector_work_fingerprint"],
            "background selector work changed during the trial")
    require(identifier(FINGERPRINT, batch["outside_work_start"])
            and batch["outside_work_start"] == batch["outside_work_end"],
            "background binding work changed outside the cohort")
    require(natural(batch["other_acks"]) and batch["other_acks"] == 0,
            "background ACKs outside the cohort")
    require(natural(batch["other_attempts"]) and batch["other_attempts"] == 0,
            "background attempts outside the cohort")
    require(natural(batch["other_resource_work"]) and batch["other_resource_work"] == 0,
            "background resource work during the trial")


def attempt_breakdown(attempts):
    # Keep the union of reached stages, including explicit zeroes. A
    # missing key on the terminal attempt means it never reached that stage.
    outside, before_apply = Counter(), Counter()
    apply_phases = Counter()
    elapsed = waiting = held = applying = unmeasured = 0
    for attempt in attempts:
        duration = attempt["elapsed_ns"]
        wait, hold, apply = (attempt.get(name, 0) for name in ("lock_wait_ns", "lock_hold_ns", "apply_ns"))
        elapsed += duration
        waiting += wait
        held += hold
        applying += apply
        phases = attempt.get("apply_phases")
        if phases is None:
            unmeasured += apply
        else:
            apply_phases.update(phases)
        staged = attempt.get("staged")
        if staged is None:
            outside["legacy_ns"] += duration - wait - hold
            before_apply["legacy_ns"] += hold - apply
            continue
        for name, duration in staged.items():
            group = before_apply if name in BEFORE_APPLY_PHASES else outside
            group[name] += duration
    require(sum(outside.values()) == elapsed - waiting - held and sum(before_apply.values()) == held - applying
            and sum(apply_phases.values()) + unmeasured == applying,
            "finishing attempt breakdown disagrees with its writer phases")
    return {"elapsed_ns": elapsed, "lock_wait_ns": waiting, "lock_hold_ns": held, "apply_ns": applying,
            "outside_writer_lock_ns": dict(outside), "before_apply_ns": dict(before_apply),
            "apply_phases_ns": dict(apply_phases), "unmeasured_apply_ns": unmeasured}


def finishing_path(receipts, submitted, first):
    # Use the same job for every term on the path to the last ACK. Mixing
    # medians of unrelated jobs does not account for the elapsed batch time.
    tail = max(receipts, key=lambda row: (row["ack_us"], row["id"]))
    claimed = tail["claimed_us"]
    wall = (tail["ack_us"] - claimed) * 1000
    breakdown = attempt_breakdown(tail["attempts"])
    terminal = attempt_breakdown(tail["attempts"][-1:])
    elapsed, waiting, held, applying = (breakdown[key] for key in ("elapsed_ns", "lock_wait_ns", "lock_hold_ns", "apply_ns"))
    # Two DB timestamps are rounded to microseconds. A sub-microsecond
    # residual is accounted for explicitly, never charged as lock time.
    path = {"queue_to_first_claim": (first - submitted) * 1000,
            "first_to_finishing_claim": (claimed - first) * 1000,
            "lock_wait": waiting, "apply": applying, "other_lock_hold": held - applying,
            "outside_writer_lock": elapsed - waiting - held,
            "claim_and_ack_residual": max(0, wall - elapsed),
            "rounding_adjustment": min(0, wall - elapsed)}
    return path, breakdown, terminal


def summarize(batch, ids, pods, history, validate_resources=None):
    exact(batch, TRIAL_FIELDS if validate_resources is None else (*TRIAL_FIELDS, "resources"))
    jobs, rows, submitted = batch["jobs"], batch["receipts"], batch["enqueued_us"]
    completed_jobs = batch["completed_jobs"]
    require(identifier(FINGERPRINT, batch["initial_invitations"])
            and batch["invitations"] == batch["initial_invitations"], "pending invitation plan changed")
    require(type(jobs) is dict and set(jobs) == set(ids) and type(rows) is list and len(rows) == len(ids)
            and type(completed_jobs) is dict and set(completed_jobs) == set(ids)
            and natural(submitted, 1), "missing jobs, receipts or enqueue boundary")
    require(all(natural(batch[key]) for key in ("failed_claims", "initial_revision", "revision"))
            and batch["failed_claims"] == 0 and batch["revision"] == batch["initial_revision"],
            "authority revision changed or a claim failed")
    counts = Counter()
    edges, updates = [], {}
    for key, row in zip(ids, rows):
        exact(row, RECEIPT_FIELDS)
        job, done = jobs[key], completed_jobs[key]
        require(all(type(entry) is list and len(entry) == 4 and all(natural(n) for n in entry)
                    for entry in (job, done)), "invalid enqueue or completion receipt")
        requested, successes, previous_recoveries, completed = job
        last_generation, prior_completed, prior_successes, last_recoveries = history.get(key, (0, 0, 0, 0))
        worker = row["worker"]
        t0, t1 = row["claimed_us"], row["ack_us"]
        require(all(natural(row[k], 1) for k in ("target", "first", "last", "claimed_us", "queued_us", "ack_us"))
                and row["id"] == key and completed >= last_generation
                and (not last_generation or 0 < successes - prior_successes <= completed - prior_completed)
                and successes <= completed and previous_recoveries >= last_recoveries
                and completed + 1 == requested == row["target"] == row["first"] == row["last"]
                and done == [requested, requested, successes + 1, previous_recoveries]
                and row["outcome"] == "converged" and row["match"] is True
                and type(worker) is str and worker in pods and row["queued_us"] == submitted <= t0 < t1
                and natural(row["recoveries"]) and row["recoveries"] == previous_recoveries,
                "late, merged, repeated, foreign or unconfirmed receipt")
        updates[key] = row["last"], completed, successes, row["recoveries"]
        counts[worker] += 1
        edges.extend(((t0, 1, worker), (t1, -1, worker)))
    # Order an ACK before a new claim at the same microsecond. Integrate
    # each pod's union of [claim, ACK) intervals in the same anonymous
    # order as its completion count, even if both consumers were busy.
    first = min(edges)[0]
    active, busy_us = Counter(), Counter()
    started = {}
    peak = 0
    for at, direction, worker in sorted(edges):
        if not active[worker]:
            started[worker] = at
        active[worker] += direction
        require(0 <= active[worker] <= BINDING_CONSUMER_SLOTS, "binding consumer capacity exceeded")
        if not active[worker]:
            busy_us[worker] += at - started.pop(worker)
            del active[worker]
        peak = max(peak, len(active))
    require(not active and not started, "incomplete worker occupancy intervals")
    last = max(edges)[0]
    require(last - submitted < MAX_TRIAL_US, "invalid ACK duration")
    comparable_background(batch, submitted, last)
    # The resource validator identifies measured repeats. A warmup may
    # contain old-format apply receipts during a rolling upgrade.
    work, pool_bounds = timings(rows, pods, measured=validate_resources is not None)
    path, breakdown, terminal = finishing_path(rows, submitted, first)
    occupancy = {"busy": sum(busy_us.values()) * 1000,
                 "per_replica": [busy_us[pod] * 1000 for pod in pods],
                 "capacity_from_first_claim": len(pods) * (last - first) * 1000,
                 "capacity_from_enqueue": len(pods) * (last - submitted) * 1000,
                 "claim_to_ack_sum": sum(row["ack_us"] - row["claimed_us"] for row in rows) * 1000}
    result = {"confirmed": len(rows), "per_replica": [counts[pod] for pod in pods],
              "concurrent": peak, "first_claim_to_last_ack_us": last - first,
              "worker_occupancy_ns": occupancy,
              "finishing_path_ns": path, "finishing_claim_attempts": breakdown, "finishing_attempt": terminal,
              "enqueue_to_last_ack_us": last - submitted, "enqueue_to_first_claim_us": first - submitted,
              "enqueue_to_ack_per_second": 1e6 * len(rows) / (last - submitted),
              "per_second": 1e6 * len(rows) / (last - first),
              "background": {"profile": "settled_reconciliation", "other_overlapping_acks": batch["other_acks"],
                             "other_overlapping_attempts": batch["other_attempts"],
                             "other_resource_work": batch["other_resource_work"]},
              "work": work}
    before, after = submitted, last
    if validate_resources is not None:
        resources = batch["resources"]
        before, after = resource_coverage(resources, pods, rows, pool_bounds, submitted, last, validate_resources)
        result["resources"] = resources
    history.update(updates)
    return result, last, before, after


def cpu_capacity(cpu):
    return tuple(cpu[key] for key in ("cpu_quota_us", "cpu_period_us", "effective_cpus"))


def capacity(resources):
    cpu = resources["cpu"]
    host = cpu["host"]
    pg = resources["postgres"]
    # An added replica should add a copy of the same CPU and pool budget.
    # Node ordinals are local to the trial, and more nodes may receive pods.
    return (cpu_capacity(cpu["postgres"]["cpu"]), cpu_capacity(cpu["nodes"][cpu["postgres"]["node"] - 1]),
            frozenset((cpu_capacity(row["cpu"]), cpu_capacity(cpu["nodes"][row["node"] - 1]))
                      for row in cpu["kaname"]),
            host["status"], host.get("cpus"), pg["application_connection_slots"], pg["io_timing"], pg["wal_timing"],
            frozenset(tuple(row["pools"][name]["before"]["max_conns"] for name in ("primary", "role_writer"))
                      for row in resources["pools"]))


def pressure(resources):
    cpu, pg, waits = (resources[key] for key in ("cpu", "postgres", "waits"))

    def throttled(sample):
        counters = sample["throttling"]
        return None if counters is None else counters["nr_throttled"] > 0

    def any_throttled(samples):
        readings = [throttled(sample) for sample in samples]
        if True in readings:
            return True
        return None if not readings or None in readings else False

    signals = {
        "kaname_cpu_throttling": any_throttled(row["cpu"] for row in cpu["kaname"]),
        "postgres_cpu_throttling": throttled(cpu["postgres"]["cpu"]),
        "kind_node_cpu_throttling": any_throttled(cpu["nodes"]),
        "postgres_wal_buffers_full": pg["wal"]["wal_buffers_full"] > 0,
        "kaname_pool_empty_acquires": any(pool["delta"]["empty_acquire_total"] > 0
                                         for row in resources["pools"] for pool in row["pools"].values()),
    }
    host = cpu["host"]
    if host["status"] == "observed":
        busy, idle = host["busy_cpu_seconds"], host["idle_cpu_seconds"]
        signals["host_cpu_at_least_90_percent_busy"] = None if not (busy + idle) else busy >= 9 * idle
    else:
        signals["host_cpu_at_least_90_percent_busy"] = None
    wait_categories = {"postgres_root_epoch_tuple_lock": ("root_epoch_tuple",),
                       "postgres_other_lock": ("entry_shared", "entry_exclusive", "account", "protocol_shared",
                                               "protocol_exclusive", "transactionid", "other_lock"),
                       "postgres_io_wait": ("io",), "postgres_lwlock_wait": ("lwlock",)}
    # An empty bucket for a ready pod is not a negative observation. A
    # sampled wait proves presence even if another pod could not be mapped.
    attributed = [group["sources"] for group in waits["groups"] or [] if group["pod"] != 0]
    sources = ("primary", "role_writer")
    covered = bool(attributed) and all(any(group[k]["active_peak"] for k in sources) for group in attributed)
    for name, names in wait_categories.items():
        found = any(group[k]["observations"][kind] > 0
                    for group in attributed for k in sources for kind in names)
        signals[name] = found if found or covered else None
    peaks = waits["activity_peaks"]
    signals["postgres_connection_slots_at_least_90_percent_open"] = (
        None if peaks is None else 10 * peaks["open_peak"] >= 9 * pg["application_connection_slots"])
    return signals


def wait_comparison(trials, replicas):
    loads = [row["resources"]["waits"]["worker_wait_load"] for row in trials]
    complete = [load["connections_per_sample"] for load in loads
                if load is not None and load["active_worker_pods"] == replicas]
    return {
        "queue_p95_ns_median": median(row["work"]["phases"]["queue_ns"]["p95"] for row in trials),
        "lock_wait_p95_ns_median": median(row["work"]["phases"]["lock_wait_ns"]["p95"] for row in trials),
        "lock_hold_p95_ns_median": median(row["work"]["phases"]["lock_hold_ns"]["p95"] for row in trials),
        "apply_p95_ns_median": median(row["work"]["phases"]["apply_ns"]["p95"] for row in trials),
        "pool_empty_acquire_wait_ns_lower_bound_median": median(row["work"]["pool_ack_lower_bounds"]["wait_ns"]
                                                                 for row in trials),
        "postgres_trials_with_all_workers_sampled": len(complete),
        "postgres_wait_connections_per_sample_median": (
            {kind: median(row[kind] for row in complete) for kind in complete[0]}
            if len(complete) == len(trials) else None),
    }


def compare_finishing_paths(topologies, duration):
    # There are exactly three observations per topology. Use the trials
    # that produced each headline median, including the enqueue boundary
    # only for the end-to-end comparison.
    def median_path(size):
        rows = topologies[size]["trials"]
        index = sorted(range(len(rows)), key=lambda i: rows[i][duration])[1]
        row = rows[index]
        path = dict(row["finishing_path_ns"])
        if duration == "first_claim_to_last_ack_us":
            del path["queue_to_first_claim"]
        require(sum(path.values()) == 1000 * row[duration], "incomplete finishing path")
        return index + 1, path, row

    medians = {str(size): median_path(str(size)) for size in SIZES}
    three, base, base_row = medians["3"]
    five, scaled, scaled_row = medians["5"]
    delta = {key: scaled[key] - value for key, value in base.items()}

    def breakdown_delta(name):
        old, new = base_row[name], scaled_row[name]
        # A phase that only one receipt reached contributes zero to the
        # other receipt's sum, and stays absent from its own breakdown.
        return {key: ({phase: new[key].get(phase, 0) - value.get(phase, 0) for phase in value | new[key]}
                      if isinstance(value, dict) else new[key] - value)
                for key, value in old.items()}

    attempt_change = breakdown_delta("finishing_claim_attempts")
    terminal_change = breakdown_delta("finishing_attempt")
    require(sum(attempt_change["outside_writer_lock_ns"].values()) == delta["outside_writer_lock"]
            and sum(attempt_change["before_apply_ns"].values()) == delta["other_lock_hold"]
            and attempt_change["apply_ns"] == delta["apply"]
            and all(sum(change["apply_phases_ns"].values()) + change["unmeasured_apply_ns"] == change["apply_ns"]
                    for change in (attempt_change, terminal_change)),
            "finishing trial phase changes disagree with its path")
    return {"one_trial": medians["1"][0], "three_trial": three, "five_trial": five,
            "change_ns": sum(delta.values()), "phase_change_ns": delta,
            "finishing_claim_attempt_change_ns": attempt_change,
            "finishing_attempt_change_ns": terminal_change,
            "median_worker_occupancy_ns": {size: row["worker_occupancy_ns"] for size, (_, _, row) in medians.items()},
            "longer_phases": sorted(k for k, v in delta.items() if v > 1000 and k != "rounding_adjustment")}


def saturation(topologies, processing_ratio, enqueue_ratio):
    counts = {}
    for size in SIZES:
        observations = [pressure(trial["resources"]) for trial in topologies[str(size)]["trials"]]
        counts[str(size)] = {
            key: {"observed_trials": sum(row[key] is True for row in observations),
                  "measured_trials": sum(row[key] is not None for row in observations)}
            for key in observations[0]
        }
    plateau = processing_ratio <= 1 or enqueue_ratio <= 1
    candidates = [key for key, value in counts["5"].items() if value["observed_trials"] >= 2]
    paths = {key: compare_finishing_paths(topologies, key)
             for key in ("first_claim_to_last_ack_us", "enqueue_to_last_ack_us")}
    return {"five_vs_three_plateau": plateau, "scope": "trial_pressure_indicators",
            "requires_cause_review": plateau,
            "five_vs_three_speedup": {"first_claim_to_last_ack": processing_ratio,
                                      "enqueue_to_last_ack": enqueue_ratio},
            "pressure_candidates": candidates if plateau else [], "signals": counts,
            "median_finishing_paths": paths,
            "waits": {str(size): wait_comparison(topologies[str(size)]["trials"], size) for size in SIZES}}


def unexplained_plateau_boundaries(saturation):
    if not saturation["five_vs_three_plateau"]:
        return []

    unexplained = []
    for boundary, path in saturation["median_finishing_paths"].items():
        if path["change_ns"] < 0:
            continue
        # A sampled wait alone cannot attribute additional time to a phase.
        longer = set(path["longer_phases"])
        measured = longer & {"lock_wait", "apply", "other_lock_hold", "queue_to_first_claim"}
        outside = path["finishing_claim_attempt_change_ns"]["outside_writer_lock_ns"]
        staged = "outside_writer_lock" in longer and any(ns > 1000 for ns in outside.values())
        # Other phases can offset a measured delay exactly. A tie still
        # needs a measured phase here and the separate A/B/A verdict.
        if not (measured or (staged and saturation["pressure_candidates"])):
            unexplained.append(boundary)
    return unexplained


def performance_criterion(details):
    """Assess AA-11 using both time boundaries of the validated trials."""
    def growth(three_vs_one, five_vs_one):
        return {"three_vs_one_speedup": three_vs_one, "five_vs_one_speedup": five_vs_one,
                "met": three_vs_one > 1 and five_vs_one > 1}

    processing = growth(details["speedup"], details["five_vs_one_speedup"])
    one, three, five = (details["topologies"][str(size)]["enqueue_to_ack_median_per_second"] for size in SIZES)
    enqueue = growth(three / one, five / one)
    unexplained = unexplained_plateau_boundaries(details["saturation"])
    return {"met": processing["met"] and enqueue["met"] and not unexplained,
            "first_claim_to_last_ack": processing, "enqueue_to_last_ack": enqueue,
            "unexplained_five_vs_three_boundaries": unexplained}


def require_performance(criterion):
    require(criterion["first_claim_to_last_ack"]["met"], "adding ready pods did not improve median throughput")
    require(criterion["enqueue_to_last_ack"]["met"], "adding ready pods did not improve median throughput including queueing")
    require(not criterion["unexplained_five_vs_three_boundaries"], "unexplained five-replica plateau")


def measurement_diagnostics(benchmarks, validate_resources):
    """Verify the private 1/3/5 trials and return only public allowlisted evidence."""
    require(type(benchmarks) is list and len(benchmarks) == len(SIZES) and callable(validate_resources),
            "missing topology or resource validator")
    ids, fixture, resource_capacity, population = None, None, None, None
    history, topologies = {}, {}
    previous_end = previous_resource_end = 0
    revision = None
    for size, benchmark in zip(SIZES, benchmarks):
        exact(benchmark, ("replicas", "ids", "pods", "fixture", "warmup", "trials"))
        members, pods, trials = benchmark["ids"], benchmark["pods"], benchmark["trials"]
        require(natural(benchmark["replicas"], 1) and benchmark["replicas"] == size
                and type(pods) is list and len(pods) == size and all(identifier(POD, name) for name in pods)
                and len(set(pods)) == size and type(trials) is list and len(trials) == MEASURED_TRIALS,
                "invalid pod census or measured repeat count")
        pods = sorted(pods)
        require(type(members) is list and len(members) >= 10 and all(identifier(BINDING, key) for key in members)
                and members == sorted(set(members)), "missing independent binding cohort")
        state = aligned_fixture(benchmark["fixture"], members)
        if ids is None:
            ids, fixture = members, state
        require(members == ids and state == fixture, "cohort membership or initial state changed across topologies")
        measured = []
        for index, batch in enumerate((benchmark["warmup"], *trials)):
            summary, last, resource_start, resource_end = summarize(
                batch, ids, pods, history, validate_resources if index else None)
            require(aligned_fixture(batch["initial_fixture"], ids) == aligned_fixture(batch["fixture"], ids) == fixture,
                    "cohort input or effective rights changed during a trial")
            if population is None:
                population = batch["initial_population"]
                require(type(population) is list and all(identifier(BINDING, key) for key in population)
                        and sorted(set(population)) == population and set(ids) <= set(population),
                        "invalid active binding inventory")
                revision = batch["initial_revision"]
            require(population == batch["initial_population"] == batch["population"] and revision == batch["revision"],
                    "the active population or authority revision changed")
            require(batch["enqueued_us"] > previous_end and resource_start >= previous_resource_end - 1,
                    "benchmark trials overlap")
            previous_end, previous_resource_end = max(last, batch["background_end"]["at_us"]), resource_end
            if index:
                current = capacity(summary["resources"])
                if resource_capacity is None:
                    resource_capacity = current
                require(current == resource_capacity, "resource configuration changed across the measured trials")
                measured.append(summary)
            else:
                warmup = summary
        per_pod = [sum(trial["per_replica"][pod] for trial in measured) for pod in range(size)]
        peak = max(trial["concurrent"] for trial in measured)
        require(all(per_pod) and peak == size, "ready pods did not confirm overlapping useful work")
        rates = [trial["per_second"] for trial in measured]
        full_rates = [trial["enqueue_to_ack_per_second"] for trial in measured]
        topologies[str(size)] = {
            "replicas": size, "bindings": len(ids), "workers": sum(count > 0 for count in per_pod),
            "concurrent": peak, "per_replica": per_pod, "rates": rates,
            "active_bindings": len(population), "enqueue_to_ack_rates": full_rates,
            "enqueue_to_ack_median_per_second": median(full_rates),
            "median_per_second": median(rates), "warmup_trials": 1, "warmup": warmup, "trials": measured,
        }

    one, three, five = (topologies[str(size)]["median_per_second"] for size in SIZES)
    speedup, five_vs_one, five_vs_three = three / one, five / one, five / three
    full_three, full_five = (topologies[str(size)]["enqueue_to_ack_median_per_second"] for size in (3, 5))
    enqueue_five_vs_three = full_five / full_three
    return {"cohort": len(ids), "one_per_second": one, "three_per_second": three, "five_per_second": five,
            "speedup": speedup, "five_vs_one_speedup": five_vs_one, "five_vs_three_speedup": five_vs_three,
            "enqueue_to_ack_five_vs_three_speedup": enqueue_five_vs_three,
            "topologies": topologies, "saturation": saturation(topologies, five_vs_three, enqueue_five_vs_three)}


def comparison(benchmarks, validate_resources):
    details = measurement_diagnostics(benchmarks, validate_resources)
    require_performance(performance_criterion(details))
    return details
