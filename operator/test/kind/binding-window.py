# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Verify queue, P8 and replacement evidence before publishing AA-11 aggregates."""

from decimal import Decimal
from hashlib import sha256
import json
import re

NS = 1_000_000_000
DURATION = 900 * NS
INTERVAL = 90 * NS
GAP = 15 * NS
POD = re.compile(r"kaname-api-[a-z0-9]+-[a-z0-9]+")
BINDING = re.compile(r"acb[a-z0-9]{17}")
UID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
RUN = re.compile(r"[0-9a-f]{12}")
SCHEMA = re.compile(r"[a-z_][a-z_0-9]{0,62}")
PHASES = ("before_delete", "during_replacement", "after_ready")
P8_COUNTS = {"expected", "examined", "converged", "deferred", "failed", "witnessed"}
RECOVERY_TIMES = ("claimed_at_ns", "selected_at_ns", "delete_started_at_ns", "delete_returned_at_ns", "ready_at_ns")

OBSERVER_ORIGIN = "Kaname Kind AA-11 binding window observer"

# StartBindingPass updates the converge schedule, then upserts the work in
# the same transaction. The BEFORE INSERT statement trigger runs under the
# upsert's executor snapshot, even if the upsert changes zero rows. STABLE
# makes both reads use that snapshot.
# Only the writer is VOLATILE. It receives the IDs already read in that snapshot.
INSTALL_SQL = """
BEGIN;
SET LOCAL lock_timeout='5s';
DO $install$
BEGIN
    IF to_regnamespace('$SCHEMA') IS NOT NULL THEN
        IF obj_description(to_regnamespace('$SCHEMA')::oid, 'pg_namespace') IS DISTINCT FROM '$ORIGIN'
           OR NOT EXISTS (SELECT FROM pg_trigger
                WHERE tgrelid='$TABLES.binding_reconcile_work'::regclass AND tgname='$SCHEMA'
                  AND tgfoid=to_regprocedure('$SCHEMA.capture_plan()')::oid AND tgenabled='O') THEN
            RAISE EXCEPTION 'unexpected Kind P8 observer objects';
        END IF;
        RETURN;
    END IF;

    CREATE SCHEMA $SCHEMA;
    COMMENT ON SCHEMA $SCHEMA IS '$ORIGIN';
    REVOKE ALL ON SCHEMA $SCHEMA FROM PUBLIC;
    CREATE TABLE $SCHEMA.installation (
        singleton boolean PRIMARY KEY CHECK (singleton),
        activated_at timestamptz
    );
    INSERT INTO $SCHEMA.installation (singleton) VALUES (true);
    CREATE TABLE $SCHEMA.plans (
        pass_id uuid PRIMARY KEY,
        started_at timestamptz NOT NULL,
        planned_at timestamptz NOT NULL,
        binding_ids text[] NOT NULL
    );
    CREATE FUNCTION $SCHEMA.store_plan(p_pass uuid, p_start timestamptz, p_plan timestamptz, p_ids text[])
    RETURNS void LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $store$
    BEGIN
        INSERT INTO $SCHEMA.plans VALUES (p_pass, p_start, p_plan, p_ids);
    END
    $store$;
    CREATE FUNCTION $SCHEMA.capture_plan() RETURNS trigger
    LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $capture$
    DECLARE
        planned_pass uuid;
        planned_start timestamptz;
        active_ids text[];
    BEGIN
        SELECT s.pass_id, s.started_at INTO planned_pass, planned_start
        FROM $TABLES.binding_reconcile_schedule s
        WHERE s.kind='converge' AND s.pass_id IS NOT NULL AND s.finished_at IS NULL
          AND s.xmin=pg_current_xact_id_if_assigned()::xid;
        IF FOUND THEN
            SELECT ARRAY(SELECT b.id FROM $TABLES.access_bindings b WHERE b.status='ACTIVE' ORDER BY b.id)
              INTO active_ids;
            PERFORM $SCHEMA.store_plan(planned_pass, planned_start, statement_timestamp(), active_ids);
        END IF;
        RETURN NULL;
    END
    $capture$;
    REVOKE ALL ON ALL FUNCTIONS IN SCHEMA $SCHEMA FROM PUBLIC;
    CREATE TRIGGER $SCHEMA BEFORE INSERT ON $TABLES.binding_reconcile_work
        FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA.capture_plan();
END
$install$;
COMMIT;
-- This upper bound on activation is recorded after the trigger commits.
UPDATE $SCHEMA.installation SET activated_at=clock_timestamp() WHERE activated_at IS NULL;
"""

CLEANUP_SQL = """
BEGIN;
SET LOCAL lock_timeout='5s';
DO $cleanup$
DECLARE
    observer regnamespace := to_regnamespace('$SCHEMA');
    trigger_function oid;
BEGIN
    IF observer IS NULL THEN
        RETURN;
    END IF;
    IF obj_description(observer::oid, 'pg_namespace') IS DISTINCT FROM '$ORIGIN' THEN
        RAISE EXCEPTION 'unexpected Kind P8 observer schema';
    END IF;
    SELECT tgfoid INTO trigger_function FROM pg_trigger
    WHERE tgrelid='$TABLES.binding_reconcile_work'::regclass AND tgname='$SCHEMA';
    IF FOUND THEN
        IF trigger_function IS DISTINCT FROM to_regprocedure('$SCHEMA.capture_plan()')::oid THEN
            RAISE EXCEPTION 'unexpected Kind P8 observer trigger';
        END IF;
        DROP TRIGGER $SCHEMA ON $TABLES.binding_reconcile_work;
    END IF;
    DROP FUNCTION IF EXISTS $SCHEMA.capture_plan();
    DROP FUNCTION IF EXISTS $SCHEMA.store_plan(uuid, timestamptz, timestamptz, text[]);
    DROP TABLE IF EXISTS $SCHEMA.plans, $SCHEMA.installation;
    DROP SCHEMA $SCHEMA;
END
$cleanup$;
COMMIT;
"""


# Read the planner observations and archives in one PostgreSQL snapshot.
# A successful ACK inserts the completion and observation and advances the
# census in one transaction. Other attempts can have failed for that generation.
CENSUS_SQL = """
BEGIN READ ONLY;
WITH period AS (
    SELECT timestamptz 'epoch' + ($LEFT / 1000)::bigint * interval '1 microsecond' AS lo,
           timestamptz 'epoch' + ($RIGHT / 1000)::bigint * interval '1 microsecond' AS hi
), reports AS MATERIALIZED (
    SELECT r.* FROM kaname.binding_reconcile_report r CROSS JOIN period t
    WHERE r.finished_at >= t.lo AND r.finished_at < t.hi AND r.started_at < t.hi
), crossing AS MATERIALIZED (
    SELECT r.pass_id, r.started_at, r.expected
    FROM kaname.binding_reconcile_report r CROSS JOIN period t
    WHERE r.started_at < t.hi AND r.finished_at >= t.hi
    UNION ALL
    SELECT s.pass_id, s.started_at, s.size
    FROM kaname.binding_reconcile_schedule s CROSS JOIN period t
    WHERE s.kind='converge' AND s.pass_id IS NOT NULL AND s.started_at < t.hi AND s.finished_at IS NULL
), plans AS (
    SELECT p.* FROM $SCHEMA.plans p CROSS JOIN period t
    WHERE (p.started_at >= t.lo AND p.started_at < t.hi)
        OR EXISTS (SELECT FROM reports r WHERE r.pass_id=p.pass_id)
        OR EXISTS (SELECT FROM crossing c WHERE c.pass_id=p.pass_id)
), ack_keys AS MATERIALIZED (
    SELECT a.binding_id, a.generation FROM kaname.binding_reconcile_completion a CROSS JOIN period t
    WHERE a.completed_at >= t.lo AND a.completed_at < t.hi
    UNION
    SELECT c.binding_id, c.observed_generation
    FROM kaname.binding_reconcile_census c JOIN reports r USING (pass_id)
    WHERE c.observed_generation IS NOT NULL
), acks AS MATERIALIZED (
    SELECT a.*, a.xmin AS ack_xid
    FROM kaname.binding_reconcile_completion a JOIN ack_keys k USING (binding_id,generation)
), ack_observations AS (
    SELECT a.binding_id, a.generation, count(o.binding_id) AS observations,
           count(*) FILTER (WHERE (o.worker,o.claimed_at,o.outcome)=(a.worker,a.claimed_at,a.outcome)) AS matching,
           count(*) FILTER (WHERE o.xmin=a.ack_xid) AS same_transaction,
           count(*) FILTER (WHERE o.recovered) AS replayed
    FROM acks a
    LEFT JOIN kaname.binding_reconcile_observation o
      ON (o.binding_id,o.generation)=(a.binding_id,a.generation)
     AND (o.xmin=a.ack_xid OR (o.worker,o.claimed_at)=(a.worker,a.claimed_at) OR o.outcome<>'failed')
    GROUP BY a.binding_id,a.generation
)
SELECT json_build_object(
    'activated_ns', (SELECT (extract(epoch FROM activated_at)*1000000000)::bigint FROM $SCHEMA.installation),
    'plans', COALESCE((SELECT json_agg(json_build_object(
        'pass_id',p.pass_id,'started_ns',(extract(epoch FROM p.started_at)*1000000000)::bigint,
        'planned_ns',(extract(epoch FROM p.planned_at)*1000000000)::bigint,'bindings',p.binding_ids
    )) FROM plans p), '[]'::json),
    'reports', COALESCE((SELECT json_agg(json_build_object(
        'pass_id',r.pass_id,
        'started_ns', (extract(epoch FROM r.started_at)*1000000000)::bigint,
        'finished_ns', (extract(epoch FROM r.finished_at)*1000000000)::bigint,
        'expected',r.expected,'examined',r.examined,'converged',r.converged,
        'failed',r.failed,'deferred',r.deferred,'witnessed',r.witnessed,'fingerprint',r.fingerprint,
        'members', COALESCE((SELECT json_agg(json_build_object(
            'binding',c.binding_id,'generation',c.generation,'observed_generation',c.observed_generation,
            'outcome',c.result,'finished_ns',(extract(epoch FROM c.finished_at)*1000000000)::bigint,
            'receipt_first',a.first_generation,'receipt_generation',a.generation,'receipt_outcome',a.outcome,
            'receipt_claimed_ns',(extract(epoch FROM a.claimed_at)*1000000000)::bigint,
            'receipt_completed_ns',(extract(epoch FROM a.completed_at)*1000000000)::bigint,
            'receipt_observations',o.observations,'receipt_matching',o.matching,
            'receipt_same_transaction',o.same_transaction,'receipt_census_same_transaction',c.xmin=a.ack_xid
        ) ORDER BY c.binding_id) FROM kaname.binding_reconcile_census c
        LEFT JOIN acks a ON a.binding_id=c.binding_id AND a.generation=c.observed_generation
        LEFT JOIN ack_observations o ON o.binding_id=a.binding_id AND o.generation=a.generation
        WHERE c.pass_id=r.pass_id), '[]'::json)
    ) ORDER BY r.started_at) FROM reports r), '[]'::json),
    'crossing', COALESCE((SELECT json_agg(json_build_object(
        'pass_id',p.pass_id,'started_ns',(extract(epoch FROM p.started_at)*1000000000)::bigint,'expected',p.expected,
        'bindings', COALESCE((SELECT json_agg(c.binding_id ORDER BY c.binding_id)
                             FROM kaname.binding_reconcile_census c WHERE c.pass_id=p.pass_id), '[]'::json)
    )) FROM crossing p), '[]'::json),
    'failed_members', (SELECT count(*)
        FROM kaname.binding_reconcile_census c CROSS JOIN period t
        WHERE c.result='failed' AND c.finished_at>=t.lo AND c.finished_at<t.hi),
    'acks', COALESCE((SELECT json_agg(json_build_object(
        'binding',a.binding_id,'generation',a.generation,'worker',a.worker,'outcome',a.outcome,
        'claimed_ns',(extract(epoch FROM a.claimed_at)*1000000000)::bigint,
        'completed_ns',(extract(epoch FROM a.completed_at)*1000000000)::bigint,
        'recoveries',a.recoveries,'observations',o.observations,'matching',o.matching,
        'same_transaction',o.same_transaction,'replayed',o.replayed
    ) ORDER BY a.completed_at) FROM acks a JOIN ack_observations o USING (binding_id,generation) CROSS JOIN period t
      WHERE a.completed_at >= t.lo AND a.completed_at < t.hi), '[]'::json)
);
COMMIT;
"""


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def render_observer_sql(template, observer, tables):
    require(SCHEMA.fullmatch(observer) and SCHEMA.fullmatch(tables), "Invalid Kind P8 observer schema")
    return template.replace("$SCHEMA", observer).replace("$TABLES", tables).replace("$ORIGIN", OBSERVER_ORIGIN)


def observer_sql(site, template):
    run = (site.work / "binding-run-id").read_text(encoding="ascii").strip()
    require(RUN.fullmatch(run), "Invalid Kind P8 observer run marker")
    return render_observer_sql(template, f"kaname_kind_aa11_{run}", "kaname")


def install(site):
    """Install the private observer on the checked Kind installation before the window."""
    site.query(observer_sql(site, INSTALL_SQL))


def cleanup(site):
    """Remove this run's observer after collecting the window evidence."""
    site.query(observer_sql(site, CLEANUP_SQL))


def integer(value, low=0, high=2**63 - 1):
    return type(value) is int and low <= value <= high


def fields(value, names):
    return type(value) is dict and set(value) == names


def seconds_ns(value):
    # PostgreSQL timestamps have microsecond precision. Convert the JSON
    # number in decimal space to preserve it near the wall-clock epoch.
    require(type(value) in (int, float), "Invalid queue timestamp or duration")
    value = Decimal(str(value))
    require(value.is_finite() and abs(value) < 2**63 / NS, "Invalid queue timestamp or duration")
    return round(value * NS)


def bounds(load):
    require(type(load) is dict, "Missing AA-11 load evidence")
    start, end = load.get("start_at_unix_ns"), load.get("end_at_unix_ns")
    require(integer(start, 1) and integer(end) and end - start == DURATION
            and start % 1000 == 0, "Invalid AA-11 observation window")
    return start, end


def queue_evidence(start, end, samples, registrations, recovery):
    require(type(samples) is list and len(samples) >= 151, "Missing queue measurements")
    require(all(all(integer(s[k]) for k in ("active", "pending", "busy", "completed", "root_revision", "failed_pass"))
                and 0 <= seconds_ns(s["oldest"]) <= 600 * NS
                and s["pending"] - s["active"] <= 5 and s["failed_pass"] == 0 for s in samples),
            "Invalid queue measurement or failed full pass")
    offsets = [seconds_ns(s["at"]) - start for s in samples]
    gaps = [b - a for a, b in zip(offsets, offsets[1:])]
    require(0 <= offsets[0] < GAP and offsets[-2] < DURATION <= offsets[-1] < DURATION + GAP
            and all(0 < gap < GAP for gap in gaps), "Queue observation is missing an edge or has a gap")

    fresh = [(r["post_started_at_unix_ns"] - start, r["response_received_at_unix_ns"] - start)
             for r in registrations if r["invited"] is False]
    intervals = []
    observed = list(zip(offsets, samples, strict=True))
    for left in range(0, end - start, INTERVAL):
        section = [(at, s) for at, s in observed if left <= at < left + INTERVAL]
        require(len(section) > 1, "Missing queue observation interval")
        (first_at, first), (last_at, last) = section[0], section[-1]
        intervals.append({
            "first_offset_ns": first_at, "last_offset_ns": last_at, "samples": len(section),
            "max_gap_ns": max(b[0] - a[0] for a, b in zip(section, section[1:])),
            "max_pending": max(s["pending"] for _, s in section),
            "max_pending_minus_active": max(s["pending"] - s["active"] for _, s in section),
            "max_oldest_ns": max(seconds_ns(s["oldest"]) for _, s in section),
            "fresh_registrations": sum(first_at < send <= receive < last_at for send, receive in fresh),
            "completed_delta": last["completed"] - first["completed"],
            "root_revision_delta": last["root_revision"] - first["root_revision"],
        })
    return {
        "samples_in_window": len(samples) - 1, "first_offset_ns": offsets[0], "last_inside_offset_ns": offsets[-2],
        "first_after_offset_ns": offsets[-1], "max_gap_ns": max(gaps),
        "start_edge_gap_ns": offsets[0], "end_inside_gap_ns": DURATION - offsets[-2],
        "end_after_gap_ns": offsets[-1] - DURATION,
        "max_busy_stable": max((sample["busy"] for at, sample in observed[:-1]
                                if not recovery["delete_started_offset_ns"] <= at <= recovery["ready_offset_ns"]),
                               default=0),
        "max_pending": max(s["pending"] for s in samples),
        "max_pending_minus_active": max(s["pending"] - s["active"] for s in samples),
        "max_pending_minus_active_in_window": max(row["max_pending_minus_active"] for row in intervals),
        "max_oldest_ns": max(seconds_ns(s["oldest"]) for s in samples),
        "after_window_sample": {"pending": samples[-1]["pending"], "active": samples[-1]["active"],
                                "oldest_ns": seconds_ns(samples[-1]["oldest"])},
        "completed_delta": samples[-2]["completed"] - samples[0]["completed"],
        "root_revision_delta": samples[-2]["root_revision"] - samples[0]["root_revision"],
        "intervals": intervals,
    }


def binding_ids(bindings, reason):
    require(type(bindings) is list and all(type(value) is str and BINDING.fullmatch(value) for value in bindings), reason)
    ids = set(bindings)
    require(len(ids) == len(bindings), reason)
    return ids


def observed_plans(start, end, census):
    activated = census["activated_ns"]
    require(integer(activated, 1, start) and type(census["plans"]) is list,
            "Independent P8 observer was not active before the window")
    plans = {}
    for row in census["plans"]:
        key, started, planned = (row[k] for k in ("pass_id", "started_ns", "planned_ns"))
        require(type(key) is str and UID.fullmatch(key) and key not in plans
                and integer(started, 1, end - 1) and integer(planned, started),
                "Missing, duplicated or invalid independent P8 plan")
        plans[key] = {**row, "bindings": binding_ids(row["bindings"], "Invalid independent P8 binding inventory")}
    return activated, plans


def take_plan(row, plans, seen, activated):
    key = row["pass_id"]
    require(type(key) is str and UID.fullmatch(key) and key not in seen,
            "Missing or duplicated P8 archive pass identity")
    seen.add(key)
    plan = plans.pop(key, None)
    if plan is None:
        require(row["started_ns"] < activated, "P8 archive has no independent plan")
    else:
        require(row["started_ns"] == plan["started_ns"], "P8 plan and archive have different start times")
    return plan


def verify_pass(report, plan):
    started, finished = report["started_ns"], report["finished_ns"]
    require(integer(started, 1) and integer(finished, started + 1), "Invalid P8 pass boundary")
    claimed_from = started if plan is None else plan["planned_ns"]
    require(type(report["members"]) is list, "Missing P8 census members")
    ids = binding_ids([member["binding"] for member in report["members"]],
                      "P8 census contains a missing or duplicated binding")
    for member in report["members"]:
        first, generation, observed, receipt = (
            member[k] for k in ("receipt_first", "generation", "observed_generation", "receipt_generation"))
        claimed, evaluated, acknowledged = (
            member[k] for k in ("receipt_claimed_ns", "finished_ns", "receipt_completed_ns"))
        require(integer(first, 1) and integer(generation, first) and integer(observed, generation)
                and integer(receipt, observed, observed)
                and integer(claimed, claimed_from, finished) and integer(evaluated, claimed, finished)
                and integer(acknowledged, evaluated, finished)
                and member["outcome"] == member["receipt_outcome"] == "converged"
                and all(integer(member[k], 1, 1) for k in ("receipt_observations", "receipt_matching",
                                                            "receipt_same_transaction"))
                and member["receipt_census_same_transaction"] is True,
                "P8 census lacks an exact, successful generation receipt from one ACK transaction")
    fingerprint = sha256(json.dumps(sorted(ids), ensure_ascii=True).encode("ascii")).hexdigest()
    require(fingerprint == report["fingerprint"], "P8 census differs from its published fingerprint")
    return ids


def planned_count(plan, ids):
    if plan is None:
        return 0
    require(ids == plan["bindings"], "P8 census differs from the independently observed active bindings")
    return len(plan["bindings"])


def pass_evidence(start, end, samples, census):
    reports, crossing = census["reports"], census["crossing"]
    require(type(reports) is list and type(crossing) is list and len(crossing) <= 1
            and integer(census["failed_members"], 0, 0), "Full P8 evidence is missing or failed")
    activated, plans = observed_plans(start, end, census)
    seen = set()
    checked = []
    for report in reports:
        plan = take_plan(report, plans, seen, activated)
        counts = {k: report[k] for k in P8_COUNTS}
        require(all(integer(n) for n in counts.values()) and counts["failed"] == counts["deferred"] == 0
                and counts["expected"] == counts["examined"] == counts["converged"] == counts["witnessed"] > 0,
                "P8 published census is incomplete or failed")
        ids = verify_pass(report, plan)
        require(len(ids) == counts["expected"], "P8 census size differs from the exact generation inventory")
        checked.append({
            **counts, "exact_generation_pairs": len(ids), "planned_bindings": planned_count(plan, ids),
            "started_offset_ns": report["started_ns"] - start, "finished_offset_ns": report["finished_ns"] - start,
        })
    crossing_end = []
    for row in crossing:
        plan = take_plan(row, plans, seen, activated)
        ids = binding_ids(row["bindings"], "P8 crossing the window end has an invalid binding census")
        require(integer(row["expected"], len(ids), len(ids)), "P8 crossing the window end has an incomplete census")
        crossing_end.append({"started_offset_ns": row["started_ns"] - start, "expected": row["expected"],
                             "planned_bindings": planned_count(plan, ids)})
    require(not plans, "An independently observed P8 plan is absent from the archive")
    # Each internally observed full pass must also be found in the durable
    # archive re-read. This detects a missing report despite a live sample.
    sampled_counts = ("expected", "examined", "converged", "witnessed")
    in_window = {(p["started_offset_ns"], p["finished_offset_ns"], *(p[k] for k in sampled_counts))
                 for p in checked}
    for sample in samples:
        item = sample["pass"]
        if item is None:
            continue
        started, finished = seconds_ns(item["started"]), seconds_ns(item["finished"])
        if start <= finished < end:
            require((started - start, finished - start, *(item[k] for k in sampled_counts)) in in_window,
                    "Observed P8 pass is absent from the exact generation census")
    return {
        "completed_passes": checked, "failed_members": census["failed_members"], "crossing_end": crossing_end,
        "observer_activation_offset_ns": activated - start,
    }


def pod_map(pods):
    return type(pods) is dict and len(pods) == 3 and all(
        type(name) is str and POD.fullmatch(name) and type(uid) is str and UID.fullmatch(uid)
        for name, uid in pods.items()) and len(set(pods.values())) == 3


def recovery_evidence(start, recovery, topology, acks):
    before, after, lost = recovery["before"], recovery["after"], recovery["lost"]
    require(pod_map(before) and pod_map(after) and topology["initial_pods"] == before
            and topology["final_pods"] == after and type(lost) is str and lost in before
            and lost not in after and len(before.items() & after.items()) == 2,
            "Unexpected readiness or pod identity across replacement")
    survivors = sorted(set(before) & set(after))
    new, = set(after) - set(before)
    require(after[new] not in before.values(), "Replacement pod UID was reused")
    initial, final = (topology[k] for k in ("initial_ready_at_ns", "final_ready_at_ns"))
    require(all(integer(t, 1) for t in (initial, final, *(recovery[k] for k in RECOVERY_TIMES),
                                        recovery["lease_until_ns"])), "Missing recovery or readiness timestamps")
    started, returned, ready = (recovery[k] for k in RECOVERY_TIMES[2:])
    selected = recovery["selected_at_ns"]
    generation = recovery["claimed_generation"]
    binding = recovery["binding"]
    require(recovery["recovered"] is True and type(binding) is str and BINDING.fullmatch(binding)
            and integer(generation, 1) and integer(recovery["completed_generation"], generation, generation)
            and integer(recovery["prior_recoveries"]), "Missing exact interrupted generation")
    require(initial <= selected and returned <= ready <= final, "Readiness did not bracket the pod replacement")
    labels = {name: index for index, name in enumerate([*survivors, lost, new], start=1)}
    work = {label: {phase: {"acks": 0, "replayed": 0} for phase in PHASES} for label in labels.values()}
    observed = set()
    recovered = None
    require(type(acks) is list and acks, "Missing useful binding receipts")
    for ack in acks:
        owner, target, current = ack["worker"], ack["binding"], ack["generation"]
        claimed, completed = ack["claimed_ns"], ack["completed_ns"]
        require(type(owner) is str and owner in labels and type(target) is str and BINDING.fullmatch(target)
                and integer(current, 1) and integer(claimed, 1) and integer(completed, max(start, claimed), start + DURATION - 1)
                and ack["outcome"] == "converged"
                and integer(ack["observations"], 1, 1) and integer(ack["matching"], 1, 1)
                and integer(ack["same_transaction"], 1, 1)
                and integer(ack["replayed"], 0, 1) and (target, current) not in observed,
                "Unknown, duplicated or unmatched useful binding receipt")
        observed.add((target, current))
        require((owner != new or claimed >= started) and (owner != lost or completed < ready),
                "Binding receipt is outside its pod lifetime")
        phase = PHASES[0 if completed < started else 1 if completed < ready else 2]
        work[labels[owner]][phase]["acks"] += 1
        work[labels[owner]][phase]["replayed"] += ack["replayed"]
        if (target, current) == (binding, generation):
            require(owner != lost and integer(ack["recoveries"], recovery["prior_recoveries"] + 1)
                    and claimed >= recovery["lease_until_ns"],
                    "Interrupted generation did not transfer to a different live owner")
            recovered = ack
    require(recovered is not None, "The interrupted generation has no matching receipt")
    receipt_duration = recovered["completed_ns"] - started
    require(abs(receipt_duration - seconds_ns(recovery["recovery_seconds"])) <= 2000,
            "Recovery time differs from the exact receipt")
    return {
        "initial_ready_offset_ns": initial - start, "final_ready_offset_ns": final - start,
        **{key.replace("_at_ns", "_offset_ns"): recovery[key] - start for key in RECOVERY_TIMES},
        "lease_until_offset_ns": recovery["lease_until_ns"] - start,
        "reclaimed_offset_ns": recovered["claimed_ns"] - start, "ack_offset_ns": recovered["completed_ns"] - start,
        "recovery_attempts": recovered["recoveries"] - recovery["prior_recoveries"],
        "generation_delta": recovered["generation"] - generation,
        "lost_pod": labels[lost], "replacement_pod": labels[new],
        "ack_worker": labels[recovered["worker"]],
        "workers": [{"pod": label, **phases} for label, phases in work.items()],
        "useful_acks": len(observed),
        "replayed_acks": sum(phase["replayed"] for worker in work.values() for phase in worker.values()),
    }


def validate_queue(queue):
    integer_fields = {
        "samples_in_window", "first_offset_ns", "last_inside_offset_ns", "first_after_offset_ns",
        "max_gap_ns", "start_edge_gap_ns", "end_inside_gap_ns", "end_after_gap_ns", "max_busy_stable",
        "max_pending", "max_oldest_ns", "completed_delta", "root_revision_delta",
    }
    excess = {"max_pending_minus_active", "max_pending_minus_active_in_window"}
    require(fields(queue, integer_fields | {"intervals", "after_window_sample"} | excess)
            and all(integer(queue[k]) for k in integer_fields)
            and all(integer(queue[k], -2**63, 5) for k in excess),
            "Malformed queue aggregate")
    require(queue["samples_in_window"] >= 150 and queue["max_oldest_ns"] <= 600 * NS
            and queue["max_busy_stable"] == 3 and queue["completed_delta"] > 0 and queue["root_revision_delta"] > 0
            and queue["first_offset_ns"] == queue["start_edge_gap_ns"] < GAP
            and 0 < DURATION - queue["last_inside_offset_ns"] == queue["end_inside_gap_ns"] < GAP
            and 0 <= queue["first_after_offset_ns"] - DURATION == queue["end_after_gap_ns"] < GAP
            and 0 < queue["max_gap_ns"] < GAP, "Queue coverage or progress is incomplete")
    intervals = queue["intervals"]
    require(type(intervals) is list and len(intervals) == DURATION // INTERVAL,
            "Missing 90-second queue intervals")
    interval_fields = {"first_offset_ns", "last_offset_ns", "samples", "max_gap_ns", "max_pending",
                       "max_oldest_ns", "fresh_registrations", "completed_delta", "root_revision_delta"}
    for index, row in enumerate(intervals):
        left = index * INTERVAL
        require(fields(row, interval_fields | {"max_pending_minus_active"})
                and all(integer(row[k]) for k in interval_fields)
                and integer(row["max_pending_minus_active"], -2**63, min(5, row["max_pending"])),
                "Malformed 90-second queue interval")
        span = row["last_offset_ns"] - row["first_offset_ns"]
        require(left <= row["first_offset_ns"] < row["last_offset_ns"] < left + INTERVAL
                and row["samples"] >= 2 and row["samples"] - 1 <= span
                and 0 < row["max_gap_ns"] <= span <= (row["samples"] - 1) * row["max_gap_ns"]
                and row["max_oldest_ns"] <= 600 * NS
                and min(row["fresh_registrations"], row["completed_delta"], row["root_revision_delta"]) > 0,
                "Queue or root revision did not progress in a 90-second interval")
    after = queue["after_window_sample"]
    require(fields(after, {"pending", "active", "oldest_ns"}) and all(integer(v) for v in after.values())
            and after["pending"] - after["active"] <= 5 and after["oldest_ns"] <= 600 * NS,
            "Invalid queue sample after the right edge")
    cross_gaps = [b["first_offset_ns"] - a["last_offset_ns"] for a, b in zip(intervals, intervals[1:])]
    cross_gaps.append(queue["first_after_offset_ns"] - intervals[-1]["last_offset_ns"])
    require(queue["samples_in_window"] == sum(row["samples"] for row in intervals)
            and queue["first_offset_ns"] == intervals[0]["first_offset_ns"]
            and queue["last_inside_offset_ns"] == intervals[-1]["last_offset_ns"]
            and queue["max_gap_ns"] == max(*cross_gaps, *(row["max_gap_ns"] for row in intervals))
            and queue["max_pending"] == max(after["pending"], *(row["max_pending"] for row in intervals))
            and queue["max_oldest_ns"] == max(after["oldest_ns"], *(row["max_oldest_ns"] for row in intervals))
            and queue["max_pending_minus_active_in_window"] == max(row["max_pending_minus_active"] for row in intervals)
            and queue["max_pending_minus_active"] == max(after["pending"] - after["active"],
                                                         queue["max_pending_minus_active_in_window"])
            and all(sum(row[k] for row in intervals) <= queue[k] for k in ("completed_delta", "root_revision_delta")),
            "Queue totals or boundaries disagree with the 90-second intervals")


def valid_planned_count(row, observer_activated):
    planned = row["planned_bindings"]
    return integer(planned) and (planned == row["expected"] or
                                 planned == 0 and row["started_offset_ns"] < observer_activated)


def validate_passes(p8):
    require(fields(p8, {"completed_passes", "failed_members", "crossing_end", "observer_activation_offset_ns"})
            and integer(p8["failed_members"], 0, 0)
            and integer(p8["observer_activation_offset_ns"], -2**63, 0)
            and type(p8["completed_passes"]) is list and p8["completed_passes"]
            and type(p8["crossing_end"]) is list and len(p8["crossing_end"]) <= 1,
            "Incomplete or failed full P8 evidence")
    activated = p8["observer_activation_offset_ns"]
    previous = -2**63
    complete_in_window = 0
    for row in p8["completed_passes"]:
        require(fields(row, P8_COUNTS | {"exact_generation_pairs", "started_offset_ns", "finished_offset_ns",
                                         "planned_bindings"})
                and all(integer(row[k]) for k in P8_COUNTS | {"exact_generation_pairs"})
                and integer(row["started_offset_ns"], previous, DURATION - 1)
                and integer(row["finished_offset_ns"], max(0, row["started_offset_ns"] + 1), DURATION - 1)
                and row["failed"] == row["deferred"] == 0
                and row["expected"] == row["examined"] == row["converged"] == row["witnessed"]
                == row["exact_generation_pairs"] > 0 and valid_planned_count(row, activated),
                "P8 boundaries or exact generation totals are inconsistent")
        if row["started_offset_ns"] > 0:
            complete_in_window += 1
        previous = row["finished_offset_ns"]
    require(complete_in_window > 0, "No full P8 started and finished inside the measurement window")
    for row in p8["crossing_end"]:
        require(fields(row, {"started_offset_ns", "expected", "planned_bindings"})
                and integer(row["started_offset_ns"], previous, DURATION - 1)
                and integer(row["expected"], 1) and valid_planned_count(row, activated),
                "Invalid P8 crossing the window end")


def validate_recovery(recovery):
    times = {
        "initial_ready_offset_ns", "final_ready_offset_ns", "claimed_offset_ns", "selected_offset_ns",
        "delete_started_offset_ns", "delete_returned_offset_ns", "ready_offset_ns", "lease_until_offset_ns",
        "reclaimed_offset_ns", "ack_offset_ns",
    }
    totals = {"recovery_attempts", "ack_worker", "useful_acks", "replayed_acks"}
    require(fields(recovery, times | totals | {"workers", "generation_delta", "lost_pod", "replacement_pod"})
            and all(integer(recovery[k], -2**63) for k in times)
            and all(integer(recovery[k]) for k in totals)
            and integer(recovery["generation_delta"], 0, 0)
            and integer(recovery["lost_pod"], 3, 3) and integer(recovery["replacement_pod"], 4, 4),
            "Malformed pod replacement summary")
    begin, ready, ack = (recovery[k] for k in ("delete_started_offset_ns", "ready_offset_ns", "ack_offset_ns"))
    require(-GAP < recovery["initial_ready_offset_ns"] < GAP
            and DURATION <= recovery["final_ready_offset_ns"] < DURATION + GAP
            and recovery["claimed_offset_ns"] <= recovery["selected_offset_ns"]
            and max(0, recovery["initial_ready_offset_ns"]) < recovery["selected_offset_ns"] <= begin
            <= recovery["delete_returned_offset_ns"] <= ready < DURATION
            and begin < recovery["lease_until_offset_ns"] <= recovery["reclaimed_offset_ns"] <= ack < DURATION
            and max(ready, ack) - begin <= 300 * NS and recovery["recovery_attempts"] > 0,
            "Replacement or exact generation recovery missed its in-window deadline")
    workers = recovery["workers"]
    require(type(workers) is list and len(workers) == 4, "Missing anonymous pod contributions")
    for index, row in enumerate(workers, start=1):
        require(fields(row, {"pod", *PHASES}) and integer(row["pod"], index, index),
                "Invalid anonymous pod contribution")
        for phase in PHASES:
            counts = row[phase]
            require(fields(counts, {"acks", "replayed"}) and integer(counts["acks"])
                    and integer(counts["replayed"], 0, counts["acks"]), "Invalid useful binding receipt totals")
        require(sum(row[phase]["acks"] for phase in PHASES) > 0, "A ready pod has no useful binding receipts")
    require(workers[2]["after_ready"]["acks"] == workers[3]["before_delete"]["acks"] == 0
            and recovery["ack_worker"] in (1, 2, 4)
            and workers[recovery["ack_worker"] - 1][PHASES[1 if ack < ready else 2]]["acks"] > 0,
            "Useful work is attributed outside its ready pod cohort")
    total = sum(worker[phase]["acks"] for worker in workers for phase in PHASES)
    replayed = sum(worker[phase]["replayed"] for worker in workers for phase in PHASES)
    require(recovery["useful_acks"] == total and recovery["replayed_acks"] == replayed,
            "Pod contributions do not sum to the exact receipt population")


def validate(document, metrics=None, database=None):
    """Validate the complete numeric allowlist before returning it for publication."""
    require(fields(document, {"schema", "duration_ns", "queue", "p8", "replacement"})
            and integer(document["schema"], 1, 1) and integer(document["duration_ns"], DURATION, DURATION),
            "Missing or unexpected AA-11 window data")
    queue, recovery = document["queue"], document["replacement"]
    validate_queue(queue)
    validate_passes(document["p8"])
    validate_recovery(recovery)
    require(queue["completed_delta"] <= recovery["useful_acks"],
            "Useful receipts do not cover observed queue completions")
    require(recovery["initial_ready_offset_ns"] <= queue["first_offset_ns"]
            and queue["first_after_offset_ns"] <= recovery["final_ready_offset_ns"],
            "Ready pod observations do not bracket the measured queue")
    if metrics is not None:
        require(metrics.get("duration_seconds") == DURATION // NS
                and metrics.get("samples") == queue["samples_in_window"] + 1
                and metrics.get("max_pending") == queue["max_pending"] and metrics.get("max_busy") == queue["max_busy_stable"]
                and seconds_ns(metrics.get("max_oldest_seconds")) == queue["max_oldest_ns"]
                and metrics.get("completed_during_load") == queue["completed_delta"]
                and metrics.get("root_revision_increase") == queue["root_revision_delta"]
                and sum(row["fresh_registrations"] for row in queue["intervals"]) <= metrics.get("fresh", -1)
                and abs(seconds_ns(metrics.get("recovery_seconds")) -
                        (recovery["ack_offset_ns"] - recovery["delete_started_offset_ns"])) <= 2000,
                "Window evidence disagrees with the existing AA-11 measurements")
    if database is not None:
        require(database.get("confirmed") == database.get("distinct_receipts") == recovery["useful_acks"]
                and database.get("workers") == len(recovery["workers"])
                and database.get("recovered_receipts") == recovery["replayed_acks"],
                "Exact pod contributions disagree with the database receipt diagnostics")
    return document


def summarize(load, samples, recovery, topology, census):
    try:
        start, end = bounds(load)
        replacement = recovery_evidence(start, recovery, topology, census["acks"])
        document = {"schema": 1, "duration_ns": end - start,
                    "queue": queue_evidence(start, end, samples, load["registrations"], replacement),
                    "p8": pass_evidence(start, end, samples, census), "replacement": replacement}
        return validate(document)
    except (KeyError, TypeError, IndexError, AttributeError, ArithmeticError) as error:
        raise ValueError("Missing or malformed private AA-11 window evidence") from error


def collect(site, load, samples, recovery, topology):
    """Collect the P8 and ACK archives with a read-only query on the isolated site."""
    start, end = bounds(load)
    sql = observer_sql(site, CENSUS_SQL).replace("$LEFT", str(start)).replace("$RIGHT", str(end))
    archive = site.query(sql)
    return summarize(load, samples, recovery, topology, archive)
