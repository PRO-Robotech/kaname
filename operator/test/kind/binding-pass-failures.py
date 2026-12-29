# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Counts for failed P8 reports in the registration window."""

import time

CONFLICTS = {
    "snapshot": "snapshot_conflict", "scope": "scope_conflict", "clock": "clock_conflict",
    "40001": "serialization_conflict", "40P01": "deadlock_conflict",
}
FAILURES = {
    "54000": "capacity_failure", "55P03": "lock_unavailable", "57014": "query_cancelled",
    "42501": "permission_failure", "22023": "invalid_parameter", "23505": "unique_violation",
    "cleanup": "cleanup_failure", "deadline": "deadline_failure", "other": "other_failure",
}
# Keep in sync with bindingConflictStageNames in internal/apps/kaname/seed/binding_work.go.
SNAPSHOT_STAGES = (
    "snapshot_capture", "pre_admission_epoch",
    "rebase_publication_v1", "rebase_publication_v2", "rebase_publication_v3",
    "rebase_publication_v4", "rebase_publication_v5", "rebase_account_v1", "rebase_project_v1",
    "epoch_lock", "epoch_recheck", "empty_account_verify", "empty_account_receipt",
)
SNAPSHOT_STAGE_COUNTS = tuple(f"snapshot_stage_{stage}" for stage in (*SNAPSHOT_STAGES, "unknown"))
MEMBER_COUNTS = (
    "observation_missing", "observation_ambiguous", "deferred_confirmed",
    "attempt_missing", "attempt_ambiguous", *CONFLICTS.values(), *FAILURES.values(),
)
SQL_COUNTS = {
    "matched", "failed_members", "deferred_members", "empty_report", "examined_mismatch",
    "converged_mismatch", "witnessed_mismatch", "census_missing", "census_ambiguous",
    "retry_exhausted", "retry_stop_unknown", "scope_superseded", *MEMBER_COUNTS, *SNAPSHOT_STAGE_COUNTS,
}
ATTEMPT_CLASSES = ",\n        ".join(
    f"""('{field}', '"{value}"'::jsonb, '{label}')"""
    for field, classes in (("conflict", CONFLICTS), ("failure", FAILURES))
    for value, label in classes.items()
)

CONFLICT_VALUES = ", ".join(f"""'"{value}"'::jsonb""" for value in CONFLICTS)
SNAPSHOT_STAGE_CLASSES = ",\n        ".join(
    f"""('"{stage}"'::jsonb, 'snapshot_stage_{stage}')""" for stage in SNAPSHOT_STAGES
)
SNAPSHOT_STAGE_SELECT = ",\n           ".join(
    "count(*) FILTER (WHERE c.label='snapshot_conflict' AND k.is_conflict AND k.exhausted "
    f"AND coalesce(s.counter,'snapshot_stage_unknown')='{counter}') AS {counter}"
    for counter in SNAPSHOT_STAGE_COUNTS
)

SQL = f"""
BEGIN READ ONLY;
WITH reports AS MATERIALIZED (
    SELECT pass_id, expected, examined, converged, failed, deferred, witnessed
    FROM kaname.binding_reconcile_report
    WHERE finished_at >= to_timestamp({{start}}) AND finished_at <= to_timestamp({{at}})
      AND finished_at < to_timestamp({{start}} + 900)
      AND (failed<>0 OR deferred<>0 OR expected=0 OR examined<>expected
           OR converged<>expected OR witnessed<>expected)
), census AS MATERIALIZED (
    SELECT c.pass_id, c.binding_id, c.observed_generation, c.result, c.xmin AS ack_xid
    FROM kaname.binding_reconcile_census c JOIN reports r USING (pass_id)
), report_counts AS (
    SELECT count(*) AS matched, coalesce(sum(r.failed),0) AS failed_members,
           coalesce(sum(r.deferred),0) AS deferred_members,
           count(*) FILTER (WHERE r.expected=0) AS empty_report,
           count(*) FILTER (WHERE r.examined<>r.expected) AS examined_mismatch,
           count(*) FILTER (WHERE r.converged<>r.expected) AS converged_mismatch,
           count(*) FILTER (WHERE r.witnessed<>r.expected) AS witnessed_mismatch,
           count(*) FILTER (WHERE a.members<r.examined OR a.failed<r.failed
                             OR a.deferred<r.deferred OR a.converged<r.converged) AS census_missing,
           count(*) FILTER (WHERE a.members>r.examined OR a.failed>r.failed
                             OR a.deferred>r.deferred OR a.converged>r.converged) AS census_ambiguous
    FROM reports r
    CROSS JOIN LATERAL (
        SELECT count(*) AS members, count(*) FILTER (WHERE c.result='failed') AS failed,
               count(*) FILTER (WHERE c.result='deferred') AS deferred,
               count(*) FILTER (WHERE c.result='converged') AS converged
        FROM census c WHERE c.pass_id=r.pass_id
    ) a
), acknowledgements AS (
    -- Retries can record the same generation repeatedly. Only the ACK that
    -- marked this census member can explain the published result.
    SELECT c.result, count(o.binding_id) AS observations,
           count(*) FILTER (WHERE o.outcome=c.result) AS matching,
           jsonb_agg(o.attempts) FILTER (WHERE o.outcome=c.result) AS payloads,
           bool_or(o.recovered) FILTER (WHERE o.outcome=c.result) AS recovered
    FROM census c
    LEFT JOIN kaname.binding_reconcile_observation o
      ON o.binding_id=c.binding_id AND o.generation=c.observed_generation
     AND o.xmin=c.ack_xid AND c.ack_xid NOT IN ('0'::xid,'1'::xid,'2'::xid)
    WHERE c.result IN ('failed','deferred')
    GROUP BY c.pass_id,c.binding_id,c.result
), classified AS (
    SELECT CASE
             WHEN a.observations=0 THEN 'observation_missing'
             WHEN a.observations<>1 OR a.matching<>1 THEN 'observation_ambiguous'
             WHEN a.result='deferred' THEN 'deferred_confirmed'
             WHEN a.recovered THEN 'attempt_ambiguous'
             WHEN t.entry->>'conflict' IS NULL AND t.entry->>'failure' IS NULL THEN 'attempt_missing'
             ELSE coalesce(k.label,'attempt_ambiguous')
           END AS label,
           p.attempts, t.entry, k.field
    FROM acknowledgements a
    CROSS JOIN LATERAL (SELECT a.payloads->0 AS attempts) p
    CROSS JOIN LATERAL (SELECT p.attempts->-1 AS entry) t
    LEFT JOIN (VALUES
        {ATTEMPT_CLASSES}
    ) k(field,value,label) ON t.entry->k.field=k.value
       AND (t.entry->>'conflict' IS NULL OR t.entry->>'failure' IS NULL)
), member_counts AS (
    SELECT {", ".join(f"count(*) FILTER (WHERE label='{label}') AS {label}" for label in MEMBER_COUNTS)},
           count(*) FILTER (WHERE k.is_conflict AND k.exhausted) AS retry_exhausted,
           count(*) FILTER (WHERE k.is_conflict AND NOT k.exhausted) AS retry_stop_unknown,
           {SNAPSHOT_STAGE_SELECT},
           count(*) FILTER (WHERE label NOT IN ('observation_missing','observation_ambiguous',
                                               'attempt_missing','attempt_ambiguous')
                             AND c.entry->'conflict' IS DISTINCT FROM '"scope"'::jsonb
                             AND EXISTS (SELECT FROM jsonb_array_elements(c.attempts) AS a(entry)
                                         WHERE a.entry->'conflict'='"scope"'::jsonb)) AS scope_superseded
    FROM classified c
    LEFT JOIN (VALUES
        {SNAPSHOT_STAGE_CLASSES}
    ) s(value,counter) ON c.entry->'conflict_stage'=s.value
    CROSS JOIN LATERAL (
        SELECT c.field='conflict' AND c.label NOT IN
            ('observation_missing','observation_ambiguous','deferred_confirmed','attempt_ambiguous') AS is_conflict,
        -- Only stale global snapshots get a fourth attempt. For a third
        -- snapshot conflict only an explicit typed exhaustion from the
        -- final attempt distinguishes a local stop from interruption.
        (jsonb_array_length(c.attempts)=4
         OR (jsonb_array_length(c.attempts)=3 AND
             (c.label<>'snapshot_conflict' OR s.counter IS NOT NULL)))
        AND NOT EXISTS (
            SELECT FROM jsonb_array_elements(c.attempts) AS a(entry)
            WHERE a.entry->>'conflict' IS NULL OR a.entry->>'failure' IS NOT NULL
               OR a.entry->'conflict' NOT IN ({CONFLICT_VALUES})
        ) AS exhausted
    ) k
)
SELECT to_jsonb(r) || to_jsonb(m)
FROM report_counts r CROSS JOIN member_counts m WHERE NOT pg_is_in_recovery();
COMMIT;
"""


def collect(site, start, last_sample):
    """Count failed reports in [start,start+900) through the sample cutoff.

    Missing reports and excess reports are counted against the sample.
    Census discrepancies count reports. ACK and attempt counters count
    members. Retry and scope counters supplement the terminal member labels.
    Snapshot stages count only members with a terminal snapshot conflict and
    proven retry exhaustion.
    Unavailable evidence is reported as a number so diagnostics can run
    alongside the original gate failure without exposing query exceptions.
    """
    at = last_sample.get("at") if type(last_sample) is dict else None
    sampled = last_sample.get("failed_pass") if type(last_sample) is dict else None
    result = {
        "sampled": 0, "matched": 0, "missing": 0, "ambiguous": 0, "unavailable": 1,
    }
    if type(sampled) is not int or sampled < 0:
        return result
    result.update(sampled=sampled, missing=sampled)
    if type(start) is not int or type(at) not in (int, float) or not 0 < start <= at < 2**63 / 10**9:
        return result
    if sampled == 0:
        return dict(result, unavailable=0)
    try:
        counts = site.query(SQL.format(start=start, at=at), deadline=time.monotonic() + 3)
    except Exception:
        return result
    if type(counts) is not dict or counts.keys() != SQL_COUNTS or any(
        type(value) is not int or value < 0 for value in counts.values()
    ):
        return result
    matched = counts["matched"]
    return {
        **result, **{key: value for key, value in counts.items() if value},
        "missing": max(sampled - matched, 0), "ambiguous": max(matched - sampled, 0), "unavailable": 0,
    }
