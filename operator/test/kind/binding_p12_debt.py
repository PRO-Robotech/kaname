# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Read the durable debt of a one-use synthetic binding population in Kind."""

import math
from pathlib import Path
import re
import time


PAIR_FIELDS = (
    ("account_id", "acc"), ("owner_id", "usr"), ("reader_id", "usr"),
    ("role_id", "rol"), ("project_id", "prj"),
)
DEBT_KINDS = (
    "operations", "operation_claims", "reconcile_delivery", "reconcile_claims",
    "binding_generations", "binding_claims", "binding_event_ack",
    "audit_delivery", "audit_claims", "binding_expiry",
)
COUNTS = frozenset({
    "bindings", "operations", "reconcile_rows", "reconcile_ack", "audit_rows",
    "audit_ack", "work_rows", "generation_failures", "pending_generations", "binding_claims",
    "binding_events", "pending_binding_events", "expiry_attempts",
})
FLAGS = frozenset({"confirmed_binding", "candidate_effect", "own_contribution"})
ROW_FIELDS = COUNTS | FLAGS | {"ordinal", "operation_outcome"}
OUTCOMES = (None, "unverified", "pending", "applied", "refused")
DRAIN_POLL_SECONDS = .25


def _id(value, prefix):
    return type(value) is str and re.fullmatch(prefix + r"[a-z0-9]{17}", value) is not None


def _prepare(entries, bindings, operations, prior_operations):
    if type(entries) not in (tuple, list) or not entries:
        raise ValueError
    size = len(entries)
    ids = []
    for values, prefix in ((bindings, "acb"), (operations, "iop")):
        if values is None:
            values = [None] * size
        if type(values) not in (tuple, list) or len(values) != size:
            raise ValueError
        present = [value for value in values if value is not None]
        if any(not _id(value, prefix) for value in present) or len(set(present)) != len(present):
            raise ValueError
        ids.append(values)

    if operations is not None and any(binding is not None and operation is None
                                      for binding, operation in zip(*ids, strict=True)):
        raise ValueError

    if (type(prior_operations) not in (tuple, list)
            or any(not _id(value, "iop") for value in prior_operations)
            or len(set(prior_operations)) != len(prior_operations)
            or set(prior_operations).intersection(ids[1])):
        raise ValueError

    values = []
    seen = set()
    for ordinal, (entry, binding, operation) in enumerate(zip(entries, *ids, strict=True)):
        if type(entry) is not dict:
            raise ValueError
        pair = [entry.get(field) for field, _ in PAIR_FIELDS]
        if any(not _id(value, prefix) for value, (_, prefix) in zip(pair, PAIR_FIELDS, strict=True)):
            raise ValueError
        _, owner, reader, _, project = pair
        if owner == reader or (project, reader) in seen:
            raise ValueError
        seen.add((project, reader))
        quoted = [f"'{value}'" if value is not None else "NULL::text" for value in (*pair, binding, operation)]
        values.append(f"({ordinal}," + ",".join(quoted) + ")")
    template = Path(__file__).with_name("pg-binding-p12-debt.sql").read_text(encoding="utf-8")
    pairs_marker = "/* P12_PAIRS */"
    prior_marker = "/* P12_PRIOR_OPERATIONS */"
    if template.count(pairs_marker) != 1 or template.count(prior_marker) != 1:
        raise ValueError
    prior = ",".join(f"'{identifier}'" for identifier in prior_operations)
    sql = template.replace(pairs_marker, ",\n".join(values)).replace(prior_marker, prior)
    return "BEGIN READ ONLY;\n" + sql + "\nCOMMIT;"


def _count(value):
    return type(value) is int and value >= 0


def _snapshot(value, size):
    if (type(value) is not dict or set(value) != {"primary", "unaccounted_operations", "debt", "rows"}
            or value["primary"] is not True or not _count(value["unaccounted_operations"])
            or type(value["debt"]) is not dict or not value["debt"].keys() <= set(DEBT_KINDS)
            or type(value["rows"]) is not list or len(value["rows"]) != size):
        raise ValueError
    debt = {}
    for kind in DEBT_KINDS:
        pair = value["debt"].get(kind, [0, 0])
        if (type(pair) is not list or len(pair) != 2 or any(not _count(n) for n in pair)
                or (kind in value["debt"] and pair[0] == 0)):
            raise ValueError
        debt[kind] = {"depth": pair[0], "oldest_ms": pair[1]}
    for ordinal, row in enumerate(value["rows"]):
        if (type(row) is not dict or set(row) != ROW_FIELDS or type(row["ordinal"]) is not int
                or row["ordinal"] != ordinal or any(not _count(row[key]) for key in COUNTS)
                or any(type(row[key]) is not bool for key in FLAGS) or row["operation_outcome"] not in OUTCOMES
                or (row["operations"] == 0) != (row["operation_outcome"] is None)
                or row["reconcile_ack"] > row["reconcile_rows"] or row["audit_ack"] > row["audit_rows"]
                or row["binding_claims"] > row["work_rows"] or row["pending_binding_events"] > row["binding_events"]):
            raise ValueError
    return debt, value["unaccounted_operations"], value["rows"]


def _row_outcome(row, binding, operation, initial, extra):
    no_effect = (not row["candidate_effect"] and not any(row[key] for key in FLAGS)
                 and not any(row[key] for key in (
                     "bindings", "reconcile_rows", "audit_rows", "work_rows", "binding_events", "expiry_attempts",
                 )))
    if initial:
        return "empty" if no_effect and not row["operations"] else "preexisting"
    if binding is None:
        if not no_effect:
            return "unexpected_effect"
        if row["operations"] == 0 and operation is None and not extra:
            return "no_admission"
        if row["operations"] == 1 and row["operation_outcome"] == "refused":
            return "refused_without_effect"
        return "incomplete"
    if (row["bindings"] == 1 and row["confirmed_binding"] and row["candidate_effect"]
            and row["operations"] == 1 and row["operation_outcome"] == "applied"
            and row["own_contribution"] and row["reconcile_rows"] == row["reconcile_ack"] == 1
            and row["audit_rows"] == row["audit_ack"] == 1
            and not any(row[key] for key in ("generation_failures", "pending_generations", "binding_claims",
                                             "pending_binding_events", "expiry_attempts"))):
        return "completed"
    return "incomplete"


def _observe(site, entries, bindings, operations, prior_operations, *, deadline, initial):
    started = time.monotonic()
    report = {
        "complete": False, "reason": "invalid_input", "rows": [], "debt": None,
        "max_observed_debt": None, "unaccounted_operations": None,
        "samples": 0, "elapsed_ms": 0,
    }
    if (type(deadline) not in (int, float) or not math.isfinite(deadline)
            or (not initial and bindings is None)):
        return report
    try:
        sql = _prepare(entries, bindings, operations, prior_operations)
    except (ValueError, OSError):
        return report
    size = len(entries)
    if bindings is None:
        bindings = [None] * size
    if operations is None:
        operations = [None] * size
    while time.monotonic() < deadline:
        try:
            debt, extra, rows = _snapshot(site.query(sql, deadline=deadline), size)
        except Exception:
            # Transport diagnostics may contain command arguments or SQL.
            report["reason"] = "observation_failed" if time.monotonic() < deadline else "deadline"
            break
        rows = [dict(row, outcome=_row_outcome(row, binding, operation, initial, extra))
                for row, binding, operation in zip(rows, bindings, operations, strict=True)]
        maximum = report["max_observed_debt"] or debt
        report.update({
            "rows": rows, "debt": debt, "unaccounted_operations": extra, "samples": report["samples"] + 1,
            "max_observed_debt": {
                kind: {field: max(value, maximum[kind][field]) for field, value in counts.items()}
                for kind, counts in debt.items()
            },
        })
        if time.monotonic() >= deadline:
            report["reason"] = "deadline"
            break
        complete_outcomes = {"empty"} if initial else {"completed", "no_admission", "refused_without_effect"}
        if not extra and not any(item["depth"] for item in debt.values()) and all(
                row["outcome"] in complete_outcomes for row in rows):
            report.update({"complete": True, "reason": None})
            break
        if initial or extra or any(row["outcome"] == "unexpected_effect" for row in rows):
            report["reason"] = "preexisting_work" if initial else "unaccounted_work"
            break
        report["reason"] = "deadline"
        time.sleep(max(0, min(DRAIN_POLL_SECONDS, deadline - time.monotonic())))
    else:
        report["reason"] = "deadline"
    report["elapsed_ms"] = (time.monotonic() - started) * 1000
    return report


def start_check(site, entries, *, deadline, prior_operation_ids=()):
    """Take one snapshot before offering any POST in this one-use population."""
    return _observe(site, entries, None, None, prior_operation_ids, deadline=deadline, initial=True)


def drain_check(site, entries, binding_ids, *, deadline, operation_ids=None, prior_operation_ids=()):
    """Prove durable completion after the caller observes POST outcomes and drains Monitor.

    The deadline is the caller's existing monotonic drain deadline. Each
    position without a successful binding receipt must have no effect. The
    caller must independently establish a refusal or an unoffered request
    before using a no-admission snapshot as completion evidence. Prior
    operations are caller-proven completions from other one-use pairs on
    this installation, with no outstanding writes or delivery.
    """
    return _observe(site, entries, binding_ids, operation_ids, prior_operation_ids,
                    deadline=deadline, initial=False)
