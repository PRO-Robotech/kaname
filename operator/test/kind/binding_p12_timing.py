# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Join one P12 window to opt-in Create diagnostics in memory."""

from collections import Counter, defaultdict
from hashlib import sha256
import re


MS = 1_000_000
MAX_CLOCK_NS = (1 << 63) - 1
MAX_ATTEMPTS = 12
THRESHOLDS_MS = (50, 80)
BINDING_ID = re.compile(r"acb[a-z0-9]{17}")
OPERATION_ID = re.compile(r"iop[a-z0-9]{17}")
SHA256 = re.compile(r"[0-9a-f]{64}")
ENTRIES = {
    "Gen1": ("authority_protocol_enter_full_v2",),
    "FULL": ("authority_protocol_enter_full_v3", "authority_policy_reserved_enter_v1"),
}
RECORD_CLOCKS = ("admission_send_ns", "admission_end_ns", "claim_ns", "worker_ns")
RECORD_FIELDS = frozenset((*RECORD_CLOCKS, "binding_sha256", "operation_sha256", "truncated", "attempts"))
PHASES = (
    "start_ns", "pool_ready_ns", "rr_start_ns", "rr_done_ns", "rc_start_ns",
    "authority_start_ns", "authority_done_ns", "protected_ns", "finalized_ns",
    "apply_start_ns", "applied_ns",
)
ATTEMPT_CLOCKS = (*PHASES, "effect_ns", "send_ns", "end_ns")
ATTEMPT_FLAGS = (
    "check_only", "rollback", "commit", "effect", "same_backend", "login_verified",
    "publication_verified", "authority", "audit", "outbox",
)
ATTEMPT_FIELDS = frozenset((*ATTEMPT_CLOCKS, *ATTEMPT_FLAGS, "entry", "identity_sha256", "login_sha256"))


def _digest(kind, value):
    return sha256(f"kaname.binding.timing.v1\0{kind}\0{value}".encode("utf-8")).hexdigest()


LOGIN_DIGEST = _digest("login", "kaname_runtime")


def _identity_digest(identity):
    if (not isinstance(identity, (list, tuple)) or len(identity) != 3
            or any(type(part) is not str or not part or "\0" in part for part in identity)):
        return None
    try:
        return _digest("identity", "\0".join(identity))
    except UnicodeEncodeError:
        return None


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _clock(value, *, optional=False):
    return type(value) is int and int(not optional) <= value <= MAX_CLOCK_NS


def _ordered(values):
    return all(left <= right for left, right in zip(values, values[1:]))


def _route(value):
    return type(value) is int and 0 <= value < 5


def _row_outcome(row, binding, operation):
    if not isinstance(row, dict) or not _route(row.get("route")):
        return "invalid_row"
    if any(type(row[key]) is not bool for key in ("settled", "rejected") if key in row):
        return "invalid_row"
    if not isinstance(row.get("errors"), dict):
        return "invalid_row"
    observations = ("start", "admit", "receipt", "access", "binding_get")
    if any(not _clock(row[key]) for key in observations if key in row):
        return "invalid_row"
    if "start" not in row:
        return "unsent" if not (binding or operation or any(key in row for key in observations[1:])
                                or row.get("settled") or row.get("rejected")) else "invalid_row"
    start = row["start"]
    if any(row[key] < start for key in observations[1:] if key in row):
        return "invalid_row"
    if row.get("rejected"):
        contradictory = binding or operation or row.get("settled") or any(key in row for key in observations[1:])
        return "invalid_row" if contradictory else "rejected"
    if ("post" in row["errors"] or "receipt" in row["errors"] or not row.get("settled")
            or not all(key in row for key in ("admit", "receipt")) or not binding or not operation):
        return "unconfirmed"
    return "pending" if start <= row["admit"] <= row["receipt"] else "invalid_row"


def _attempt_valid(attempt, mode, identity_digest):
    if not isinstance(attempt, dict) or attempt.keys() != ATTEMPT_FIELDS:
        return False
    if any(type(attempt[key]) is not bool for key in ATTEMPT_FLAGS):
        return False
    if any(not _clock(attempt[key], optional=True) for key in ATTEMPT_CLOCKS):
        return False
    phases = [attempt[key] for key in PHASES]
    reached = [value for value in phases if value]
    start, end = attempt["start_ns"], attempt["end_ns"]
    if not start or not end or not _ordered([*reached, end]):
        return False
    if phases[:len(reached)] != reached:
        return False

    check = attempt["check_only"]
    applied, effect, send = (attempt[key] for key in ("applied_ns", "effect_ns", "send_ns"))
    if (attempt["effect"] != bool(effect) or (effect and (check or not applied or not applied <= effect <= end))
            or (send and (not applied or not max(applied, effect) <= send <= end))):
        return False
    if (attempt["rollback"] and (not check or not send)
            or attempt["commit"] and (check or not send or not effect)):
        return False
    if (attempt["audit"] or attempt["outbox"]) and (check or not applied):
        return False

    login = attempt["login_sha256"]
    if attempt["login_verified"]:
        if not attempt["rc_start_ns"] or not attempt["same_backend"] or login != LOGIN_DIGEST:
            return False
    elif login != "" or (attempt["same_backend"] and not attempt["rc_start_ns"]):
        return False
    if attempt["authority"] != bool(attempt["authority_done_ns"]):
        return False
    if attempt["authority"]:
        if (not attempt["login_verified"] or attempt["entry"] not in ENTRIES[mode]
                or attempt["identity_sha256"] != identity_digest):
            return False
    elif attempt["entry"] != "" or attempt["identity_sha256"] != "":
        return False
    if attempt["publication_verified"] and not attempt["authority"]:
        return False
    return True


def _verified_attempts(record, mode, identity_digest):
    if record.keys() != RECORD_FIELDS or record["truncated"] is not False:
        return None
    if any(not _clock(record[key]) for key in RECORD_CLOCKS):
        return None
    attempts = record["attempts"]
    if not isinstance(attempts, list) or not 2 <= len(attempts) <= MAX_ATTEMPTS:
        return None
    if not all(_attempt_valid(attempt, mode, identity_digest) for attempt in attempts):
        return None
    checks = [attempt for attempt in attempts if attempt["check_only"]]
    writes = [attempt for attempt in attempts if not attempt["check_only"]]
    if not checks or not writes or attempts != checks + writes:
        return None
    admission, effect = checks[-1], writes[-1]
    if (not admission["rollback"] or not effect["commit"] or not effect["audit"] or not effect["outbox"]
            or any(attempt["rollback"] or attempt["commit"] for attempt in checks[:-1] + writes[:-1])):
        return None
    if any(not attempt["authority"] or (mode == "FULL" and not attempt["publication_verified"])
           for attempt in (admission, effect)):
        return None
    if not _ordered([value for attempt in attempts for value in (attempt["start_ns"], attempt["end_ns"])]):
        return None
    if not _ordered([admission["end_ns"], *(record[key] for key in RECORD_CLOCKS), writes[0]["start_ns"]]):
        return None
    return admission, effect, len(checks), len(writes)


def _slot_metrics(record, checked, row):
    admission, effect, check_attempts, effect_attempts = checked
    post = row["start"]
    if (record["attempts"][0]["start_ns"] < post or record["admission_end_ns"] > row["admit"]
            or any(effect["send_ns"] > row[key] for key in ("receipt", "access", "binding_get") if key in row)):
        return None
    offsets = {key: record[key] - post for key in RECORD_CLOCKS}
    offsets.update(
        (prefix + key, attempt[key] - post)
        for prefix, attempt in (("check_", admission), ("effect_", effect))
        for key in PHASES if attempt[key]
    )
    offsets.update(check_rollback_send_ns=admission["send_ns"] - post,
                   check_rollback_ack_ns=admission["end_ns"] - post,
                   effect_recorded_ns=effect["effect_ns"] - post,
                   effect_commit_send_ns=effect["send_ns"] - post,
                   effect_commit_ack_ns=effect["end_ns"] - post)
    lo, hi = offsets["effect_commit_send_ns"], offsets["effect_commit_ack_ns"]
    return {
        "offsets_ns_from_post": offsets,
        "attempt_counts": {"admission": check_attempts, "effect": effect_attempts},
        "commit_bounds_ns_from_post": [lo, hi],
        "commit_thresholds_ms": {
            str(ms): {
                "send_within": lo <= ms * MS,
                "ack_within": hi <= ms * MS,
                "outcome": "within" if hi <= ms * MS else "over" if lo > ms * MS else "straddles",
            }
            for ms in THRESHOLDS_MS
        },
    }


def verify_timings(records, rows, bindings, operations, *, mode, identity, clock_verified):
    """Return aggregate and per-ordinal timing evidence for a single P12 capture.

    Each record is (zero-based source route, parsed Go BindingTiming). The
    caller limits records to the expected pod UIDs and capture window, verifies
    the clock namespace and supplies the model, catalog and projector strings
    read together on the same verified primary. Rows and both private ID lists
    come from the same capture. All four inputs remain local to this join.

    A successful receipt supplies the two independently checked join keys.
    A refusal, unsent request or lost response may supply neither or only one.
    Such rows remain incomplete. Proving those paths would require a separate
    per-submission correlation value and a verified refusal/no-effect outcome.
    The caller retains its independent HTTP and primary visibility evidence.
    COMMIT send and ACK bracket the driver's transaction. The primary may
    expose the effect before ACK, so an ACK over budget is inconclusive by
    itself. Clock verification is required for all offsets from the client POST.
    """
    shapes_ok = (isinstance(rows, (list, tuple)) and isinstance(bindings, (list, tuple))
                 and isinstance(operations, (list, tuple)) and len(rows) == len(bindings) == len(operations))
    identity_digest = _identity_digest(identity)
    config_ok = type(mode) is str and mode in ENTRIES and identity_digest is not None
    slots = [{"ordinal": index, "outcome": "invalid_input"}
             for index in range(len(rows) if isinstance(rows, (list, tuple)) else 0)]
    owners = (defaultdict(list), defaultdict(list))
    record_issues = Counter()
    input_issues = Counter()
    if not shapes_ok or not slots:
        input_issues["capture_shape"] += 1
    if not config_ok:
        input_issues["authority_contract"] += 1
    if clock_verified is not True:
        input_issues["clock_unverified"] += 1

    if shapes_ok:
        for slot, row, binding, operation in zip(slots, rows, bindings, operations):
            ordinal = slot["ordinal"]
            valid_ids = True
            for owner, identifier, pattern, kind in zip(
                    owners, (binding, operation), (BINDING_ID, OPERATION_ID), ("binding", "operation")):
                if identifier is None:
                    continue
                if _matches(pattern, identifier):
                    owner[_digest(kind, identifier)].append(ordinal)
                else:
                    valid_ids = False
            slot["outcome"] = _row_outcome(row, binding, operation) if valid_ids else "invalid_id"
    for owner in owners:
        for ordinals in owner.values():
            if len(ordinals) > 1:
                for ordinal in ordinals:
                    slots[ordinal]["outcome"] = "duplicate_id"

    try:
        record_iter = iter(records)
    except TypeError:
        input_issues["records_shape"] += 1
        record_iter = iter(())

    matched = {}
    seen = set()
    record_count = 0
    for item in record_iter:
        record_count += 1
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            record_issues["record_shape"] += 1
            continue
        route, record = item
        if not _route(route) or not isinstance(record, dict):
            record_issues["record_shape"] += 1
            continue
        pair = [record.get(key) for key in ("binding_sha256", "operation_sha256")]
        keys = [owner.get(value, []) if _matches(SHA256, value) else []
                for owner, value in zip(owners, pair)]
        if any(not _matches(SHA256, value) for value in pair) or keys[0] != keys[1] or not keys[0]:
            record_issues["unlinked_record"] += 1
            for ordinal in keys[0] + keys[1]:
                if slots[ordinal]["outcome"] == "pending":
                    slots[ordinal]["outcome"] = "link_mismatch"
            continue
        if len(keys[0]) != 1:
            record_issues["ambiguous_record"] += 1
            continue
        ordinal, = keys[0]
        if ordinal in seen:
            record_issues["duplicate_record"] += 1
            slots[ordinal]["outcome"] = "duplicate_record"
            continue
        seen.add(ordinal)
        if slots[ordinal]["outcome"] != "pending":
            record_issues["unexpected_record"] += 1
            continue
        if route != rows[ordinal]["route"]:
            record_issues["route_mismatch"] += 1
            slots[ordinal]["outcome"] = "route_mismatch"
            continue
        matched[ordinal] = record

    for slot in slots:
        if slot["outcome"] != "pending":
            continue
        ordinal = slot["ordinal"]
        record = matched.get(ordinal)
        if record is None:
            slot["outcome"] = "missing_record"
            continue
        verified = _verified_attempts(record, mode, identity_digest) if config_ok else None
        if verified is None:
            slot["outcome"] = "invalid_evidence"
            continue
        if clock_verified is not True:
            slot["outcome"] = "clock_unverified"
            continue
        metrics = _slot_metrics(record, verified, rows[ordinal])
        if metrics is None:
            slot["outcome"] = "clock_mismatch"
            continue
        slot.update(metrics, outcome="verified")

    outcomes = Counter(slot["outcome"] for slot in slots)
    thresholds = {
        str(ms): dict(Counter(
            slot["commit_thresholds_ms"][str(ms)]["outcome"] for slot in slots if slot["outcome"] == "verified"
        ))
        for ms in THRESHOLDS_MS
    }
    return {
        "complete": not input_issues and not record_issues and outcomes["verified"] == len(slots),
        "slots": slots,
        "counts": {
            "offered": len(slots), "records": record_count, "slot_outcomes": dict(outcomes),
            "record_issues": dict(record_issues), "input_issues": dict(input_issues),
            "commit_thresholds_ms": thresholds,
        },
    }
