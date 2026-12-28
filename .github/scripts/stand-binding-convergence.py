#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check both background workers throughout own and verify settled entry convergence."""

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import time


# Preserve at least the workload that exposed the regression. The expected
# result is always the exact live count, including any new fixtures.
MIN_ACTIVE = 138
# A pass over 178 bindings took 13m17s on the hosted runner. Allow two
# 15-minute passes and a five-minute tick since one can already be in flight.
WAIT_SECONDS = 35 * 60
POLL_SECONDS = 10
CENSUS = "перепись сводящего прохода по выдачам"
CENSUS_FAILED = CENSUS + ": свёл не все — отказавшие повторит следующий такт"
PASS_FAILED = "сводящий проход по выдачам не исполнен — повторит следующий такт"
SHARED_STARTUP = "подтверждён общий стартовый проход по выдачам"
SWEEP_BINDING_FAILED = "reconcile sweep: reconcile binding failed"
PREVIOUS_CENSUS_FAILED = "в унаследованном проходе по выдачам есть отказы"
OBSERVED_CENSUS_FAILED = "в подтверждённом проходе по выдачам есть отказы"
P8_FAILURE_KINDS = {
    PASS_FAILED: "pass",
    CENSUS_FAILED: "census",
    PREVIOUS_CENSUS_FAILED: "previous_census",
    OBSERVED_CENSUS_FAILED: "observed_census",
}
P8_FAILURE_REASONS = (
    ("binding pass inventory changed", "pass_inventory_changed"),
    ("binding census incomplete after publication", "census_incomplete_after_publication"),
    ("binding pass report inconsistent", "pass_report_inconsistent"),
)
SQL_FAILURES = (
    "SQLSTATE 54000", "SQLSTATE 40001", "SQLSTATE 40P01", "SQLSTATE 55P03",
    "SQLSTATE 42501", "SQLSTATE 57014", "SQLSTATE 22023", "SQLSTATE 23505", "SQLSTATE 23514",
)
# Only fixed vocabulary from seed.BindingConflictStageName may enter CI output.
CONFLICT_STAGES = (
    "snapshot_capture", "pre_admission_epoch", "rebase_publication_v1", "rebase_publication_v2",
    "rebase_publication_v3", "rebase_publication_v4", "rebase_publication_v5", "rebase_account_v1", "rebase_project_v1",
    "epoch_lock", "epoch_recheck", "empty_account_verify", "empty_account_receipt",
)
USER_REGISTERED = "iam.user.registered"
USER_EMAIL_VERIFIED = "iam.user.email_verified"
EARLY_STAGES = ((1, 1), (1, 3), (3, 5), (5, 1))
CPU_ARMS = ("before", "expanded", "restored")
POD_NAME = re.compile(r"kaname-api-[a-z0-9]+-[a-z0-9]+")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
FINGERPRINT = re.compile(r"[0-9a-f]{64}")

SNAPSHOT_SQL = Path(__file__).with_name("stand-binding-snapshot.sql").read_text(encoding="utf-8")


class VerificationError(Exception):
    pass


def timestamp(value):
    if not isinstance(value, str):
        raise VerificationError("в свидетельстве отсутствует метка времени")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise VerificationError("в метке времени отсутствует часовой пояс")
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise VerificationError("не удалось разобрать метку времени") from None


@dataclass(frozen=True)
class StartupReport:
    started_at: datetime
    finished_at: datetime
    size: int
    fingerprint: str
    origin: str


@dataclass(frozen=True)
class Snapshot:
    sampled_at: datetime
    active: int
    fingerprint: str
    startup_reports: dict[str, StartupReport] = field(default_factory=dict)


def kubectl(context, operation, *args, sql=None):
    try:
        result = subprocess.run(
            ["kubectl", "--context", context, "-n", "kaname", "--request-timeout=15s", *args],
            input=sql, capture_output=True, encoding="utf-8", timeout=20, check=False,
        )
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        raise VerificationError(f"не удалось выполнить {operation}") from None
    if result.returncode != 0:
        raise VerificationError(f"{operation} завершился ошибкой (код {result.returncode})")
    return result.stdout


def parse_object(raw, description):
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        raise VerificationError(f"не удалось прочитать {description}") from None
    if not isinstance(data, dict):
        raise VerificationError(f"не удалось прочитать {description}")
    return data


def snapshot(context, pg_pod):
    raw = kubectl(
        context, "снимок активных выдач CNPG", "exec", "-i", pg_pod, "-c", "postgres", "--",
        "env", "PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=10000",
        "psql", "-Xw", "-U", "postgres", "-d", "kaname", "-At", "-v", "ON_ERROR_STOP=1", sql=SNAPSHOT_SQL,
    )
    return parse_snapshot(parse_object(raw, "снимок активных выдач CNPG"))


def parse_snapshot(row):
    if not isinstance(row, dict):
        raise VerificationError("отсутствует снимок PostgreSQL")
    active, fingerprint = row.get("active"), row.get("fingerprint")
    if type(active) is not int or active < 0 or not isinstance(fingerprint, str) or not FINGERPRINT.fullmatch(fingerprint):
        raise VerificationError("снимок CNPG не содержит корректной переписи выдач")
    reports = row.get("startup_reports")
    if not isinstance(reports, list):
        raise VerificationError("снимок CNPG не содержит отчётов стартового прохода")
    by_id = {}
    for report in reports:
        if not isinstance(report, dict):
            raise VerificationError("снимок CNPG содержит некорректный отчёт стартового прохода")
        pass_id, size, digest, origin = (report.get(key) for key in ("pass_id", "size", "fingerprint", "origin"))
        if (not isinstance(pass_id, str) or not UUID.fullmatch(pass_id) or pass_id in by_id
                or report.get("trigger") != "startup" or type(size) is not int or size <= 0
                or not isinstance(digest, str) or not FINGERPRINT.fullmatch(digest)
                or not isinstance(origin, str) or not FINGERPRINT.fullmatch(origin)):
            raise VerificationError("снимок CNPG содержит некорректный отчёт стартового прохода")
        by_id[pass_id] = StartupReport(timestamp(report.get("started_at")), timestamp(report.get("finished_at")),
                                      size, digest, origin)
    return Snapshot(timestamp(row.get("time")), active, fingerprint, by_id)


def api_process(context, api_pod, *, unrestarted=False):
    raw = kubectl(context, "чтение состояния API", "get", "pod", api_pod, "-o", "json")
    pod = parse_object(raw, "состояние пода API")
    uid = pod.get("metadata", {}).get("uid")
    containers = [status for status in pod.get("status", {}).get("containerStatuses", []) if status.get("name") == "kaname"]
    if (len(containers) != 1 or not uid or not containers[0].get("containerID")
            or containers[0].get("ready") is not True
            or unrestarted and containers[0].get("restartCount") != 0):
        raise VerificationError("не найден один готовый процесс Kaname для сверки")
    return uid, containers[0]["containerID"]


def reconciliation_events(log):
    for line in log.splitlines():
        if "p8_backfill" not in line and "rsab_reconciler" not in line:
            continue
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(row, dict) and row.get("component") in ("p8_backfill", "rsab_reconciler"):
            yield row


def has_boot_posture(log):
    for line in log.splitlines():
        if "boot security posture" not in line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict) and row.get("msg") == "boot security posture":
            return True
    return False


def log_instant(value):
    parsed = timestamp(value)
    # slog preserves nanoseconds, even though datetime and PostgreSQL use
    # microseconds. A log at baseline + 1 ns is outside the snapshot.
    match = re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.(\d{1,9}))?(?:Z|[+-]\d{2}:\d{2})", value,
    )
    if not match:
        raise VerificationError("некорректный формат метки времени стартового прохода")
    digits = match[1] or ""
    return parsed, int(digits[6:].ljust(3, "0"))


def check_startup_census(row, baseline, log):
    shared = row["msg"] == SHARED_STARTUP
    examined, reconciled, failed, deferred = (
        row.get(key) for key in ("bindings_examined", "bindings_reconciled", "bindings_failed", "bindings_deferred")
    )
    chunks = row.get("chunks")
    if (row.get("trigger") != "startup" or row.get("level") != "INFO" or "err" in row
            or row.get("failed_bindings") not in (None, [])
            or not all(type(value) is int for value in (examined, reconciled, failed, deferred))
            or examined != reconciled or examined <= 0 or failed or deferred
            or (shared and "chunks" in row) or (not shared and (type(chunks) is not int or chunks <= 0))):
        raise VerificationError("начальный проход не подтвердил успешную перепись")
    observer, pass_id, fingerprint, origin = (
        row.get(key) for key in ("observer_trigger", "pass_id", "bindings_fingerprint", "startup_origin")
    )
    if (observer not in ("startup", "periodic") or (shared and observer != "startup")
            or not isinstance(pass_id, str) or not UUID.fullmatch(pass_id)
            or not isinstance(fingerprint, str) or not FINGERPRINT.fullmatch(fingerprint)
            or not isinstance(origin, str) or (origin and not FINGERPRINT.fullmatch(origin))
            or (shared and not origin)):
        raise VerificationError("некорректное свидетельство о начальном проходе")
    started, observed = log_instant(row.get("started_at")), log_instant(row.get("time"))
    if started > observed:
        raise VerificationError("начальный проход завершился раньше начала обхода")
    # A publisher can complete a pass inherited from a different origin.
    # Its census is still checked above and cannot establish local startup.
    if not origin:
        return False
    report = baseline.startup_reports.get(pass_id)
    if (report is None or started != (report.started_at, 0)
            or not started < (report.finished_at, 0) <= observed <= (baseline.sampled_at, 0)
            or examined != report.size or fingerprint != report.fingerprint or origin != report.origin):
        raise VerificationError("запись о стартовом проходе не подтверждена снимком CNPG")
    if observer != "startup":
        return False
    if not has_boot_posture(log):
        raise VerificationError("журнал наблюдавшей реплики не содержит запись запуска")
    return True


def failure_error_class(error):
    if not isinstance(error, str):
        return None
    for kind in SQL_FAILURES:
        if kind in error:
            return kind
    if error == "deadline" or "context deadline exceeded" in error:
        return "deadline"
    return None


def failure_summary(row, *, include_error_class=True):
    """Never publish identifiers, error text or arbitrary log attributes."""
    fields = []
    error = row.get("err")
    if row["component"] == "p8_backfill":
        message = row.get("msg")
        event = P8_FAILURE_KINDS.get(message) if isinstance(message, str) else None
        if event:
            fields.append(f"event={event}")
        if isinstance(error, str):
            reason = next((kind for text, kind in P8_FAILURE_REASONS if text in error), None)
            if reason:
                fields.append(f"reason={reason}")
    for name in ("trigger", "observer_trigger"):
        trigger = row.get(name)
        if trigger in ("periodic", "startup"):
            fields.append(f"{name}={trigger}")
    for name in ("bindings_examined", "bindings_reconciled", "bindings_failed", "bindings_deferred", "chunks"):
        count = row.get(name)
        if type(count) is int and 0 <= count <= 2**31 - 1:
            fields.append(f"{name}={count}")
    if include_error_class:
        error_class = failure_error_class(error)
        if error_class:
            fields.append(error_class)
    return f" ({', '.join(fields)})" if fields else ""


def p8_failure(row):
    error_class = failure_error_class(row.get("err"))
    if error_class in ("SQLSTATE 54000", "SQLSTATE 40001"):
        return f"проход p8_backfill завершился ошибкой {error_class}" + failure_summary(row, include_error_class=False)
    return "в полном журнале API обнаружен неуспешный проход p8_backfill" + failure_summary(row)


def classify_reconciliation_failure(row):
    component, message = row["component"], row.get("msg")
    if component == "p8_backfill" and isinstance(message, str) and message in P8_FAILURE_KINDS:
        return P8_FAILURE_KINDS[message], p8_failure(row)
    error_class = failure_error_class(row.get("err"))
    if error_class == "SQLSTATE 54000":
        return "resource_limit", "в журнале пересчёта привязок обнаружен SQLSTATE 54000"
    if component == "rsab_reconciler" and message == "binding claim cleanup unconfirmed":
        return "cleanup", "у rsab_reconciler не подтверждён откат попытки"
    if component != "rsab_reconciler" or message != SWEEP_BINDING_FAILED:
        return None
    # The worker logs this only after a durable failed outcome.
    if error_class == "SQLSTATE 40001":
        kind, stage = row.get("work_kind"), row.get("conflict_stage")
        failure = "обход rsab_reconciler завершился ошибкой SQLSTATE 40001"
        if kind in ("p8", "sweep") and stage in CONFLICT_STAGES:
            failure += f" (work_kind={kind}, conflict_stage={stage})"
    else:
        failure = "в полном журнале API обнаружен неуспешный обход rsab_reconciler" + failure_summary(row)
    return f"sweep:{error_class or 'other'}", failure


def check_reconciliation_failures(logs):
    # Retain the first event of each kind per pod. Compare timestamps
    # across pods when present and use a stable order for redacted events.
    failures = {}
    for log in logs:
        seen = set()
        for row in reconciliation_events(log):
            classified = classify_reconciliation_failure(row)
            if classified is None:
                continue
            kind, failure = classified
            if kind in seen:
                continue
            seen.add(kind)
            try:
                observed = log_instant(row.get("time"))
            except VerificationError:
                observed = (datetime.max.replace(tzinfo=timezone.utc), 0)
            candidate = (*observed, failure)
            if kind not in failures or candidate < failures[kind]:
                failures[kind] = candidate
    if failures:
        raise VerificationError(" | ".join(failures[kind][2] for kind in sorted(failures)))


def check_replica_history(log, baseline):
    # A settled pass cannot establish that either worker succeeded under load.
    startup = False
    # Include reservations that rolled back before a successful retry.
    for line in log.splitlines():
        if "signed user unblock" not in line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (isinstance(row, dict) and
                row.get("msg") in ("signed user unblock unavailable", "signed user unblock conflict",
                                   "signed user unblock reservation contention") and
                row.get("stage") == "effect_reservation" and row.get("sqlstate") == "55P03"):
            raise VerificationError("при резервировании разблокировки обнаружен SQLSTATE 55P03")
    for row in reconciliation_events(log):
        message = row.get("msg")
        if row["component"] == "p8_backfill" and (
                message == SHARED_STARTUP or (message == CENSUS and row.get("trigger") == "startup")):
            startup |= check_startup_census(row, baseline, log)
    return startup


def check_history(log, baseline, *, other_logs=()):
    startup = False
    logs = (log, *other_logs)
    check_reconciliation_failures(logs)
    # A boot record from one replica cannot authenticate another's event.
    for replica_log in logs:
        startup |= check_replica_history(replica_log, baseline)
    if not startup:
        raise VerificationError("в полном журнале API отсутствует успешный начальный проход")


def verify_kind_census(evidence):
    """Validate each current pod against a database snapshot taken after its log."""
    if not isinstance(evidence, list) or len(evidence) < 2:
        raise VerificationError("отсутствует снимок или журналы реплик")
    baseline = parse_snapshot(evidence[0])
    observers = checked = 0
    published = set()
    startup = False
    logs = []
    for rows in evidence[1:]:
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise VerificationError("неверный формат событий реплики")
        logs.append("\n".join(json.dumps(row, ensure_ascii=False) for row in rows))
    check_reconciliation_failures(logs)
    for log, rows in zip(logs, evidence[1:]):
        # A boot record in another pod cannot testify for this observer.
        startup |= check_replica_history(log, baseline)
        for row in rows:
            if row.get("component") != "p8_backfill" or "bindings_examined" not in row:
                continue
            if row.get("msg") == SHARED_STARTUP:
                # check_replica_history verified the original census and every ACK.
                observers += 1
                continue
            counts = [row.get(key) for key in ("bindings_examined", "bindings_reconciled",
                                               "bindings_deferred", "bindings_failed", "chunks")]
            pass_id = row.get("pass_id")
            if (row.get("msg") != CENSUS or row.get("level") != "INFO" or "err" in row
                    or not isinstance(pass_id, str) or not UUID.fullmatch(pass_id) or pass_id in published
                    or row.get("trigger") not in ("startup", "periodic")
                    or row.get("failed_bindings") not in (None, [])
                    or not all(type(n) is int for n in counts)
                    or counts[0] <= 0 or counts[0] != counts[1] or counts[2] or counts[3] or counts[4] <= 0):
                raise VerificationError("ошибка в опубликованной переписи выдач")
            published.add(pass_id)
            checked += counts[0]
    if not startup:
        return None  # An inherited pass can precede this process’s initial census.
    return {"published": len(published), "shared_startup": observers, "published_bindings": checked}


def registration_overlap_counts(log):
    """Count committed registration events within successful periodic passes."""
    windows = []
    for row in reconciliation_events(log):
        if (row["component"] == "p8_backfill" and row.get("trigger") == "periodic" and row.get("msg") == CENSUS and
                row.get("bindings_failed") == 0 and row.get("bindings_deferred") == 0):
            try:
                windows.append((timestamp(row.get("started_at")), timestamp(row.get("time"))))
            except VerificationError:
                continue

    observed = {USER_REGISTERED: set(), USER_EMAIL_VERIFIED: set()}
    for line in log.splitlines():
        if USER_REGISTERED not in line and USER_EMAIL_VERIFIED not in line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        audit = row.get("audit") if isinstance(row, dict) else None
        if not isinstance(audit, dict):
            continue
        event_type, event_id = audit.get("event_type"), audit.get("id")
        if event_type not in (USER_REGISTERED, USER_EMAIL_VERIFIED) or not isinstance(event_id, str) or not event_id:
            continue
        try:
            created = timestamp(audit.get("created_at"))
            delivered = timestamp(row.get("time"))
        except VerificationError:
            continue
        # The audit item is written in the registration transaction. Its
        # delivery shows that the transaction committed by this timestamp.
        if any(started < created <= delivered < ended for started, ended in windows):
            observed[event_type].add(event_id)
    return len(observed[USER_REGISTERED]), len(observed[USER_EMAIL_VERIFIED])


def find_census(log, baseline):
    for row in reconciliation_events(log):
        if row["component"] != "p8_backfill":
            continue
        message = row.get("msg")
        if message in (PREVIOUS_CENSUS_FAILED, OBSERVED_CENSUS_FAILED):
            raise VerificationError(p8_failure(row))
        if message not in (CENSUS, CENSUS_FAILED, PASS_FAILED):
            continue
        ended = timestamp(row.get("time"))
        if ended <= baseline.sampled_at or row.get("trigger") == "startup":
            continue
        if message == PASS_FAILED:
            raise VerificationError(p8_failure(row))
        if row.get("trigger") != "periodic":
            raise VerificationError("в переписи отсутствует признак периодического прохода")
        started = timestamp(row.get("started_at"))
        if started <= baseline.sampled_at:
            continue
        if started > ended:
            raise VerificationError("перепись завершилась раньше начала обхода")
        if message == CENSUS_FAILED:
            raise VerificationError(p8_failure(row))

        counters = [row.get(key) for key in (
            "bindings_examined", "bindings_reconciled", "bindings_failed", "bindings_deferred", "chunks",
        )]
        if any(type(count) is not int or count < 0 for count in counters):
            raise VerificationError("перепись не содержит всех корректных счётчиков обхода")
        examined, reconciled, failed, deferred, chunks = counters
        if (message != CENSUS or row.get("level") != "INFO" or "err" in row or
                row.get("failed_bindings") not in (None, []) or chunks == 0 or failed or deferred or
                examined != baseline.active or reconciled != baseline.active or
                row.get("bindings_fingerprint") != baseline.fingerprint):
            raise VerificationError(
                f"полный проход не подтвердился: в базе {baseline.active}, проверено {examined}, "
                f"сведено {reconciled}, отказов {failed}, отложено {deferred}, страниц {chunks}"
            )
        return started, ended
    return None


def early_series(work):
    cpu = work / "binding-cpu"
    plan = cpu / "plan.json"
    arms = [cpu / name / "private" for name in CPU_ARMS]
    present = {path.parent for path in cpu.glob("*/private/binding-*")}
    if plan.is_file():
        if present != set(arms):
            raise VerificationError("план CPU требует три полные серии ранних замеров")
        return [work, *arms]
    if plan.exists() or plan.is_symlink() or present:
        raise VerificationError("для серий ранних замеров CPU отсутствует файл плана")
    return [work]


def unique_pod_names(pairs):
    pods = dict(pairs)
    if len(pods) != len(pairs):
        raise VerificationError("в составе реплик раннего замера повторяется имя")
    return pods


def early_ready(work):
    stages = []
    for old, count in EARLY_STAGES:
        raw = (work / f"binding-early-ready-{old}-{count}.json").read_text(encoding="utf-8")
        pods = json.loads(raw, object_pairs_hook=unique_pod_names)
        if (type(pods) is not dict or len(pods) != count
                or not all(POD_NAME.fullmatch(pod) and isinstance(uid, str) and UUID.fullmatch(uid)
                           for pod, uid in pods.items())
                or len(set(pods.values())) != count):
            raise VerificationError("неполный состав реплик раннего замера")
        stages.append(pods)
    return stages


def archived_history(work, pods):
    archive = work / "binding-early-history"
    completed = (archive / "complete").read_text(encoding="utf-8").splitlines()
    if len(completed) != len(pods) or set(completed) != set(pods):
        raise VerificationError("журналы раннего замера покрывают не все реплики")
    logs = {pod: (archive / f"{pod}.log").read_text(encoding="utf-8") for pod in pods}
    if {path.stem for path in archive.glob("*.log")} != set(pods):
        raise VerificationError("состав файлов журнала не совпал с составом реплик раннего замера")
    if any(not log.strip() for log in logs.values()):
        raise VerificationError("журнал ранней реплики пуст")
    if not all(has_boot_posture(log) for log in logs.values()):
        raise VerificationError("журнал ранней реплики не содержит запись запуска")
    return logs


def check_history_prefix(previous, current):
    # Match complete rows even when the saved last row has no trailing newline.
    if not current.startswith(previous) or (
            len(current) > len(previous) and not previous.endswith("\n") and current[len(previous)] != "\n"):
        raise VerificationError("в повторном чтении журнала ранней реплики потеряны подтверждённые строки")


def early_history(work, api_pod, process, before):
    logs = {}
    uids_by_pod, pods_by_uid = {}, {}
    previous = None
    try:
        series = early_series(work)
        cpu_control = len(series) > 1
        for directory in series:
            one, three, five, last = early_ready(directory)
            if previous is not None and one != previous:
                raise VerificationError("не совпали имя и UID реплики на границе ранних замеров")
            if cpu_control and not (one.items() <= three.items() <= five.items() and last.items() <= five.items()):
                raise VerificationError("при масштабировании в раннем замере изменился состав оставшихся реплик")
            if cpu_control and one != last:
                raise VerificationError("при возврате к одной реплике раннего замера не сохранилась исходная реплика")
            for stage in (one, three, five, last):
                for pod, uid in stage.items():
                    if uids_by_pod.setdefault(pod, uid) != uid or pods_by_uid.setdefault(uid, pod) != pod:
                        raise VerificationError("идентификатор ранней реплики изменился")
            archived = archived_history(directory, one | three | five)
            if directory == work and not check_replica_history(archived[next(iter(one))], before):
                raise VerificationError("в полном журнале API отсутствует успешный начальный проход")
            for pod, log in archived.items():
                if pod in logs:
                    check_history_prefix(logs[pod], log)
                logs[pod] = log
            previous = last
    except (OSError, ValueError):
        raise VerificationError("не удалось прочитать частный журнал раннего замера") from None
    if previous != {api_pod: process[0]}:
        raise VerificationError("Newman не совпал с репликой после раннего замера")
    return logs


def verify_history(context, api_pod, process, before, history_work=None):
    archives = early_history(history_work, api_pod, process, before) if history_work is not None else {}
    history = kubectl(context, "чтение полного журнала API", "logs", api_pod, "-c", "kaname")
    if not history.strip():
        raise VerificationError("журнал действующей реплики пуст")
    if archives and not has_boot_posture(history):
        raise VerificationError("журнал действующей реплики не содержит запись запуска")
    archived_count = len(archives)
    if api_pod in archives:
        check_history_prefix(archives.pop(api_pod), history)
    logs = [*archives.values(), history]
    registrations, confirmations = registration_overlap_counts("\n".join(logs))
    print(f"Число завершённых во время успешных периодических проходов регистраций — {registrations}, "
          f"подтверждений адреса — {confirmations}.", flush=True)
    check_history(logs[0], before, other_logs=logs[1:])
    if api_process(context, api_pod, unrestarted=history_work is not None) != process:
        raise VerificationError("процесс Kaname сменился за время сверки")
    if archived_count:
        print(f"Проверены сохранённые журналы ранних реплик — {archived_count}.")
    print("Журнал содержит стартовый проход и подтверждает отсутствие отказов p8_backfill, "
          "ошибок SQLSTATE 54000 и отказов обхода rsab_reconciler.")


def verify(context, api_pod, pg_pod, history_only=False, history_work=None):
    process = api_process(context, api_pod, unrestarted=history_work is not None)
    before = snapshot(context, pg_pod)
    if history_only:
        verify_history(context, api_pod, process, before, history_work)
        return
    if before.active < MIN_ACTIVE:
        raise VerificationError(f"после Newman активных выдач {before.active}, требуется не менее {MIN_ACTIVE}")
    print(f"Снимок CNPG после Newman: {before.active} активных выдач на {before.sampled_at.isoformat()}", flush=True)

    deadline = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < deadline:
        log = kubectl(
            context, "чтение журнала API", "logs", api_pod, "-c", "kaname",
            "--since-time=" + before.sampled_at.isoformat(),
        )
        census = find_census(log, before)
        if census is not None:
            started, ended = census
            after = snapshot(context, pg_pod)
            if after.sampled_at < ended or (after.active, after.fingerprint) != (before.active, before.fingerprint):
                raise VerificationError("состав активных выдач или часы CNPG изменились за время сверки")
            verify_history(context, api_pod, process, before)
            if time.monotonic() >= deadline:
                break
            print(f"Фоновая сверка свела {before.active} из {before.active} активных выдач, "
                  f"отказов и отложенных выдач 0 ({started.isoformat()} — {ended.isoformat()})")
            return
        time.sleep(min(POLL_SECONDS, max(0, deadline - time.monotonic())))
    raise VerificationError(f"за {WAIT_SECONDS} с не завершился ни один подтверждённый проход после снимка Newman")


def main():
    if sys.argv[1:] == ["--kind-census"]:
        try:
            summary = verify_kind_census(json.load(sys.stdin))
            if summary is None:
                return 75  # EX_TEMPFAIL only while waiting for a startup observation.
            print(json.dumps(summary, separators=(",", ":")))
        except (VerificationError, json.JSONDecodeError) as error:
            print(f"Проверка истории пересчёта не прошла. {error}", file=sys.stderr)
            return 1
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--api-pod", required=True)
    parser.add_argument("--pg-pod", required=True)
    parser.add_argument("--history-only", action="store_true")
    parser.add_argument("--early-history-workdir", type=Path)
    args = parser.parse_args()
    if args.early_history_workdir is not None and not args.history_only:
        parser.error("--early-history-workdir requires --history-only")
    try:
        verify(args.context, args.api_pod, args.pg_pod, args.history_only, args.early_history_workdir)
    except VerificationError as error:
        print(f"Проверка фоновой сверки не прошла. {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
