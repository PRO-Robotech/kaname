#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Assert the periodic p8 pass covers the settled own entry fixture population."""

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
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

# Match the population of ListActiveBindingIDsChunk in the production adapter.
# clock_timestamp() timestamps the snapshot result after reading the population.
SNAPSHOT_SQL = """
SELECT json_build_object(
    'time', to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'active', count(*),
    'fingerprint', encode(sha256(convert_to(coalesce(json_agg(id ORDER BY id)::text, '[]'), 'UTF8')), 'hex')
)
FROM kaname.access_bindings
WHERE status = 'ACTIVE' AND id > '';
"""


class VerificationError(Exception):
    pass


def timestamp(value):
    if not isinstance(value, str):
        raise VerificationError("в свидетельстве отсутствует метка времени")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise VerificationError("не удалось разобрать метку времени") from None
    if parsed.tzinfo is None:
        raise VerificationError("в метке времени отсутствует часовой пояс")
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class Snapshot:
    sampled_at: datetime
    active: int
    fingerprint: str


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
    row = parse_object(raw, "снимок активных выдач CNPG")
    active, fingerprint = row.get("active"), row.get("fingerprint")
    if type(active) is not int or active < 0 or not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise VerificationError("снимок CNPG не содержит корректной переписи выдач")
    return Snapshot(timestamp(row.get("time")), active, fingerprint)


def api_process(context, api_pod):
    raw = kubectl(context, "чтение состояния API", "get", "pod", api_pod, "-o", "json")
    pod = parse_object(raw, "состояние пода API")
    uid = pod.get("metadata", {}).get("uid")
    containers = [status for status in pod.get("status", {}).get("containerStatuses", []) if status.get("name") == "kaname"]
    if len(containers) != 1 or not uid or not containers[0].get("containerID") or containers[0].get("ready") is not True:
        raise VerificationError("не найден один готовый процесс Kaname для сверки")
    return uid, containers[0]["containerID"]


def reconciliation_events(log):
    for line in log.splitlines():
        if "p8_backfill" not in line and "rsab_reconciler" not in line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict) and row.get("component") in ("p8_backfill", "rsab_reconciler"):
            yield row


def check_history(log, baseline):
    # The selector sweep runs separately from p8. It can hit the same limit
    # under load even if a later settled pass completes.
    startup = False
    for row in reconciliation_events(log):
        if "SQLSTATE 54000" in str(row.get("err", "")):
            raise VerificationError("в журнале пересчёта привязок обнаружен SQLSTATE 54000")
        if (row["component"] == "p8_backfill" and row.get("trigger") == "startup" and
                row.get("msg") == CENSUS and timestamp(row.get("time")) <= baseline.sampled_at):
            startup = True
    if not startup:
        raise VerificationError("в полном журнале API отсутствует успешный начальный проход")


def find_census(log, baseline):
    for row in reconciliation_events(log):
        if row["component"] != "p8_backfill":
            continue
        message = row.get("msg")
        if message not in (CENSUS, CENSUS_FAILED, PASS_FAILED):
            continue
        ended = timestamp(row.get("time"))
        if ended <= baseline.sampled_at or row.get("trigger") == "startup":
            continue
        if message == PASS_FAILED:
            raise VerificationError("периодический проход отказал до начала обхода")
        if row.get("trigger") != "periodic":
            raise VerificationError("в переписи отсутствует признак периодического прохода")
        started = timestamp(row.get("started_at"))
        if started <= baseline.sampled_at:
            continue
        if started > ended:
            raise VerificationError("перепись завершилась раньше начала обхода")

        counters = [row.get(key) for key in (
            "bindings_examined", "bindings_reconciled", "bindings_failed", "bindings_deferred", "chunks",
        )]
        if any(type(count) is not int or count < 0 for count in counters):
            raise VerificationError("перепись не содержит всех корректных счётчиков обхода")
        examined, reconciled, failed, deferred, chunks = counters
        if (message != CENSUS or row.get("level") != "INFO" or "err" in row or
                row.get("failed_bindings") not in (None, []) or chunks == 0 or failed or deferred or
                examined != baseline.active or reconciled != baseline.active):
            raise VerificationError(
                f"полный проход не подтвердился: в базе {baseline.active}, проверено {examined}, "
                f"сведено {reconciled}, отказов {failed}, отложено {deferred}, страниц {chunks}"
            )
        return started, ended
    return None


def verify(context, api_pod, pg_pod):
    process = api_process(context, api_pod)
    before = snapshot(context, pg_pod)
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
            check_history(kubectl(context, "чтение полного журнала API", "logs", api_pod, "-c", "kaname"), before)
            if api_process(context, api_pod) != process:
                raise VerificationError("процесс Kaname сменился за время сверки")
            if time.monotonic() >= deadline:
                break
            print("Журнал содержит стартовый проход. За весь прогон обе сверки прошли без SQLSTATE 54000.")
            print(f"Фоновая сверка свела {before.active} из {before.active} активных выдач, "
                  f"отказов и отложенных выдач 0 ({started.isoformat()} — {ended.isoformat()})")
            return
        time.sleep(min(POLL_SECONDS, max(0, deadline - time.monotonic())))
    raise VerificationError(f"за {WAIT_SECONDS} с не завершился ни один подтверждённый проход после снимка Newman")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--api-pod", required=True)
    parser.add_argument("--pg-pod", required=True)
    args = parser.parse_args()
    try:
        verify(args.context, args.api_pod, args.pg_pod)
    except VerificationError as error:
        print(f"Проверка фоновой сверки не прошла. {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
