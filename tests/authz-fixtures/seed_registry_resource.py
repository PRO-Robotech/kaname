#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""kaname#1033: ресурс registry через владельца модуля; делегирование не создаётся."""
from __future__ import annotations

import argparse
import datetime
import fcntl
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import urllib.parse
from http.client import BadStatusLine, HTTPException

import seed_own_stand as own

ROOT = pathlib.Path(__file__).resolve().parents[2]
KEYS = ("gdRegistryId", "gdRegistryProjectId", "escRoleEdit", "escGroupEdit")
PROTO = "kaname/cloud/iam/v1/internal_iam_service.proto"
SERVICE = "kaname.cloud.iam.v1.InternalIAMService/"
# grpcurl v1.9.3 exits with 64 + gRPC code for a non-OK server status.
GRPC_FAILURE_STATUSES = (
    "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND",
    "ALREADY_EXISTS", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION",
    "ABORTED", "OUT_OF_RANGE", "UNIMPLEMENTED", "INTERNAL", "UNAVAILABLE", "DATA_LOSS",
    "UNAUTHENTICATED",
)


def grpc_status(returncode):
    if returncode == 0:
        return "OK"
    index = returncode - 65
    if 0 <= index < len(GRPC_FAILURE_STATUSES):
        return GRPC_FAILURE_STATUSES[index]
    return "NO_STATUS"


def required(values, key):
    value = values.get(key)
    if not isinstance(value, str) or not value:
        raise own.Unmet("нет условия машинного посева: " + key)
    return value


def await_full_stand_role_projections(log):
    projections = {"перепись пересчёта проекции глаголов роли",
                   "перепись пересчёта проекции сегментов правила"}
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        completed = set()
        try:
            with log.open(encoding="utf-8") as stream:
                for line in stream:
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    message = record.get("msg") if isinstance(record, dict) else None
                    if not isinstance(message, str) or message not in projections:
                        continue
                    if (record.get("completed") is True and record.get("roles_failed") == 0
                            and type(record.get("roles_examined")) is int and record["roles_examined"] > 0
                            and record["roles_examined"] == record.get("roles_reseeded")):
                        completed.add(message)
        except FileNotFoundError:
            pass
        if completed == projections:
            return
        time.sleep(0.25)
    raise own.Finding("стартовые проекции ролей Registry не завершились за 90 секунд")


def read_preparation_json(http, url, token, timeout=5):
    try:
        return http.json_ask(url, token=token, timeout=timeout)
    except (own.Unmet, HTTPException):
        raise own.Unmet("API подготовки Registry недоступен") from None
    except (own.Finding, ValueError):
        raise own.Finding("Для подготовки Registry требуется JSON-ответ API") from None


def prepare_full_stand(args, http, public, pki, token, account):
    if not re.fullmatch(r"acc[0-9a-hjkmnp-tv-z]{17}", account):
        raise own.Finding("неверная форма идентификатора аккаунта Registry")
    # Точную выдачу и её материализацию проверяем через API этого аккаунта.
    await_full_stand_role_projections(args.prepare_full_stand)
    try:
        boot = own.mint_bootstrap(pki, "localhost", 9091)
    except (own.Unmet, own.Finding, OSError, ValueError, subprocess.TimeoutExpired):
        raise own.Unmet("стенд не выпустил удостоверение для подготовки Registry") from None

    def read(path, access_token, **query):
        url = public + "/iam/v1/" + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        code, body = read_preparation_json(http, url, access_token)
        if code != 200 or not isinstance(body, dict) or body.get("nextPageToken"):
            raise own.Finding(f"подготовка Registry: ответ API неполон, HTTP={code}")
        return body

    systems = read("accounts", boot, filter='name="system"', pageSize=2).get("accounts", [])
    if len(systems) != 1 or systems[0].get("name") != "system" or not systems[0].get("id"):
        raise own.Finding("системный аккаунт модуля Registry не подтверждён")
    system = systems[0]["id"]
    if account == system:
        raise own.Finding("цель выдачи Registry должна быть аккаунтом фикстуры")
    actors = read("serviceAccounts", boot, accountId=system, filter='name="kacho-registry"',
                  pageSize=2).get("serviceAccounts", [])
    if (len(actors) != 1 or actors[0].get("accountId") != system
            or actors[0].get("name") != "kacho-registry" or actors[0].get("enabled") is not True
            or not re.fullmatch(r"sva[0-9a-hjkmnp-tv-z]{17}", actors[0].get("id", ""))):
        raise own.Finding("служебная учётка Registry не подтверждена в системном аккаунте")
    actor = actors[0]["id"]
    try:
        role = own.builtin_role_id(http, public, token, "iam.account.admin")
    except (own.Unmet, HTTPException):
        raise own.Unmet("каталог встроенных ролей Registry недоступен") from None
    except (own.Finding, ValueError):
        raise own.Finding("встроенная роль для Registry не подтверждена") from None
    expected = {"subjects": [{"type": "SUBJECT_TYPE_SERVICE_ACCOUNT", "id": actor}],
                "roleId": role, "scopeType": "iam.account", "scopeId": account,
                "target": {"allInScope": {}}, "status": "ACTIVE"}
    bindings = read("accessBindings", token, accountId=account, filter=f'subject="{actor}"',
                    pageSize=1000).get("accessBindings", [])
    existing = [binding for binding in bindings
                if all(binding.get(key) == value for key, value in expected.items())
                and not binding.get("expiresAt")]
    if len(existing) > 1:
        raise own.Finding("найдено несколько одинаковых выдач Registry")
    if existing:
        binding_id = required(existing[0], "id")
    else:
        try:
            binding_id = own.grant_role(http, public, token, actor, role, "iam.account", account)
        except (own.Unmet, HTTPException):
            raise own.Unmet("API выдачи Registry на аккаунт фикстуры недоступен") from None
        except (own.Finding, ValueError):
            raise own.Finding("штатный API отклонил выдачу Registry на аккаунт фикстуры") from None

    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        binding = read("accessBindings/" + binding_id, token)
        if any(binding.get(key) != value for key, value in expected.items()) or binding.get("expiresAt"):
            raise own.Finding("штатный API не подтвердил точную выдачу Registry")
        if binding.get("materializedAt"):
            print("registry fixture: account-scoped Grant confirmed and materialized")
            return 0
        time.sleep(0.25)
    raise own.Finding("выдача Registry не материализовалась за 30 секунд")


def prepare_ceremony_stand(args, http, public, pki, values):
    account = required(values, "accountAId")
    token = required(values, "jwtAccountAdminA")
    ceremony_account = required(values, "ceremonyAccountId")
    ceremony_owner = required(values, "ceremonyUserId")
    ceremony_token = required(values, "jwtHumanCeremonyStepUp")
    if (ceremony_account == account
            or not re.fullmatch(r"acc[0-9a-hjkmnp-tv-z]{17}", ceremony_account)):
        raise own.Finding("подготовка Registry: требуется отдельный аккаунт церемонии")
    code, person = read_preparation_json(http, public + "/iam/v1/me", ceremony_token)
    if (code != 200 or not isinstance(person, dict) or person.get("subject") != "user:" + ceremony_owner
            or person.get("systemAdmin", False) is not False):
        raise own.Finding("подготовка Registry: обычный человек церемонии не подтверждён")
    code, row = read_preparation_json(http, public + "/iam/v1/accounts/" + ceremony_account, ceremony_token)
    if (code != 200 or not isinstance(row, dict) or row.get("id") != ceremony_account
            or row.get("ownerUserId") != ceremony_owner):
        raise own.Finding("подготовка Registry: личный аккаунт церемонии не подтверждён")

    # План ставит модуль в оба аккаунта. Первый RegisterResource GDU отдельно
    # требует обычную выдачу на том аккаунте, где владелец заведёт проект.
    prepare_full_stand(args, http, public, pki, token, account)
    return prepare_full_stand(args, http, public, pki, ceremony_token, ceremony_account)


def intent(values):
    account, project = required(values, "accountAId"), required(values, "projectA1Id")
    for prefix, value in (("acc", account), ("prj", project)):
        if not re.fullmatch(prefix + r"[0-9a-hjkmnp-tv-z]{17}", value):
            raise own.Finding("неверная форма идентификатора родителя")
    # Идентификатор выдаёт сам владелец фикстуры и сохраняет ДО отправки.
    # Повтор читает то же намерение, а не подставляет случайный объект при отказе.
    rid = "reg" + "".join(secrets.choice("0123456789abcdefghjkmnpqrstvwxyz") for _ in range(17))
    return {"subjectId": "project:" + project, "relation": "project",
            "object": "registry_registry:" + rid, "parentProjectId": project,
            "parentAccountId": account,
            "parentChain": ["project:" + project, "account:" + account],
            "sourceVersion": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")}


def validate_intent(row, values):
    expected = intent(values)
    for key in ("subjectId", "relation", "parentProjectId", "parentAccountId", "parentChain"):
        if row.get(key) != expected[key]:
            raise own.Finding("сохранённое намерение расходится с родителями: " + key)
    if not re.fullmatch(r"registry_registry:reg[0-9a-hjkmnp-tv-z]{17}", row.get("object", "")):
        raise own.Finding("сохранённое намерение не содержит идентификатор владельца")
    try:
        stamp = datetime.datetime.fromisoformat(row["sourceVersion"].replace("Z", "+00:00"))
        if stamp.tzinfo is None or stamp.timestamp() <= 0:
            raise ValueError()
    except (KeyError, TypeError, ValueError):
        raise own.Finding("сохранённое намерение не содержит sourceVersion") from None


def issuer_rejected(proc):
    # Только ответ сервера о клиентском издателе ПОСЛЕ проверки самого сервера.
    # Таймаут grpcurl скрывает TLS alert и сам доказательством отказа не является.
    return (proc.returncode != 0
            and re.search(r"^Verification: OK$", proc.stderr, re.MULTILINE) is not None
            and "alert unknown ca" in proc.stderr.lower()
            and "SSL alert number 48" in proc.stderr)


class Registrar:
    def __init__(self, pki, address):
        if not shutil.which("grpcurl"):
            raise own.Unmet("нет grpcurl")
        for name in ("ca.crt", "registry.crt", "registry.key"):
            if not (pki / name).is_file():
                raise own.Unmet("нет листа владельца registry: " + name)
        self.args = ["grpcurl", "-cacert", str(pki / "ca.crt"),
                     "-cert", str(pki / "registry.crt"), "-key", str(pki / "registry.key"),
                     "-max-time", "20", "-import-path", str(ROOT / "proto"),
                     "-import-path", str(own.module_proto_root()), "-proto", PROTO]
        self.address = address
        self.persisted_intent = False
        self.registration_ordinal = 0

    def request(self, method, body):
        try:
            proc = subprocess.run(self.args + ["-d", json.dumps(body), self.address, SERVICE + method],
                                  capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            raise own.Unmet("внутренний слушатель не ответил") from None
        return proc

    def call(self, method, body):
        status = "NO_STATUS"
        try:
            proc = self.request(method, body)
            status = grpc_status(proc.returncode)
        finally:
            if method == "RegisterResource":
                self.registration_ordinal += 1
                if self.registration_ordinal > 1:
                    phase = "identical-replay"
                else:
                    phase = "persisted-intent" if self.persisted_intent else "fresh"
                print(f"registry registration: phase={phase} ordinal={self.registration_ordinal} "
                      f"grpc_status={status}", flush=True)
        if proc.returncode:
            error = proc.stderr.lower()
            if any(word in error for word in ("connection refused", "no such host", "context deadline", "code: unavailable")):
                raise own.Unmet("внутренний слушатель или источник вердикта недоступен, grpc_status=" + status)
            # Не печатаем сырой ответ, ключи или адреса.
            raise own.Finding(method + ": отказ владельцу registry, grpc_status=" + status)
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError:
            raise own.Finding(method + ": ответ не JSON") from None

    def issuer_refusal(self):
        hostname = urllib.parse.urlsplit("//" + self.address).hostname
        if not hostname:
            raise own.Unmet("TLS контроль не получил имя сервера")
        try:
            ipaddress.ip_address(hostname)
            verify = "-verify_ip"
        except ValueError:
            verify = "-verify_hostname"
        def argument(flag):
            return self.args[self.args.index(flag) + 1]
        command = ["openssl", "s_client", "-connect", self.address,
                   "-CAfile", argument("-cacert"), "-cert", argument("-cert"),
                   "-key", argument("-key"), "-verify_return_error", verify, hostname,
                   "-servername", hostname, "-alpn", "h2", "-brief", "-ign_eof"]
        try:
            proc = subprocess.run(command, input="", capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            raise own.Unmet("TLS контроль не получил ответ сервера") from None
        return issuer_rejected(proc)

    def refused(self, row, tls=False):
        proc = self.request("RegisterResource", row)
        message = proc.stderr.lower()
        if tls:
            dial_failed = (proc.returncode == 1 and "failed to dial target host" in message
                           and ("context deadline exceeded" in message
                                or ("tls" in message and "certificate" in message)))
            matches = dial_failed and self.issuer_refusal()
        else:
            matches = any(code in message for code in ("code: permissiondenied", "code: unauthenticated"))
        if proc.returncode == 0 or not matches:
            raise own.Finding("отрицательный контроль регистрации не получил свой отказ")
        if tls:
            print("registry TLS negative: server verified; remote client issuer alert unknown_ca (48)")


def live_refusals(registrar, row, pki):
    """Та же цель и исправный близнец до и после каждой отрицательной подачи."""
    failures = []
    def paired(other, body, tls=False):
        label = "client-issuer" if tls else body["object"].split(":", 1)[0]
        try:
            prove(registrar, row)
        except (own.Finding, own.Unmet) as error:
            failures.append((type(error), label + ": lawful before: " + str(error)))
            return
        try:
            other.refused(body, tls=tls)
        except (own.Finding, own.Unmet) as error:
            failures.append((type(error), label + ": negative: " + str(error)))
        try:
            prove(registrar, row)
        except (own.Finding, own.Unmet) as error:
            failures.append((type(error), label + ": lawful after: " + str(error)))

    # Доверенный лист службы не является объявленной личностью писателя registry.
    without_identity = Registrar(pki, registrar.address)
    without_identity.args = [str(pki / "srv.crt") if value == str(pki / "registry.crt")
                             else str(pki / "srv.key") if value == str(pki / "registry.key")
                             else value for value in without_identity.args]
    paired(without_identity, row)
    foreign = dict(row, object="vpc_network:net" + row["object"].split(":", 1)[1][3:])
    paired(registrar, foreign)
    # Другая CA действительно подписывает лист с тем же SAN; серверу доверяем
    # по прежней CA. Отказ проверяет клиентского издателя, не серверный TLS.
    with tempfile.TemporaryDirectory(prefix="registry-issuer-") as directory:
        other = pathlib.Path(directory)
        shutil.copyfile(pki / "ca.crt", other / "ca.crt")
        ext = other / "leaf.ext"
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                       "extendedKeyUsage=clientAuth\nsubjectAltName=URI:spiffe://kaname.local/ns/kaname/sa/kacho-registry\n")
        commands = [
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=untrusted-fixture-issuer", "-keyout", str(other / "issuer.key"), "-out", str(other / "issuer.crt")],
            ["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=kacho-registry",
             "-keyout", str(other / "registry.key"), "-out", str(other / "leaf.csr")],
            ["openssl", "x509", "-req", "-in", str(other / "leaf.csr"), "-CA", str(other / "issuer.crt"),
             "-CAkey", str(other / "issuer.key"), "-CAcreateserial", "-days", "1", "-extfile", str(ext),
             "-out", str(other / "registry.crt")],
        ]
        for command in commands:
            result = subprocess.run(command, capture_output=True, timeout=30)
            if result.returncode:
                raise own.Unmet("не удалось выпустить отрицательный клиентский лист")
        paired(Registrar(other, registrar.address), row, tls=True)
    if failures:
        kind = own.Unmet if any(kind is own.Unmet for kind, _ in failures) else own.Finding
        raise kind("; ".join(message for _, message in failures))
    print("registry live negatives: unrecognized identity, foreign module type, wrong issuer refused; paired positives passed")


def prove(registrar, row):
    # Повтор того же intent обязан быть идемпотентным.
    for _ in range(2):
        registrar.call("RegisterResource", row)
    for subject, allowed in ((row["subjectId"], True),
                             ("project:prj" + "0" * 17, False)):
        response = registrar.call("Check", {"subjectId": subject, "relation": row["relation"],
                                            "object": row["object"], "consistency": "HIGHER_CONSISTENCY"})
        if response.get("allowed", False) is not allowed:
            raise own.Finding("реестр не доказал точное родительство")
    return {KEYS[0]: row["object"].split(":", 1)[1], KEYS[1]: row["parentProjectId"]}


def run(args):
    env_file, pki, ledger = pathlib.Path(args.env_file), pathlib.Path(args.pki), pathlib.Path(args.ledger)
    if not env_file.is_file():
        raise own.Unmet("машинный посев ещё не записал окружение")
    values = {item["key"]: item.get("value") for item in json.loads(env_file.read_text())["values"]
              if item.get("enabled", True)}
    token, public = required(values, "jwtAccountAdminA"), required(values, "ownRestBaseUrl")
    project = required(values, "projectA1Id")
    account = required(values, "accountAId")
    if args.prepare_full_stand is not None and (public != "https://localhost:9098"
                                                or args.grpc_addr != "localhost:9091"):
        raise own.Unmet("подготовка Registry требует локальных слушателей стенда CI")
    http = own.Http(pki)
    project_url = public + "/iam/v1/projects/" + project
    if args.prepare_full_stand is not None:
        code, body = read_preparation_json(http, project_url, token, timeout=30)
    else:
        code, body = http.json_ask(project_url, token=token)
    if code != 200 or not isinstance(body, dict) or body.get("accountId") != account:
        raise own.Finding("проект не подтвердил свой аккаунт")
    if args.prepare_full_stand is not None:
        return prepare_ceremony_stand(args, http, public, pki, values)
    registrar = Registrar(pki, args.grpc_addr)
    roles = {}
    for key, name in (("escRoleEdit", "iam.role.edit"), ("escGroupEdit", "iam.group.edit")):
        role_id = own.builtin_role_id(http, public, token, name)
        # Коллекция также вычисляет эти идентификаторы; сверяем с живым каталогом.
        if role_id != "rol" + hashlib.md5(name.encode(), usedforsecurity=False).hexdigest()[:17]:
            raise own.Finding("идентификатор роли коллекции расходится с живым каталогом")
        roles[key] = role_id
    ledger.parent.mkdir(parents=True, exist_ok=True)
    lock_fd = os.open(str(ledger) + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(lock_fd, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise own.Unmet("посев registry уже занят") from None
        registrar.persisted_intent = ledger.exists()
        if registrar.persisted_intent:
            row = json.loads(ledger.read_text())
        else:
            if any(values.get(key) for key in KEYS[:2]):
                raise own.Finding("окружение называет registry без намерения владельца")
            row = intent(values)
            fd = os.open(ledger, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as out:
                json.dump(row, out)
                out.flush()
                os.fsync(out.fileno())
        validate_intent(row, values)
        live_refusals(registrar, row, pki)
        patch = prove(registrar, row)
        patch.update(roles)
        for key in KEYS:
            if values.get(key) and values[key] != patch[key]:
                raise own.Finding("окружение расходится с ресурсом владельца: " + key)
        own.write_env(patch, env_file, env_file)
    print("registry seed: регистрация и повтор приняты; точное родительство доказано; ключей записано 4")
    return 0


def self_test():
    import yaml
    from types import SimpleNamespace
    from unittest.mock import Mock, call, patch

    fixture = yaml.safe_load((ROOT / "tests/authz-fixtures/registry-own-stand-fixture.yaml").read_text())
    assert fixture["module"] == "registry" and fixture["revision"] > 0
    resource = next(item for item in fixture["resources"] if item["name"] == "registries")
    assert resource["objectType"] == "registry_registry"
    assert {"get", "update", "delete"} <= {item["name"] for item in resource["verbs"]}
    assert fixture["seed"]["serviceAccounts"][0]["name"] == "kacho-registry"
    assert fixture["seed"]["joins"][0]["group"]["name"] == "module-relation-writers"
    values = {"accountAId": "acc" + "1" * 17, "projectA1Id": "prj" + "2" * 17}
    row = intent(values)
    validate_intent(row, values)
    # Сверяем структурное ребро с канонической моделью, а не с собственным fake.
    model = (ROOT / "internal/authzmodel/fga_model.fga").read_text()
    registry_model = model.split("\ntype registry_registry\n", 1)[1].split("\ntype ", 1)[0]
    assert row["relation"] == "project"
    assert "define " + row["relation"] + ": [project]" in registry_model
    count = 4

    public, pki = "https://localhost:9098", pathlib.Path("fixture-pki")
    ceremony = {**values, "jwtAccountAdminA": "machine", "ceremonyAccountId": "acc" + "3" * 17,
                "ceremonyUserId": "usr" + "4" * 17, "jwtHumanCeremonyStepUp": "human"}
    ceremony_account = ceremony["ceremonyAccountId"]
    person = {"subject": "user:" + ceremony["ceremonyUserId"]}
    account = {"id": ceremony_account, "ownerUserId": ceremony["ceremonyUserId"]}
    for overrides, whoami, tenant, allowed in (
            ({}, person, account, True),
            ({"ceremonyAccountId": values["accountAId"]}, person, account, False),
            ({}, {"subject": "user:" + "usr" + "5" * 17}, account, False),
            ({}, {**person, "systemAdmin": True}, account, False),
            ({}, person, {**account, "ownerUserId": "usr" + "5" * 17}, False)):
        args = SimpleNamespace()
        http = SimpleNamespace(json_ask=Mock(side_effect=[(200, whoami), (200, tenant)]))
        with patch(__name__ + ".prepare_full_stand", return_value=0) as grant:
            try:
                result = prepare_ceremony_stand(args, http, public, pki, ceremony | overrides)
            except own.Finding:
                assert not allowed
                grant.assert_not_called()
            else:
                assert allowed and result == 0
                assert http.json_ask.call_args_list == [
                    call(public + "/iam/v1/me", token="human", timeout=5),
                    call(public + "/iam/v1/accounts/" + ceremony_account, token="human", timeout=5)]
                assert grant.call_args_list == [
                    call(args, http, public, pki, "machine", values["accountAId"]),
                    call(args, http, public, pki, "human", ceremony_account)]
        count += 1

    for error_type, outcome_type, message in (
            (own.Unmet, own.Unmet, "API подготовки Registry недоступен"),
            (BadStatusLine, own.Unmet, "API подготовки Registry недоступен"),
            (own.Finding, own.Finding, "Для подготовки Registry требуется JSON-ответ API"),
            (ValueError, own.Finding, "Для подготовки Registry требуется JSON-ответ API")):
        for completed_reads in ([], [(200, person)]):
            http = SimpleNamespace(json_ask=Mock(side_effect=[
                *completed_reads, error_type("untrusted response detail")]))
            with patch(__name__ + ".prepare_full_stand") as grant:
                try:
                    prepare_ceremony_stand(SimpleNamespace(), http, public, pki, ceremony)
                except outcome_type as error:
                    assert str(error) == message and error.__suppress_context__
                else:
                    raise AssertionError("identity read unexpectedly reached grant preparation")
                grant.assert_not_called()
            count += 1

    for key in ("relation", "parentChain", "parentProjectId", "parentAccountId", "object", "sourceVersion"):
        bad = dict(row)
        bad[key] = ""
        try:
            validate_intent(bad, values)
        except own.Finding:
            count += 1
        else:
            raise AssertionError("не замечено повреждение " + key)

    class Fake:
        def __init__(self, failure=""):
            self.failure, self.calls = failure, []

        def call(self, method, body):
            self.calls.append(method)
            if method == "RegisterResource" and self.failure == "registration":
                raise own.Finding("denied")
            if method == "Check":
                assert body["relation"] == row["relation"]
                return {"allowed": self.failure == "wide" or (self.failure != "absent" and body["subjectId"] == row["subjectId"])}
            return {}

    fake = Fake()
    assert prove(fake, row)[KEYS[1]] == values["projectA1Id"]
    assert fake.calls == ["RegisterResource", "RegisterResource", "Check", "Check"]
    count += 1
    for failure in ("registration", "wide", "absent"):
        try:
            prove(Fake(failure), row)
        except own.Finding:
            count += 1
        else:
            raise AssertionError("ложный proof: " + failure)
    for code, message, tls, expected in (
            (1, "Code: PermissionDenied", False, True),
            (1, "Failed to dial target host: remote error: tls: bad certificate", True, True),
            (0, "", False, False),
            (1, "Code: Unavailable", False, False),
            (1, "connection refused", True, False),
            (78, "Code: Unavailable", True, False),
            (1, "Could not parse request data", True, False)):
        probe = Registrar.__new__(Registrar)
        probe.request = lambda *_: SimpleNamespace(returncode=code, stderr=message)
        probe.issuer_refusal = lambda: True
        accepted = True
        try:
            probe.refused(row, tls=tls)
        except own.Finding:
            accepted = False
        assert accepted is expected, "не тот класс отрицательного ответа"
        count += 1
    for code, message, expected in (
            (78, "Code: Unavailable", own.Unmet),
            (71, "Code: PermissionDenied", own.Finding)):
        probe = Registrar.__new__(Registrar)
        probe.request = lambda *_: SimpleNamespace(returncode=code, stderr=message, stdout="")
        try:
            probe.call("Check", row)
        except expected:
            count += 1
        else:
            raise AssertionError("не тот класс отказа положительной проверки")
    good_tls = "Verification: OK\ntlsv1 alert unknown ca: SSL alert number 48\n"
    for code, message, expected in (
            (1, good_tls, True),
            (0, good_tls, False),
            (1, "tlsv1 alert unknown ca: SSL alert number 48", False),
            (1, "Verification: OK\ncontext deadline exceeded", False),
            (1, "Verification: OK\nCode: Unavailable", False),
            (1, "Verification: OK\nconnection refused", False),
            (1, "Verification error: self-signed certificate\nSSL alert number 48", False),
            (1, "Could not open file or uri for loading client certificate", False)):
        assert issuer_rejected(SimpleNamespace(returncode=code, stderr=message)) is expected
        count += 1
    print("registry seed self-test: passed=" + str(count) + " failed=0")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pki", default=str(ROOT / ".stand/pki"))
    parser.add_argument("--grpc-addr", default="localhost:9091")
    parser.add_argument("--env-file", default=str(ROOT / "tests/newman/environments/local.postman_environment.json"))
    parser.add_argument("--ledger", default=str(ROOT / ".stand/run/registry-intent.json"))
    parser.add_argument("--prepare-full-stand", type=pathlib.Path, metavar="LOG",
                        help="подготовить Grant Registry для машинного аккаунта и аккаунта церемонии в CI")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--minted-keys", action="store_true")
    parser.add_argument("--minted-surface", action="store_true")
    args = parser.parse_args()
    if args.minted_keys:
        print("\n".join(KEYS))
        return 0
    if args.minted_surface:
        print(own.MINTED_SURFACE)
        return 0
    try:
        return self_test() if args.self_test else run(args)
    except own.Unmet as error:
        print("УСЛОВИЕ НЕ СОЗДАНО: " + str(error))
        return 75
    except (own.Finding, OSError, ValueError) as error:
        print("НАХОДКА: " + str(error))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
