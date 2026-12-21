#!/usr/bin/env python3

# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""ПОСЕВ ЛИЧНОСТЕЙ БЕЗ ПАРОЛЯ С КЛЮЧОМ ДОСТУПА на стенде посадки `own`.

ПРЕДМЕТ. «Дано» позиции FP-12 приёмки заведения первого пароля
(`docs/engineering/acceptance/first-password-from-a-live-session.md`, kaname#213):
«личность без пароля с ключом и фикстурой-аутентификатором, вошедшая ключом».
Кейс `IAM-LOGINLANE-OK-FP12-KEY-PERSON-ENROLLS-PASSWORD` набора
`kaname-login-lane` входит ключом сам — посев кладёт ему человека и ключ и
больше ничего (`MINTED_KEYS`).

ЛИЧНОСТЕЙ ДВЕ, И КАЖДАЯ — СВОЕГО НАБОРА (kaname#643). Вторая — «Дано» полосы
«личность без пароля» приёмки входа ключом (`passwordless-login-with-access-key.md`,
§5 преамбула: «записью»): Ф13-19, Ф13-22, Ф13-23 и Ф13-25 набора ключей доступа
(`kaname-access-keys`). Одной личности на оба набора не хватает by construction:
FP-12 заводит ей пароль, и после прогона полосы входа она уже не «без пароля», а
Ф13-25 заводит пароль восстановлением. Набор ключей доступа идёт после полосы
входа, поэтому у каждого своя личность, свои ключи окружения — по приставке
(`PREFIXES`), — и посев одной не трогает другую.

ПОДГОТОВКА ДО АКТИВАЦИИ. Init Job kind-стенда кладёт `ACTIVE` личность без
строки пароля в форме «после переноса» с одним начальным ключом. После активации
посев пользуется теми же глаголами, что и набор. Человек входит начальным ключом,
подтверждает адрес кодом из письма и получает токен церемонией под новым свежим
входом. Затем регистрирует ключ набора на собственном фронте и отзывает начальный.
В перечне остаётся ровно зарегистрированный ключ, вход паролем отвергается.
Ключом набора впервые входит сам кейс: счётчик его первого предъявления — `1`.
Оба ключа используют материал подставного аутентификатора набора (`_KEYS`).

ИСХОДЫ — ТРИ, И ОНИ РАЗЛИЧАЮТСЯ КОДОМ:

    0  — человек с ключом и без пароля лежит, окружение записано;
    1  — НАХОДКА: глагол ответил не по контракту там, где посев предъявил всё
         требуемое (вход, подтверждение адреса, регистрация или отзыв ключа);
   75  — УСЛОВИЕ НЕ СОЗДАНО: двери стенда, приёмник писем или свежая личность
         недоступны; клиента церемонии в окружении нет.

ПРИВЯЗКА СТЕНДА (kaname#684). Имя доверяющей стороны и происхождение консоли —
величины установки: посев берёт их из переменных `KANAME_STAND_ACCESS_KEYS_RP_ID`
и `KANAME_STAND_ACCESS_KEYS_ORIGIN` (обе либо ни одной), а без них — из профиля
поставки (`deploy/values.prod.yaml`, `authn.accessKeys`, первое происхождение).
Разрешённая привязка уезжает в окружение ключами `accessKeysRpId` и
`accessKeysOrigin`: набор `kaname-access-keys` собирает церемонии под неё же.

ПОТОЛОК СТЕНДА (kaname#699). Потолок ключей человека — тоже величина установки:
посев берёт его из `KANAME_STAND_ACCESS_KEYS_CEILING`, а без неё — из профиля
(`ownCeilings.accessKeysPerUser`), и пишет ключом `accessKeysCeiling`. Не число,
ниже трёх либо выше предела повтора набора — условие не создано (код 75).

ПАРОЛЬ, ТОКЕН И ПОЧТА НЕ ПЕЧАТАЮТСЯ.

САМОПРОВЕРКА — `--self-test`: кодирование аттестации и утверждения, различение
отказов глаголов и отсутствия мира, сходимость ключей и поверхности с переписью.
"""

from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import secrets
import socket
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]

sys.path.insert(0, str(HERE))
from passwordless_stand import BOOTSTRAP_KEY_SLOT, KEY_PREFIXES, claim  # noqa: E402
from seed_ceremony import authorize, exchange, token_claims  # noqa: E402
from seed_login_lane import (Finding, LaneHttp, cookie_value, form_token, login, message_of,  # noqa: E402
                             position_of, verify_address)
from seed_own_stand import Mailbox, Unmet, write_env  # noqa: E402

RC_FINDING = 1
RC_UNMET = 75

# Приставка — чья личность: `keyPerson` — FP-12 полосы входа, `f13Person` — полоса
# «личность без пароля» Ф13 набора ключей доступа.
PREFIXES = KEY_PREFIXES
FIELDS = ("Email", "CredentialId", "UserHandle", "Origin")
# Привязка ключей доступа СТЕНДА — имя доверяющей стороны и происхождение консоли,
# под которыми посев доказал регистрацию. Набор `kaname-access-keys` собирает
# церемонии под них же (ключ окружения, иначе величина профиля), поэтому они
# уезжают в окружение тем же посевом, а не выписываются в наборе второй раз.
BINDING_KEYS = ("accessKeysRpId", "accessKeysOrigin")
# Потолок ключей человека СТЕНДА (kaname#699): набор заполняет его до конца и
# судит отказ сверх него, поэтому читает величину стенда, а не профиля.
CEILING_KEY = "accessKeysCeiling"
MINTED_KEYS = tuple(prefix + field for prefix in PREFIXES for field in FIELDS) + BINDING_KEYS + (CEILING_KEY,)
MINTED_SURFACE = "служба (собственный REST-фронт)"

# Индекс материала подставного аутентификатора (`_KEYS` модуля ключей доступа),
# которым подписывает кейс FP-12. Тот же индекс кейс читает отсюда.
KEY_SLOT = 0

AUTHENTICATOR = ROOT / "tests" / "newman" / "cases" / "kaname-access-keys.py"
PROFILE = ROOT / "deploy" / "values.prod.yaml"

# Ручки стенда (kaname#684): имя доверяющей стороны и происхождение консоли,
# которые объявляет СТЕНД. Автономный стенд службы их не называет — тогда
# величины профиля поставки; стенд платформы объявляет свои (происхождение — из
# адреса консоли своего пространства) и называет их здесь. Обе или ни одной.
ENV_RP_ID = "KANAME_STAND_ACCESS_KEYS_RP_ID"
ENV_ORIGIN = "KANAME_STAND_ACCESS_KEYS_ORIGIN"
# Потолок ключей человека, который объявляет СТЕНД (kaname#699). Автономный стенд
# службы его не называет — тогда `ownCeilings.accessKeysPerUser` профиля; стенд
# платформы объявляет свой (чарт платформы ставит службе другую величину).
ENV_CEILING = "KANAME_STAND_ACCESS_KEYS_CEILING"
# Набор заводит до потолка два ключа сам и судит отказ сверх него: ниже трёх
# «Дано» кейса потолка не строится. Выше предела повтора набора заполнение не
# дошло бы до потолка — это тоже несозданное условие, а не величина продукта.
CEILING_MIN, CEILING_MAX = 3, 32
_RP_ID_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")
_ORIGIN_RE = re.compile(r"^https://([a-z0-9.-]+)(:[0-9]{1,5})?$")

OP_BUDGET_S, OP_STEP_S = 30.0, 0.5

# Флаги данных аутентификатора (WebAuthn L2 §6.1): присутствие, проверка, данные удостоверения.
FLAGS_REGISTER = 0x01 | 0x04 | 0x40
FLAGS_ASSERT = 0x01 | 0x04
COSE_RS256 = -257


def say(msg: str) -> None:
    print(msg, flush=True)


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def unb64(s: str) -> bytes:
    s = (s or "").replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4))


# ─────────────────────────── материал и профиль ──────────────────────────────


def authenticator_keys(path: pathlib.Path = AUTHENTICATOR) -> list[dict]:
    """`_KEYS` модуля ключей доступа — литерал, прочитанный разбором, не копией."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "_KEYS"
                                                for t in node.targets):
            keys = ast.literal_eval(node.value)
            if not keys or not all({"n", "e"} <= set(k) for k in keys):
                raise Finding(f"{path.name}: _KEYS без n и e — подписывать кейсу нечем")
            return keys
    raise Finding(f"{path.name}: присваивания _KEYS нет — материал подставного аутентификатора пропал")


def profile_binding(path: pathlib.Path = PROFILE) -> tuple[str, str]:
    """Имя доверяющей стороны и первое происхождение блока `authn.accessKeys`."""
    found = re.findall(r"^  accessKeys:\n    rpId: (\S+)\n    origins:\n      - (\S+)\n",
                       path.read_text(encoding="utf-8"), re.M)
    if len(found) != 1:
        raise Finding(f"{path.name}: блок authn.accessKeys найден {len(found)} раз — ждали ровно один")
    return found[0]


def profile_ceiling(path: pathlib.Path = PROFILE, *, name: str = "accessKeysPerUser") -> int:
    """Именованный потолок `ownCeilings` профиля — ровно одно вхождение."""
    found = re.findall(rf"^  {re.escape(name)}: (\d+)\s*$", path.read_text(encoding="utf-8"), re.M)
    if len(found) != 1:
        raise Finding(f"{path.name}: ownCeilings.{name} найден {len(found)} раз — ждали ровно один")
    return int(found[0])


def stand_ceiling(environ) -> int:
    """Потолок стенда: переменная `KANAME_STAND_ACCESS_KEYS_CEILING`, без неё — профиль.

    Величина не той формы — условие не создано, а не молчаливая подстановка
    профиля: набор заполнил бы чужой потолок, и отказ продукта на «лишнем» ключе
    читался бы дефектом."""
    raw = (environ.get(ENV_CEILING) or "").strip()
    if not raw:
        return profile_ceiling()
    if not re.fullmatch(r"[1-9][0-9]*", raw):
        raise Unmet(f"{ENV_CEILING}: ждали целое положительное число без знака и пробелов")
    n = int(raw)
    if not CEILING_MIN <= n <= CEILING_MAX:
        raise Unmet(f"{ENV_CEILING}: набор судит потолок от {CEILING_MIN} до {CEILING_MAX} — "
                    f"ниже «Дано» кейса потолка не строится, выше заполнение не дойдёт до него")
    return n


def stand_binding(environ) -> tuple[str, str]:
    """Привязка стенда: переменные `KANAME_STAND_ACCESS_KEYS_*`, без них — профиль.

    Названа одна из двух — условие не создано: половина привязки стенда с
    половиной профиля дала бы церемонию, которую продукт честно отвергнет, и
    отказ читался бы дефектом. По той же причине отвергается величина, под
    которой аутентификатор церемонию не собрал бы: имя со схемой, портом либо
    заглавными; происхождение не `https://хост[:порт]` либо вне имени доверяющей
    стороны; происхождение, совпавшее с «чужим» набора (`https://elsewhere.<имя>`)."""
    rp_id = (environ.get(ENV_RP_ID) or "").strip()
    origin = (environ.get(ENV_ORIGIN) or "").strip()
    if not rp_id and not origin:
        return profile_binding()
    if not (rp_id and origin):
        raise Unmet(f"названа одна из двух ручек привязки стенда ({ENV_RP_ID}, {ENV_ORIGIN}) — "
                    "нужны обе либо ни одной")
    if not _RP_ID_RE.match(rp_id):
        raise Unmet(f"{ENV_RP_ID}: ждали доменное имя строчными без схемы и порта")
    m = _ORIGIN_RE.match(origin)
    if not m:
        raise Unmet(f"{ENV_ORIGIN}: ждали https://хост[:порт] без пути")
    host = m.group(1)
    if host != rp_id and not host.endswith("." + rp_id):
        raise Unmet(f"{ENV_ORIGIN}: хост происхождения не лежит под именем доверяющей стороны "
                    f"из {ENV_RP_ID}")
    if origin == "https://elsewhere." + rp_id:
        raise Unmet(f"{ENV_ORIGIN} совпадает с «чужим» происхождением набора — отрицательные кейсы "
                    "перестанут быть отрицательными")
    return rp_id, origin


# ─────────────────────────── результат церемонии регистрации ─────────────────


def cbor(v) -> bytes:
    """Минимальный CBOR: целые, байты, строки, отображения — то, что нужно аттестации."""
    def head(major: int, n: int) -> bytes:
        if n < 24:
            return bytes([(major << 5) | n])
        if n < 256:
            return bytes([(major << 5) | 24, n])
        if n < 65536:
            return bytes([(major << 5) | 25]) + struct.pack(">H", n)
        return bytes([(major << 5) | 26]) + struct.pack(">I", n)

    if isinstance(v, bool):
        raise TypeError("cbor: логических значений аттестация не несёт")
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, (bytes, bytearray)):
        return head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        raw = v.encode("utf-8")
        return head(3, len(raw)) + raw
    if isinstance(v, list):  # отображение — перечнем пар, порядок сохраняется
        return head(5, len(v)) + b"".join(cbor(k) + cbor(x) for k, x in v)
    raise TypeError(f"cbor: тип {type(v).__name__} не нужен аттестации")


def cose_key(key: dict) -> bytes:
    return cbor([(1, 3), (3, COSE_RS256), (-1, bytes.fromhex(key["n"])), (-2, bytes.fromhex(key["e"]))])


def registration_result(key: dict, challenge: bytes, rp_id: str, origin: str, cred_id: bytes) -> dict:
    client_data = json.dumps({"type": "webauthn.create", "challenge": b64u(challenge), "origin": origin,
                              "crossOrigin": False}, separators=(",", ":")).encode("utf-8")
    auth_data = (hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([FLAGS_REGISTER])
                 + struct.pack(">I", 0) + bytes(16) + struct.pack(">H", len(cred_id)) + cred_id + cose_key(key))
    att = cbor([("fmt", "none"), ("attStmt", []), ("authData", auth_data)])
    return {"id": b64(cred_id), "clientDataJson": b64(client_data), "attestationObject": b64(att),
            "discoverable": True}


def assertion_result(key: dict, challenge: str, rp_id: str, origin: str,
                     cred_id: bytes, handle: bytes, count: int) -> dict:
    client_data = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": origin,
                              "crossOrigin": False}, separators=(",", ":")).encode("utf-8")
    auth_data = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([FLAGS_ASSERT]) + struct.pack(">I", count)
    # RS256, PKCS #1 v1.5 SHA-256, только для синтетического аутентификатора.
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(
        auth_data + hashlib.sha256(client_data).digest()).digest()
    modulus, exponent = int(key["n"], 16), int(key["e"], 16)
    p, q = int(key["p"], 16), int(key["q"], 16)
    private_exponent = pow(exponent, -1, (p - 1) * (q - 1))
    size = (modulus.bit_length() + 7) // 8
    encoded = b"\x00\x01" + b"\xff" * (size - len(digest_info) - 3) + b"\x00" + digest_info
    signature = pow(int.from_bytes(encoded, "big"), private_exponent, modulus).to_bytes(size, "big")
    return {"id": b64u(cred_id), "rawId": b64u(cred_id), "type": "public-key", "response": {
        "clientDataJSON": b64u(client_data), "authenticatorData": b64u(auth_data),
        "signature": b64u(signature), "userHandle": b64u(handle)}}


# ─────────────────────────── двери ───────────────────────────────────────────


class Doors:
    """Поверхность выдачи и собственный фронт: TLS листом стенда, имя проверяется."""

    def __init__(self, pki: pathlib.Path, issuance: str, own: str):
        ca = pki / "ca.crt"
        if not ca.is_file():
            raise Unmet(f"нет {ca} — якоря стенда не вынесено")
        self.issuance, self.own = issuance.rstrip("/"), own.rstrip("/")
        self.ctx = ssl.create_default_context(cafile=str(ca))

    def http(self, url: str, *, method: str = "GET", headers: dict | None = None,
             form: dict | None = None, body: dict | None = None) -> tuple[int, dict, str]:
        data, hdrs = None, dict(headers or {})
        if form is not None:
            data = urllib.parse.urlencode(form).encode("utf-8")
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):  # noqa: ANN002, ANN003
                return None

        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self.ctx), _NoRedirect)
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        try:
            with opener.open(req, timeout=30) as r:
                return r.status, dict(r.headers.items()), r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers.items()), e.read().decode("utf-8", "replace")
        except (urllib.error.URLError, ssl.SSLError, OSError, socket.timeout) as e:
            raise Unmet(f"{url.split('?')[0]} недостижим: {e}") from None


def _json(text: str) -> dict:
    try:
        doc = json.loads(text or "{}")
    except json.JSONDecodeError:
        return {}
    return doc if isinstance(doc, dict) else {}


def operation_result(doors, auth, code, text, label, sleep) -> dict:
    op = _json(text)
    if code != 200 or not op.get("id"):
        raise Finding(f"{label}: ждали 200 с операцией, получили {code} ({message_of(text)!r})")
    op_id = op["id"]
    waited = 0.0
    while not op.get("done"):
        if waited >= OP_BUDGET_S:
            raise Finding(f"{label}: операция не завершилась за {OP_BUDGET_S:.0f} с")
        sleep(OP_STEP_S)
        waited += OP_STEP_S
        code, _, text = doors.http(f"{doors.own}/operations/{op['id']}", headers=auth)
        if code != 200:
            raise Finding(f"{label}: опрос операции, ждали 200, получили {code}")
        op = _json(text)
        if op.get("id") != op_id:
            raise Finding(f"{label}: получена квитанция другой операции")
    if op.get("done") is not True or "error" in op or not isinstance(op.get("response"), dict) or not op["response"].get("@type"):
        raise Finding(f"{label}: операция завершилась без результата: error={op.get('error')!r}")
    return op["response"]


def register_key(doors, token: str, user: str, key: dict, rp_id: str, origin: str,
                 sleep=time.sleep) -> tuple[bytes, bytes, str]:
    """Испытание → результат → операция: удостоверение, рукоятка, id ключа."""
    auth = {"Authorization": "Bearer " + token}
    base = f"{doors.own}/iam/v1/users/{urllib.parse.quote(user, safe='')}/accessKeys"
    code, _, text = doors.http(base + ":beginRegistration", method="POST", headers=auth, body={})
    ch = _json(text)
    if code != 200:
        raise Finding(f"испытание регистрации ключа: ждали 200, получили {code} ({message_of(text)!r})")
    challenge, handle = unb64(ch.get("challenge", "")), unb64((ch.get("user") or {}).get("id", ""))
    if not challenge or not handle:
        raise Finding("испытание регистрации ключа без challenge либо без рукоятки user.id")
    if (ch.get("rp") or {}).get("id") != rp_id:
        raise Finding("испытание называет доверяющую сторону, отличную от привязки посева — стенд "
                      f"объявляет своё имя, а {ENV_RP_ID} и {ENV_ORIGIN} его не называют либо называют "
                      "не то")
    cred_id = secrets.token_bytes(16)
    name = "seed-" + secrets.token_hex(10)
    code, _, text = doors.http(base, method="POST", headers=auth, body={
        "name": name, "description": "", "credential": registration_result(key, challenge, rp_id, origin, cred_id)})
    result = operation_result(doors, auth, code, text, "регистрация ключа", sleep)
    code, _, text = doors.http(base, headers=auth)
    page = _json(text)
    keys = [row for row in page.get("accessKeys", []) if row.get("name") == name and row.get("userId") == user]
    if code != 200 or page.get("nextPageToken") or len(keys) != 1 or not keys[0].get("id"):
        raise Finding("перечень ключей не подтвердил единственный зарегистрированный ключ")
    key_id = keys[0]["id"]
    if "accessKey" in result and result["accessKey"].get("id") != key_id:
        raise Finding("операция регистрации и перечень ключей расходятся")
    return cred_id, handle, key_id


def login_key(lane, person, key, rp_id: str, origin: str, count: int, *, verified: bool) -> str:
    tok, ctx = form_token(lane, "access-key-begin")
    cookies = {"kaname_form": ctx}
    status, _, text = lane.ask("POST", "/iam/v1/auth/access-key/begin", {"csrfToken": tok}, cookies)
    pk = _json(text).get("publicKey") or {}
    challenge = pk.get("challenge")
    if status != 200 or not isinstance(challenge, str) or not challenge or pk.get("rpId") != rp_id:
        raise Finding(f"испытание входа ключом не выдано под привязкой стенда (HTTP {status})")
    # Испытание связано с этим контекстом формы. GET под существующим
    # контекстом выдаёт признак без обязательного Set-Cookie.
    status, _, text = lane.ask("GET", "/iam/v1/auth/csrf?form=access-key-login", cookies=cookies)
    tok = _json(text).get("csrfToken")
    if status != 200 or not isinstance(tok, str) or not tok:
        raise Finding(f"признак входа ключом не выдан (HTTP {status})")
    credential = assertion_result(key, challenge, rp_id, origin, bytes.fromhex(person["credential_id"]),
                                  bytes.fromhex(person["handle"]), count)
    status, headers, text = lane.ask("POST", "/iam/v1/auth/access-key/login",
                                     {"csrfToken": tok, "credential": credential}, cookies)
    if status != 200:
        raise Finding(f"вход начальным ключом: ждали 200, получили {status} ({message_of(text)!r})")
    body = _json(text)
    session = cookie_value(headers, "kaname_session")
    user = body.get("user") or {}
    if not session or user.get("id") != person["user_id"] or user.get("email") != person["email"]:
        raise Finding("вход начальным ключом не выдал сессию ожидаемой личности")
    if position_of(text, "вход начальным ключом") is not verified:
        raise Finding("вход начальным ключом назвал неожиданное положение подтверждения адреса")
    if (body.get("session") or {}).get("assuranceLevel") != "3":
        raise Finding("вход проверенным начальным ключом выдал сессию с уровнем, отличным от «3»")
    return session


def revoke_bootstrap_key(doors, token, user, bootstrap_id, final_id, sleep):
    auth = {"Authorization": "Bearer " + token}
    base = f"{doors.own}/iam/v1/users/{user}/accessKeys"
    code, _, text = doors.http(f"{base}/{bootstrap_id}", method="DELETE", headers=auth)
    result = operation_result(doors, auth, code, text, "отзыв начального ключа", sleep)
    if "accessKeyId" in result and result["accessKeyId"] != bootstrap_id:
        raise Finding("операция отзыва назвала другой ключ")
    code, _, text = doors.http(base, headers=auth)
    keys = _json(text).get("accessKeys") or []
    if code != 200 or _json(text).get("nextPageToken") or [key.get("id") for key in keys] != [final_id]:
        raise Finding("после отзыва начального ключа перечень не совпал с одним ключом набора")


# ─────────────────────────── посев ───────────────────────────────────────────


def client_of(env_file: pathlib.Path) -> tuple[str, str, str]:
    try:
        doc = json.loads(env_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise Unmet(f"окружения набора нет ({env_file}): {e}") from None
    vals = {v.get("key"): v.get("value") for v in doc.get("values", []) if isinstance(v, dict)}
    cid, sec, red = (vals.get(k) or "" for k in ("oauthClientId", "oauthClientSecret", "oauthRedirectUri"))
    if not (cid and sec and red):
        raise Unmet("клиента церемонии в окружении нет — посев церемонии (`seed-ceremony`) не исполнялся")
    return cid, sec, red


def seed(lane, mailbox, doors, person, client: tuple[str, str, str], *, keys=None, binding=None,
         sleep=time.sleep) -> dict:
    keys = keys or authenticator_keys()
    rp_id, origin = binding or stand_binding(os.environ)
    email, user, prefix = person["email"], person["user_id"], person["prefix"]
    bootstrap_key = keys[BOOTSTRAP_KEY_SLOT]
    session = login_key(lane, person, bootstrap_key, rp_id, origin, 1, verified=False)
    verify_address(lane, mailbox, email, session, sleep)
    session = login_key(lane, person, bootstrap_key, rp_id, origin, 2, verified=True)
    cid, sec, redirect = client
    code, verifier = authorize(doors, cid, redirect, session)
    token = exchange(doors, cid, sec, code, verifier, redirect)
    if str(token_claims(token).get("acr")) != "3":
        raise Finding("церемония под сессией «3» выдала токен другого уровня")
    say("  ok   адрес подтверждён письмом, вход начальным ключом и церемония дали уровень «3»")
    cred_id, handle, key_id = register_key(doors, token, user, keys[KEY_SLOT], rp_id, origin, sleep)
    if handle != bytes.fromhex(person["handle"]):
        raise Finding("испытание регистрации ключа сменило рукоятку личности")
    revoke_bootstrap_key(doors, token, user, person["key_id"], key_id, sleep)
    if login(lane, email, "Absent-" + secrets.token_hex(12)) is not None:
        raise Finding("вход паролем прошёл у личности, заведённой без пароля")
    say("  ok   ключ набора зарегистрирован, начальный отозван; в перечне один ключ, вход паролем отвергнут")
    # Происхождение уезжает тем же посевом, что доказал по нему регистрацию: кейс
    # собирает утверждение с ним же, и второго разбора профиля у кейса нет.
    return {prefix + "Email": email, prefix + "CredentialId": b64u(cred_id),
            prefix + "UserHandle": b64u(handle), prefix + "Origin": origin}


def seed_all(lane, mailbox, doors, take_person, client: tuple[str, str, str], *, keys=None, binding=None,
             ceiling=None, sleep=time.sleep, prefixes=PREFIXES) -> dict:
    """Личности названных приставок (умолчание — обе): свежая почта, свой ключ, своя рукоятка.

    Привязка разрешается ОДИН раз и уезжает в окружение рядом с личностями: набор
    ключей доступа собирает церемонии под ту же привязку, под которой посев
    доказал регистрацию.

    ПОДМНОЖЕСТВО ПРИСТАВОК — ПЕРЕПОСЕВ ОДНОРАЗОВОЙ ЛИЧНОСТИ (kaname#860). Личность
    без пароля прогон расходует: Ф13-25 заводит ей пароль восстановлением, а вход
    ключом двигает счётчик подписи. Второй прогон на той же строке получает единый
    отказ входа ключом. Поэтому прогонщик перед набором ключей доступа сеет одну
    приставку `f13Person` заново, а прочие строки окружения не трогает."""
    unknown = [p for p in prefixes if p not in PREFIXES]
    if unknown or not prefixes:
        raise Unmet(f"приставки {list(prefixes)} вне объявленных {list(PREFIXES)} — сеять некого")
    binding = binding or stand_binding(os.environ)
    ceiling = stand_ceiling(os.environ) if ceiling is None else ceiling
    patch: dict = {}
    for prefix in prefixes:
        patch.update(seed(lane, mailbox, doors, take_person(prefix), client, keys=keys, binding=binding, sleep=sleep))
        say(f"  ok   личность «{prefix}» положена")
    patch.update(dict(zip(BINDING_KEYS, binding)))
    patch[CEILING_KEY] = str(ceiling)
    return patch


def run(args: argparse.Namespace) -> int:
    pki = pathlib.Path(args.pki)
    plan = pathlib.Path(args.fixture_plan)
    patch = seed_all(LaneHttp(args.base_url, pki), Mailbox(args.mailbox_url),
                 Doors(pki, args.issuance_url, args.own_url), lambda prefix: claim(plan, prefix),
                 client_of(pathlib.Path(args.env_file)), prefixes=tuple(args.prefix or PREFIXES))
    replaced = write_env(patch, pathlib.Path(args.env_file), pathlib.Path(args.env_template))
    say(f"посев личности с ключом: ключей записано {len(patch)} (заменено {replaced}) в {args.env_file}")
    return 0


# ─────────────────────────── самопроверка ────────────────────────────────────

_SELF: list[str] = []


def _c(label: str, ok: bool, detail: str = "") -> None:
    print(f"  {'ok  ' if ok else 'ПРОВАЛ'} {label}" + ("" if ok else f" — {detail}"))
    if not ok:
        _SELF.append(label)


def _step_up_text(path: pathlib.Path = ROOT / "internal" / "errors" / "step_up.go") -> str:
    """Текст указания повысить уровень — у производителя (`TextStepUpRequired`),
    а не копией: двойник отказывает тем же текстом, что служба, и правка текста
    в службе доезжает до двойника без второй записи."""
    m = re.search(r'^const TextStepUpRequired = "([^"\\]+)"$', path.read_text(encoding="utf-8"), re.M)
    if not m:
        raise SystemExit(f"seed_key_person: в {path} нет константы TextStepUpRequired строкой — сверить разбор")
    return m.group(1)



def _fake_token(session: str) -> str:
    """Токен двойника выдачи несёт уровень сессии церемонии."""
    claims = {"sub": "usr-x", "acr": session.removeprefix("s")}
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return "e30." + payload + ".sig"


class _FakeDoors:
    issuance, own = "https://iss", "https://own"

    def __init__(self, handle=True, rp="kaname.local", op_error=None, extra_key=False):
        self.handle, self.rp, self.op_error = handle, rp, op_error
        self.extra_key = extra_key
        self.finished: list[dict] = []
        self.revoked: list[str] = []

    def http(self, url, *, method="GET", headers=None, form=None, body=None):
        if "/accessKeys" in url:
            # Пол «2» трёх глаголов ключа (kaname#747, Р3): двойник держит его тем
            # же исходом, что служба, — иначе он глотал бы то, на чём настоящий
            # отказывает.
            bearer = (headers or {}).get("Authorization", "").removeprefix("Bearer ")
            parts = bearer.split(".")
            try:
                acr = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))).get("acr")
            except (IndexError, ValueError):
                acr = None
            if acr not in {"2", "3"}:
                return 401, {}, json.dumps({"code": 16, "message": _step_up_text()})
        if url.endswith(":beginRegistration"):
            ch = {"challenge": b64(b"c" * 32), "rp": {"id": self.rp}}
            if self.handle:
                ch["user"] = {"id": b64(b"h" * 64)}
            return 200, {}, json.dumps(ch)
        if url.endswith("/accessKeys") and method == "POST":
            self.finished.append(body)
            return 200, {}, json.dumps({"id": "iopx", "done": False})
        if "/accessKeys/" in url and method == "DELETE":
            self.revoked.append(url.rpartition("/")[-1])
            return 200, {}, json.dumps({"id": "iopy", "done": False})
        if url.endswith("/operations/iopy"):
            return 200, {}, json.dumps({"id": "iopy", "done": True, "response": {"@type": "type.googleapis.com/google.protobuf.Empty", "value": {}}})
        if url.endswith("/accessKeys"):
            ids = ["ak-x"] + (["unexpected"] if self.extra_key else [])
            rows = [{"id": key_id, "userId": url.split("/")[-2],
                     "name": self.finished[-1]["name"] if key_id == "ak-x" else "unexpected"} for key_id in ids]
            return 200, {}, json.dumps({"accessKeys": rows})
        if "/operations/" in url:
            if self.op_error:
                return 200, {}, json.dumps({"id": "iopx", "done": True, "error": self.op_error})
            return 200, {}, json.dumps({"id": "iopx", "done": True, "response": {"@type": "type.googleapis.com/google.protobuf.Empty", "value": {}}})
        return 404, {}, "{}"


class _FakeLane:
    def __init__(self, rp, misreport_position=False, login_status=200):
        self.rp, self.misreport_position, self.login_status = rp, misreport_position, login_status
        self.people: dict[str, dict] = {}
        self.verified: set[str] = set()
        self.assertions: list[tuple[str, int]] = []

    def ask(self, method, path, body=None, cookies=None):
        if method == "GET" and path.endswith("?form=access-key-begin") and not cookies:
            return 200, ["kaname_form=ctx; Path=/"], json.dumps({"csrfToken": "begin"})
        if cookies != {"kaname_form": "ctx"}:
            return 403, [], "{}"
        if method == "POST" and path.endswith("/access-key/begin") and body == {"csrfToken": "begin"}:
            return 200, [], json.dumps({"publicKey": {"challenge": b64u(b"c" * 32), "rpId": self.rp}})
        if method == "GET" and path.endswith("?form=access-key-login"):
            return 200, [], json.dumps({"csrfToken": "login"})
        if method != "POST" or not path.endswith("/access-key/login") or body.get("csrfToken") != "login":
            return 404, [], "{}"
        if self.login_status != 200:
            return self.login_status, [], "{}"
        credential = body["credential"]
        row = self.people[unb64(credential["id"]).hex()]
        assertion = unb64(credential["response"]["authenticatorData"])
        count = int.from_bytes(assertion[33:], "big")
        self.assertions.append((row["email"], count))
        verified = (row["email"] in self.verified) or self.misreport_position
        return 200, ["kaname_session=s3; Path=/"], json.dumps({
            "user": {"id": row["user_id"], "email": row["email"]},
            "session": {"assuranceLevel": "3", "emailVerified": verified}})


def _outcome(fn) -> tuple[str, str]:
    try:
        return "ok", str(fn())
    except Finding as e:
        return "finding", str(e)
    except Unmet as e:
        return "unmet", str(e)
    except Exception as e:  # noqa: BLE001 — сбой пробы назван, а не проглочен
        return "crash", f"{type(e).__name__}: {e}"


def _census_surface() -> str | None:
    path = ROOT / ".github" / "scripts" / "newman-suite-debt.py"
    spec = importlib.util.spec_from_file_location("newman_suite_debt_probe_kp", path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.surface_of("", {"loginLaneBaseUrl"})


def self_test() -> int:
    import tempfile
    from passwordless_stand import person, prepare

    global verify_address, authorize, exchange, login
    saved = (verify_address, authorize, exchange, login)
    login_answer = {"value": None}
    verify_address = lambda lane, _m, e, _s, _sleep: lane.verified.add(e)  # noqa: E731
    authorize = lambda d, c, r, s: (s, "verifier")  # noqa: E731
    exchange = lambda d, c, s, code, v, r: _fake_token(code)  # noqa: E731
    login = lambda lane, e, p: login_answer["value"]  # noqa: E731
    try:
        print("=== посев личности с ключом: различение исходов ===")
        keys = authenticator_keys()
        _c("материал подставного аутентификатора читается разбором модуля ключей доступа",
           len(keys) > BOOTSTRAP_KEY_SLOT and all(re.fullmatch(r"[0-9a-f]+", k["n"]) for k in keys), f"{len(keys)}")
        rp, origin = profile_binding()
        _c("имя доверяющей стороны и происхождение — из профиля поставки", bool(rp) and origin.startswith("https://"),
           f"{rp} {origin}")
        stand_rp, stand_origin = "stand.example.invalid", "https://console.stand.example.invalid:20001"
        for label, env, want in [
            ("переменных стенда нет — величины профиля", {}, ("ok", str((rp, origin)))),
            ("переменные пусты — величины профиля", {ENV_RP_ID: "", ENV_ORIGIN: " "}, ("ok", str((rp, origin)))),
            ("обе переменные названы — величины стенда",
             {ENV_RP_ID: stand_rp, ENV_ORIGIN: stand_origin}, ("ok", str((stand_rp, stand_origin)))),
            ("происхождение — само имя без поддомена — законно",
             {ENV_RP_ID: stand_rp, ENV_ORIGIN: "https://" + stand_rp}, ("ok", str((stand_rp, "https://" + stand_rp)))),
            ("названо одно имя — условие не создано", {ENV_RP_ID: stand_rp}, ("unmet", None)),
            ("названо одно происхождение — условие не создано", {ENV_ORIGIN: stand_origin}, ("unmet", None)),
            ("имя со схемой — условие не создано", {ENV_RP_ID: "https://" + stand_rp, ENV_ORIGIN: stand_origin},
             ("unmet", None)),
            ("имя заглавными — условие не создано", {ENV_RP_ID: stand_rp.upper(), ENV_ORIGIN: stand_origin},
             ("unmet", None)),
            ("происхождение без https — условие не создано",
             {ENV_RP_ID: stand_rp, ENV_ORIGIN: "http://console." + stand_rp}, ("unmet", None)),
            ("происхождение с путём — условие не создано",
             {ENV_RP_ID: stand_rp, ENV_ORIGIN: stand_origin + "/"}, ("unmet", None)),
            ("происхождение вне имени доверяющей стороны — условие не создано",
             {ENV_RP_ID: stand_rp, ENV_ORIGIN: "https://console.other.example.invalid"}, ("unmet", None)),
            ("хвост имени без точки не делает происхождение своим — условие не создано",
             {ENV_RP_ID: stand_rp, ENV_ORIGIN: "https://evil" + stand_rp}, ("unmet", None)),
            ("происхождение совпало с «чужим» набора — условие не создано",
             {ENV_RP_ID: stand_rp, ENV_ORIGIN: "https://elsewhere." + stand_rp}, ("unmet", None)),
        ]:
            got = _outcome(lambda env=env: stand_binding(env))
            _c(label, got[0] == want[0] and (want[1] is None or got[1] == want[1]), f"{got}")

        prof_ceiling = profile_ceiling()
        for label, env, want in [
            ("потолок: переменной стенда нет — величина профиля", {}, ("ok", str(prof_ceiling))),
            ("потолок: переменная пуста — величина профиля", {ENV_CEILING: " "}, ("ok", str(prof_ceiling))),
            ("потолок: переменная названа — величина стенда", {ENV_CEILING: "8"}, ("ok", "8")),
            ("потолок: на границе предела повтора — величина стенда", {ENV_CEILING: str(CEILING_MAX)},
             ("ok", str(CEILING_MAX))),
            ("потолок: не число — условие не создано", {ENV_CEILING: "восемь"}, ("unmet", None)),
            ("потолок: со знаком — условие не создано", {ENV_CEILING: "+8"}, ("unmet", None)),
            ("потолок: с ведущим нулём — условие не создано", {ENV_CEILING: "08"}, ("unmet", None)),
            ("потолок: ниже трёх — условие не создано", {ENV_CEILING: "2"}, ("unmet", None)),
            ("потолок: выше предела повтора — условие не создано", {ENV_CEILING: str(CEILING_MAX + 1)},
             ("unmet", None)),
        ]:
            got = _outcome(lambda env=env: stand_ceiling(env))
            _c(label, got[0] == want[0] and (want[1] is None or got[1] == want[1]), f"{got}")

        res = registration_result({"n": "c0ffee", "e": "010001"}, b"\x01" * 4, "kaname.local",
                                  "https://kaname.local", b"\x02" * 16)
        att = base64.b64decode(res["attestationObject"])
        _c("аттестация — отображение трёх ключей fmt none, attStmt пуст, authData байтами",
           att[:1] == b"\xa3" and b"\x63fmt\x64none" in att and b"\x67attStmt\xa0" in att, att[:24].hex())
        ad = att[att.index(b"\x68authData") + 9:]
        ad = ad[2:] if ad[:1] == b"\x58" else ad[3:]
        _c("authData: хэш имени, флаги UP|UV|AT, счёт 0, удостоверение и ключ COSE RS256",
           ad[:32] == hashlib.sha256(b"kaname.local").digest() and ad[32] == FLAGS_REGISTER
           and ad[33:37] == b"\x00\x00\x00\x00" and ad[53:55] == b"\x00\x10" and ad[55:71] == b"\x02" * 16
           and ad[71:] == bytes.fromhex("a401030339010020" + "43c0ffee" + "2143010001"), ad.hex())
        cd = json.loads(base64.b64decode(res["clientDataJson"]))
        _c("данные клиента: вид webauthn.create, испытание base64url, происхождение",
           cd == {"type": "webauthn.create", "challenge": "AQEBAQ", "origin": "https://kaname.local",
                  "crossOrigin": False}, f"{cd}")

        bootstrap = keys[BOOTSTRAP_KEY_SLOT]
        assertion = assertion_result(bootstrap, "AQEBAQ", rp, origin, b"c" * 16, b"h" * 64, 1)["response"]
        signature = unb64(assertion["signature"])
        encoded = pow(int.from_bytes(signature, "big"), int(bootstrap["e"], 16), int(bootstrap["n"], 16))
        auth_data = unb64(assertion["authenticatorData"])
        signed = auth_data + hashlib.sha256(unb64(assertion["clientDataJSON"])).digest()
        _c("RS256: подпись проверяется открытым ключом, assertion несёт счётчик 1",
           encoded.to_bytes(len(signature), "big").endswith(hashlib.sha256(signed).digest())
           and auth_data[-5:] == bytes([FLAGS_ASSERT, 0, 0, 0, 1]))

        def sow(doors=None, lane=None, *, after_login=None, binding=(rp, origin),
                ceiling=None, prefixes=PREFIXES):
            login_answer["value"] = after_login
            d = doors or _FakeDoors(rp=binding[0])
            ln = lane or _FakeLane(binding[0])

            def take(prefix):
                row = person(prefix, False, cose_key(bootstrap))
                row["handle"] = (b"h" * 64).hex()
                ln.people[row["credential_id"]] = row
                return row

            outcome = _outcome(lambda: seed_all(ln, None, d, take, ("c", "s", "r"), binding=binding,
                                                sleep=lambda _: None, ceiling=ceiling, prefixes=prefixes))
            return outcome, d, ln

        (kind, result), d, ln = sow()
        _c("у обеих личностей подтверждён адрес, ключ набора зарегистрирован, начальный отозван",
           kind == "ok" and len(d.finished) == len(d.revoked) == len(ln.verified) == len(PREFIXES),
           f"{kind}: {result}")
        _c("посев предъявляет только начальный ключ со счётчиками 1, 2",
           [count for _, count in ln.assertions] == [1, 2, 1, 2])
        patch = ast.literal_eval(result) if kind == "ok" else {}
        _c("объявленные ключи = записываемые (в обе стороны)", set(patch) == set(MINTED_KEYS))
        _c("рукоятка и удостоверение — base64url без выравнивания (форма полосы входа ключом) у обеих",
           kind == "ok" and all("=" not in patch[p + "UserHandle"] and len(unb64(patch[p + "UserHandle"])) == 64
                                and len(unb64(patch[p + "CredentialId"])) == 16 for p in PREFIXES))
        _c("личности разные: своя почта и своё удостоверение у каждой приставки",
           kind == "ok" and patch["keyPersonEmail"] != patch["f13PersonEmail"]
           and patch["keyPersonCredentialId"] != patch["f13PersonCredentialId"])
        (kind_o, result_o), d_one, ln_one = sow(prefixes=("f13Person",))
        patch_o = ast.literal_eval(result_o) if kind_o == "ok" else {}
        _c("перепосев пишет только ключи одной личности, привязку и потолок",
           kind_o == "ok" and len(d_one.finished) == len(ln_one.verified) == 1
           and set(patch_o) == {"f13Person" + f for f in FIELDS} | set(BINDING_KEYS) | {CEILING_KEY})
        (kind_u, text_u), _, _ = sow(prefixes=("nobody",))
        _c("приставка вне объявленных — условие не создано", kind_u == "unmet" and "nobody" in text_u)
        _c("привязка профиля уезжает в окружение рядом с личностями",
           kind == "ok" and (patch["accessKeysRpId"], patch["accessKeysOrigin"]) == (rp, origin))
        _c("потолок профиля уезжает в окружение тем же посевом",
           kind == "ok" and patch.get(CEILING_KEY) == str(stand_ceiling(os.environ)))
        (kind_c, result_c), _, _ = sow(ceiling=stand_ceiling({ENV_CEILING: "8"}))
        patch_c = ast.literal_eval(result_c) if kind_c == "ok" else {}
        _c("потолок стенда уезжает в окружение величиной стенда", patch_c.get(CEILING_KEY) == "8")

        (kind_st, result_st), d_st, _ = sow(binding=stand_binding({ENV_RP_ID: stand_rp, ENV_ORIGIN: stand_origin}))
        patch_st = ast.literal_eval(result_st) if kind_st == "ok" else {}
        origins_st = {json.loads(base64.b64decode(f["credential"]["clientDataJson"]))["origin"] for f in d_st.finished}
        _c("регистрация собрана с происхождением стенда, оно же уезжает в окружение",
           kind_st == "ok" and origins_st == {stand_origin}
           and (patch_st["accessKeysRpId"], patch_st["accessKeysOrigin"]) == (stand_rp, stand_origin)
           and patch_st["f13PersonOrigin"] == stand_origin)
        for label, kw in [
            ("испытание без рукоятки", {"doors": _FakeDoors(handle=False, rp=rp)}),
            ("доверяющая сторона чужая", {"doors": _FakeDoors(rp="elsewhere")}),
            ("операция регистрации с ошибкой", {"doors": _FakeDoors(rp=rp, op_error={"code": 9})}),
            ("после отзыва остался лишний ключ", {"doors": _FakeDoors(rp=rp, extra_key=True)}),
            ("вход паролем прошёл", {"after_login": {"verified": True}}),
            ("первый вход назвал адрес подтверждённым", {"lane": _FakeLane(rp, misreport_position=True)}),
            ("вход начальным ключом отвергнут", {"lane": _FakeLane(rp, login_status=401)}),
        ]:
            (kind, detail), _, _ = sow(**kw)
            _c(label + " — находка", kind == "finding", f"{kind}: {detail}")

        exchange = lambda *_: _fake_token("s1")  # noqa: E731
        (kind, detail), d, _ = sow()
        _c("токен другого уровня не дошёл до регистрации ключа", kind == "finding" and not d.finished, detail)
        for label, tok, want in [
            ("ключ под токеном «1» — указание повысить уровень дословно", _fake_token("s1"), "finding"),
            ("ключ под токеном «2» — заведён", _fake_token("s2"), "ok"),
        ]:
            got = _outcome(lambda tok=tok: register_key(_FakeDoors(rp=rp), tok, "usr-x", keys[KEY_SLOT], rp, origin,
                                                        lambda _: None))
            _c(label, got[0] == want and (want == "ok" or _step_up_text() in got[1]), f"{got}")
        with tempfile.TemporaryDirectory() as tmp:
            directory = pathlib.Path(tmp)
            plan = directory / "plan.json"
            prepare(plan, 2, cose_key(bootstrap))
            # Начальный посев плюс два реальных вызова run_one: каждый получает
            # отдельного человека, даже если предыдущий посев прервался.
            reserved = [claim(plan, "f13Person") for _ in range(3)]
            _c("перепосев: три попытки получили разные личности, четвёртая требует новый стенд",
               len({row["user_id"] for row in reserved}) == len({row["handle"] for row in reserved}) == 3
               and _outcome(lambda: claim(plan, "f13Person"))[0] == "unmet")
            env = directory / "env.json"
            env.write_text(json.dumps({"values": [{"key": "oauthClientId", "value": ""}]}), encoding="utf-8")
            got = _outcome(lambda: client_of(env))
            _c("клиента церемонии нет — условие не создано", got[0] == "unmet", f"{got}")
            got = _outcome(lambda: Doors(directory, "https://a", "https://b"))
            _c("якоря стенда нет — условие не создано", got[0] == "unmet", f"{got}")
    finally:
        verify_address, authorize, exchange, login = saved

    try:
        census = _census_surface()
    except Exception as e:  # noqa: BLE001 — любой отказ чтения переписи назван
        census = f"<перепись не прочитана: {e}>"
    _c("поверхность посева = поверхность, которую перепись выводит из loginLaneBaseUrl",
       census == MINTED_SURFACE, f"перепись {census!r}, посев {MINTED_SURFACE!r}")

    print()
    if _SELF:
        print(f"САМОПРОВЕРКА ПРОВАЛЕНА: {len(_SELF)} — {', '.join(_SELF)}", file=sys.stderr)
        return 1
    print("ДОКАЗАНО: ключ набора заводится штатной церемонией, начальный отзывается, "
          "счётчик ключа набора сохраняется для первого входа кейса.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base-url", default="", help="адрес полосы входа (слушатель формы)")
    ap.add_argument("--pki", default="", help="каталог с edge.crt, edge.key и ca.crt")
    ap.add_argument("--mailbox-url", default="")
    ap.add_argument("--issuance-url", default="", help="поверхность выдачи (точка авторизации, токен)")
    ap.add_argument("--own-url", default="", help="собственный публичный фронт")
    ap.add_argument("--fixture-plan", default="", help="план личностей init Job kind-стенда")
    ap.add_argument("--env-file",
                    default=str(ROOT / "tests" / "newman" / "environments" / "local.postman_environment.json"))
    ap.add_argument("--env-template",
                    default=str(ROOT / "tests" / "newman" / "environments"
                                / "local.postman_environment.template.json"))
    ap.add_argument("--prefix", action="append", choices=PREFIXES,
                    help="сеять только эту приставку (повторяемо); умолчание — все")
    ap.add_argument("--minted-keys", action="store_true")
    ap.add_argument("--minted-surface", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.minted_keys:
        for k in MINTED_KEYS:
            print(k)
        return 0
    if args.minted_surface:
        print(MINTED_SURFACE)
        return 0
    if args.self_test:
        return self_test()
    try:
        if not all((args.base_url, args.pki, args.mailbox_url, args.issuance_url, args.own_url,
                    args.fixture_plan)):
            raise Unmet("не названы --base-url, --pki, --mailbox-url, --issuance-url, --own-url и "
                        "--fixture-plan — сеять нечем")
        return run(args)
    except Unmet as e:
        print(f"УСЛОВИЕ НЕ СОЗДАНО: {e}", file=sys.stderr)
        print("Посев не состоялся по причине, не относящейся к дереву: вердикта о продукте нет "
              "НИ ОДНОГО.", file=sys.stderr)
        return RC_UNMET
    except Finding as e:
        print(f"НАХОДКА: {e}", file=sys.stderr)
        return RC_FINDING


if __name__ == "__main__":
    sys.exit(main())
