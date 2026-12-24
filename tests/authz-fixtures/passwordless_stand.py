#!/usr/bin/env python3

# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""План тестовых личностей для изолированной БД Kind до активации Gen1."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import secrets

from seed_own_stand import Unmet

KEY_PREFIXES = ("keyPerson", "f13Person")
WAYLESS_PREFIXES = (("wayN", True), ("wayNB", True), ("wayA", False),
                    ("wayA30", False), ("wayN30", True))
BOOTSTRAP_KEY_SLOT = 1
ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz"
USER_ID = re.compile(r"usr[0-9a-hjkmnp-tv-z]{17}")
DOMAIN = "kaname.local"


def resource_id(prefix: str) -> str:
    return prefix + "".join(secrets.choice(ALPHABET) for _ in range(17))


def person(prefix: str, verified: bool, bootstrap_key: bytes | None = None) -> dict:
    user = resource_id("usr")
    row = {"prefix": prefix, "user_id": user, "account_id": resource_id("acc"),
           "email": f"stand-{prefix.lower()}-{user[3:]}@{DOMAIN}", "verified": verified}
    if bootstrap_key is not None:
        row.update(key_id=resource_id("ak-"), credential_id=secrets.token_hex(16),
                   handle=secrets.token_hex(64), public_key=bootstrap_key.hex())
    return row


def prepare(path: pathlib.Path, f13_runs: int, bootstrap_key: bytes,
            config_file: pathlib.Path | None = None) -> None:
    from seed_key_person import profile_ceiling

    if f13_runs < 1:
        raise Unmet("число запланированных прогонов ключей на стенде должно быть положительным")
    rows = [person("keyPerson", False, bootstrap_key)]
    # Первый f13Person отдаёт общий посев. Перед каждым запуском коллекции
    # прогонщик берёт отдельную личность, включая первый запуск на стенде.
    rows += [person("f13Person", False, bootstrap_key) for _ in range(1 + f13_runs)]
    rows += [person(prefix, verified) for prefix, verified in WAYLESS_PREFIXES]
    if config_file is None:
        ceilings = {"iam.account": profile_ceiling(name="accountsPerIdentity"),
                    "iam.user.accessKey": profile_ceiling()}
    else:
        import yaml

        try:
            limits = yaml.safe_load(config_file.read_text(encoding="utf-8"))["own-ceilings"]
            ceilings = {"iam.account": limits["accounts-per-identity"],
                        "iam.user.accessKey": limits["access-keys-per-user"]}
        except (KeyError, TypeError, yaml.YAMLError) as e:
            raise Unmet("не удалось прочитать own-ceilings из конфигурации оператора") from e
        if not all(type(n) is int and n > 0 for n in ceilings.values()):
            raise Unmet("оператор должен объявить положительные целые потолки own-ceilings")
    with path.open("x", encoding="utf-8") as output:
        json.dump({"people": rows, "ceilings": ceilings}, output, separators=(",", ":"))


def claim(path: pathlib.Path, prefix: str) -> dict:
    """Одна личность на попытку, включая остановку на середине церемонии."""
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))["people"]
        if not isinstance(rows, list):
            raise ValueError("ожидался список")
        claims = path.with_suffix(".claims")
        claims.mkdir(mode=0o700, exist_ok=True)
        for row in rows:
            if row["prefix"] != prefix:
                continue
            user = row["user_id"]
            if not isinstance(user, str) or not USER_ID.fullmatch(user):
                raise ValueError("ожидался id личности стенда")
            try:
                (claims / user).touch(mode=0o600, exist_ok=False)
            except FileExistsError:
                continue
            return row
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise Unmet(f"план личностей kind-стенда недоступен ({type(e).__name__})") from None
    raise Unmet(f"свежих личностей {prefix} нет: нужен новый kind-стенд с планом прогонов")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=pathlib.Path, required=True)
    ap.add_argument("--config-file", type=pathlib.Path, help="config.yaml из установки Kaname")
    ap.add_argument("--f13-runs", type=int, required=True)
    args = ap.parse_args()
    from seed_key_person import authenticator_keys, cose_key

    try:
        prepare(args.output, args.f13_runs, cose_key(authenticator_keys()[BOOTSTRAP_KEY_SLOT]), args.config_file)
    except (OSError, Unmet) as e:
        ap.exit(75, f"УСЛОВИЕ НЕ СОЗДАНО: план личностей kind-стенда — {e}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
