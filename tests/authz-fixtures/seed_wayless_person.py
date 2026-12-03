#!/usr/bin/env python3

# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Выдать Newman личности без способа входа для Ф5-29, Ф5-30, Ф5-34 и AWI-12.

Init Job kind-стенда кладёт пять `ACTIVE` личностей в форме «после переноса».
Для Ф5-29 и Ф5-30 адрес неподтверждён, для близнеца Ф5-30 и двух ветвей Ф5-34
подтверждён. Ф5-34 сам блокирует и разблокирует `wayNB`, поэтому читает и её id.
Открытый путь, положение адреса, отсутствие способов входа и происхождение
выдачи владельца посев проверяет чтением. Через полосу входа проверяет единый
отказ пароля. Восстановление выполняет сам набор через штатные маршруты службы.
"""

from __future__ import annotations

import argparse
import importlib.util
import pathlib
import secrets
import shlex
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]

sys.path.insert(0, str(HERE))
from passwordless_stand import USER_ID, WAYLESS_PREFIXES, claim  # noqa: E402
from seed_login_lane import Finding, LaneHttp, login  # noqa: E402
from seed_own_stand import Unmet, write_env  # noqa: E402
from seed_stored_value import EMAIL_RE, PsqlStore  # noqa: E402

RC_FINDING = 1
RC_UNMET = 75
WITH_USER_ID = ("wayNB",)
MINTED_KEYS = tuple(p + "Email" for p, _ in WAYLESS_PREFIXES) + tuple(p + "UserId" for p in WITH_USER_ID)
MINTED_SURFACE = "служба (собственный REST-фронт)"


def seed_one(lane, store, row: dict, prefix: str, verified: bool) -> dict:
    user, email = row["user_id"], row["email"]
    if not USER_ID.fullmatch(user) or not EMAIL_RE.fullmatch(email):
        raise Unmet("координаты личности kind-стенда вне безопасного алфавита")
    state = store.run(f"""
SELECT 'ready' FROM kaname.users u
WHERE u.id = '{user}' AND u.email = '{email}' AND u.invite_status = 'ACTIVE'
  AND (u.email_verified_at IS NOT NULL) = {'true' if verified else 'false'}
  AND u.recovery_path_opened_at IS NOT NULL
  AND NOT EXISTS (SELECT FROM kaname.user_login_methods m WHERE m.user_id = u.id)
  AND NOT EXISTS (SELECT FROM kaname.user_access_keys k WHERE k.user_id = u.id)
  AND EXISTS (
      SELECT FROM kaname.access_bindings b
      JOIN kaname.access_binding_subjects s ON s.binding_id = b.id
      JOIN kaname.access_binding_emitted_tuples t ON t.binding_id = b.id
      JOIN kaname.relation_fact f ON f.object_type = 'account' AND f.object_id = u.account_id
          AND f.relation = t.relation AND f.subject = t.fga_user
      WHERE b.resource_type = 'account' AND b.resource_id = u.account_id
        AND b.role_id = 'rol' || substr(md5('owner'), 1, 17) AND b.status = 'ACTIVE'
        AND b.deletion_protection AND s.subject_type = 'user' AND s.subject_id = u.id
        AND t.source = 'binding' AND t.member_object_type = '' AND t.member_object_id = ''
        AND t.relation = 'owner' AND t.fga_user = 'user:' || u.id AND t.object = 'account:' || u.account_id
        AND f.condition_name = '' AND f.condition_params = '{{}}'::jsonb
  );
""")
    if state != ["ready"]:
        raise Finding(f"личность «{prefix}» не в заявленной форме после переноса")
    if login(lane, email, "Absent-" + secrets.token_hex(12)) is not None:
        raise Finding(f"вход паролем прошёл у личности «{prefix}» без способов входа")
    patch = {prefix + "Email": email}
    if prefix in WITH_USER_ID:
        patch[prefix + "UserId"] = user
    print(f"  ok   личность «{prefix}» без способов входа, "
          f"адрес {'подтверждён' if verified else 'не подтверждён'}", flush=True)
    return patch


def seed_all(lane, store, take_person) -> dict:
    patch: dict = {}
    for prefix, verified in WAYLESS_PREFIXES:
        patch.update(seed_one(lane, store, take_person(prefix), prefix, verified))
    return patch


def run(args: argparse.Namespace) -> int:
    plan = pathlib.Path(args.fixture_plan)
    patch = seed_all(LaneHttp(args.base_url, pathlib.Path(args.pki)), PsqlStore(shlex.split(args.store_exec)),
                     lambda prefix: claim(plan, prefix))
    replaced = write_env(patch, pathlib.Path(args.env_file), pathlib.Path(args.env_template))
    print(f"посев личностей без способа входа: ключей записано {len(patch)} (заменено {replaced}) "
          f"в {args.env_file}", flush=True)
    return 0


def self_test() -> int:
    from passwordless_stand import person

    rows = {prefix: person(prefix, verified) for prefix, verified in WAYLESS_PREFIXES}

    class Store:
        def __init__(self, ready=True):
            self.ready = ready
            self.queries: list[str] = []

        def run(self, sql):
            self.queries.append(sql.strip())
            return ["ready"] if self.ready else []

    global login
    original_login = login
    login = lambda *_: None  # noqa: E731
    try:
        store = Store()
        patch = seed_all(None, store, rows.__getitem__)
        assert set(patch) == set(MINTED_KEYS)
        assert len({v for k, v in patch.items() if k.endswith("Email")}) == len(WAYLESS_PREFIXES)
        assert all(q.startswith("SELECT") and "recovery_path_opened_at IS NOT NULL" in q for q in store.queries)
        assert all("t.source = 'binding'" in q and "NOT EXISTS (SELECT FROM kaname.user_login_methods" in q
                   for q in store.queries)
        assert sum("email_verified_at IS NOT NULL) = true" in q for q in store.queries) == 3
        assert sum("email_verified_at IS NOT NULL) = false" in q for q in store.queries) == 2
        assert patch["wayNBUserId"] == rows["wayNB"]["user_id"]
        for lane_login, broken_store in ((login, Store(ready=False)), (lambda *_: {"verified": True}, Store())):
            login = lane_login
            try:
                seed_all(None, broken_store, rows.__getitem__)
            except Finding:
                pass
            else:
                raise AssertionError("негодное состояние или успешный вход прошли проверку фикстуры")
    finally:
        login = original_login

    path = ROOT / ".github" / "scripts" / "newman-suite-debt.py"
    spec = importlib.util.spec_from_file_location("newman_suite_debt_probe_wp", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.surface_of("", {"loginLaneBaseUrl"}) == MINTED_SURFACE
    print("ДОКАЗАНО: пять отдельных личностей, проверяется заявленное положение адреса, "
          "отсутствие способов входа, отказ пароля и происхождение выдачи владельца.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base-url", default="", help="адрес полосы входа (слушатель формы)")
    ap.add_argument("--pki", default="", help="каталог с edge.crt, edge.key и ca.crt")
    ap.add_argument("--store-exec", default="", help="команда до psql включительно")
    ap.add_argument("--fixture-plan", default="", help="план личностей init Job kind-стенда")
    ap.add_argument("--env-file",
                    default=str(ROOT / "tests" / "newman" / "environments" / "local.postman_environment.json"))
    ap.add_argument("--env-template",
                    default=str(ROOT / "tests" / "newman" / "environments"
                                / "local.postman_environment.template.json"))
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
        if not all((args.base_url, args.pki, args.store_exec, args.fixture_plan)):
            raise Unmet("требуются --base-url, --pki, --store-exec и --fixture-plan")
        return run(args)
    except Unmet as e:
        print(f"УСЛОВИЕ НЕ СОЗДАНО: {e}", file=sys.stderr)
        return RC_UNMET
    except Finding as e:
        print(f"НАХОДКА: {e}", file=sys.stderr)
        return RC_FINDING


if __name__ == "__main__":
    sys.exit(main())
