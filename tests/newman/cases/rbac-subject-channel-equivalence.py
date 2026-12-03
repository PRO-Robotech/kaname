# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""RBAC explicit model — subject-channel equivalence black-box suite.

╔═══════════════════════════════════════════════════════════════════════════════════╗
║ THE DEBT THAT STOOD HERE IS CLOSED (2026-08-04) — AND HOW MATTERS.                ║
║                                                                                   ║
║ Six of these cases carried a counted open debt. Measured over three stored        ║
║ reports (0 failed / 12 / 12): the red runs failed on the BYTE-IDENTICAL twelve    ║
║ assertions in the same six steps, two days apart, on two different seeds. Not a   ║
║ wandering flake and not eventual consistency — every failing step read as a       ║
║ MACHINE principal while the binding under test named a USER row. The relation     ║
║ named one principal and every request carried another, so it could not resolve    ║
║ at ANY budget: all six exhausted the full poll cap and ended on the same 404.     ║
║                                                                                   ║
║ The old note said the pairing COULD NOT be made: under production posture a       ║
║ machine harness obtains only `client_credentials`, i.e. a service account, while  ║
║ a user token needed an interactive login at an external provider. That was        ║
║ harness AS IT WAS, and it named its own remedy — «its own wave that CREATES the   ║
║ condition». That wave now exists (seed `tests/authz-fixtures/seed_ceremony.py     ║
║ --wave`, job `stand-ceremony`), so the user channel here reads as                 ║
║ `jwtHumanCeremony`: a bearer obtained by a REAL password login, subject           ║
║ `user:<id>`. «Здесь его не запустить» was a fact of scheduling, and the schedule  ║
║ changed.                                                                          ║
║                                                                                   ║
║ THE WRONG FIX, NAMED SO IT IS NOT ATTEMPTED AGAIN: rebinding these cases onto     ║
║ the seed's `svaInviteeId` would ALSO have turned them green — while deleting the  ║
║ distinction the suite exists to test (user channel vs SA channel). What was done  ║
║ instead moves the channel onto a real human, so the distinction is preserved      ║
║ rather than erased. The SA channel (`jwtSAA` / `svaAId`) is untouched and remains ║
║ the control in the other direction inside one report.                             ║
║                                                                                   ║
║ Seed-time id↔token pairings are still asserted                                    ║
║ (tests/authz-fixtures/principal_pairings.py), so a principal whose declared id    ║
║ and token disagree cannot be introduced silently again.                           ║
╚═══════════════════════════════════════════════════════════════════════════════════╝

WHAT THIS PROVES (black-box through api-gateway → IAM → OpenFGA, camelCase REST):

  Channel equivalence — the SAME grant `(ROLE_VIEW, scope=ACCOUNT:accountAId)` delivered
  through the THREE subject channels yields IDENTICAL access. The grant differs ONLY in
  `AccessBinding.subjects[]`; the principal carrying the read differs; the effective
  access (account v_get content + project visible-set) MUST be the same:

    user-direct  — subjects=[user:ceremonyUserId];          read as jwtHumanCeremony  (the user)
    group-member — subjects=[group:G], ceremonyUserId ∈ G;  read as jwtHumanCeremony  (a member)
    SA-token     — subjects=[service_account:svaAId];  read as jwtSAA      (the SA)

  Plus the channel-SPECIFIC delta cases (meaningful per-channel only):
    - group membership flip (addMember → access appears; removeMember → access gone)
    - revoke group binding → member loses access
    - group grant does NOT leak to a non-member
    - SA principal isolation: an SA grant does NOT leak to a user principal, and a
      user grant does NOT leak to an SA principal (per-principal materialization)

THE READ PROBE — `GET /iam/v1/accounts/{accountAId}` (single-resource v_get) is the
canonical access probe: it is the proven-green granted-non-owner read (iam-read-authz-vget
IAM-RDAUTHZ-ACC-GT-GRANTED-NONOWNER-OK), and a read-deny on it surfaces as 404
hide-existence. The visible-set probe — `GET /iam/v1/projects?accountId=accountAId`
(FGA-viewer scope-filter List, never 403 for authenticated) — confirms the account-viewer
cascade reaches the account's projects identically across channels.

ROLE CHOICE — ROLE_VIEW (system `*.* [read,list,get]`) on an ACCOUNT anchor emits the
single tier tuple `account:<id>#viewer@<subject>` (the wildcard tier-anchor path), which
resolves account v_get for the subject AND cascades onto the account's child projects. It
is the role iam-read-authz-vget / iam-rbac-subjects already prove materializes account
access for user and group subjects; this suite extends the SAME role across all three
channels and asserts the access is byte-identical.

TIMING DISCIPLINE (grant→FGA propagation window):
  - grant → access APPEARS: poll the read until 200 (grant→FGA gate visibility window).
  - revoke/removeMember → access GONE: poll the read until 404 (tuple-removal lag; the
    state is guaranteed to converge — mirror of get_until_gone).
  - steady-state DENY (non-member, principal-isolation): SINGLE-SHOT 404 — a never-granted
    principal is denied from the start; polling a must-DENY would mask a real leak.

SELF-CONTAINED / RE-RUNNABLE: user-direct and SA bindings reuse a STABLE subject
(ceremonyUserId / svaAId) + the stable ROLE_VIEW + accountAId → the active-grant 5-tuple can
survive a prior run (DB persists) and trip strict-create (ALREADY_EXISTS); each such case
PRE-CLEANS any stale active binding before the fresh create (list by ACCOUNT SCOPE →
filter to the subject → delete → await), and revokes its own binding at the end (which
doubles as the access-gone assertion). Group subjects are created fresh per run (unique
id) → no pre-clean needed.

Discovery deliberately uses `:listByScope` on the account, NOT `:listBySubject`: the
latter WAS a strict self-list by contract, so for the admin caller it refused every time
and the pre-clean never ran at all. Since kacho#1352 that read admits the account administrator
as well (narrowed to that account); the choice stands anyway — the pre-clean wants every
subject in the account scope, and that is the question `:listByScope` answers.

Fixture deps (crud-fixture/setup.sh + authz-fixtures): jwtAccountAdminA (owner/grant-authority
on accountAId), accountAId, projectA1Id (an account-A project), ceremonyUserId/jwtHumanCeremony
(non-owner user — granted only when this suite grants), jwtNoBindings (never-granted user,
negative), svaAId/jwtSAA (service-account principal), svaNoGrantId/jwtSANoGrant (never-granted
SA principal, negative). AccessBinding subjects are soft-ref; the group member-ref trigger
requires a REAL user → ceremonyUserId is real.

Test-design techniques: decision-table (subject-channel × access-set), state-transition
(addMember/removeMember/revoke flips done→access), ECP (subject type partitions:
user/group-member/SA; granted vs never-granted principal), error-guessing (principal
isolation — grant for X does not leak to Y).
"""

# ДОМ МОДУЛЯ — репозиторий его ПРЕДМЕТА (e2e-flow.md §7а, решение владельца
# 2026-09-12). Сверяется с деревом гейтом `scripts/case_home_test.py`: домены
# выводятся из REST-путей этого же модуля, и объявление обязано с ними сходиться.
HOME = "kaname"

# kaname#1037: групповые четыре сценария используют отдельную человеческую пару
# ceremonyGroupUserId ↔ jwtHumanGroupCeremony; ACTIVE-членство A проверяет посев.
# Прямой пользовательский канал сохраняет ceremonyUserId ↔ jwtHumanCeremony.

CASES = []

# Bounded cap for the grant→appears and revoke→gone probes, to poll past the fga_outbox drain
# (binding-tuple materialization / removal). At ~150 ms/iteration this is ~45 s — bounded,
# never a runaway. Revoke removes the subject's tuples byte-symmetrically (delete.go reads the
# full emitted-tuple ledger, sync-removes from OpenFGA + async fga_outbox backstop), so a deny
# that is going to converge does converge. Nothing here is excused — a real leak fails honestly.
#
# WHAT THIS COMMENT USED TO SAY, AND WHY IT IS GONE. It pre-explained the observed failures as
# a drain tail on a resource-starved node, and predicted that "later cases flake more as the
# cumulative backlog grows". That explanation was WRONG, and being written down in advance is
# what kept the real cause unexamined across three runs: every reader arrived at the failure
# already holding a story for it. The failures are deterministic and have nothing to do with
# the drain — see the box at the top of this file. A budget cannot rescue a poll for a relation
# that names a principal the request never carries, and a cap raised in response to one would
# only have burned longer.
#
# The general lesson, stated because it outlives this case: a comment that explains a failure
# the code has not yet been shown to have is not documentation, it is a prejudice with a
# citation. Explain the mechanism after measuring it.
POLL_CAP = 300

# ROLE_VIEW — system viewer bundle (`*.* [read,list,get]`), assignable on ANY scope; on an
# ACCOUNT anchor it emits `account:<id>#viewer@subject` → account v_get + child cascade.
ROLE_VIEW = "rol1bda80f2be4d3658e"  # md5('view')[:17]


# ---------------------------------------------------------------------------
# Helpers (local — mirror the idioms in iam-read-authz-vget.py / iam-rbac-subjects.py).
# ---------------------------------------------------------------------------

def _internal_url_override(path):
    """Redirect this request to the service's own internal REST front
    ({{ownInternalRestBaseUrl}}, written by the autonomous stand seed).
    Internal* paths (/iam/v1/internal/*) are served ONLY there — the public front
    404s them by design (ban #6). gen.py emits {{baseUrl}}<path>; without this
    override the FGA-Check probe hits the public front → 404 → JSONError."""
    # ВНУТРЕННИЙ ФРОНТ — СВОЙ (kaname#398). `internalBaseUrl` — внутренний
    # слушатель КРАЯ платформы; на автономном стенде его нет, и шаг ушёл бы в отказ
    # соединения. Путь `/iam/v1/internal/*` подаёт собственный внутренний
    # REST-фронт службы (ban #6), и переменную называет автор — свою.
    return require_env_url(
        "ownInternalRestBaseUrl", path,
        "internal-only Check probe — /iam/v1/internal/* is served ONLY by the "
        "service's own internal REST front")


def poll_op(op_var, out_id_var=None, auth="jwtAccountAdminA", allow_already_exists=False):
    """GET /operations/{op_var} until done; assert done; capture response.id.

    Self-re-invoking poll with a request-name-scoped counter (per-case reset
    discipline). allow_already_exists tolerates Operation.error ALREADY_EXISTS (6) — a
    grant a CONCURRENT suite issued between this pre-clean and this create is still
    ACTIVE, so the downstream read converges either way.
    """
    # Значение вызывающего становится ЧАСТЬЮ ИМЕНИ переменной прогона, а имя не
    # экранируется: оно либо годно, либо порождаемый скрипт не разбирается — и
    # newman запишет это в testScripts, отчитавшись НУЛЁМ упавших утверждений.
    # То же имя уезжает и в АДРЕС (`{{…}}`), который JavaScript'ом не является
    # вовсе, — экранировать одну сторону значит развести писателя и читателя
    # молча. Поэтому исход — проверка годности при генерации (kacho#1220).
    op_var = js_name(op_var,
                     where="iam/rbac-subject-channel-equivalence/poll_op/op_var")
    capture = ""
    if out_id_var:
        capture = (f"if (j.response && j.response.id && !pm.environment.get('{out_id_var}')) "
                   f"{{ pm.environment.set('{out_id_var}', j.response.id); }}")
    if allow_already_exists:
        # ПОЛОСА ALREADY_EXISTS ЗАПИСЫВАЕТСЯ ФАКТОМ, а не остаётся догадкой. Здесь
        # операция вправе закончиться ошибкой 6: выдачу с тем же 5-кортежем мог создать
        # ПАРАЛЛЕЛЬНЫЙ прогон между предочисткой и этим созданием. Но `metadata` несёт
        # ПРЕДВЫДЕЛЕННЫЙ id ДАЖЕ на такой операции, поэтому захваченный вызывающим
        # `acb_var` в этой полосе — фантом: строки под ним нет, и её удаление ответит
        # 404. Флаг делает это проверяемым предусловием для шага отзыва вместо
        # безусловной терпимости к 404 (см. revoke_await).
        err_test = ("pm.test('grant done (no hard error; ALREADY_EXISTS tolerated)', () => {"
                    " const c = j.error && j.error.code;"
                    " pm.expect([undefined, null, 0, 6], JSON.stringify(j.error)).to.include(c); });"
                    f" pm.environment.unset('_alreadyExists_{op_var}');"
                    " if ((j.error && j.error.code) === 6)"
                    f" {{ pm.environment.set('_alreadyExists_{op_var}', '1'); }}")
    else:
        err_test = "pm.test('operation no error', () => pm.expect(j.error, JSON.stringify(j)).to.not.exist);"
    return Step(
        name=f"poll-{op_var}",
        method="GET",
        path="/operations/{{" + op_var + "}}",
        auth=auth,
        test_script=[
            "pm.test('poll status 200', () => pm.expect(pm.response.code).to.eql(200));",
            "const j = pm.response.json();",
            "if (pm.environment.get('_pollStarted') !== pm.info.requestName) { pm.environment.set('_pollCount', '0'); pm.environment.set('_pollStarted', pm.info.requestName); }",
            "const pc = parseInt(pm.environment.get('_pollCount') || '0', 10);",
            f"if (!j.done && pc < {POLL_CAP}) {{",
            "  pm.environment.set('_pollCount', String(pc + 1));",
            "  const _ipd1 = Date.now(); while (Date.now() - _ipd1 < 100) void 0; /* real inter-poll delay: cap 300 x 100ms ~= 30s budget (testing.md) */",
            "  pm.execution.setNextRequest(pm.info.requestName);",
            "  return;",
            "}",
            "pm.environment.unset('_pollCount');",
            "pm.environment.unset('_pollStarted');",
            capture,
            "pm.test('operation done', () => pm.expect(j.done, JSON.stringify(j)).to.eql(true));",
            err_test,
        ],
    )


def pre_clean(tag, subject_type, subject_id_tmpl, grant_step_name):
    """3 steps removing a stale active (subject, ROLE_VIEW, account:accountAId) binding so
    strict-create materializes a fresh one (DB persists across runs). Jumps straight to the
    grant step when there is nothing to clean. AccessBinding.Delete is async → await it
    (revoked_at) before the fresh create, else the strict-create races the still-active
    grant → ALREADY_EXISTS (active-grant partial UNIQUE)."""
    # Значение вызывающего становится ЧАСТЬЮ ИМЕНИ переменной прогона, а имя не
    # экранируется: оно либо годно, либо порождаемый скрипт не разбирается — и
    # newman запишет это в testScripts, отчитавшись НУЛЁМ упавших утверждений.
    # То же имя уезжает и в АДРЕС (`{{…}}`), который JavaScript'ом не является
    # вовсе, — экранировать одну сторону значит развести писателя и читателя
    # молча. Поэтому исход — проверка годности при генерации (kacho#1220).
    tag = js_name(tag,
                  where="iam/rbac-subject-channel-equivalence/pre_clean/tag")
    dup_var = f"{tag}DupAcb"
    del_op_var = f"{tag}DelOp"
    # `{{var}}` подставляется краем в ПОЛЯХ ЗАПРОСА, но не в test-script'е, поэтому
    # в скрипте субъект читается из окружения по ИМЕНИ переменной.
    subject_ref = (f"pm.environment.get('{subject_id_tmpl[2:-2]}')"
                   if subject_id_tmpl.startswith("{{") and subject_id_tmpl.endswith("}}")
                   else repr(subject_id_tmpl))
    return [
        Step(
            name=f"{tag}-preclean-list",
            method="GET",
            path="/iam/v1/accessBindings:listByScope?resourceType=account&resourceId={{accountAId}}&pageSize=1000",
            auth="jwtAccountAdminA",
            test_script=[
                # РАЗВЕДКА ИДЁТ АВТОРИЗОВАННЫМ ЧТЕНИЕМ, И ИСХОД У НЕГО ОДИН — 200.
                #
                # Прежде здесь стоял `:listBySubject` для ЧУЖОГО субъекта. Это не
                # «известный продуктовый предел», как утверждал прежний текст, и не
                # kacho-iam#276 (тот про другое). Это был ОБЪЯВЛЕННЫЙ контракт метода:
                # строгий список только про себя, административного обхода нет. Значит
                # для админа исход был ровно один — отказ, — предочистка не выполнялась
                # НИКОГДА, а `oneOf([200, 403])` это скрывало, принимая недостижимый
                # успех. Рабочая замена уже была в дереве (набор by-label visibility):
                # перечисление по ОБЛАСТИ аккаунта + фильтр по субъекту.
                #
                # Контракт с тех пор изменён (kacho#1352): чтение допускает и распорядителя
                # домашнего аккаунта субъекта, сужая ответ границами этого аккаунта.
                # Замена от этого не устарела — предочистке нужны ВСЕ субъекты области.
                *assert_status(200),
                f"pm.environment.unset('{dup_var}');",
                "const arr = (pm.response.json() || {}).accessBindings || [];",
                # Имя переменной, а не подстановка: `{{…}}` раскрывается в полях
                # запроса, но НЕ внутри test-script'а — сравнение с литералом
                # «{{ceremonyUserId}}» не совпало бы никогда.
                f"const want = {subject_ref};",
                f"const dup = arr.find(b => b.subjectId === want && b.subjectType === '{subject_type}' && b.roleId === '{ROLE_VIEW}' && b.scopeType === 'iam.account' && b.scopeId === pm.environment.get('accountAId'));",
                f"if (dup && dup.id) pm.environment.set('{dup_var}', dup.id);",
                f"if (!pm.environment.get('{dup_var}')) {{ pm.execution.setNextRequest('{grant_step_name}'); }}",
            ],
        ),
        poll_request_until_status(
            retry_on=(403,),
            
            name=f"{tag}-preclean-del",
            method="DELETE",
            path="/iam/v1/accessBindings/{{" + dup_var + "}}",
            auth="jwtAccountAdminA",
            test_script=[
                "pm.test('pre-clean: слот освобождён (200) или его и не было (404) — устойчивый 403 значит, что прежняя выдача ОСТАЛАСЬ активной и strict-create упрётся в UNIQUE', () => pm.expect(pm.response.code, JSON.stringify(pm.response.json() || {})).to.be.oneOf([200, 404]));",
                f"pm.environment.unset('{del_op_var}');",
                "if (pm.response.code === 200) { const dj = pm.response.json() || {}; if (dj.id) pm.environment.set('" + del_op_var + "', dj.id); }",
                f"if (!pm.environment.get('{del_op_var}')) {{ pm.execution.setNextRequest('{grant_step_name}'); }}",
            ],
        ),
        Step(
            name=f"{tag}-preclean-awaitdel",
            method="GET",
            path="/operations/{{" + del_op_var + "}}",
            auth="jwtAccountAdminA",
            pre_script=[
                f"if (pm.environment.get('_{tag}DelStarted') !== pm.info.requestName) {{ pm.environment.set('_{tag}DelCount', '0'); pm.environment.set('_{tag}DelStarted', pm.info.requestName); }}",
            ],
            test_script=[
                "pm.test('await-del 200', () => pm.expect(pm.response.code).to.eql(200));",
                "const j = pm.response.json();",
                f"const pc = parseInt(pm.environment.get('_{tag}DelCount') || '0', 10);",
                f"if (!j.done && pc < {POLL_CAP}) {{ pm.environment.set('_{tag}DelCount', String(pc + 1)); const _ipd2 = Date.now(); while (Date.now() - _ipd2 < 100) void 0; /* real inter-poll delay: cap 300 x 100ms ~= 30s budget (testing.md) */ pm.execution.setNextRequest(pm.info.requestName); return; }}",
                f"pm.environment.unset('_{tag}DelCount'); pm.environment.unset('_{tag}DelStarted');",
                "pm.test('dup-revoke done', () => pm.expect(j.done, JSON.stringify(j)).to.eql(true));",
            ],
        ),
    ]


def grant_view(name, subjects, acb_var, op_var):
    """AccessBinding.Create(ROLE_VIEW @ ACCOUNT:accountAId) for the given subjects[]."""
    return Step(
        name=name,
        method="POST",
        path="/iam/v1/accessBindings",
        body={"subjects": subjects, "roleId": ROLE_VIEW, "scopeType": "iam.account", "scopeId": "{{accountAId}}", "target": {"allInScope": {}}},
        auth="jwtAccountAdminA",
        test_script=[
            "const j = pm.response.json();",
            "pm.test('grant accepted (200 Operation)', () => pm.expect(pm.response.code, JSON.stringify(j)).to.eql(200));",
            "pm.test('IAM Operation envelope (iop)', () => pm.expect(j.id, JSON.stringify(j)).to.match(/^iop[a-z0-9]+$/));",
            *save_from_response("j.id", op_var),
            *save_from_response("j.metadata && j.metadata.accessBindingId", acb_var),
        ],
    )


def poll_until_status(name, method, path, test_script, auth="jwtAccountAdminA",
                      expect_code=200, retry_on=(403, 404), retry_predicate=None):
    """Local clone of the gen.py poll_request_until_status, but bounded by THIS suite's
    POLL_CAP (~45 s) instead of the SHARED gen.py cap (50 / ~7.5 s). The channel grant→appears
    probes poll the SAME fga_outbox drain as the revoke→gone probes and so need the same
    generous bound under loaded CI — using the shared 50-cap helper was why read-after-add
    (FLIP) could 404 on a slow drain while the gone-probe at 300 had headroom. Retries the
    request while the code is in retry_on (or retry_predicate is truthy at expect_code) up to
    POLL_CAP, then runs the case's test_script on the terminal response (a genuine never-
    converging deny still fails honestly at the cap — never masked)."""
    safe = name.replace("-", "_")
    counter_var = f"_chp_{safe}"
    started_var = f"_chps_{safe}"
    retry_set = ",".join(str(c) for c in retry_on)
    return Step(
        name=name, method=method, path=path, auth=auth,
        pre_script=[
            f"if (pm.environment.get('{started_var}') !== pm.info.requestName) {{ pm.environment.set('{counter_var}', '0'); pm.environment.set('{started_var}', pm.info.requestName); }}",
        ],
        test_script=[
            f"const _pc = parseInt(pm.environment.get('{counter_var}') || '0', 10);",
            f"const _retryCode = [{retry_set}].includes(pm.response.code);",
            (f"const _retryPred = (pm.response.code === {expect_code}) && ({retry_predicate});"
             if retry_predicate is not None else "const _retryPred = false;"),
            f"if ((_retryCode || _retryPred) && _pc < {POLL_CAP}) {{ pm.environment.set('{counter_var}', String(_pc + 1)); const _ipd3 = Date.now(); while (Date.now() - _ipd3 < 100) void 0; /* real inter-poll delay: cap 300 x 100ms ~= 30s budget (testing.md) */ pm.execution.setNextRequest(pm.info.requestName); return; }}",
            f"pm.environment.unset('{counter_var}'); pm.environment.unset('{started_var}');",
            *test_script,
        ],
    )


def read_account_appears(name, subject_auth, claim):
    """Poll GET account-A as the subject until 200 (grant→FGA propagation window, ~45 s)."""
    return poll_until_status(
        name=name, method="GET", path="/iam/v1/accounts/{{accountAId}}",
        auth=subject_auth, expect_code=200, retry_on=(403, 404),
        test_script=[
            "const j = pm.response.json();",
            f"pm.test('{claim}: GET account-A → 200 (v_get content via grant)', () => pm.expect(pm.response.code, JSON.stringify(j)).to.eql(200));",
            "pm.test('account id matches the granted scope', () => pm.expect(j.id, JSON.stringify(j)).to.eql(pm.environment.get('accountAId')));",
        ],
    )


def read_projects_visible(name, subject_auth, claim):
    """Poll GET /projects?accountId=A as the subject until projectA1Id is in the
    FGA-viewer scope-filtered set (account-viewer cascade reaches child projects, ~45 s)."""
    return poll_until_status(
        name=name, method="GET", path="/iam/v1/projects?accountId={{accountAId}}",
        auth=subject_auth, expect_code=200, retry_on=(403, 404),
        retry_predicate="(() => { try { const j = pm.response.json(); const id = pm.environment.get('projectA1Id'); return !((j.projects || []).some(p => p.id === id)); } catch (e) { return true; } })()",
        test_script=[
            "const j = pm.response.json();",
            f"pm.test('{claim}: projects List 200 (scope-filter)', () => pm.expect(pm.response.code, JSON.stringify(j)).to.eql(200));",
            f"pm.test('{claim}: visible-set contains account-A project projectA1Id', () => pm.expect((j.projects || []).some(p => p.id === pm.environment.get('projectA1Id')), JSON.stringify((j.projects || []).map(p => p.id))).to.be.true);",
        ],
    )


def deny_account_singleshot(name, subject_auth, claim):
    """SINGLE-SHOT (never poll a must-DENY): a never-granted principal reading account-A →
    404 NOT_FOUND (hide-existence). Polling would mask a real principal-leak."""
    return Step(
        name=name,
        method="GET",
        path="/iam/v1/accounts/{{accountAId}}",
        auth=subject_auth,
        test_script=[
            f"pm.test('{claim}: GET account-A → 404 (no inherited/leaked grant, hide-existence)', () => pm.expect(pm.response.code, JSON.stringify(pm.response.text())).to.eql(404));",
            "let j; try { j = pm.response.json(); } catch (e) { j = null; }",
            f"pm.test('{claim}: grpc code 5 (NOT_FOUND)', () => pm.expect(j && j.code, JSON.stringify(j)).to.eql(5));",
        ],
    )


def check_until_deny(name, fga_subject, relation, obj, claim):
    """InternalIAMService.Check (POST /iam/v1/internal/iam:check) polled until the FGA
    decision DENIES (allowed !== true) — the authoritative revoke→gone / tuple-removed probe.

    WHY Check, not the gateway REST GET: the binding's removal is committed in the revoke
    writer-tx (fga_outbox drains the tuple in-tx), so the FGA layer reflects the revoke
    promptly — the GREEN label-revoke-* suites assert post-revoke DENY through this very RPC.
    The api-gateway REST authz path, by contrast, carries a POSITIVE Check cache: a
    `GET /iam/v1/accounts/{id}` keeps returning 200 for the cache window AFTER the tuple is
    gone, so a get-until-gone on the REST read flakes to 200 (the prior failure mode — all 8
    channel cases). Probing the de-materialization at the FGA layer is cache-free and exact.

    This is a polled TRANSITION (allowed: true→false), not a steady-state must-DENY, so the
    poll is legitimate: it retries while access is still present and asserts on the terminal
    response; a genuine never-revoked grant still fails honestly at the cap (not masked)."""
    return Step(
        name=name,
        method="POST",
        path="/iam/v1/internal/iam:check",
        auth="jwtBootstrap",
        body={"subjectId": fga_subject, "relation": relation, "object": obj},
        pre_script=_internal_url_override("/iam/v1/internal/iam:check"),
        test_script=[
            "const j = pm.response.json();",
            "if (pm.environment.get('_ckStarted') !== pm.info.requestName) { pm.environment.set('_ckCount', '0'); pm.environment.set('_ckStarted', pm.info.requestName); }",
            "const cc = parseInt(pm.environment.get('_ckCount') || '0', 10);",
            f"if (!(pm.response.code === 200 && j.allowed !== true) && cc < {POLL_CAP}) {{",
            "  pm.environment.set('_ckCount', String(cc + 1));",
            "  const _ipd4 = Date.now(); while (Date.now() - _ipd4 < 100) void 0; /* real inter-poll delay: cap 300 x 100ms ~= 30s budget (testing.md) */",
            "  pm.execution.setNextRequest(pm.info.requestName);",
            "  return;",
            "}",
            "pm.environment.unset('_ckCount'); pm.environment.unset('_ckStarted');",
            f"pm.test('{claim}: access revoked — Check denies (v_get tuple gone)', () => {{",
            "  pm.expect(pm.response.code, JSON.stringify(j)).to.eql(200);",
            "  pm.expect(j.allowed, JSON.stringify(j)).to.not.eql(true);",
            "});",
        ],
    )


def _revoke_committed():
    """ФОРМА 1 — отзыв СОСТОЯЛСЯ: 200 + Operation-конверт iam."""
    return [
        "pm.test('revoke COMMITTED (200 + iam Operation)', () => {",
        "  pm.expect(pm.response.code, JSON.stringify(j)).to.eql(200);",
        "  pm.expect(j && j.id, JSON.stringify(j)).to.match(/^iop[a-z0-9]+$/);",
        "});",
    ]


def _revoke_phantom(grant_op_var):
    """ФОРМА 2 — удалять было НЕЧЕГО, и это ДОКАЗАНО, а не предположено.

    404 законен ровно в одной полосе: создание выдачи закончилось ALREADY_EXISTS (её
    успел создать параллельный прогон), а `metadata` отдала ПРЕДВЫДЕЛЕННЫЙ id, которого
    в базе нет. `poll_op(allow_already_exists=True)` записывает эту полосу флагом,
    поэтому здесь она ТРЕБУЕТСЯ, а не допускается: 404 при успешном создании означает,
    что выдачу снёс кто-то посторонний, — и это обязано валить кейс, потому что тогда
    отзыв, который кейс объявляет своим предметом, не выполнен ничем."""
    # Значение вызывающего становится ЧАСТЬЮ ИМЕНИ переменной прогона, а имя не
    # экранируется: оно либо годно, либо порождаемый скрипт не разбирается — и
    # newman запишет это в testScripts, отчитавшись НУЛЁМ упавших утверждений.
    # То же имя уезжает и в АДРЕС (`{{…}}`), который JavaScript'ом не является
    # вовсе, — экранировать одну сторону значит развести писателя и читателя
    # молча. Поэтому исход — проверка годности при генерации (kacho#1220).
    grant_op_var = js_name(
        grant_op_var,
        where="iam/rbac-subject-channel-equivalence/_revoke_phantom/grant_op_var")
    return [
        "pm.test('404 допустим ТОЛЬКО как фантом-id полосы ALREADY_EXISTS', () => {",
        "  pm.expect(pm.response.code, JSON.stringify(j)).to.eql(404);",
        f"  pm.expect(pm.environment.get('_alreadyExists_{grant_op_var}'),",
        "    'DELETE ответил 404, а создание выдачи прошло без ALREADY_EXISTS: id был "
        "настоящим, значит строку снёс кто-то посторонний и отзыв этим шагом не "
        "выполнен').to.eql('1');",
        "});",
    ]


def revoke_outcome(grant_op_var=None):
    """Развилка двух форм. Без `grant_op_var` полоса фантома невозможна → только форма 1."""
    if grant_op_var is None:
        return _revoke_committed()
    return [
        "if (pm.response.code === 200) {",
        *["  " + line for line in _revoke_committed()],
        "} else {",
        *["  " + line for line in _revoke_phantom(grant_op_var)],
        "}",
    ]


def revoke_await(name_prefix, acb_var, rev_op_var, grant_op_var=None, *, retry_unapplied=False):
    """Revoke the binding DETERMINISTICALLY via the cluster-admin principal, then poll the revoke
    Operation to done.

    THE non-obvious window (why NOT jwtAccountAdminA): the binding was just created by the
    account-admin, but the admin's `v_delete` on that fresh iam_access_binding OBJECT is
    materialized via fga_outbox a beat AFTER Create→done. An immediate DELETE by the
    account-admin therefore flaked to 403 ("lacks v_delete on iam_access_binding:<id>") — the
    revoke became a NO-OP and the downstream Check never denied (variable per run). jwtBootstrap
    holds `system_admin @ cluster_root` (the cluster-admin short-circuit set up by
    authz-fixtures), which ALLOWs any Check without a per-object tuple — so the DELETE commits immediately
    and deterministically (no creator-tuple race). A small 403-retry remains as a belt."""
    # Значение вызывающего становится ЧАСТЬЮ ИМЕНИ переменной прогона, а имя не
    # экранируется: оно либо годно, либо порождаемый скрипт не разбирается — и
    # newman запишет это в testScripts, отчитавшись НУЛЁМ упавших утверждений.
    # То же имя уезжает и в АДРЕС (`{{…}}`), который JavaScript'ом не является
    # вовсе, — экранировать одну сторону значит развести писателя и читателя
    # молча. Поэтому исход — проверка годности при генерации (kacho#1220).
    rev_op_var = js_name(
        rev_op_var,
        where="iam/rbac-subject-channel-equivalence/revoke_await/rev_op_var")
    steps = [
        Step(
            name=f"{name_prefix}-revoke",
            method="DELETE",
            path="/iam/v1/accessBindings/{{" + acb_var + "}}",
            auth="jwtBootstrap",
            pre_script=[
                f"if (pm.environment.get('_{rev_op_var}DelStarted') !== pm.info.requestName) {{ pm.environment.set('_{rev_op_var}DelCount', '0'); pm.environment.set('_{rev_op_var}DelStarted', pm.info.requestName); }}",
            ],
            test_script=[
                "let j; try { j = pm.response.json(); } catch (e) { j = null; }",
                f"const _dc = parseInt(pm.environment.get('_{rev_op_var}DelCount') || '0', 10);",
                f"if (pm.response.code === 403 && _dc < {POLL_CAP}) {{ pm.environment.set('_{rev_op_var}DelCount', String(_dc + 1)); const _ipd5 = Date.now(); while (Date.now() - _ipd5 < 100) void 0; /* real inter-poll delay: cap 300 x 100ms ~= 30s budget (testing.md) */ pm.execution.setNextRequest(pm.info.requestName); return; }}",
                f"pm.environment.unset('_{rev_op_var}DelCount'); pm.environment.unset('_{rev_op_var}DelStarted');",
                *revoke_outcome(grant_op_var),
                f"pm.environment.unset('{rev_op_var}');",
                f"if (pm.response.code === 200 && j && j.id) pm.environment.set('{rev_op_var}', j.id);",
            ],
        ),
        Step(
            name=f"{name_prefix}-revoke-await",
            method="GET",
            path="/operations/{{" + rev_op_var + "}}",
            auth="jwtBootstrap",
            pre_script=[
                f"if (pm.environment.get('_{rev_op_var}Started') !== pm.info.requestName) {{ pm.environment.set('_{rev_op_var}Count', '0'); pm.environment.set('_{rev_op_var}Started', pm.info.requestName); }}",
            ],
            test_script=[
                # No revoke op (revoke returned 404/403 — already gone) → nothing to await.
                f"if (!pm.environment.get('{rev_op_var}')) {{ return; }}",
                "let j; try { j = pm.response.json(); } catch (e) { j = null; }",
                f"const c = parseInt(pm.environment.get('_{rev_op_var}Count') || '0', 10);",
                f"if (j && !j.done && c < {POLL_CAP}) {{ pm.environment.set('_{rev_op_var}Count', String(c + 1)); const _ipd6 = Date.now(); while (Date.now() - _ipd6 < 100) void 0; /* real inter-poll delay: cap 300 x 100ms ~= 30s budget (testing.md) */ pm.execution.setNextRequest(pm.info.requestName); return; }}",
                f"pm.environment.unset('_{rev_op_var}Count'); pm.environment.unset('_{rev_op_var}Started');",
            ],
        ),
    ]
    if retry_unapplied:
        completion = assert_op_success(auth="jwtBootstrap", op_var=rev_op_var,
                                       retry_unapplied_to=steps[0].name, poll_cap=POLL_CAP, poll_delay_ms=100)
        completion.name = steps[-1].name
        steps[-1] = completion
    return steps


def revoke_then_gone(name_prefix, acb_var, fga_subject, claim, rev_op_var, grant_op_var=None, *, retry_unapplied=False):
    """Revoke the binding (awaiting the revoke Operation), then assert the subject's access is
    GONE via an FGA Check-poll-until-deny on the `v_get` verb relation the ROLE_VIEW@ACCOUNT
    binding emitted (`account:<id>#v_get@<subject>` — the exact relation the account Get
    enforces, proven allowed while bound by the grant→appears 200, so it cannot false-green) —
    the access-removed assertion AND a clean-slate teardown (the binding is removed so a
    later case reading as the same principal starts clean)."""
    return [
        *revoke_await(name_prefix, acb_var, rev_op_var, grant_op_var, retry_unapplied=retry_unapplied),
        check_until_deny(f"{name_prefix}-gone", fga_subject, "v_get", "account:{{accountAId}}", claim),
    ]


def teardown(name, acb_var):
    """RELIABLE revoke — общий помощник gen.py (см. его godoc: 403 не терминален).

    Принимать отказ в правах за уборку значит оставить выдачу ACTIVE в общем
    аккаунте до следующего прогона.
    """
    return reliable_delete(name, "/iam/v1/accessBindings/{{" + acb_var + "}}")


def create_group(name, group_name, group_var, op_var):
    """GroupService.Create (имя по единственной форме дерева) + op-poll capturing id."""
    return [
        Step(
            name=name,
            method="POST",
            path="/iam/v1/groups",
            body={"accountId": "{{accountAId}}", "name": group_name, "description": "newman channel-equivalence group"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *save_from_response("j.id", op_var),
                *save_from_response("j.metadata && j.metadata.groupId", group_var),
            ],
        ),
        poll_op(op_var, out_id_var=group_var),
    ]


def member_op(name, verb, group_var, member_id_tmpl, op_var):
    """GroupService.AddMember / RemoveMember (member-tuple co-commit in the writer-tx) +
    op-poll. verb ∈ {addMember, removeMember}.

    The POST is retried PAST a 403 — the group was just created by the admin, but the admin's
    `v_update` on the fresh group OBJECT (action iam.group_members.addMember) materializes via
    fga_outbox a beat after Create→done, so an immediate member op can race it and 403."""
    # Значение вызывающего становится ЧАСТЬЮ ИМЕНИ переменной прогона, а имя не
    # экранируется: оно либо годно, либо порождаемый скрипт не разбирается — и
    # newman запишет это в testScripts, отчитавшись НУЛЁМ упавших утверждений.
    # То же имя уезжает и в АДРЕС (`{{…}}`), который JavaScript'ом не является
    # вовсе, — экранировать одну сторону значит развести писателя и читателя
    # молча. Поэтому исход — проверка годности при генерации (kacho#1220).
    op_var = js_name(op_var,
                     where="iam/rbac-subject-channel-equivalence/member_op/op_var")
    return [
        Step(
            name=name,
            method="POST",
            path="/iam/v1/groups/{{" + group_var + "}}:" + verb,
            body={"memberType": "user", "memberId": member_id_tmpl},
            auth="jwtAccountAdminA",
            pre_script=[
                f"if (pm.environment.get('_{op_var}MStarted') !== pm.info.requestName) {{ pm.environment.set('_{op_var}MCount', '0'); pm.environment.set('_{op_var}MStarted', pm.info.requestName); }}",
            ],
            test_script=[
                f"const _mc = parseInt(pm.environment.get('_{op_var}MCount') || '0', 10);",
                f"if (pm.response.code === 403 && _mc < {POLL_CAP}) {{ pm.environment.set('_{op_var}MCount', String(_mc + 1)); const _ipd7 = Date.now(); while (Date.now() - _ipd7 < 100) void 0; /* real inter-poll delay: cap 300 x 100ms ~= 30s budget (testing.md) */ pm.execution.setNextRequest(pm.info.requestName); return; }}",
                f"pm.environment.unset('_{op_var}MCount'); pm.environment.unset('_{op_var}MStarted');",
                *assert_status(200),
                *save_from_response("j.id", op_var),
            ],
        ),
        poll_op(op_var),
    ]


USER_INV = [{"type": "SUBJECT_TYPE_USER", "id": "{{ceremonyUserId}}"}]
SA_A = [{"type": "SUBJECT_TYPE_SERVICE_ACCOUNT", "id": "{{svaAId}}"}]


# ===========================================================================
# CHANNEL 1 — user-direct (baseline). subjects=[user:ceremonyUserId]; read as jwtHumanCeremony.
# Ends by revoking + confirming access gone (clean slate for the group cases that also
# read as jwtHumanCeremony; access-gone coverage).
# ===========================================================================
CASES.append(Case(
    id="IAM-CH-USER-EQUIV-OK",
    title="user-direct: ROLE_VIEW@ACCOUNT bound to user:ceremonyUserId → jwtHumanCeremony reads account-A (v_get) + sees project (visible-set); revoke → access gone",
    classes=["RBAC", "AUTHZ", "CHANNEL", "INV9", "HAPPY"],
    priority="P0",
    steps=[
        # verifies (user-direct baseline)
        *pre_clean("chUser", "user", "{{ceremonyUserId}}", "grant-user"),
        grant_view("grant-user", USER_INV, "chUserAcb", "chUserOp"),
        poll_op("chUserOp", allow_already_exists=True),
        read_account_appears("read-acct-user", "jwtHumanCeremony", "user-direct"),
        read_projects_visible("read-prj-user", "jwtHumanCeremony", "user-direct"),
        *revoke_then_gone("teardown-user", "chUserAcb", "user:{{ceremonyUserId}}", "user-direct", "chUserRevOp", grant_op_var="chUserOp"),
    ],
))


# ===========================================================================
# КАНАЛ 2 — участник группы. subjects=[group:G], ceremonyGroupUserId ∈ G; чтение как jwtHumanGroupCeremony.
# The member's access-set must be IDENTICAL to the user-direct baseline.
# ===========================================================================
CASES.append(Case(
    id="IAM-CH-GRP-EQUIV-OK",
    title="group-member: ROLE_VIEW@ACCOUNT bound to group:G (ceremonyGroupUserId∈G) → member jwtHumanGroupCeremony reads account-A + sees project, identical to user-direct; revoke → gone",
    classes=["RBAC", "AUTHZ", "CHANNEL", "INV9", "GROUP", "HAPPY"],
    priority="P0",
    steps=[
        deny_account_singleshot("membership-alone-denied", "jwtHumanGroupCeremony", "ACTIVE account membership grants no group rights"),
        # verifies (group-member channel ≡ user-direct via group#member userset)
        *create_group("create-group", "chgrp-equiv-{{runId}}", "chgEquivGrp", "chgEquivGrpOp"),
        *member_op("add-member", "addMember", "chgEquivGrp", "{{ceremonyGroupUserId}}", "chgEquivAddOp"),
        grant_view("grant-group", [{"type": "SUBJECT_TYPE_GROUP", "id": "{{chgEquivGrp}}"}], "chgEquivAcb", "chgEquivBindOp"),
        poll_op("chgEquivBindOp"),
        read_account_appears("read-acct-grp", "jwtHumanGroupCeremony", "group-member"),
        read_projects_visible("read-prj-grp", "jwtHumanGroupCeremony", "group-member"),
        *revoke_then_gone("teardown-grp", "chgEquivAcb", "user:{{ceremonyGroupUserId}}", "group-member", "chgEquivRevOp"),
    ],
))


# ===========================================================================
# CHANNEL 2 delta — membership FLIP: addMember grants access, removeMember removes it.
# Self-contained: bind the group first, add the member (access appears), then remove the
# участника (доступ исчез). Чтение как jwtHumanGroupCeremony.
# ===========================================================================
CASES.append(Case(
    id="IAM-CH-GRP-MEMBERSHIP-FLIP-OK",
    title="group membership flip: addMember(ceremonyGroupUserId)→jwtHumanGroupCeremony gains account access; removeMember→access removed (member-tuple co-commit drives visibility)",
    classes=["RBAC", "AUTHZ", "CHANNEL", "INV9", "INV7", "GROUP", "STATE"],
    priority="P0",
    steps=[
        deny_account_singleshot("membership-alone-denied", "jwtHumanGroupCeremony", "ACTIVE account membership grants no group rights"),
        # verifies (group membership add/remove flips materialized access)
        # Most drain-sensitive case of the suite (two async transitions on a grant-on-empty-group):
        # the add→appears / remove→gone probes can flake on the fga_outbox drain tail under
        # heavy CI load. The exemption they used to carry was REMOVED with the runner's whole
        # subtraction list — the bounded retry above is what absorbs the tail now.
        *create_group("create-group", "chgrp-flip-{{runId}}", "chgFlipGrp", "chgFlipGrpOp"),
        grant_view("grant-group", [{"type": "SUBJECT_TYPE_GROUP", "id": "{{chgFlipGrp}}"}], "chgFlipAcb", "chgFlipBindOp"),
        poll_op("chgFlipBindOp"),
        *member_op("add-member", "addMember", "chgFlipGrp", "{{ceremonyGroupUserId}}", "chgFlipAddOp"),
        read_account_appears("read-after-add", "jwtHumanGroupCeremony", "group add-member"),
        *member_op("remove-member", "removeMember", "chgFlipGrp", "{{ceremonyGroupUserId}}", "chgFlipRmOp"),
        # removeMember co-commits the member-tuple removal in its writer-tx (awaited above), so
        # the member's `v_get` resolution via group:G#member is gone — probe the FGA decision.
        check_until_deny("flip-gone", "user:{{ceremonyGroupUserId}}", "v_get", "account:{{accountAId}}",
                         "group remove-member: access removed"),
        *teardown("teardown-flip", "chgFlipAcb"),
    ],
))


# ===========================================================================
# Дельта КАНАЛА 2 — выдача группе НЕ переходит НЕучастнику. Участник (jwtHumanGroupCeremony) получает
# access (proves the grant is live); a never-member (jwtNoBindings) is denied (single-shot).
# ===========================================================================
CASES.append(Case(
    id="IAM-CH-GRP-NONMEMBER-DENY",
    title="group grant scoped to members: member jwtHumanGroupCeremony reads account-A (200) but non-member jwtNoBindings is denied (404) — the group grant does not flow to non-members",
    classes=["RBAC", "AUTHZ", "CHANNEL", "INV9", "INV3", "GROUP", "NEG"],
    priority="P0",
    steps=[
        deny_account_singleshot("membership-alone-denied", "jwtHumanGroupCeremony", "ACTIVE account membership grants no group rights"),
        # verifies (group userset confers access only on members)
        *create_group("create-group", "chgrp-nonmem-{{runId}}", "chgNmGrp", "chgNmGrpOp"),
        *member_op("add-member", "addMember", "chgNmGrp", "{{ceremonyGroupUserId}}", "chgNmAddOp"),
        grant_view("grant-group", [{"type": "SUBJECT_TYPE_GROUP", "id": "{{chgNmGrp}}"}], "chgNmAcb", "chgNmBindOp"),
        poll_op("chgNmBindOp"),
        # member gains access (poll — proves the group grant materialized).
        read_account_appears("member-reads", "jwtHumanGroupCeremony", "group member"),
        # non-member is denied — single-shot (steady-state, never granted; polling would mask a leak).
        deny_account_singleshot("nonmember-denied", "jwtPureNoBindings", "group non-member"),
        *revoke_then_gone("teardown-nonmem", "chgNmAcb", "user:{{ceremonyGroupUserId}}", "group-nonmember-case", "chgNmRevOp"),
    ],
))


# ===========================================================================
# CHANNEL 2 delta — REVOKE the group binding → the member loses access. All members
# lose access at once because the binding-tuple userset is removed.
# ===========================================================================
CASES.append(Case(
    id="IAM-CH-GRP-REVOKE-BINDING-OK",
    title="revoke group binding: member jwtHumanGroupCeremony has access, then revoking the group binding removes the member's access (binding-tuple userset gone)",
    classes=["RBAC", "AUTHZ", "CHANNEL", "INV7", "GROUP", "STATE"],
    priority="P0",
    steps=[
        deny_account_singleshot("membership-alone-denied", "jwtHumanGroupCeremony", "ACTIVE account membership grants no group rights"),
        # verifies (revoke binding removes materialized tuples for all members)
        *create_group("create-group", "chgrp-revoke-{{runId}}", "chgRvGrp", "chgRvGrpOp"),
        *member_op("add-member", "addMember", "chgRvGrp", "{{ceremonyGroupUserId}}", "chgRvAddOp"),
        grant_view("grant-group", [{"type": "SUBJECT_TYPE_GROUP", "id": "{{chgRvGrp}}"}], "chgRvAcb", "chgRvBindOp"),
        poll_op("chgRvBindOp"),
        read_account_appears("member-reads", "jwtHumanGroupCeremony", "group member (pre-revoke)"),
        *revoke_then_gone("revoke-binding", "chgRvAcb", "user:{{ceremonyGroupUserId}}", "group binding revoked", "chgRvRevOp",
                          retry_unapplied=True),
    ],
))


# ===========================================================================
# CHANNEL 3 — SA-token. subjects=[service_account:svaAId]; read as jwtSAA (principal
# kaname_principal_type=service_account, sub=svaAId). Access-set IDENTICAL to user-direct.
# svaAId carries a standing vpc-editor@project-A1 grant that does NOT confer
# account-A access (AUTHZ-SA-ACCT-GT-A → DENY), so the account read here is driven solely
# by the ROLE_VIEW@account binding under test.
# ===========================================================================
CASES.append(Case(
    id="IAM-CH-SA-EQUIV-OK",
    title="SA-token: ROLE_VIEW@ACCOUNT bound to service_account:svaAId → jwtSAA reads account-A + sees project, identical to user-direct; revoke → access gone",
    classes=["RBAC", "AUTHZ", "CHANNEL", "INV9", "SA", "HAPPY"],
    priority="P0",
    steps=[
        # verifies (SA-token channel ≡ user-direct; service_account principal)
        *pre_clean("chSa", "service_account", "{{svaAId}}", "grant-sa"),
        grant_view("grant-sa", SA_A, "chSaAcb", "chSaOp"),
        poll_op("chSaOp", allow_already_exists=True),
        read_account_appears("read-acct-sa", "jwtSAA", "SA-token"),
        read_projects_visible("read-prj-sa", "jwtSAA", "SA-token"),
        *revoke_then_gone("teardown-sa", "chSaAcb", "service_account:{{svaAId}}", "SA-token", "chSaRevOp", grant_op_var="chSaOp"),
    ],
))


# ===========================================================================
# CHANNEL 3 delta — principal isolation: an SA grant does NOT leak to a USER principal.
# Bind ROLE_VIEW@account to svaAId; the SA (jwtSAA) gains access; a never-granted USER
# principal (jwtNoBindings) is denied (single-shot).
# ===========================================================================
CASES.append(Case(
    id="IAM-CH-SA-USER-ISOLATION-DENY",
    title="SA principal isolation: an SA-subject grant gives jwtSAA access (200) but does NOT leak to a user principal jwtNoBindings (404) — per-principal materialization",
    classes=["RBAC", "AUTHZ", "CHANNEL", "INV9", "INV3", "SA", "NEG"],
    priority="P0",
    steps=[
        # verifies (grant materializes for the SA principal only, not a user)
        *pre_clean("chSaIso", "service_account", "{{svaAId}}", "grant-sa"),
        grant_view("grant-sa", SA_A, "chSaIsoAcb", "chSaIsoOp"),
        poll_op("chSaIsoOp", allow_already_exists=True),
        read_account_appears("sa-reads", "jwtSAA", "SA principal"),
        deny_account_singleshot("user-not-inherits", "jwtPureNoBindings", "user does not inherit SA grant"),
        *revoke_then_gone("teardown-sa-iso", "chSaIsoAcb", "service_account:{{svaAId}}", "SA-isolation-case", "chSaIsoRevOp", grant_op_var="chSaIsoOp"),
    ],
))


# ===========================================================================
# CHANNEL delta — reverse principal isolation: a USER-direct grant does NOT leak to an SA
# principal. Bind ROLE_VIEW@account to user:ceremonyUserId; the user (jwtHumanCeremony) gains access;
# a never-granted SA principal (jwtSANoGrant) is denied (single-shot).
# ===========================================================================
CASES.append(Case(
    id="IAM-CH-USER-SA-ISOLATION-DENY",
    title="reverse principal isolation: a user-subject grant gives jwtHumanCeremony access (200) but does NOT leak to an SA principal jwtSANoGrant (404)",
    classes=["RBAC", "AUTHZ", "CHANNEL", "INV9", "INV3", "SA", "NEG"],
    priority="P0",
    steps=[
        # verifies (grant materializes for the user principal only, not an SA)
        *pre_clean("chUsrIso", "user", "{{ceremonyUserId}}", "grant-user"),
        grant_view("grant-user", USER_INV, "chUsrIsoAcb", "chUsrIsoOp"),
        poll_op("chUsrIsoOp", allow_already_exists=True),
        read_account_appears("user-reads", "jwtHumanCeremony", "user principal"),
        deny_account_singleshot("sa-not-inherits", "jwtSANoGrant", "SA does not inherit user grant"),
        *revoke_then_gone("teardown-usr-iso", "chUsrIsoAcb", "user:{{ceremonyUserId}}", "reverse-isolation-case", "chUsrIsoRevOp", grant_op_var="chUsrIsoOp"),
    ],
))


# Все шаги — на собственный публичный фронт службы (e2e-flow.md §7а; kaname#398):
# предъявители людей куёт своя церемония службы на автономном стенде
# (`tests/authz-fixtures/seed_ceremony.py --wave`), и краю платформы здесь
# отвечать не на что.
CASES = address_own_front(CASES, "собственный публичный REST-фронт службы; без него у "
                                 "волны церемонии нет поверхности, которую она судит")
