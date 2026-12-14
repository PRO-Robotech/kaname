# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Case-set для ProjectService.

Covered RPCs:  Create, Get, List, Update, Delete, ListOperations.

CRUD fixture dependency:
  Reuses vars from crud-fixture/setup.sh (superset: authz-fixtures/setup.sh):
    jwtAccountAdminA  — служебная учётка, admin @ accountAId (НЕ предъявитель userAAAId)
    jwtAccountAdminB  — служебная учётка, admin @ accountBId
    jwtNoBindings     — authenticated but no account membership
    userAAAId         — the User id that is owner of accountAId
    accountAId        — pre-seeded account owned by userAAAId
    accountBId        — cross-account (for isolation probes)

  ПОЧЕМУ `user*Id` НЕ ПРЕДЪЯВИТЕЛИ. Это ЦЕЛИ ПРИВЯЗКИ — строки пользователей,
  заведённые, чтобы разрешился триггер существования субъекта. Ни один выдаваемый
  предъявитель ими не аутентифицируется, и не может: машинный харнесс получает
  `client_credentials`, то есть служебную учётку. Привязать роль к `{{user*Id}}` и
  читать `{{jwt*}}` значит завести канал, который не разрешится ни при каком
  бюджете, а выглядеть это будет таймаутом шестью шагами позже. Набор объявлен
  ДАННЫМИ (`tests/authz-fixtures/principal_pairings.py`, `BINDING_TARGET_ONLY_IDS`)
  и сверяется гейтом `scripts/case_header_principal_claim_test.py`.

  crud-fixture extension:
    setup.sh already creates a project "crud-child-prj" in accountAId (for the
    IAM-ACC-DL-NEG-HAS-CHILDREN guard). That project id is written to PROJECT_A
    inside setup.sh but NOT exported as a named env var. The iam-project suite
    therefore creates its own fresh project in the CRUD flow and saves the id as
    `crudProjectId` in the env — this is safe because setup.sh is idempotent
    (it finds existing projects, so re-runs will not duplicate).

Operation envelope:
  All mutations return `operation.Operation` with id prefix `iop`.
  Poll step hits /operations/{id} on the service's OWN public REST front
  (iop* → kaname); the module is readdressed there by `address_own_front`.

Case IDs follow the IAM-PRJ-<RPC>-<CLASS>[-detail] scheme.

ProjectService.Get is owner-only (returns NOT_FOUND for a non-owner non-anonymous
caller — it does NOT consult AccessBinding). This is asserted explicitly.

Удаление НЕПУСТОГО проекта отвергается одним оператором писателя по двум родам
детей: проектным ролям (своя таблица) и зарегистрированным объектам чужих модулей
(зеркало). Кейс набора службы заводит СВОЕГО ребёнка — проектную пользовательскую
роль — через публичный API (IAM-PRJ-DL-NEG-HAS-CHILDREN), поэтому общая фикстура не
задействована и после прогона ничего не остаётся. Чужой ресурс кейс службы завести
не может (регистрация — внутренний глагол владельца), эту полосу держат
интеграционные пробы дерева службы; сквозной кейс «сеть держит проект» — набор
платформы (приёмка `non-empty-project-is-not-deleted.md`, §6.1).

Test-first note (strict TDD):
  These cases are written RED-first. They will fail until the corresponding
  ProjectService RPCs are correctly implemented. Do not weaken assertions.

verifies: ProjectService Create/Update/Delete/duplicate-name acceptance scenarios
from iam-project.py spec.
"""

# ДОМ МОДУЛЯ — репозиторий его ПРЕДМЕТА (e2e-flow.md §7а, решение владельца
# 2026-09-12). Сверяется с деревом гейтом `scripts/case_home_test.py`: домены
# выводятся из REST-путей этого же модуля, и объявление обязано с ними сходиться.
HOME = "kaname"

CASES = []

# ---------------------------------------------------------------------------
# Helpers: IAM operation envelope assert (prefix `iop`)
# ---------------------------------------------------------------------------

def assert_iam_operation_envelope():
    """Assert response is an IAM Operation with id prefix `iop`."""
    return [
        "pm.test('IAM Operation envelope returned', () => {",
        "  const j = pm.response.json();",
        "  pm.expect(j.id, 'operation.id must start with iop').to.match(/^iop[a-z0-9]+$/);",
        "  pm.expect(j.done, 'operation.done present').to.be.a('boolean');",
        "});",
    ]


# ---------------------------------------------------------------------------
# IAM-PRJ-CR-CRUD-OK — Create→poll→Get stateful flow
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-CR-CRUD-OK",
    title="Create project in accountAId → Operation(iop) done → Get confirms id prefix `prj`, accountId",
    classes=["CRUD"],
    priority="P0",
    steps=[
        Step(
            name="create",
            method="POST",
            path="/iam/v1/projects",
            body={"accountId": "{{accountAId}}", "name": "prj-{{runId}}", "description": "newman project create probe"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
                *save_from_response("j.metadata && j.metadata.projectId", "crudProjectId"),
            ],
        ),
        Step(
            name="poll-op",
            method="GET",
            path="/operations/{{opId}}",
            auth="jwtAccountAdminA",
            test_script=[
                "pm.test('poll status 200', () => pm.expect(pm.response.code).to.eql(200));",
                "const j = pm.response.json();",
                "if (pm.environment.get('_pollStarted') !== pm.info.requestName) { pm.environment.set('_pollCount', '0'); pm.environment.set('_pollStarted', pm.info.requestName); }",
                "const pc = parseInt(pm.environment.get('_pollCount') || '0', 10);",
                "if (!j.done && pc < 30) {",
                "  pm.environment.set('_pollCount', String(pc + 1));",
                "  const _ipd1 = Date.now(); while (Date.now() - _ipd1 < 500) void 0; /* real inter-poll delay: cap 30 x 500ms ~= 15s budget (testing.md) */",
                "  pm.execution.setNextRequest(pm.info.requestName);",
                "  return;",
                "}",
                "pm.environment.unset('_pollCount');",
                "pm.environment.unset('_pollStarted');",
                "pm.test('operation done', () => pm.expect(j.done, JSON.stringify(j)).to.eql(true));",
                "pm.test('operation succeeded (no error)', () => pm.expect(j.error, JSON.stringify(j)).to.not.exist);",
                "if (j.response && j.response.id && !pm.environment.get('crudProjectId')) {",
                "  pm.environment.set('crudProjectId', j.response.id);",
                "}",
            ],
        ),
        retry_until_authorized(Step(
            name="get-confirms",
            method="GET",
            path="/iam/v1/projects/{{crudProjectId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('Project.id prefix prj', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.id, 'id must start with prj').to.match(/^prj[a-z0-9]+$/);",
                "});",
                "pm.test('Project.accountId matches accountAId', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.accountId).to.eql(pm.environment.get('accountAId'));",
                "});",
                "pm.test('Project.name matches runId', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.name).to.include(pm.environment.get('runId'));",
                "});",
                *assert_created_at_seconds("pm.response.json().createdAt"),
            ],
        )),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-CR-NEG-NAME-INVALID — invalid name (uppercase) → 400 (verifies: validation)
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-CR-NEG-NAME-INVALID",
    title="Create project with UPPERCASE name → 400 InvalidArgument, no Operation",
    classes=["NEG", "BVA"],
    priority="P1",
    steps=[
        Step(
            name="create-invalid-name",
            method="POST",
            path="/iam/v1/projects",
            body={"accountId": "{{accountAId}}", "name": "PRJ-INVALID-{{runId}}"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('response is not an Operation', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.id || '').to.not.match(/^iop/);",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-CR-NEG-NAME-DUP — duplicate name per-account → Operation.error ALREADY_EXISTS
# Depends on IAM-PRJ-CR-CRUD-OK having created "prj-{{runId}}" successfully.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-CR-NEG-NAME-DUP",
    title="Create project with duplicate name in same account → Operation.error ALREADY_EXISTS (6)",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="create-dup",
            method="POST",
            path="/iam/v1/projects",
            body={"accountId": "{{accountAId}}", "name": "prj-{{runId}}", "description": "dup-name"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *save_from_response("j.id", "opId"),
            ],
        ),
        # Текст владельца ЦЕЛИКОМ: «already exists» несут пять разных отказов iam,
        # и утверждение об общей части проходило на отказе о ЧУЖОМ ресурсе (kacho#1748).
        assert_op_error(6, "ALREADY_EXISTS",
                        msg_text="Project with name prj-{{runId}} already exists"),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-CR-NEG-ACCOUNT-MISSING — аккаунт без пути прав → отказ на краю
# ---------------------------------------------------------------------------

# Создание под аккаунтом, к которому у вызывающего нет пути прав, решается ДО
# бизнес-логики и отказом. Производителей ДВА, и они отвечают ОДИНАКОВЫМ фактом в
# РАЗНЫХ местах: край платформы кладёт имя действия в `message`, собственный фронт
# службы — в `details[].description`, оставляя `message` равным `permission
# denied`. Поэтому утверждение читает ВЕСЬ ответ (см. ниже): по одному полю оно
# проверяло не свойство отказа, а то, чей стенд поднят.
#
# Запись каталога прав для этого метода несёт `required_relation: editor` +
# `scope_extractor {object_type: account, from_request_field: account_id}`. Идентификатор
# `acc00000000000notfnd` формой валиден (узнаваемый префикс), поэтому синхронного 400 по
# формату нет — край выполняет вопрос к модели. Объекта аккаунта не существовало никогда,
# значит тупла у него нет ни у кого, значит `no path`, значит терминальный 403. Каскад
# верхних уровней здесь не при чём: вызывающий — обычный владелец своего аккаунта, не
# администратор облака.
#
# Отсюда следует, чего кейс НЕ проверяет и не может: полосу FK на вставке (async
# `FAILED_PRECONDITION`), которую обещал его прежний заголовок. Сервис на этом пути
# недостижим. Прежнее `oneOf([200, 400, 403])` принимало три исхода, из которых
# реализуем один, — то есть не могло упасть ни на смене полосы, ни на приёме запроса.
#
# Ценность кейса — в другом, и она настоящая: отказ обязан быть терминальным (403, код 7)
# и НЕ должен сообщать, существует ли названный аккаунт. Иначе отличие «нет доступа» от
# «нет объекта» становится оракулом существования аккаунтов чужих тенантов.
CASES.append(Case(
    id="IAM-PRJ-CR-NEG-ACCOUNT-MISSING",
    title="Create project under an account with no authorization path → 403 PERMISSION_DENIED at the edge (anti-oracle)",
    classes=["NEG", "AUTHZ"],
    priority="P1",
    steps=[
        Step(
            name="create-bad-account",
            method="POST",
            path="/iam/v1/projects",
            body={"accountId": "acc00000000000notfnd", "name": "prj-bad-acc-{{runId}}"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(403),
                *assert_grpc_code(7, "PERMISSION_DENIED"),
                # ДЕЙСТВИЕ НАЗЫВАЕТСЯ ВСЕМ ОТВЕТОМ, А НЕ ОДНИМ ПОЛЕМ `message`, и
                # это переутверждение по ФАКТИЧЕСКОМУ производителю, а не
                # послабление. Оба фронта называют действие, но кладут его в
                # разные места: край — в `message`, собственный фронт службы — в
                # `details[].description` («the 'iam.projects.create' permission
                # is granted by an AccessBinding on the account»), оставляя
                # `message` равным `permission denied`. Утверждение по одному
                # полю проверяло не свойство отказа, а то, чей стенд поднят.
                "pm.test('отказ называет действие, а не судьбу объекта', () => "
                "  pm.expect(pm.response.text()||'').to.include('iam.projects.create'));",
                # Анти-оракул. Читается ВЕСЬ ответ по той же причине — и это
                # СТРОЖЕ прежнего: судьба объекта, названная в подробностях, была
                # бы тем же оракулом, а проверка по `message` её не видела.
                "pm.test('отказ не сообщает, существует ли аккаунт', () => {",
                "  const m = (pm.response.text() || '').toLowerCase();",
                "  pm.expect(m).to.not.contain('not found');",
                "  pm.expect(m).to.not.contain('does not exist');",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-CR-AUTHZ-ANON-DENY — anonymous Create → 401
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-CR-AUTHZ-ANON-DENY",
    title="Create project as anonymous → 401 Unauthenticated",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="create-anon",
            method="POST",
            path="/iam/v1/projects",
            body={"accountId": "{{accountAId}}", "name": "anon-prj-{{runId}}"},
            auth="anonymous",
            test_script=[
                "pm.test('ANON: status 401', () => pm.expect(pm.response.code, JSON.stringify(pm.response.text())).to.equal(401));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('ANON: grpc code 16 (UNAUTHENTICATED)', () => pm.expect(j && j.code, JSON.stringify(j)).to.equal(16));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-CR-AUTHZ-NONADMIN-DENY — non-admin (jwtNoBindings) Create in accountA → 403
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-CR-AUTHZ-NONADMIN-DENY",
    title="Create project in accountAId as jwtNoBindings (no editor binding) → 403 PermissionDenied",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="create-nonadmin",
            method="POST",
            path="/iam/v1/projects",
            body={"accountId": "{{accountAId}}", "name": "nonadmin-prj-{{runId}}"},
            auth="jwtNoBindings",
            test_script=[
                "pm.test('NONADMIN: status 403', () => pm.expect(pm.response.code, JSON.stringify(pm.response.text())).to.equal(403));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('NONADMIN: grpc code 7 (PERMISSION_DENIED)', () => pm.expect(j && j.code, JSON.stringify(j)).to.equal(7));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-CR-BVA-NAME-MIN — name len=3 (minimum) → 200
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-CR-BVA-NAME-MIN",
    title="Create project с name len=3 (min) → 200 OK",
    classes=["BVA"],
    priority="P2",
    steps=[
        Step(
            name="cr-name-min",
            method="POST",
            path="/iam/v1/projects",
            body={"accountId": "{{accountAId}}", "name": "abc"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-CR-BVA-NAME-MAX — name len=63 (maximum) → 200
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-CR-BVA-NAME-MAX",
    title="Create project с name len=63 (max) → 200 OK",
    classes=["BVA"],
    priority="P2",
    steps=[
        Step(
            name="cr-name-max",
            method="POST",
            path="/iam/v1/projects",
            # 63 chars: 'a' + 61 'b' + 'z'
            body={"accountId": "{{accountAId}}", "name": "a" + "b" * 61 + "z"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-CR-BVA-NAME-OVER — name len=64 (over-max) → 400 InvalidArgument
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-CR-BVA-NAME-OVER",
    title="Create project с name len=64 (over-max) → 400 InvalidArgument",
    classes=["BVA", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="cr-name-over",
            method="POST",
            path="/iam/v1/projects",
            body={"accountId": "{{accountAId}}", "name": "a" + "b" * 62 + "z"},  # 64 chars
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-GT-CRUD-OK — Get the crud project → 200 + correct fields
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-GT-CRUD-OK",
    title="Get crudProjectId (owner caller) → 200 + id prefix prj, accountId matches",
    classes=["CRUD"],
    priority="P0",
    steps=[
        Step(
            name="get-ok",
            method="GET",
            path="/iam/v1/projects/{{crudProjectId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('Project.id prefix prj', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.id).to.match(/^prj[a-z0-9]+$/);",
                "});",
                "pm.test('Project.accountId correct', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.accountId).to.eql(pm.environment.get('accountAId'));",
                "});",
                *assert_created_at_seconds("pm.response.json().createdAt"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-GT-NEG-NOTFOUND — Get with garbage id → 404 or 403 (no FGA path)
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-GT-NEG-NOTFOUND",
    title="Get non-existent project id → 404 NotFound or 403 (no FGA path)",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="get-notfound",
            method="GET",
            path="/iam/v1/projects/prj00000000000notfnd",
            auth="jwtAccountAdminA",
            test_script=[
                "pm.test('404 or 403 (no FGA path)', () => pm.expect(pm.response.code).to.be.oneOf([404, 403]));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('code 5 or 7', () => pm.expect(j && j.code).to.be.oneOf([5, 7]));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-GT-AUTHZ-ANON-DENY — Get as anonymous → 401
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-GT-AUTHZ-ANON-DENY",
    title="Get project as anonymous → 401 Unauthenticated",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="get-anon",
            method="GET",
            path="/iam/v1/projects/{{crudProjectId}}",
            auth="anonymous",
            test_script=[
                "pm.test('ANON: status 401', () => pm.expect(pm.response.code, JSON.stringify(pm.response.text())).to.equal(401));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('ANON: grpc code 16 (UNAUTHENTICATED)', () => pm.expect(j && j.code, JSON.stringify(j)).to.equal(16));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-GT-AUTHZ-FOREIGN-DENY — Get crudProjectId as jwtNoBindings → 404 or 403
# ProjectService.Get is owner-only: a non-owner non-anonymous caller gets
# NOT_FOUND (or PERMISSION_DENIED via FGA no-path). It does NOT consult
# AccessBinding. This is the real behavior asserted here.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-GT-AUTHZ-FOREIGN-DENY",
    title="Get crudProjectId as jwtPureNoBindings (non-owner) → 404 NOT_FOUND (hide existence)",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="get-foreign",
            method="GET",
            path="/iam/v1/projects/{{crudProjectId}}",
            # jwtNoBindings is NOT a no-grant subject any more: the iam suites
            # themselves grant userNOBId `view` on account-A (iam-flat-authz-vbc
            # create-derive) and on account-B (the authz-deny AB-CR ALLOW rows),
            # and those bindings stay ACTIVE in the DB across runs. A probe that
            # asserts "this subject sees nothing" was therefore asserting it
            # against a subject that is genuinely authorised — a fixture artifact,
            # not a product leak. jwtPureNoBindings is the DEDICATED never-granted
            # subject seeded for exactly this (tests/authz-fixtures/seed_own_stand.py; it is
            # never a grant TARGET anywhere in the tree).
            auth="jwtPureNoBindings",
            test_script=[
                # BUG-2 hide-existence: read-deny on a verb-bearing IAM Get is surfaced
                # as NotFound (404 / code 5), never PermissionDenied — no enumeration leak.
                "pm.test('FOREIGN: status 404 (hide existence)', () => pm.expect(pm.response.code, JSON.stringify(pm.response.text())).to.equal(404));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('FOREIGN: grpc code 5 (NOT_FOUND, not 7)', () => pm.expect(j && j.code, JSON.stringify(j)).to.equal(5));",
                "pm.test('FOREIGN: no deny_reasons leak', () => pm.expect(JSON.stringify(j || {}).toLowerCase()).to.not.include('deny_reasons'));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-LS-CRUD-OK — List projects ?accountId=accountAId → 200, projects array
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-LS-CRUD-OK",
    title="List projects ?accountId=accountAId as owner → 200, contains crudProjectId",
    classes=["CRUD"],
    priority="P0",
    steps=[
        Step(
            name="list-ok",
            # pageSize=1000 — НЕ косметика, а условие осмысленности утверждения ниже.
            #
            # Список курсорный и отсортирован по (created_at, id) ASC, а страница по
            # умолчанию — 50. Проект, созданный ЭТИМ прогоном, имеет created_at=NOW() и
            # поэтому сортируется ПОСЛЕДНИМ: как только в аккаунте накапливается больше
            # 50 проектов, он закономерно уезжает на вторую страницу, и проверка
            # «свой свежий проект виден в списке» падает на СТАРНИЦЕ, а не на видимости.
            # Измерено на стенде 2026-07-29: в account-A 55 проектов, страница по
            # умолчанию вернула 50 старейших + nextPageToken, свежий проект — на 2-й.
            # Это не read-your-writes лаг (ретрай бы не помог) и не дефект продукта:
            # курсорная семантика ASC — заявленный контракт.
            # Тот же класс уже чинили ровно так же для
            # IAM-ROL-LS-SYSTEM-PLUS-CUSTOM-WITH-ACCOUNT (56 системных ролей вытесняли
            # созданную прогоном роль за страницу) — см. комментарий kacho-iam#193 в
            # scripts/assert-suites-green.sh.
            method="GET",
            path="/iam/v1/projects?accountId={{accountAId}}&pageSize=1000",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('projects array present', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.projects, 'projects field').to.be.an('array');",
                "});",
                "pm.test('crudProjectId in projects list', () => {",
                "  const j = pm.response.json();",
                "  const pid = pm.environment.get('crudProjectId');",
                "  pm.expect((j.projects || []).some(p => p.id === pid), 'crudProjectId in list').to.be.true;",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-LS-AUTHZ-ANON-DENY — List as anonymous → 401
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-LS-AUTHZ-ANON-DENY",
    title="List projects as anonymous → 401 Unauthenticated",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="list-anon",
            method="GET",
            path="/iam/v1/projects?accountId={{accountAId}}",
            auth="anonymous",
            test_script=[
                "pm.test('ANON: status 401', () => pm.expect(pm.response.code, JSON.stringify(pm.response.text())).to.equal(401));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('ANON: grpc code 16 (UNAUTHENTICATED)', () => pm.expect(j && j.code, JSON.stringify(j)).to.equal(16));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-LS-AUTHZ-INVITED-ADMIN-SEES — invitee with binding on accountB sees B's projects
# List is scope-filtered (exempt from gateway authz) → never 403 for authenticated.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-LS-AUTHZ-INVITED-ADMIN-SEES",
    title="List projects ?accountId=accountBId as jwtInvitee → 200 (scope-filter, member sees)",
    classes=["AUTHZ", "CRUD"],
    priority="P1",
    steps=[
        Step(
            name="list-invitee-b",
            method="GET",
            path="/iam/v1/projects?accountId={{accountBId}}",
            auth="jwtInvitee",
            test_script=[
                *assert_status(200),
                "pm.test('projects array present (invitee sees B)', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.projects, 'projects field').to.be.an('array');",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-LS-AUTHZ-SECL-CROSS-USER-ISOLATION — user must NOT see another's projects
# SEC-L: ProjectService.List is FGA-`viewer`-driven. jwtAccountAdminA owns
# accountA only and has no grant on accountB → listing accountB's projects must
# return an empty/own-only set, never accountB's projects (INV-1 over-exposure
# guard; user-facing end-to-end form of acceptance scenario D).
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-LS-AUTHZ-SECL-CROSS-USER-ISOLATION",
    title="List projects ?accountId=accountBId as jwtAccountAdminA → 200, none of B's projects visible (INV-1)",
    classes=["AUTHZ", "NEG"],
    priority="P0",
    steps=[
        Step(
            name="list-no-cross-user-leak",
            method="GET",
            path="/iam/v1/projects?accountId={{accountBId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('projects array present', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.projects, 'projects field').to.be.an('array');",
                "});",
                "pm.test('SEC-L: user with no grant on accountB sees none of B projects (INV-1)', () => {",
                "  const j = pm.response.json();",
                "  const bId = pm.environment.get('accountBId');",
                "  const leaked = (j.projects || []).filter(p => p.accountId === bId);",
                "  pm.expect(leaked.length, 'no accountB projects must leak').to.equal(0);",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-LS-NEG-PAGINATION-CONSISTENT — garbage pageToken → 400 InvalidArgument
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-LS-NEG-PAGINATION-CONSISTENT",
    title="List projects с garbage pageToken → 400 InvalidArgument",
    classes=["NEG", "PAGE"],
    priority="P1",
    steps=[
        Step(
            name="ls-bad-token",
            method="GET",
            path="/iam/v1/projects?accountId={{accountAId}}&pageSize=10&pageToken=not-a-real-token",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-LS-BVA-PAGESIZE-0 — pageSize=0 → 200 (default applied)
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-LS-BVA-PAGESIZE-0",
    title="List projects pageSize=0 → 200 (default page size applied)",
    classes=["BVA", "PAGE"],
    priority="P2",
    steps=[
        Step(
            name="ls-ps0",
            method="GET",
            path="/iam/v1/projects?accountId={{accountAId}}&pageSize=0",
            auth="jwtAccountAdminA",
            test_script=[*assert_status(200)],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-LS-BVA-PAGESIZE-1 — pageSize=1 → ≤1 item
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-LS-BVA-PAGESIZE-1",
    title="List projects pageSize=1 → ≤1 item returned",
    classes=["BVA", "PAGE"],
    priority="P2",
    steps=[
        Step(
            name="ls-ps1",
            method="GET",
            path="/iam/v1/projects?accountId={{accountAId}}&pageSize=1",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('at most 1 item', () => { const j = pm.response.json(); pm.expect((j.projects||[]).length).to.be.at.most(1); });",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-LS-BVA-PAGESIZE-MAX — pageSize=1000 → 200
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-LS-BVA-PAGESIZE-MAX",
    title="List projects pageSize=1000 (boundary max) → 200",
    classes=["BVA", "PAGE"],
    priority="P2",
    steps=[
        Step(
            name="ls-ps1000",
            method="GET",
            path="/iam/v1/projects?accountId={{accountAId}}&pageSize=1000",
            auth="jwtAccountAdminA",
            test_script=[*assert_status(200)],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-LS-BVA-PAGESIZE-OVER — pageSize=1001 → 400 InvalidArgument
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-LS-BVA-PAGESIZE-OVER",
    title="List projects pageSize=1001 (over-max) → 400 InvalidArgument",
    classes=["BVA", "VAL"],
    priority="P1",
    steps=[
        Step(
            name="ls-ps1001",
            method="GET",
            path="/iam/v1/projects?accountId={{accountAId}}&pageSize=1001",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-UP-CRUD-OK — Update description (mask=description) → Operation done, Get confirms
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-UP-CRUD-OK",
    title="Update project description (updateMask=description) → Operation done, Get confirms new description",
    classes=["CRUD"],
    priority="P0",
    steps=[
        Step(
            name="update",
            method="PATCH",
            path="/iam/v1/projects/{{crudProjectId}}",
            body={"description": "updated-{{runId}}", "updateMask": "description"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        Step(
            name="get-confirms-update",
            method="GET",
            path="/iam/v1/projects/{{crudProjectId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('Project.description updated', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.description, 'description must include updated-').to.include('updated-');",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-UP-NEG-NOTFOUND — Update non-existent project → 404 or 403 (no FGA path)
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-UP-NEG-NOTFOUND",
    title="Update non-existent project → 404 NotFound or 403 (no FGA path)",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="update-notfound",
            method="PATCH",
            path="/iam/v1/projects/prj00000000000notfnd",
            body={"description": "ghost", "updateMask": "description"},
            auth="jwtAccountAdminA",
            test_script=[
                "pm.test('404 or 403', () => pm.expect(pm.response.code).to.be.oneOf([404, 403]));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('code 5 or 7', () => pm.expect(j && j.code).to.be.oneOf([5, 7]));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-UP-NEG-IMMUTABLE-ACCOUNT — account_id in updateMask → 400 InvalidArgument
# account_id is hard-immutable after create (changed only via Move).
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-UP-NEG-IMMUTABLE-ACCOUNT",
    title="Update with account_id in updateMask → 400 InvalidArgument (immutable field)",
    classes=["NEG", "VAL"],
    priority="P1",
    steps=[
        Step(
            name="update-immutable",
            method="PATCH",
            path="/iam/v1/projects/{{crudProjectId}}",
            # The mask alone carries the assertion: the immutable-switch is keyed on
            # the mask path, and `accountId` is not a field of UpdateProjectRequest —
            # sending it would be a key the edge discards.
            body={"updateMask": "account_id"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('error mentions immutable or account_id', () => {",
                "  const j = pm.response.json();",
                "  const msg = (j.message || '').toLowerCase();",
                "  pm.expect(msg).to.satisfy(m => m.includes('immutable') || m.includes('account_id') || m.includes('account'), 'message: ' + msg);",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-UP-AUTHZ-ANON-DENY — Update as anonymous → 401
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-UP-AUTHZ-ANON-DENY",
    title="Update project as anonymous → 401 Unauthenticated",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="update-anon",
            method="PATCH",
            path="/iam/v1/projects/{{crudProjectId}}",
            body={"description": "anon", "updateMask": "description"},
            auth="anonymous",
            test_script=[
                "pm.test('ANON: status 401', () => pm.expect(pm.response.code, JSON.stringify(pm.response.text())).to.equal(401));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('ANON: grpc code 16', () => pm.expect(j && j.code, JSON.stringify(j)).to.equal(16));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-UP-AUTHZ-NONADMIN-DENY — Update as jwtNoBindings → 403
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-UP-AUTHZ-NONADMIN-DENY",
    title="Update project as jwtNoBindings (no editor binding) → 403 PermissionDenied",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="update-nonadmin",
            method="PATCH",
            path="/iam/v1/projects/{{crudProjectId}}",
            body={"description": "nonadmin", "updateMask": "description"},
            auth="jwtNoBindings",
            test_script=[
                "pm.test('NONADMIN: status 403 or 404', () => pm.expect(pm.response.code).to.be.oneOf([403, 404]));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('NONADMIN: code 7 or 5', () => pm.expect(j && j.code).to.be.oneOf([7, 5]));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-DL-CRUD-OK — Delete the crud project (no children) → Operation done, Get 404/403
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-DL-CRUD-OK",
    title="Delete crudProjectId (no children) → Operation done, Get returns 404 or 403",
    classes=["CRUD"],
    priority="P0",
    steps=[
        Step(
            name="delete",
            method="DELETE",
            path="/iam/v1/projects/{{crudProjectId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        # IAM-PNE-1-01 (положительный контроль всей стадии «непустой проект не
        # удаляется»): операция завершается БЕЗ error. Без этого утверждения
        # каждое отрицание отказа по непустоте зеленело бы на удалении, которое
        # не удаляет ничего и никогда.
        assert_op_success(),
        # Poll the GET until the project is actually gone (async delete + FGA
        # tuple removal can lag the Operation→done a beat). «Пропал» производит
        # край парой 404|403: снятые кортежи проекта дают отказ в правах раньше
        # промаха службы.
        get_until_gone("/iam/v1/projects/{{crudProjectId}}", "Project"),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-DL-NEG-NOTFOUND — Delete non-existent → 404 or 403 (no FGA path)
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-DL-NEG-NOTFOUND",
    title="Delete non-existent project → 404 NotFound or 403 (no FGA path)",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="delete-notfound",
            method="DELETE",
            path="/iam/v1/projects/prj00000000000notfnd",
            auth="jwtAccountAdminA",
            test_script=[
                "pm.test('404 or 403', () => pm.expect(pm.response.code).to.be.oneOf([404, 403]));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('code 5 or 7', () => pm.expect(j && j.code).to.be.oneOf([5, 7]));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-DL-NEG-HAS-CHILDREN — удаление проекта, У КОТОРОГО ЕСТЬ РЕБЁНОК.
#
# ЧТО ЗДЕСЬ БЫЛО И ПОЧЕМУ ЭТО НЕ МОГЛО УПАСТЬ. Кейс обещал заголовком отказ по
# состоянию (FAILED_PRECONDITION на проекте с живыми детьми), а утверждал
# `oneOf([404, 403])` по МУСОРНОМУ идентификатору `prj00000000000notfnd`. У такого
# утверждения нет производителя заявленного исхода вовсе: несуществующий проект
# отвечает промахом или отказом в правах, то есть проба зеленела ровно тогда, когда
# защиты от удаления непустого проекта не существовало бы в продукте. Соседний кейс
# IAM-PRJ-DL-NEG-NOTFOUND утверждает то же самое и по тому же входу — то есть слот
# был занят дублем под чужим заголовком.
#
# ЧЕМ ЗАМЕНЕНО — НАСТОЯЩИЙ РЕБЁНОК, СОЗДАННЫЙ ПУБЛИЧНЫМ API. Единственный живой
# ребёнок проекта в kaname на сегодня — ПРОЕКТНАЯ пользовательская роль
# (`roles.project_id`, внешний ключ с запретом удаления родителя). Он заводится через
# публичный `POST /iam/v1/roles` с `projectId` (та же форма, что у
# IAM-ROL-CR-PROJECT-SCOPED в cases/iam-role.py), поэтому фикстура кейса
# САМОДОСТАТОЧНА: свой проект, свой ребёнок, своя уборка — ни один общий
# идентификатор фикстуры не задействован и после кейса не остаётся.
#
# ПОЧЕМУ ТЕКСТ НАЗЫВАЕТ ВИД И ЧИСЛО. Отказ производит ОДИН оператор удаления
# (охрана по своей таблице ролей и по зеркалу чужих ресурсов плюс зонд, отвечающий
# ЧТО удерживает), а не внешний ключ: ключ `roles_project_fk` остаётся запасным
# упором для конкурента, проскочившего между снимком и коммитом. Перечень
# группирует удерживающее по виду и числу и печатает виды в порядке имени —
# `Project <id> is not empty (iam.role: 1)`; роль стоит в нём тем же видом, что и
# ресурсы чужих модулей (приёмка `non-empty-project-is-not-deleted.md`, §2.3,
# §2.4; сценарий IAM-PNE-1-05). Прежде здесь пинился общий текст неразобранной
# связи — он краснеет на новом операторе, и это верное красное.
#
# ОБЩИЙ ТЕКСТ ТЕПЕРЬ РАЗВЕДЁН ПО ПОЛОСАМ, И ЗДЕСЬ — «ЕЩЁ ИСПОЛЬЗУЕТСЯ». Прежде обе
# стороны ссылочного отказа приходили ОДНИМ текстом («referenced resource not found or
# still in use»), то есть отказ не восстанавливал следующий шаг: «нет ссылаемого»
# лечится СОЗДАНИЕМ, «ещё используется» — ОСВОБОЖДЕНИЕМ, и выбрать вызывающий не мог.
# Стороны разведены, и различие живёт в `google.rpc.ErrorInfo.reason`, потому что код у
# них общий, а разбор прозы вызывающему запрещён конвенцией. Утверждается ПАРА — код и
# признак (api-conventions.md §by-lane code-split). Соседний кейс
# cases/iam-group.py::IAM-GRP-AM-NEG-MEMBER-MISSING пинит ВТОРУЮ полосу того же отказа
# (REFERENCE_MISSING) — вместе они и есть доказательство, что полосы различимы, а не
# переименованы.
#
# ПОЧЕМУ ОТРИЦАНИЕ ИДЁТ В ПАРЕ С ПОЛОЖИТЕЛЬНЫМ. Одинокий отказ неотличим от
# «удаление проекта сломано вообще» (testing.md §«Отрицание годится только в паре с
# положительным»). Поэтому после снятия ребёнка ТОТ ЖЕ запрос обязан пройти: ребёнок
# удаляется, и удаление проекта завершается операцией БЕЗ ошибки. Красным станет и
# пропавший запрет (первое утверждение), и запрет, ставший вечным (второе).
#
# ТОЛЕРАНТНОСТЬ «СНАЧАЛА ПРАВА» ЗДЕСЬ НЕ ПРИМЕНЯЕТСЯ. Она законна для НЕДОСТУПНОГО
# объекта, а этот проект вызывающий только что создал сам, поэтому 403 на нём
# означал бы потерю права создателем — дефект, а не законный исход. Краткое окно
# материализации закрывается ограниченным повтором (retry_until_authorized) на
# ПЕРВОМ обращении к своему свежему проекту; набор глаголов объекта пишется целиком
# (data-integrity.md: sync-FGA-write атомарен per-object), поэтому видимый `v_get`
# влечёт видимый `v_delete`.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-DL-NEG-HAS-CHILDREN",
    title="Delete a project that still has a child (project-scoped custom Role) → Operation.error "
          "FAILED_PRECONDITION (9); after the child is removed the SAME delete succeeds",
    classes=["NEG", "STATE"],
    priority="P1",
    steps=[
        # 1. свой проект-носитель ребёнка (общая фикстура не трогается).
        Step(
            name="create-child-host-project",
            method="POST",
            path="/iam/v1/projects",
            body={
                "accountId": "{{accountAId}}",
                "name": "prjchild-{{runId}}",
                "description": "newman has-children delete guard host",
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
                *save_from_response("j.metadata && j.metadata.projectId", "childHostProjectId"),
            ],
        ),
        # Операция обязана РЕАЛЬНО завершиться успехом: предвыделенный id лежит в
        # metadata даже у операции с ошибкой, и без этой проверки дальше поехал бы
        # фантомный проект, а отказ на нём читался бы как сработавший запрет.
        poll_operation_until_done(),
        assert_op_success(),
        # Первое обращение к своему свежему проекту — под ограниченным повтором на
        # окне материализации набора глаголов создателя.
        retry_until_authorized(Step(
            name="get-child-host-project",
            method="GET",
            path="/iam/v1/projects/{{childHostProjectId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('фикстура записала id проекта-носителя', () => "
                "  pm.expect(pm.environment.get('childHostProjectId'), 'childHostProjectId')"
                "   .to.be.a('string').and.not.empty);",
                "pm.test('и это именно он', () => pm.expect(pm.response.json().id)"
                ".to.eql(pm.environment.get('childHostProjectId')));",
            ],
        )),
        # 2. РЕБЁНОК — проектная пользовательская роль (roles.project_id → FK RESTRICT).
        Step(
            name="create-project-scoped-child-role",
            method="POST",
            path="/iam/v1/roles",
            body={
                "projectId": "{{childHostProjectId}}",
                "name": "prj_child_{{runId}}",
                "description": "newman child of the project under delete-guard test",
                "rules": [
                    {"module": "iam", "resources": ["project"], "verbs": ["get", "list"]},
                ],
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
                *save_from_response("j.metadata && j.metadata.roleId", "childRoleId"),
            ],
        ),
        poll_operation_until_done(),
        assert_op_success(),
        # Ребёнок обязан СУЩЕСТВОВАТЬ и принадлежать этому проекту — иначе отказ ниже
        # доказывал бы не запрет удаления непустого проекта, а что-то другое.
        retry_until_authorized(Step(
            name="get-child-role",
            method="GET",
            path="/iam/v1/roles/{{childRoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('ребёнок привязан именно к этому проекту', () => "
                "  pm.expect(pm.response.json().projectId, pm.response.text())"
                "   .to.eql(pm.environment.get('childHostProjectId')));",
            ],
        )),
        # 3. ОТРИЦАНИЕ — удаление проекта с живым ребёнком отвергается ПО СОСТОЯНИЮ.
        Step(
            name="delete-project-with-child",
            method="DELETE",
            path="/iam/v1/projects/{{childHostProjectId}}",
            auth="jwtAccountAdminA",
            test_script=[
                # Полоса одна и она АСИНХРОННАЯ: запрет живёт на внешнем ключе внутри
                # DELETE, а DELETE исполняет worker. Синхронного 400 здесь не бывает —
                # сервис возвращает конверт операции, а отказ приезжает в ней.
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        # IAM-PNE-1-05: проектная роль стоит в ТОМ ЖЕ перечне тем же видом, что и
        # ресурсы чужих модулей, — один глагол, один тон. Текст утверждается
        # ДОСЛОВНО (форма сети: «is not empty (<вид>: <число>, …)»), признак
        # полосы прежний — REFERENCE_IN_USE (приёмка §2.4, §2.5).
        assert_op_error(9, "FAILED_PRECONDITION",
                        reason="REFERENCE_IN_USE",
                        msg_text="Project {{childHostProjectId}} is not empty (iam.role: 1)"),
        # Проект обязан ОСТАТЬСЯ: отказ, после которого ресурс всё равно исчез, —
        # это не сработавший запрет, а потерянная строка.
        Step(
            name="project-survived-refused-delete",
            method="GET",
            path="/iam/v1/projects/{{childHostProjectId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('проект на месте после отвергнутого удаления', () => "
                "  pm.expect(pm.response.json().id).to.eql(pm.environment.get('childHostProjectId')));",
            ],
        ),
        # 4. ПОЛОЖИТЕЛЬНЫЙ КОНТРОЛЬ (он же уборка) — снимаем ребёнка, и ТОТ ЖЕ запрос
        # проходит. Без этой половины отказ выше был бы зелёным и на полностью
        # сломанном удалении проектов.
        Step(
            name="delete-child-role",
            method="DELETE",
            path="/iam/v1/roles/{{childRoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        assert_op_success(),
        Step(
            name="delete-project-after-child-gone",
            method="DELETE",
            path="/iam/v1/projects/{{childHostProjectId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        assert_op_success(),
        # И проект действительно ИСЧЕЗ: операция без ошибки — утверждение о самой
        # операции, а не о строке. Иначе положительный контроль зеленел бы на
        # удалении, которое ничего не удаляет.
        get_until_gone("/iam/v1/projects/{{childHostProjectId}}", "Project"),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-DL-AUTHZ-ANON-DENY — Delete as anonymous → 401
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-DL-AUTHZ-ANON-DENY",
    title="Delete project as anonymous → 401 Unauthenticated",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="delete-anon",
            method="DELETE",
            path="/iam/v1/projects/prj00000000000notfnd",
            auth="anonymous",
            test_script=[
                "pm.test('ANON: status 401', () => pm.expect(pm.response.code, JSON.stringify(pm.response.text())).to.equal(401));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('ANON: grpc code 16', () => pm.expect(j && j.code, JSON.stringify(j)).to.equal(16));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-DL-NEG-MALFORMED-PREFIX — IAM-PNE-1-08 (§11 приёмки
# `non-empty-project-is-not-deleted.md`, решение диспетчера по kaname#168):
# неверная форма идентификатора отвергается СИНХРОННО и ДО вопроса о праве — на
# собственном фронте службы.
#
# ПРОИЗВОДИТЕЛЬ ПАРЫ — СЛУЖБА. Прежде кейс жил в наборе края платформы: край
# судит приставку до проверки прав, а собственный фронт спрашивал модель раньше,
# чем кто-либо смотрел на форму, и отвечал `403` / `7` (`AUTHZ_DENIED`, область
# `project`; замер автономного стенда 2026-09-16). Приёмка возвращает пару службе:
# ступень формы стоит после подлинности и до двери. Без этой ступени кейс КРАСНЫЙ
# по предмету, а не по фикстуре: положительный близнец (последний шаг) на том же
# глаголе и том же предъявителе получает отказ в праве, значит фронт отвечает.
#
# Форма — форма СЛУЖБЫ (приставка ожидаемого вида, длина 20 либо перечень
# посеянного), а не края: поэтому `prj123` (приставка верна, длина нет) и
# `acc00000000000notfnd` (форма чужого вида) — тоже неверная форма проекта.
#
# Строгость пары ослаблять ЗАПРЕЩЕНО (testing.md, malformed-id-not-weakened):
# `oneOf` с `403` был бы допуском на исход, который это изменение и убирает.
# ---------------------------------------------------------------------------

def _project_form_refusal(value):
    """Синхронный отказ формы: пара `400` / `3`, текст обработчика дословно, ни
    конверта операции, ни причины рубежа прав."""
    return [
        *assert_status(400),
        *assert_grpc_code(3, "INVALID_ARGUMENT"),
        *assert_refusal_message(f"invalid project id '{value}'",
                                probe="текст отказа формы — текст обработчика дословно"),
        "pm.test('отказ формы синхронный: конверта операции нет (поля id нет)', () => {",
        "  let j; try { j = pm.response.json(); } catch (e) { j = {}; }",
        "  pm.expect(j.id, JSON.stringify(j)).to.equal(undefined);",
        "});",
        "pm.test('отказ формы не выдаёт себя за отказ в праве: ErrorInfo AUTHZ_DENIED нет', () => {",
        "  let j; try { j = pm.response.json(); } catch (e) { j = {}; }",
        "  const denied = (j.details || []).filter(d => (d['@type'] || '').endsWith('google.rpc.ErrorInfo') && d.reason === 'AUTHZ_DENIED');",
        "  pm.expect(denied.length, JSON.stringify(j)).to.equal(0);",
        "});",
    ]


CASES.append(Case(
    id="IAM-PRJ-DL-NEG-MALFORMED-PREFIX",
    title="IAM-PNE-1-08: DELETE project с неверной формой id → sync 400 INVALID_ARGUMENT "
          "до вопроса о праве; ответ не зависит от выданного; аноним — 401",
    classes=["NEG", "VAL", "AUTHZ"],
    priority="P1",
    steps=[
        Step(
            name="delete-malformed-no-prefix",
            method="DELETE",
            path="/iam/v1/projects/qqq-not-a-project",
            auth="jwtAccountAdminA",
            test_script=_project_form_refusal("qqq-not-a-project"),
        ),
        Step(
            name="delete-malformed-short",
            method="DELETE",
            path="/iam/v1/projects/prj123",
            auth="jwtAccountAdminA",
            test_script=_project_form_refusal("prj123"),
        ),
        Step(
            name="delete-malformed-foreign-kind",
            method="DELETE",
            path="/iam/v1/projects/acc00000000000notfnd",
            auth="jwtAccountAdminA",
            test_script=_project_form_refusal("acc00000000000notfnd"),
        ),
        # Администратор облака проходит дверь надзором — и всё равно получает ТОТ ЖЕ
        # ответ: ответ на неверную форму от выданного не зависит.
        Step(
            name="delete-malformed-cluster-admin",
            method="DELETE",
            path="/iam/v1/projects/qqq-not-a-project",
            auth="jwtBootstrap",
            test_script=_project_form_refusal("qqq-not-a-project"),
        ),
        # Подлинность проверяется раньше формы: анониму форма не отвечает.
        Step(
            name="delete-malformed-anon",
            method="DELETE",
            path="/iam/v1/projects/qqq-not-a-project",
            auth="anonymous",
            test_script=[
                *assert_status(401),
                *assert_grpc_code(16, "UNAUTHENTICATED"),
            ],
        ),
        # ПОЛОЖИТЕЛЬНЫЙ БЛИЗНЕЦ — один факт, форма: правильная форма своего вида,
        # проекта нет. Ступень формы его пропускает, отвечает вопрос о праве.
        Step(
            name="delete-wellformed-absent-twin",
            method="DELETE",
            path="/iam/v1/projects/prj00000000000notfnd",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(403),
                *assert_grpc_code(7, "PERMISSION_DENIED"),
                "pm.test('близнец: отвечает вопрос о праве (AUTHZ_DENIED), а не форма', () => {",
                "  let j; try { j = pm.response.json(); } catch (e) { j = {}; }",
                "  const info = (j.details || []).find(d => (d['@type'] || '').endsWith('google.rpc.ErrorInfo')) || {};",
                "  pm.expect(info.reason, JSON.stringify(j)).to.eql('AUTHZ_DENIED');",
                "  pm.expect(String(j.message || ''), JSON.stringify(j)).to.not.have.string('invalid project id');",
                "});",
            ],
        ),
    ],
))

# ---------------------------------------------------------------------------
# IAM-PRJ-DL-AUTHZ-NONEMPTY-DENY-FIRST — IAM-PNE-1-09: отказ по непустоте НЕ
# опережает проверку доступа.
#
# Иначе непустота становится оракулом: посторонний узнаёт про чужой проект, что в
# нём что-то лежит, и сколько именно чего. Непустоту строит проектная роль (тот же
# ребёнок, что у IAM-PRJ-DL-NEG-HAS-CHILDREN); принципал без `v_delete` на проект —
# выделенный never-granted `jwtPureNoBindings`; аноним — второе утверждение.
#
# ПРОИЗВОДИТЕЛЬ — КРАЙ (сегодняшний дом набора): пообъектная проверка доступа с
# сокрытием существования стоит до бэкенда, поэтому исход — 403 либо 404, и НИКОГДА
# 200 с конвертом операции: конверт означал бы, что служба приняла удаление и
# отказ по непустоте приедет в операции — то есть посторонний увидит перечень.
# После переезда набора на собственный фронт службы порядок отказа станет другим
# (приёмка §6.1) — тогда утверждение переутверждается по фактическому
# производителю, а не ослабляется.
# ---------------------------------------------------------------------------

_authz_first_project = assert_op_success(auth="jwtAccountAdminA", op_var="authzFirstProjectOpId",
                                        retry_unapplied_to="create-nonempty-host-project")
_authz_first_project.test_script += [
    "if (!(j.done === true && j.response && !j.error)) return;",
    *save_from_response("j.response.id", "authzFirstProjectId"),
]

_authz_first_role = assert_op_success(
    auth="jwtAccountAdminA", op_var="authzFirstRoleOpId",
    retry_unapplied_to="create-child-role-for-authz-first", retry_once_var="authzFirstRoleUnapplied",
)
_authz_first_role_parse, *_authz_first_role_checks = _authz_first_role.test_script
assert _authz_first_role_parse.startswith("const j = ")
_authz_first_role.test_script = [
    "const j = (() => { try { const candidate = pm.response.json();",
    "  const matches = candidate?.metadata?.['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.CreateRoleMetadata' &&",
    "    candidate.metadata.roleId === pm.environment.get('authzFirstRoleCandidateId');",
    "  return matches ? candidate : undefined; } catch { return undefined; } })();",
    *_authz_first_role_checks,
    "pm.environment.unset('authzFirstRoleCandidateId');",
    "if (!(j.done === true && !j.error && j.response)) return;",
    "const committed = j.response['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.Role' &&",
    "  j.response.id === j.metadata.roleId && j.response.projectId === pm.environment.get('authzFirstProjectId');",
    "pm.test('committed child Role matches the accepted Operation and host project', () => pm.expect(committed).to.eql(true));",
    "if (committed) pm.environment.set('authzFirstRoleId', j.response.id);",
]

CASES.append(Case(
    id="IAM-PRJ-DL-AUTHZ-NONEMPTY-DENY-FIRST",
    title="Delete a NON-EMPTY project as a principal without v_delete → 403|404 (never a 200 envelope); as anonymous → 401",
    classes=["AUTHZ", "NEG", "STATE"],
    priority="P1",
    steps=[
        Step(
            name="create-nonempty-host-project",
            method="POST",
            path="/iam/v1/projects",
            body={
                "accountId": "{{accountAId}}",
                "name": "prjauthzfirst-{{runId}}",
                "description": "newman non-empty delete authz-first host",
            },
            auth="jwtAccountAdminA",
            pre_script=["pm.environment.unset('authzFirstProjectOpId');",
                        "pm.environment.unset('authzFirstProjectId');"],
            test_script=[
                *assert_status(200),
                "if (pm.response.code !== 200) return;",
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "authzFirstProjectOpId"),
            ],
        ),
        _authz_first_project,
        retry_until_authorized(Step(
            name="get-nonempty-host-project",
            method="GET",
            path="/iam/v1/projects/{{authzFirstProjectId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('фикстура записала id проекта-носителя', () => "
                "  pm.expect(pm.environment.get('authzFirstProjectId'), 'authzFirstProjectId')"
                "   .to.be.a('string').and.not.empty);",
            ],
        )),
        Step(
            name="create-child-role-for-authz-first",
            method="POST",
            path="/iam/v1/roles",
            body={
                "projectId": "{{authzFirstProjectId}}",
                "name": "prj_authzfirst_{{runId}}",
                "description": "newman child making the project non-empty",
                "rules": [
                    {"module": "iam", "resources": ["project"], "verbs": ["get", "list"]},
                ],
            },
            auth="jwtAccountAdminA",
            pre_script=[
                "if (pm.environment.get('authzFirstRoleUnappliedPending') !== '1') {",
                "  pm.environment.unset('authzFirstRoleUnapplied');",
                "  pm.environment.unset('_opOkCount');",
                "  pm.environment.unset('_opOkStarted');",
                "}",
                "pm.environment.unset('authzFirstRoleUnappliedPending');",
                "pm.environment.unset('authzFirstRoleOpId');",
                "pm.environment.unset('authzFirstRoleCandidateId');",
                "pm.environment.unset('authzFirstRoleId');",
            ],
            test_script=[
                *assert_status(200),
                "if (pm.response.code !== 200) return;",
                *assert_iam_operation_envelope(),
                "const j = pm.response.json();",
                "const accepted = j?.metadata?.['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.CreateRoleMetadata' &&",
                "  typeof j.id === 'string' && /^iop[a-z0-9]+$/.test(j.id) && typeof j.done === 'boolean' &&",
                "  typeof j.metadata.roleId === 'string' && /^rol[a-z0-9]+$/.test(j.metadata.roleId);",
                "pm.test('response identifies the accepted CreateRole Operation and candidate', () => pm.expect(accepted).to.eql(true));",
                "if (accepted) {",
                "  pm.environment.set('authzFirstRoleOpId', j.id);",
                "  pm.environment.set('authzFirstRoleCandidateId', j.metadata.roleId);",
                "}",
            ],
        ),
        poll_operation_until_done(op_var="authzFirstRoleOpId"),
        _authz_first_role,
        # ОТРИЦАНИЕ 1 — принципал без v_delete: отказ доступа, не FAILED_PRECONDITION.
        # Толерантность 403|404 — производитель (сокрытие существования на крае), а
        # не слабость; 200 сюда не входит ни при каком прочтении.
        Step(
            name="delete-nonempty-as-stranger",
            method="DELETE",
            path="/iam/v1/projects/{{authzFirstProjectId}}",
            auth="jwtPureNoBindings",
            test_script=[
                "pm.test('STRANGER: 403 or 404 — never an operation envelope', () => "
                "  pm.expect(pm.response.code, pm.response.text()).to.be.oneOf([403, 404]));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('STRANGER: grpc code 7 or 5', () => pm.expect(j && j.code, JSON.stringify(j)).to.be.oneOf([7, 5]));",
            ],
        ),
        # ОТРИЦАНИЕ 2 — аноним: 401.
        Step(
            name="delete-nonempty-as-anonymous",
            method="DELETE",
            path="/iam/v1/projects/{{authzFirstProjectId}}",
            auth="anonymous",
            test_script=[
                "pm.test('ANON: status 401', () => pm.expect(pm.response.code, JSON.stringify(pm.response.text())).to.equal(401));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('ANON: grpc code 16', () => pm.expect(j && j.code, JSON.stringify(j)).to.equal(16));",
            ],
        ),
        # ПОЛОЖИТЕЛЬНЫЙ КОНТРОЛЬ — носитель v_delete на ТОТ ЖЕ непустой проект
        # получает конверт операции и отказ по непустоте В НЕЙ: иначе два отрицания
        # выше зеленели бы на глаголе, отказывающем всем.
        Step(
            name="delete-nonempty-as-holder",
            method="DELETE",
            path="/iam/v1/projects/{{authzFirstProjectId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        assert_op_error(9, "FAILED_PRECONDITION",
                        reason="REFERENCE_IN_USE",
                        msg_text="Project {{authzFirstProjectId}} is not empty (iam.role: 1)"),
        # Уборка: ребёнок, затем проект.
        Step(
            name="delete-child-role-authz-first",
            method="DELETE",
            path="/iam/v1/roles/{{authzFirstRoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        assert_op_success(),
        Step(
            name="delete-host-project-authz-first",
            method="DELETE",
            path="/iam/v1/projects/{{authzFirstProjectId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        assert_op_success(),
        get_until_gone("/iam/v1/projects/{{authzFirstProjectId}}", "Project"),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-DL-STATE-REFUSAL-KEEPS-GRANTS — IAM-PNE-1-11, полоса А: отвергнутое
# удаление не оставляет половинной работы — выдача на проект ДЕЙСТВУЕТ.
#
# Снятие выдач стоит в той же транзакции и ПЕРЕД удалением строки; отказ по
# непустоте обязан ронять транзакцию целиком. Проект, оставшийся без своих выдач,
# хуже неудалённого — он жив и недоступен. Полоса А наблюдает это там, где видит
# арендатор: строка на месте (Get → 200) и носитель выдачи по-прежнему проходит
# проверку доступа края к проекту. Очередь намерений той же транзакции наблюдает
# полоса Б — интеграционная проба дерева службы.
#
# Носитель выдачи — служебная учётка `svaAId` (предъявляет `jwtSAA`, пара
# объявлена в `tests/authz-fixtures/principal_pairings.py`); роль —
# посеянная `iam.project.admin`. Первое обращение носителя к свежей выдаче — под
# ограниченным повтором на окне материализации; проверка ПОСЛЕ отвергнутого
# удаления идёт без повтора: кортежи уже были видны, и их исчезновение было бы
# ровно тем дефектом, который кейс ловит.
# ---------------------------------------------------------------------------

ROLE_PROJECT_ADMIN = "rol674f6a6d7e4eeb3b6"  # посеянная системная роль iam.project.admin

CASES.append(Case(
    id="IAM-PRJ-DL-STATE-REFUSAL-KEEPS-GRANTS",
    title="Refused delete of a NON-EMPTY project keeps its access bindings effective: Get → 200 and the grantee still passes the edge check",
    classes=["STATE", "AUTHZ"],
    priority="P1",
    steps=[
        Step(
            name="create-grants-host-project",
            method="POST",
            path="/iam/v1/projects",
            body={
                "accountId": "{{accountAId}}",
                "name": "prjkeepgrants-{{runId}}",
                "description": "newman refused-delete keeps grants host",
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
                *save_from_response("j.metadata && j.metadata.projectId", "keepGrantsProjectId"),
            ],
        ),
        poll_operation_until_done(),
        assert_op_success(),
        retry_until_authorized(Step(
            name="get-grants-host-project",
            method="GET",
            path="/iam/v1/projects/{{keepGrantsProjectId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('фикстура записала id проекта-носителя', () => "
                "  pm.expect(pm.environment.get('keepGrantsProjectId'), 'keepGrantsProjectId')"
                "   .to.be.a('string').and.not.empty);",
            ],
        )),
        Step(
            name="create-child-role-keep-grants",
            method="POST",
            path="/iam/v1/roles",
            body={
                "projectId": "{{keepGrantsProjectId}}",
                "name": "prj_keepgrants_{{runId}}",
                "description": "newman child making the project non-empty",
                "rules": [
                    {"module": "iam", "resources": ["project"], "verbs": ["get", "list"]},
                ],
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
                *save_from_response("j.metadata && j.metadata.roleId", "keepGrantsRoleId"),
            ],
        ),
        poll_operation_until_done(),
        assert_op_success(),
        # Выдача на проект ПУБЛИЧНЫМ глаголом выдач.
        Step(
            name="grant-on-host-project",
            method="POST",
            path="/iam/v1/accessBindings",
            body={
                "subjectType": "service_account", "subjectId": "{{svaAId}}",
                "roleId": ROLE_PROJECT_ADMIN,
                "scopeType": "iam.project", "scopeId": "{{keepGrantsProjectId}}",
                "target": {"allInScope": {}},
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
                *save_from_response("j.metadata && j.metadata.accessBindingId", "keepGrantsAcbId"),
            ],
        ),
        poll_operation_until_done(),
        assert_op_success(),
        # Носитель выдачи видит проект — первое обращение под повтором на окне
        # материализации кортежей выдачи.
        retry_until_authorized(Step(
            name="grantee-sees-project-before-delete",
            method="GET",
            path="/iam/v1/projects/{{keepGrantsProjectId}}",
            auth="jwtSAA",
            test_script=[
                *assert_status(200),
                "pm.test('носитель выдачи проходит проверку края', () => "
                "  pm.expect(pm.response.json().id).to.eql(pm.environment.get('keepGrantsProjectId')));",
            ],
        )),
        # Удаление отвергнуто по непустоте.
        Step(
            name="delete-refused-by-nonempty",
            method="DELETE",
            path="/iam/v1/projects/{{keepGrantsProjectId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        assert_op_error(9, "FAILED_PRECONDITION",
                        reason="REFERENCE_IN_USE",
                        msg_text="Project {{keepGrantsProjectId}} is not empty (iam.role: 1)"),
        # Строка на месте.
        Step(
            name="project-survived-refusal",
            method="GET",
            path="/iam/v1/projects/{{keepGrantsProjectId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('проект на месте после отвергнутого удаления', () => "
                "  pm.expect(pm.response.json().id).to.eql(pm.environment.get('keepGrantsProjectId')));",
            ],
        ),
        # Носитель выдачи ПО-ПРЕЖНЕМУ проходит проверку края — БЕЗ повтора: кортежи
        # были видны до удаления, и их исчезновение есть дефект, а не окно.
        Step(
            name="grantee-still-passes-after-refusal",
            method="GET",
            path="/iam/v1/projects/{{keepGrantsProjectId}}",
            auth="jwtSAA",
            test_script=[
                *assert_status(200),
                "pm.test('выдача действует после отвергнутого удаления', () => "
                "  pm.expect(pm.response.json().id).to.eql(pm.environment.get('keepGrantsProjectId')));",
            ],
        ),
        # Уборка: выдача, ребёнок, проект.
        Step(
            name="delete-grant-keep-grants",
            method="DELETE",
            path="/iam/v1/accessBindings/{{keepGrantsAcbId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        assert_op_success(),
        Step(
            name="delete-child-role-keep-grants",
            method="DELETE",
            path="/iam/v1/roles/{{keepGrantsRoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        assert_op_success(),
        Step(
            name="delete-host-project-keep-grants",
            method="DELETE",
            path="/iam/v1/projects/{{keepGrantsProjectId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        assert_op_success(),
        get_until_gone("/iam/v1/projects/{{keepGrantsProjectId}}", "Project"),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-LSOP-CRUD-OK — ListOperations for a project → 200, operations array
# Self-contained: creates a fresh project (crudProjectId was deleted by
# IAM-PRJ-DL-CRUD-OK), then lists its operations.
# ---------------------------------------------------------------------------

_lsop_project_create = assert_op_success(
    auth="jwtAccountAdminA", op_var="lsopPrjCreateOpId", poll_cap=30,
    retry_unapplied_to="create-for-lsop", retry_once_var="lsopPrjCreateUnapplied",
)
_lsop_project_create.name = "poll-create-for-lsop"
_lsop_project_parse, *_lsop_project_checks = _lsop_project_create.test_script
assert _lsop_project_parse.startswith("const j = ")
_lsop_project_create.test_script = [
    "const j = (() => { try { const candidate = pm.response.json();",
    "  const matches = candidate?.metadata?.['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.CreateProjectMetadata' &&",
    "    candidate.metadata.projectId === pm.environment.get('lsopPrjAcceptedId') &&",
    "    candidate.metadata.accountId === pm.environment.get('accountAId');",
    "  return matches ? candidate : undefined; } catch { return undefined; } })();",
    *_lsop_project_checks,
    "pm.environment.unset('lsopPrjAcceptedId');",
    "if (!(j.done === true && !j.error && j.response)) return;",
    "const committed = j.response['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.Project' &&",
    "  j.response.id === j.metadata.projectId && j.response.accountId === j.metadata.accountId;",
    "pm.test('committed Project matches the Create Operation metadata and account', () => pm.expect(committed).to.eql(true));",
    "if (committed) pm.environment.set('lsopPrjId', j.response.id);",
]

CASES.append(Case(
    id="IAM-PRJ-LSOP-CRUD-OK",
    title="ListOperations for a freshly-created project → 200, operations array present",
    classes=["CRUD"],
    priority="P1",
    steps=[
        Step(
            name="create-for-lsop",
            method="POST",
            path="/iam/v1/projects",
            body={"accountId": "{{accountAId}}", "name": "lsop-{{runId}}", "description": "newman project list-ops test"},
            auth="jwtAccountAdminA",
            pre_script=[
                "if (pm.environment.get('lsopPrjCreateUnappliedPending') !== '1') {",
                "  pm.environment.unset('lsopPrjCreateUnapplied');",
                "  pm.environment.unset('_opOkCount');",
                "  pm.environment.unset('_opOkStarted');",
                "}",
                "pm.environment.unset('lsopPrjCreateUnappliedPending');",
                "pm.environment.unset('lsopPrjCreateOpId');",
                "pm.environment.unset('lsopPrjAcceptedId');",
                "pm.environment.unset('lsopPrjId');",
            ],
            test_script=[
                *assert_status(200),
                "if (pm.response.code !== 200) return;",
                *assert_iam_operation_envelope(),
                "const j = pm.response.json();",
                "const typed = j?.metadata?.['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.CreateProjectMetadata' &&",
                "  typeof j.id === 'string' && /^iop[a-z0-9]+$/.test(j.id) && typeof j.done === 'boolean' &&",
                "  j.id !== pm.environment.get('lsopPrjCreateUnapplied') &&",
                "  typeof j.metadata.projectId === 'string' && /^prj[a-z0-9]+$/.test(j.metadata.projectId) &&",
                "  j.metadata.accountId === pm.environment.get('accountAId');",
                "pm.test('response identifies a fresh CreateProject Operation in account A', () => pm.expect(typed).to.eql(true));",
                "if (typed) {",
                "  pm.environment.set('lsopPrjCreateOpId', j.id);",
                "  pm.environment.set('lsopPrjAcceptedId', j.metadata.projectId);",
                "}",
            ],
        ),
        _lsop_project_create,
        Step(
            name="list-ops",
            method="GET",
            path="/iam/v1/projects/{{lsopPrjId}}/operations",
            auth="jwtAccountAdminA",
            test_script=[
                # Создатель проекта видит операции проекта детерминированно: право
                # `v_list` на объекте проекта материализуется СИНХРОННО в том же
                # запросе, что создал проект (реконсайл объекта вызывается внутри
                # создания, до того как операция помечена done) — именно чтобы закрыть
                # окно «создал → сразу читаю». Поэтому отказных исходов здесь нет, а
                # прежнее `oneOf([200, 403, 404])` делало кейс с именем `CRUD-OK`
                # неспособным упасть: и потеря права, и исчезновение проекта проходили
                # бы как «ожидаемый исход».
                *assert_status(200),
                "pm.test('operations array present', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.operations, 'operations field').to.be.an('array');",
                "});",
                # Ради этого кейс и существует: среди операций проекта обязана быть его
                # собственная операция создания. Пустой массив «формально массив» —
                # утверждение без содержания.
                "pm.test('и содержит хотя бы одну операцию — создание самого проекта', () => {",
                "  const j = pm.response.json();",
                "  pm.expect((j.operations || []).length, JSON.stringify(j)).to.be.greaterThan(0);",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-PRJ-LSOP-NEG-NOTFOUND — ListOperations for non-existent project → 404 or 403
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-PRJ-LSOP-NEG-NOTFOUND",
    title="ListOperations for non-existent project → 404 NotFound or 403",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="list-ops-notfound",
            method="GET",
            path="/iam/v1/projects/prj00000000000notfnd/operations",
            auth="jwtAccountAdminA",
            test_script=[
                "pm.test('404 or 403', () => pm.expect(pm.response.code).to.be.oneOf([404, 403]));",
            ],
        ),
    ],
))

# Все шаги — на собственный публичный фронт службы (e2e-flow.md §7а; см. шапку).
CASES = address_own_front(CASES, "собственный публичный REST-фронт службы; без него у "
                                 "ресурса нет адреса на автономном стенде, и кейс "
                                 "проверял бы край платформы вместо предмета")
