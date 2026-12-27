# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Case-set для AccountService.

Covered RPCs:  Create, Get, List, Update, Delete, ListOperations.

CRUD fixture dependency:
  This suite requires a seeded owner user + JWT. It reuses the authz-fixtures
  env vars produced by `PRO-Robotech/kacho:tests/authz-fixtures/setup.sh`:
    jwtAccountAdminA  — service-account bearer, admin @ accountAId (READ/UPDATE/DELETE
                        of the PRE-SEEDED account and every non-creating probe)
    userAAAId         — the User who owns the pre-seeded accountAId
    accountAId        — pre-seeded account owned by userAAAId (for Get/Update/Delete/authz)
    accountBId        — cross-account (for negative isolation probes)
    jwtAccountAdminB  — bearer for accountBId (for isolation probes)
    jwtNoBindings     — authenticated but no account membership (for non-owner-deny probes)

  ПОЧЕМУ СОЗДАНИЕ АККАУНТА ИДЁТ ПОД ДРУГИМ ПРЕДЪЯВИТЕЛЕМ — И ЭТО НЕ ОСЛАБЛЕНИЕ.
  Аккаунт принадлежит ПОЛЬЗОВАТЕЛЮ by construction: `owner_user_id` ссылается на
  `users(id)`, а владелец выводится из принципала, а не из тела. Поэтому вызов от
  служебной учётки отвергается синхронно, первым стейтментом, с именем поля —
  и это правильное поведение продукта, а не дефект (см. account/create.go).
  Все предъявители матричного посева машинные, значит ими аккаунт не создать.
  Условие «предъявитель принадлежит человеку» создаёт ВОЛНА ЦЕРЕМОНИИ
  (посев `tests/authz-fixtures/seed_ceremony.py --wave` на автономном стенде,
  задание `stand-ceremony`; локально — `scripts/run-ceremony.sh`):
    jwtHumanCeremony  — предъявитель ЧЕЛОВЕКА, добытый настоящим входом паролем
    ceremonyUserId    — идентификатор этого человека в iam (ожидаемый владелец)

  ЧТО ИМЕННО ПЕРЕПРИВЯЗАНО. Шаги, СОЗДАЮЩИЕ аккаунт, и всё, что работает с
  созданным аккаунтом (poll/get/update/delete его самого и его дочернего проекта),
  идут под ЧЕЛОВЕКОМ — иначе владельцем стал бы тот, кто владеть не может. Человек
  у каждого заводящего кейса СВОЙ (`ceremony_credentials.ADMISSION_SLOTS`): заведение
  списывается с темпа личности, и складывать заведения разных кейсов в одного
  человека значит воспроизводить сценарий, который продукт отвергает.
  Шаги, чей предмет — ЛИЧНОСТЬ вызывающего (аноним, чужой принципал, кросс-аккаунт),
  предъявителя НЕ меняют: там машинность или анонимность и есть проверяемое свойство.

  ПОБОЧНОЕ СЛЕДСТВИЕ, КОТОРОЕ РАНЬШЕ БЫЛО НЕ ВИДНО. Пока создание отвергалось,
  негативные кейсы этого набора зеленели, НЕ ДОЙДЯ до своего предмета: отказ
  приходил про род принципала, а утверждение проверяло только код 400. Под
  человеческим предъявителем те же кейсы наконец способны упасть — ради этого
  перепривязаны и они, а не только положительные.

  For the stateful Create→poll→Get→Update→Delete flow the suite creates a
  FRESH account per runId (name "crud-{{runId}}"), owned by the ceremony human.
  This avoids cross-test pollution while reusing the seeded read fixtures.

Operation envelope:
  All mutations return `operation.Operation` with id prefix `iop` (IAM operations
  are distinct from api-gateway OperationService; the poll step hits `/operations/{id}`
  via the OpsProxy at api-gateway which routes `iop*` to kaname).

Case IDs follow the IAM-ACC-<RPC>-<CLASS>[-detail] scheme.

Authz cases:
  Cases that require specific JWT fixtures (jwtAccountAdminA etc.) are included
  since authz-fixtures already provides them. Anonymous (no Authorization header)
  cases use auth="anonymous" per Step.auth convention from authz-deny.py.

Test-first note (strict TDD):
  These cases are written RED-first. They will fail until the corresponding
  AccountService RPCs are correctly implemented in kaname. Do not weaken
  assertions to make them pass — fix the implementation instead.

verifies: AccountService Create/Get/Update/Delete acceptance scenarios from
iam-account.py spec.
"""

# ДОМ МОДУЛЯ — репозиторий его ПРЕДМЕТА (e2e-flow.md §7а, решение владельца
# 2026-09-12). Сверяется с деревом гейтом `scripts/case_home_test.py`: домены
# выводятся из REST-путей этого же модуля, и объявление обязано с ними сходиться.
HOME = "kaname"

CASES = []

# ПОДНЯТЫЙ УРОВЕНЬ ВХОДА — ТОТ ЖЕ ЧЕЛОВЕК, ДРУГОЙ УРОВЕНЬ АУТЕНТИФИКАЦИИ.
# Необратимое удаление объявлено чувствительным (`required_acr_min = "2"` у
# `AccountService/Delete` и `ProjectService/Delete`). Служебная учётка от этого порога
# ОСВОБОЖДЕНА, поэтому, пока удаление шло машинным предъявителем, порог не проверялся
# ни разу — он впервые начал действовать вместе с человеческим вызывающим.
# Какие шаги требуют поднятого уровня, берётся у КАТАЛОГА
# (`gateway/internal/middleware/embed/permission_catalog.json`), а не по догадке.
#
# ЧЕЛОВЕК У КАЖДОГО ЗАВОДЯЩЕГО КЕЙСА СВОЙ. Заведение аккаунта списывается с ТЕМПА
# личности (kacho#618, умолчание — три в час на внешний идентификатор входа), а посев уже
# занимает у человека церемонии два места. Пока все заведения волны шли под ним, их
# набиралось десять при потолке три: первое проходило, остальные получали
# `RESOURCE_EXHAUSTED`, и падение доставалось шагам, шедшим следом за несозданным
# аккаунтом. Отказ ВЕРЕН — человек заводит СЕБЕ аккаунт, а не восемь подряд; неверна
# была форма пробы. Слоты объявлены в `ceremony_credentials.ADMISSION_SLOTS`, выдаёт
# их волна церемонии, каждая личность заводит РОВНО ОДИН аккаунт.
#
# Пара на слот: обычный вход заводит, читает и правит; поднятый — убирает за собой.
_HUMAN_CRUD = "jwtHumanAccCrud"
_HUMAN_CRUD_STEPUP = "jwtHumanAccCrudStepUp"
_HUMAN_CRUD_USER_ID = "humanAccCrudUserId"

_HUMAN_BVA_MIN = "jwtHumanAccBvaMin"
_HUMAN_BVA_MIN_STEPUP = "jwtHumanAccBvaMinStepUp"

_HUMAN_BVA_MAX = "jwtHumanAccBvaMax"
_HUMAN_BVA_MAX_STEPUP = "jwtHumanAccBvaMaxStepUp"

_HUMAN_LSOP = "jwtHumanAccLsop"
_HUMAN_LSOP_STEPUP = "jwtHumanAccLsopStepUp"

# Кейсы, чей предмет — синхронный ОТКАЗ заведения (форма имени, поле в теле, род
# принципала), остаются на человеке церемонии: отвергнутое заведение не списывает
# ничего — транзакция не доходит до фиксации. Здесь же остаётся кейс занятого имени:
# его заведение принимается синхронно, но отменяется уникальностью имени, поэтому
# строки за ним нет и списания тоже.
_HUMAN = "jwtHumanCeremony"

# ---------------------------------------------------------------------------
# Helpers: operation envelope assert for IAM (prefix `iop`, not `epd`)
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


def poll_iam_op():
    """Poll /operations/{opId} until done, up to 8 retries. IAM ops use iop* prefix."""
    return poll_operation_until_done()


def list_accounts_walk(name, auth, assertions, cap=25):
    """Пройти `GET /iam/v1/accounts` ПО КУРСОРУ и утверждать на НАКОПЛЕННОМ множестве.

    ЗАЧЕМ ОБХОД, А НЕ ОДНА СТРАНИЦА. Список читает страницу из своей БД курсором
    `(created_at, id)` и проверяет права на идентификаторы ЭТОЙ страницы — то есть
    «страница → проверка страницы», а не «перечисли вселенную → отфильтруй». Значит
    страница, все строки которой вызывающему недоступны, законно приходит ПУСТОЙ и с
    непустым `nextPageToken`; следовать курсору обязан клиент.

    Замер на стенде (2026-08-04): в таблице 265 аккаунтов, вызывающему доступен один и
    он не попадает в первые 50 по порядку курсора — `GET /iam/v1/accounts` без
    `pageSize` вернул `{accounts: [], nextPageToken: "…"}`. Кейс, читавший одну
    страницу, объявлял это «своего аккаунта не видно».

    ЧЕМ ЭТО ХУЖЕ ПРОСТО КРАСНОГО. Парное ОТРИЦАНИЕ («чужой аккаунт не виден») на пустой
    странице проходит ВАКУУМНО: не увидеть нечего, когда не прочитано ничего. Поэтому
    поднять `pageSize` было бы не исправлением, а отсрочкой — на 1001-м аккаунте
    вернулось бы то же самое, причём молча и со стороны отрицания.

    Поэтому: обход до ИСЧЕРПАНИЯ курсора + отдельное утверждение, что курсор исчерпан, —
    иначе «нет в списке» неотличимо от «не дочитали до конца». Обход ограничен `cap`
    страницами: разбежавшийся курсор обязан упасть, а не крутиться.

    Обход НЕ несёт межзапросной паузы намеренно: это ПРОХОД по страницам, а не опрос
    одного и того же состояния в ожидании сходимости — каждая итерация запрашивает
    строго другую страницу и продвигается (та же оговорка, что у обхода выдач в
    cases/iam-authz-grant-check-propagation.py).
    """
    # Модули кейсов ничего не импортируют — помощники им пробрасываются, поэтому
    # имя переменной чистится без regexp.
    v = "".join(c for c in name if c.isalnum())
    tok, page, acc, started = f"_{v}Tok", f"_{v}Page", f"_{v}Acc", f"_{v}Started"
    return Step(
        name=name,
        method="GET",
        # Декларативная база; пре-скрипт пересобирает URL, добавляя курсор на продолжении.
        path="/iam/v1/accounts?pageSize=1000",
        auth=auth,
        pre_script=[
            f"if (pm.environment.get('{started}') !== pm.info.requestName) {{",
            f"  pm.environment.set('{tok}', '');",
            f"  pm.environment.set('{page}', '0');",
            f"  pm.environment.set('{acc}', '[]');",
            f"  pm.environment.set('{started}', pm.info.requestName);",
            "}",
            # Адрес — собственного фронта (kaname#398): модуль переадресован
            # целиком (`address_own_front` в конце), и обход не возвращает шаг на край.
            "const _b = pm.environment.get('ownRestBaseUrl') || pm.variables.get('ownRestBaseUrl') || '';",
            f"const _t = pm.environment.get('{tok}') || '';",
            "pm.request.url = _b + '/iam/v1/accounts?pageSize=1000'"
            "  + (_t ? '&pageToken=' + encodeURIComponent(_t) : '');",
        ],
        test_script=[
            "pm.test('page status 200', () => pm.expect(pm.response.code, pm.response.text()).to.eql(200));",
            "const j = pm.response.json();",
            "pm.test('accounts array present on every page', () => pm.expect(j.accounts, JSON.stringify(j)).to.be.an('array'));",
            f"const _seen = JSON.parse(pm.environment.get('{acc}') || '[]').concat(((j.accounts) || []).map(a => a.id));",
            f"pm.environment.set('{acc}', JSON.stringify(_seen));",
            f"const _pg = parseInt(pm.environment.get('{page}') || '0', 10);",
            f"if (j.nextPageToken && _pg < {cap}) {{",
            f"  pm.environment.set('{tok}', j.nextPageToken);",
            f"  pm.environment.set('{page}', String(_pg + 1));",
            "  pm.execution.setNextRequest(pm.info.requestName);",
            "  return;",
            "}",
            f"pm.environment.unset('{tok}'); pm.environment.unset('{page}'); pm.environment.unset('{started}');",
            # Без этого утверждения «нет в списке» означало бы «не дочитали».
            f"pm.test('cursor exhausted within {cap} pages (else \"absent\" == \"unread\")',"
            " () => pm.expect(j.nextPageToken || '', 'pages walked: ' + _pg).to.eql(''));",
            "const accounts = _seen;",
            *assertions,
        ],
    )


# ---------------------------------------------------------------------------
# IAM-ACC-CR-CRUD-OK — stateful Create→poll→Get flow
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-CR-CRUD-OK",
    title="Create account → Operation(iop) done → Get confirms id prefix `acc`, name",
    classes=["CRUD"],
    priority="P0",
    steps=[
        # Step 1: Create the account as the CEREMONY HUMAN.
        # `owner_user_id` is derived from the authenticated principal and references
        # `users(id)`, so the caller must be a user — a service-account bearer is
        # refused synchronously. The slot human is produced by the ceremony wave.
        *confirmed_creation(
            Step(
                name="create",
                method="POST",
                path="/iam/v1/accounts",
                # IAM-1 F1: ownerUserId° is derived-from-caller — NOT sent in the body.
                body={"name": "crud-{{runId}}", "description": "newman account create probe"},
                auth=_HUMAN_CRUD,
                test_script=[
                    *assert_status(200),
                    *assert_iam_operation_envelope(),
                    *save_from_response("j.id", "opId"),
                ],
            ),
            # Step 2: Poll Operation until done.
            Step(
                name="poll-op",
                method="GET",
                path="/operations/{{opId}}",
                # OperationService.Get is principal-scoped and hides a foreign operation
                # behind 404 — the poll must run as whoever MINTED the operation.
                auth=_HUMAN_CRUD,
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
                ],
            ),
            result_var="crudAccountId", default_project_var="crudDefaultProjectId",
        ),
        # Step 3: Get confirms the created Account.
        retry_until_authorized(Step(
            name="get-confirms",
            method="GET",
            path="/iam/v1/accounts/{{crudAccountId}}",
            auth=_HUMAN_CRUD,
            test_script=[
                *assert_status(200),
                "pm.test('Account.id prefix acc', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.id, 'id must start with acc').to.match(/^acc[a-z0-9]+$/);",
                "});",
                "pm.test('Account.name matches runId', () => {",
                "  const j = pm.response.json();",
                "  const runId = pm.environment.get('runId');",
                "  pm.expect(j.name, 'name must contain runId').to.include(runId);",
                "});",
                # Владелец выводится из ПРИНЦИПАЛА, а не из тела, поэтому ожидаемое
                # значение — человек церемонии, создавший аккаунт. Сверка с пустой
                # переменной запрещена: она превратила бы утверждение в тождество.
                "pm.test('Account.ownerUserId == the human who created it', () => {",
                "  const j = pm.response.json();",
                f"  const expected = pm.environment.get('{_HUMAN_CRUD_USER_ID}');",
                f"  pm.expect(expected, '{_HUMAN_CRUD_USER_ID} must be seeded by the ceremony wave')"
                ".to.be.a('string').and.to.match(/^usr[a-z0-9]+$/);",
                "  pm.expect(j.ownerUserId, 'ownerUserId must be the creating human').to.eql(expected);",
                "});",
                "pm.test('Account.description matches', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.description, 'description').to.include('account create probe');",
                "});",
                *assert_created_at_seconds("pm.response.json().createdAt"),
            ],
        )),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-CR-NEG-NAME-INVALID — uppercase name → sync InvalidArgument
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-CR-NEG-NAME-INVALID",
    title="Create with invalid name (UPPERCASE) → 400 InvalidArgument, no Operation",
    classes=["NEG", "BVA"],
    priority="P1",
    steps=[
        Step(
            name="create-invalid",
            method="POST",
            path="/iam/v1/accounts",
            body={"name": "ACME-{{runId}}"},
            # Предмет кейса — ИМЯ. Под машинным предъявителем запрос отвергался
            # раньше валидации имени (род принципала), и кейс зеленел, ни разу не
            # дойдя до того, что проверяет. Человеческий предъявитель доводит до имени.
            auth=_HUMAN,
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                # Отказ обязан быть ПРО ИМЯ. Без этого утверждения любой другой
                # синхронный 400 (напр. про род принципала) прошёл бы как успех,
                # и кейс снова стал бы неспособным упасть.
                "pm.test('rejection names the invalid field (name)', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.include('Illegal argument name'));",
                "pm.test('response is not an Operation', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.id || '').to.not.match(/^iop/);",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-CR-NEG-NAME-DUP — duplicate name → Operation.error ALREADY_EXISTS
# Depends on IAM-ACC-CR-CRUD-OK having created "crud-{{runId}}" successfully.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-CR-NEG-NAME-DUP",
    title="Create duplicate name → Operation.error.code = ALREADY_EXISTS (6)",
    classes=["NEG"],
    priority="P1",
    steps=[
        # Post a second Create with the same name. Sync response is 200 (Operation accepted).
        Step(
            name="create-dup",
            method="POST",
            path="/iam/v1/accounts",
            body={"name": "crud-{{runId}}", "description": "dup-name"},
            # Тот же человек, что создал оригинал: иначе отказ придёт про род
            # принципала, а не про занятое имя, и Operation вообще не заведётся.
            auth=_HUMAN,
            test_script=[
                *assert_status(200),
                # save to opId (overwriting the CRUD-OK op) so assert_op_error
                # polls the correct duplicate-create operation, not the first successful one.
                *save_from_response("j.id", "opId"),
            ],
        ),
        assert_private_op_error(6, "ALREADY_EXISTS"),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-CR-AUTHZ-ANON-DENY — anonymous caller → 401 Unauthenticated
# Account.Create is <exempt> from gateway authz but still blocked by the IAM
# anti-anonymous interceptor → 401 UNAUTHENTICATED (16).
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-CR-AUTHZ-ANON-DENY",
    title="Create account as anonymous → 401 Unauthenticated (IAM anti-anon interceptor)",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="create-anon",
            method="POST",
            path="/iam/v1/accounts",
            body={"name": "anon-{{runId}}"},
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
# IAM-ACC-CR-AUTHZ-OWNER-MISMATCH-DENY — REPURPOSED for IAM-1 F1 (redesign-2026):
#   the AS-IS anti-hijack branch (RequireOwnerMatchesPrincipal → 403/400 when
#   owner != principal) is GONE. ownerUserId is output-only by construction, so a
#   mismatched value in the body is simply rejected as INVALID_ARGUMENT (there is
#   nothing to "hijack" — the owner is always the authenticated caller).
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-CR-AUTHZ-OWNER-MISMATCH-DENY",
    title="IAM-1-02: Account.Create с ownerUserId != caller (человек церемонии шлёт чужой userAAAId) → sync 400 "
          "INVALID_ARGUMENT 'Illegal argument ownerUserId (derived from caller)' (не authz-403 — "
          "anti-hijack-branch удалён, поле output-only)",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="create-owner-mismatch",
            method="POST",
            path="/iam/v1/accounts",
            # Тело называет ЧУЖОГО владельца (userAAAId), вызывающий — человек церемонии.
            body={"name": "hijack-{{runId}}", "ownerUserId": "{{userAAAId}}"},
            # ЗАЧЕМ ИМЕННО ЧЕЛОВЕК, А НЕ ПРЕЖНИЙ БЕЗПРАВНЫЙ ПРЕДЪЯВИТЕЛЬ. Кейс сторожит
            # УДАЛЁННУЮ anti-hijack-ветку: если проверку поля однажды снимут, владелец
            # выведется из вызывающего и запрос ПРОЙДЁТ — кейс обязан на этом покраснеть.
            # Под машинным предъявителем он покраснеть не мог: отказ всё равно пришёл бы,
            # только про род принципала. Матрицу «чужие принципалы» держит authz-deny.py.
            auth=_HUMAN,
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('derived-from-caller reject text', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.include('Illegal argument ownerUserId (derived from caller)'));",
            ],
        ),
    ],
))




# ---------------------------------------------------------------------------
# IAM-ACC-CR-BVA-NAME-OVER — name len=64 (over-max) → 400 InvalidArgument
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-CR-BVA-NAME-OVER",
    title="Create с name len=64 (over-max) → 400 InvalidArgument",
    classes=["BVA", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="cr-name-over",
            method="POST",
            path="/iam/v1/accounts",
            body={"name": "a" + "b" * 62 + "z"},  # 64 chars
            # Предмет — ДЛИНА имени. Под машинным предъявителем 400 приходил про род
            # принципала, то есть кейс не проверял границу и не мог упасть.
            auth=_HUMAN,
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('rejection names the over-long field (name)', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.include('Illegal argument name'));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-CR-SEC-INJECTION — SQL/XSS/cmd injection in name → handled, no 500
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-CR-SEC-INJECTION",
    title="Security: SQL injection in name → handled (4xx), no 500/leak",
    classes=["SEC", "NEG"],
    priority="P0",
    steps=[
        Step(
            name="sec-sqli",
            method="POST",
            path="/iam/v1/accounts",
            body={"name": "test' OR 1=1--"},
            # Предмет — обработка инъекции в ИМЕНИ. Под машинным предъявителем запрос
            # отвергался про род принципала, и до имени инъекция не доходила вовсе.
            auth=_HUMAN,
            test_script=[
                "pm.test('not 500', () => pm.expect(pm.response.code).to.not.eql(500));",
                # Строка инъекции не может удовлетворить форму имени продукта, поэтому
                # исход ровно один. Прежнее `oneOf([200,400,413])` принимало и успех, и
                # отказ — то есть не утверждало ничего о том, что инъекция отвергнута.
                *assert_status(400),
                "pm.test('rejection names the field, not the storage layer', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.include('Illegal argument name'));",
                "const body = JSON.stringify(pm.response.json() || {}).toLowerCase();",
                "pm.test('no panic/sqlstate/stacktrace leak', () => {",
                "  pm.expect(body).to.not.include('panic');",
                "  pm.expect(body).to.not.include('sqlstate');",
                "  pm.expect(body).to.not.include('goroutine');",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-GT-CRUD-OK — Get pre-seeded accountAId → 200 + correct fields
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-GT-CRUD-OK",
    title="Get pre-seeded accountAId → 200 + id prefix acc, ownerUserId matches",
    classes=["CRUD"],
    priority="P0",
    steps=[
        Step(
            name="get-ok",
            method="GET",
            path="/iam/v1/accounts/{{accountAId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('Account.id prefix acc', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.id, 'id must start with acc').to.match(/^acc[a-z0-9]+$/);",
                "});",
                "pm.test('Account.id matches requested', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.id).to.eql(pm.environment.get('accountAId'));",
                "});",
                "pm.test('Account.ownerUserId present', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.ownerUserId, 'ownerUserId must be non-empty').to.be.a('string').with.length.greaterThan(0);",
                "});",
                *assert_created_at_seconds("pm.response.json().createdAt"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-GT-NEG-NOTFOUND — Get with garbage id → 404 NotFound
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-GT-NEG-NOTFOUND",
    title="Get non-existent account id → 404 NotFound",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="get-notfound",
            method="GET",
            path="/iam/v1/accounts/acc00000000000notfnd",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(404),
                *assert_grpc_code(5, "NOT_FOUND"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-GT-NEG-ID-MALFORMED — IAM-PNE-1-21 полоса Б (§11 приёмки
# `non-empty-project-is-not-deleted.md`, kaname#168): Get с неверной формой id →
# пара `400` / `3` и текст обработчика дословно.
#
# Здесь стоял допуск `oneOf([400, 404])`, и `404` в нём был СЛЕДОМ дефекта: у
# шести `Get` с отношением `v_get` дверь собственного фронта отвечает на неверную
# форму сокрытием существования — объявляет мусорную строку несуществующим
# аккаунтом. Приёмка ставит ступень формы до двери; допуск снят
# (testing.md, malformed-id-not-weakened).
#
# Положительный близнец — `IAM-ACC-GT-NEG-NOTFOUND` выше: тот же глагол, тот же
# предъявитель, правильная форма `acc00000000000notfnd` → `404` / `5`. Отличие —
# форма идентификатора.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-GT-NEG-ID-MALFORMED",
    title="IAM-PNE-1-21 Б: Get с неверной формой account_id → 400 INVALID_ARGUMENT, текст дословно",
    classes=["NEG", "VAL"],
    priority="P2",
    steps=[
        Step(
            name="get-malformed",
            method="GET",
            # Приставки вида нет и длина не 20: форма аккаунта не выполнена ни в чём.
            path="/iam/v1/accounts/not-an-account-id-at-all-toolong",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                *assert_refusal_message("invalid account id 'not-an-account-id-at-all-toolong'",
                                        probe="текст отказа формы — текст обработчика дословно"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-GT-AUTHZ-FOREIGN-DENY — cross-account Get → 404 hide-existence
# jwtNoBindings has no v_get relation on accountAId → read-deny is surfaced as
# NotFound (BUG-2: was 403 PERMISSION_DENIED; gateway now hides existence for
# verb-bearing IAM reads, no enumeration leak).
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-GT-AUTHZ-FOREIGN-DENY",
    title="Get accountAId as jwtNoBindings (no v_get) → 404 NOT_FOUND (hide existence)",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="get-foreign",
            method="GET",
            path="/iam/v1/accounts/{{accountAId}}",
            # jwtNoBindings is used DOUBLY in the seed (also a grant-TARGET for the
            # grant/revoke suites), so under the shared wave it can carry a live
            # v_get on accountAId → 200 (over-visibility that is a SEED artifact, not
            # a product leak). Use the DEDICATED never-granted jwtPureNoBindings so
            # the foreign-deny is a true no-access probe.
            auth="jwtPureNoBindings",
            test_script=[
                "pm.test('FOREIGN: status 404 (hide existence, was 403)', () => pm.expect(pm.response.code, JSON.stringify(pm.response.text())).to.equal(404));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('FOREIGN: grpc code 5 (NOT_FOUND, not 7)', () => pm.expect(j && j.code, JSON.stringify(j)).to.equal(5));",
                "pm.test('FOREIGN: no deny_reasons leak', () => pm.expect(JSON.stringify(j || {}).toLowerCase()).to.not.include('deny_reasons'));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-LS-CRUD-OK — List accounts → 200, scope-filter returns caller's accounts
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-LS-CRUD-OK",
    title="List accounts as jwtAccountAdminA → 200, accounts array present",
    classes=["CRUD"],
    priority="P0",
    steps=[
        list_accounts_walk("list-ok", "jwtAccountAdminA", [
            "pm.test('accounts contains accountAId (cursor walked to exhaustion)', () => {",
            "  const aId = pm.environment.get('accountAId');",
            "  pm.expect(aId, 'accountAId must be seeded').to.be.a('string').and.to.match(/^acc[a-z0-9]+$/);",
            "  pm.expect(accounts.indexOf(aId) !== -1, 'seen ids: ' + accounts.length).to.be.true;",
            "});",
        ]),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-LS-AUTHZ-SCOPE-INVITED-ADMIN-SEES — invitee sees account-B in List
# jwtInvitee has admin binding on account-B → invitee's List must include accountBId.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-LS-AUTHZ-SCOPE-INVITED-ADMIN-SEES",
    title="List as jwtInvitee → 200, accountBId visible (scope-filter includes member accounts)",
    classes=["AUTHZ", "CRUD"],
    priority="P1",
    steps=[
        list_accounts_walk("list-invitee", "jwtInvitee", [
            "pm.test('invitee sees accountBId (member account)', () => {",
            "  const bId = pm.environment.get('accountBId');",
            "  pm.expect(bId, 'accountBId must be seeded').to.be.a('string').and.to.match(/^acc[a-z0-9]+$/);",
            "  pm.expect(accounts.indexOf(bId) !== -1, 'seen ids: ' + accounts.length).to.be.true;",
            "});",
        ]),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-LS-AUTHZ-SECL-CROSS-USER-ISOLATION — user must NOT see another's account
# SEC-L: AccountService.List is FGA-`viewer`-driven. A user with neither
# ownership nor a grant on accountB must NEVER see it (INV-1 over-exposure
# guard). jwtAccountAdminA owns accountA only; accountB is owned by a different
# user. This is the user-facing end-to-end form of acceptance scenario D.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-LS-AUTHZ-SECL-CROSS-USER-ISOLATION",
    title="List as jwtAccountAdminA → 200, accountBId NOT visible (cross-user isolation, INV-1)",
    classes=["AUTHZ", "NEG"],
    priority="P0",
    steps=[
        # ОТРИЦАНИЕ ЗДЕСЬ ДЕЙСТВИТЕЛЬНО ТОЛЬКО ПРИ ИСЧЕРПАННОМ КУРСОРЕ. «Чужого аккаунта
        # не видно» на ОДНОЙ странице — вакуумная истина, если страница пуста: именно так
        # это отрицание и зеленело, пока парный положительный краснел. Обход до конца
        # делает обе половины осмысленными одновременно.
        list_accounts_walk("list-no-cross-user-leak", "jwtAccountAdminA", [
            "pm.test('SEC-L: owner sees own accountAId', () => {",
            "  const aId = pm.environment.get('accountAId');",
            "  pm.expect(aId, 'accountAId must be seeded').to.be.a('string').and.to.match(/^acc[a-z0-9]+$/);",
            "  pm.expect(accounts.indexOf(aId) !== -1, 'seen ids: ' + accounts.length).to.be.true;",
            "});",
            "pm.test('SEC-L: must NOT see another user accountBId (INV-1)', () => {",
            "  const bId = pm.environment.get('accountBId');",
            "  pm.expect(bId, 'accountBId must be seeded').to.be.a('string').and.to.match(/^acc[a-z0-9]+$/);",
            "  pm.expect(accounts.indexOf(bId) !== -1, 'seen ids: ' + accounts.length).to.be.false;",
            "});",
        ]),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-LS-BVA-PAGESIZE-0 — pageSize=0 → 200 (default applied)
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-LS-BVA-PAGESIZE-0",
    title="List pageSize=0 → 200 (default page size applied)",
    classes=["BVA", "PAGE"],
    priority="P2",
    steps=[
        Step(
            name="ls-ps0",
            method="GET",
            path="/iam/v1/accounts?pageSize=0",
            auth="jwtAccountAdminA",
            test_script=[*assert_status(200)],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-LS-BVA-PAGESIZE-1 — pageSize=1 → ≤1 item
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-LS-BVA-PAGESIZE-1",
    title="List pageSize=1 → ≤1 item returned",
    classes=["BVA", "PAGE"],
    priority="P2",
    steps=[
        Step(
            name="ls-ps1",
            method="GET",
            path="/iam/v1/accounts?pageSize=1",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('at most 1 item', () => { const j = pm.response.json(); pm.expect((j.accounts||[]).length).to.be.at.most(1); });",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-LS-BVA-PAGESIZE-MAX — pageSize=1000 (boundary max) → 200
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-LS-BVA-PAGESIZE-MAX",
    title="List pageSize=1000 (boundary max) → 200",
    classes=["BVA", "PAGE"],
    priority="P2",
    steps=[
        Step(
            name="ls-ps1000",
            method="GET",
            path="/iam/v1/accounts?pageSize=1000",
            auth="jwtAccountAdminA",
            test_script=[*assert_status(200)],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-LS-BVA-PAGESIZE-OVER — pageSize=1001 (over-max) → 400 InvalidArgument
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-LS-BVA-PAGESIZE-OVER",
    title="List pageSize=1001 (over-max) → 400 InvalidArgument",
    classes=["BVA", "VAL"],
    priority="P1",
    steps=[
        Step(
            name="ls-ps1001",
            method="GET",
            path="/iam/v1/accounts?pageSize=1001",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-LS-NEG-PAGETOKEN-GARBAGE — garbage page_token → 400 InvalidArgument
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-LS-NEG-PAGETOKEN-GARBAGE",
    title="List с garbage page_token → 400 InvalidArgument",
    classes=["NEG", "PAGE"],
    priority="P1",
    steps=[
        Step(
            name="ls-bad-token",
            method="GET",
            path="/iam/v1/accounts?pageSize=10&pageToken=not-a-real-token",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-UP-CRUD-OK — Update name (mask=name) → Operation done, Get confirms
# Uses crudAccountId saved by IAM-ACC-CR-CRUD-OK.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-UP-CRUD-OK",
    title="Update account name (updateMask=name) → Operation done, Get confirms new name",
    classes=["CRUD"],
    priority="P0",
    steps=[
        Step(
            name="update",
            method="PATCH",
            path="/iam/v1/accounts/{{crudAccountId}}",
            body={"name": "upd-{{runId}}", "updateMask": "name"},
            # Аккаунт принадлежит человеку полосы CRUD — правит его владелец.
            auth=_HUMAN_CRUD,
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
            path="/iam/v1/accounts/{{crudAccountId}}",
            auth=_HUMAN_CRUD,
            test_script=[
                *assert_status(200),
                "pm.test('Account.name updated', () => {",
                "  const j = pm.response.json();",
                "  const runId = pm.environment.get('runId');",
                "  pm.expect(j.name, 'name must contain upd- and runId').to.include('upd-');",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-UP-NEG-NOTFOUND — Update non-existent account → async NotFound or sync 404
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-UP-NEG-NOTFOUND",
    title="Update non-existent account → 404 NotFound",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="update-notfound",
            method="PATCH",
            path="/iam/v1/accounts/acc00000000000notfnd",
            body={"name": "ghost-{{runId}}", "updateMask": "name"},
            auth="jwtAccountAdminA",
            test_script=[
                # authz check fires first; for a garbage id that never existed,
                # FGA has no parent-tuple → 403 PERMISSION_DENIED (no path).
                # If authz is bypassed, the handler returns 404.
                "pm.test('404 or 403 (no FGA path)', () => pm.expect(pm.response.code).to.be.oneOf([404, 403]));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('code 5 (NOT_FOUND) or 7 (PERMISSION_DENIED)', () => pm.expect(j && j.code).to.be.oneOf([5, 7]));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-UP-NEG-IMMUTABLE-OWNER — owner_user_id in update_mask → sync InvalidArgument
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-UP-NEG-IMMUTABLE-OWNER",
    title="Update with owner_user_id in updateMask → 400 InvalidArgument (immutable field)",
    classes=["NEG", "VAL"],
    priority="P1",
    steps=[
        Step(
            name="update-immutable",
            method="PATCH",
            path="/iam/v1/accounts/{{accountAId}}",
            # The mask alone carries the assertion: the immutable-switch is keyed on
            # the mask path, and `ownerUserId` is not a field of UpdateAccountRequest —
            # sending it would be a key the edge discards.
            body={"updateMask": "owner_user_id"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('error mentions immutable or owner_user_id', () => {",
                "  const j = pm.response.json();",
                "  const msg = (j.message || '').toLowerCase();",
                "  pm.expect(msg).to.satisfy(m => m.includes('immutable') || m.includes('owner_user_id'), 'message: ' + msg);",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-UP-NEG-MASK-UNKNOWN — unknown field in update_mask → 400 InvalidArgument
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-UP-NEG-MASK-UNKNOWN",
    title="Update с unknown field in updateMask → 400 InvalidArgument",
    classes=["NEG", "VAL"],
    priority="P2",
    steps=[
        Step(
            name="update-unknown-mask",
            method="PATCH",
            path="/iam/v1/accounts/{{accountAId}}",
            body={"updateMask": "nonexistent_field"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-UP-AUTHZ-ANON-DENY — Update as anonymous → 401
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-UP-AUTHZ-ANON-DENY",
    title="Update account as anonymous → 401 Unauthenticated",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="update-anon",
            method="PATCH",
            path="/iam/v1/accounts/{{accountAId}}",
            body={"name": "anon-{{runId}}", "updateMask": "name"},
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
# IAM-ACC-UP-AUTHZ-NONADMIN-DENY — Update accountA as jwtNoBindings (no editor) → 403
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-UP-AUTHZ-NONADMIN-DENY",
    title="Update accountAId as jwtNoBindings (no editor binding) → 403 PermissionDenied",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="update-nonadmin",
            method="PATCH",
            path="/iam/v1/accounts/{{accountAId}}",
            body={"name": "nonadmin-{{runId}}", "updateMask": "name"},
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
# IAM-ACC-DL-CRUD-OK — Delete the crud account created in IAM-ACC-CR-CRUD-OK
# Depends on: crudAccountId env var saved in IAM-ACC-CR-CRUD-OK.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-DL-CRUD-OK",
    title="Delete crud account → remove F2 default project first (RESTRICT FK), then Operation done, Get returns 404",
    classes=["CRUD"],
    priority="P0",
    steps=[
        # IAM-1 F2: the account carries a co-created "default" Project. Account.Delete
        # is fail-closed while children exist (projects_account_fk ON DELETE RESTRICT →
        # FailedPrecondition; TestAccount_08_Delete_WithProjects). Remove the default
        # project first so the account is genuinely child-free.
        Step(
            name="delete-default-project",
            method="DELETE",
            path="/iam/v1/projects/{{crudDefaultProjectId}}",
            # Дочерний проект создан сагой аккаунта, владелец тот же человек.
            # Удаление проекта чувствительно (acr>=2) → поднятый вход.
            auth=_HUMAN_CRUD_STEPUP,
            test_script=[
                *assert_status(200),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        # ПЕРВАЯ ПОЛОВИНА ПАРЫ — БЕЗ НЕЁ ВТОРАЯ НЕ УТВЕРЖДАЕТ НИЧЕГО.
        #
        # `AccountService/Get` СКРЫВАЕТ СУЩЕСТВОВАНИЕ: при отказе в доступе край
        # отдаёт не 403, а `404 "Account <id> not found"` — байт-в-байт тот же
        # ответ, что и настоящий промах (`HidesExistenceOnDeny`: `/Get` +
        # `v_get` + пообъектная область; сам ответ собран так, чтобы отличить
        # «нет доступа» от «не существует» было нельзя — иначе это оракул
        # существования). Значит «ресурса больше нет» и «этот предъявитель его
        # никогда не видел» — ОДИН И ТОТ ЖЕ ответ, и утверждение о снятии,
        # заданное предъявителю без доступа, зеленеет при любом поведении
        # продукта: удаление могло не сработать вовсе.
        #
        # Поэтому шаг ниже читает аккаунт ТЕМ ЖЕ предъявителем, что и шаг после
        # удаления, и требует 200 с тем самым `id`. Пара «200 до → 404 после»
        # различает два состояния; каждая половина по отдельности — нет.
        #
        # Предъявитель — ВЛАДЕЛЕЦ (`_HUMAN_CRUD`, обычный вход): аккаунт заведён
        # им, право на своей области у него структурное, и читать его он вправе
        # без поднятого входа (`required_acr_min = 1` у `/Get`; поднятый вход
        # нужен удалению, а не чтению). Обе половины идут под ОДНИМ бэрером —
        # иначе между ними менялся бы не только предмет, но и субъект.
        Step(
            name="account-visible-before-delete",
            method="GET",
            path="/iam/v1/accounts/{{crudAccountId}}",
            auth=_HUMAN_CRUD,
            test_script=[
                *assert_status(200),
                "pm.test('владелец ВИДИТ аккаунт до снятия (иначе 404 после ничего не значит)', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.id, JSON.stringify(j)).to.eql(pm.environment.get('crudAccountId'));",
                "});",
            ],
        ),
        Step(
            name="delete",
            method="DELETE",
            path="/iam/v1/accounts/{{crudAccountId}}",
            # Удаление аккаунта якорится на ВЛАДЕЛЬЦЕ (структурный источник прав
            # на своей области), поэтому снести его обязан тот, кто создал — и
            # необратимое удаление требует поднятого уровня входа (acr>=2).
            auth=_HUMAN_CRUD_STEPUP,
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        # ВТОРАЯ ПОЛОВИНА ПАРЫ. Опрос до терминального «нет» (асинхронное удаление
        # и снятие кортежа владения отстают от `Operation→done` на такт).
        #
        # `auth` НАЗВАН ЯВНО и совпадает с предъявителем шага-пары выше. Умолчание
        # helper'а (`jwtAccountAdminA`) здесь неверно by construction: это машинный
        # предъявитель ЧУЖОГО, посеянного аккаунта, доступа к `crudAccountId` у него
        # не было никогда — и скрытие существования вернуло бы ему 404 на ЖИВОМ
        # аккаунте. Держится это не комментарием: `assert_gone_principal` в gen.py
        # роняет генерацию, если предъявитель шага «ушёл» не показал 200 на том же
        # адресе раньше в том же кейсе.
        get_until_gone("/iam/v1/accounts/{{crudAccountId}}", "Account", auth=_HUMAN_CRUD),
    ],
))


# ---------------------------------------------------------------------------
# ПОЧЕМУ ГРАНИЧНЫЕ КЕЙСЫ ИМЕНИ СТОЯТ ЗДЕСЬ, А НЕ В РАЗДЕЛЕ CREATE
# ---------------------------------------------------------------------------
# Аккаунт занимает слот потолка ОБЪЁМА своей личности (`iam.account`, умолчание 5
# на внешний идентификатор входа), и одновременно живые аккаунты ОДНОЙ личности
# складываются в один потолок.
#
# `IAM-ACC-CR-CRUD-OK` заводит аккаунт, который живёт до `IAM-ACC-DL-CRUD-OK` —
# это НАМЕРЕННАЯ форма полосы CRUD, и сводить её нельзя без потери предмета.
# Пока граничные кейсы стояли в разделе создания И ВСЯ ВОЛНА ШЛА ПОД ОДНИМ
# ЧЕЛОВЕКОМ, их недолговечные аккаунты ложились ПОВЕРХ долгоживущего: пик
# доходил до 4 при потолке 5, то есть запас был в одну единицу. Следствие
# наблюдалось: следующее создание где угодно в волне упиралось в потолок, и
# отказ доставался не тому кейсу, который его вызвал, — читался он как каскад
# отказов в правах, потому что квоту в тексте никто с волной не связывал.
#
# СЕГОДНЯ У КАЖДОГО ЗАВОДЯЩЕГО КЕЙСА ЛИЧНОСТЬ СВОЯ, и складываться этим
# аккаунтам больше не с чем: пик каждой личности равен 2 при потолке 5. Переезд
# кейсов при этом остаётся верным и по второй причине — потолок ТЕМПА (три
# заведения в час), которому уборка не возвращает ничего.
#
# ДЕРЖИТСЯ ГЕЙТОМ, А НЕ ЭТИМ КОММЕНТАРИЕМ:
# `deploy/scripts/assert-identity-account-peak-under-ceiling.py` считает пик
# КАЖДОЙ личности по сгенерированным коллекциям в порядке волны и падает, когда
# запас меньше двух; полосу ТЕМПА держит его сосед
# `deploy/scripts/assert-identity-admission-rate-headroom.py`.
# Сами кейсы от переезда не изменились ни на строку: их предмет — длина имени,
# а не соседство с полосой CRUD.

# ---------------------------------------------------------------------------
# IAM-ACC-CR-BVA-NAME-MIN / -MAX — граничная длина имени → 200
#
# ИМЯ АККАУНТА ГЛОБАЛЬНО УНИКАЛЬНО (`accounts_name_unique UNIQUE (name)`), поэтому
# литеральное имя проходит РОВНО ОДИН РАЗ и коллизится на каждом следующем прогоне.
# Пока создание отвергалось раньше вставки, эта мина была не видна: кейс падал по
# другой причине. Под человеческим предъявителем он бы прошёл один раз и залип.
#
# Поэтому имя СОБИРАЕТСЯ из runId в пре-скрипте, а длина ПРОВЕРЯЕТСЯ утверждением:
# без этой проверки правка энтропии молча сдвинула бы длину, и граничный кейс
# перестал бы быть граничным, оставаясь зелёным. За собой оба кейса убирают —
# иначе аккаунты копятся и списочные контракты поедут.
# ---------------------------------------------------------------------------

def _bva_name_script(var: str, length: int) -> list:
    """Собрать имя ровно `length` символов с энтропией прогона и проверить длину."""
    return [
        "const _rid = String(pm.environment.get('runId') || '').toLowerCase().replace(/[^a-z0-9]/g, '');",
        # Первый символ обязан быть буквой (^[a-z]), остальные — [-a-z0-9].
        "const _A = 'abcdefghijklmnopqrstuvwxyz';",
        "const _B = 'abcdefghijklmnopqrstuvwxyz0123456789';",
        "let _h = 0; for (const _c of _rid) { _h = (_h * 33 + _c.charCodeAt(0)) >>> 0; }",
        f"const _len = {length};",
        "let _n = _A[_h % 26];",
        "const _tail = _rid.slice(-(_len - 1));",
        "for (let _i = 1; _i < _len - _tail.length; _i++) { _n += _B[(_h >>> (_i % 24)) % 36]; }",
        "_n += _tail;",
        "_n = _n.slice(0, _len);",
        f"pm.environment.set('{var}', _n);",
        # Фикстура не снисходительнее продукта: если имя не той длины или не той
        # формы, граничного кейса больше нет — и об этом обязано быть сказано ЗДЕСЬ.
        #
        # ФОРМА: утвердить (назвав переменную), ЗАТЕМ снять шаг. Эталон —
        # gen.py::require_env_url, правило объявлено в exec-coverage.py (STATIC BANS).
        # Прежняя редакция утверждала ВНЕ ветки и шаг всё равно отправляла: сломанная
        # фикстура уезжала на сервер, ответ приходил, и падение читалось как дефект
        # продукта на границе имени — тогда как граничного случая в запросе уже не было.
        # Отправленный шаг со сломанной фикстурой хуже неотправленного: он даёт
        # утверждению предмет, которого тот не описывает.
        # Форма — та же, что у продукта (`pkg/validate/nameform`). Она здесь
        # ВЫПИСАНА, а не импортирована: сценарий исполняется движком коллекции,
        # у которого доступа к дереву нет. Расхождение с продуктом не тихое —
        # утверждение ниже называет переменную и роняет ФИКСТУРУ, а не кейс.
        "const _bvaOk = _rid.length > 0 && _n.length === _len "
        "&& /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/.test(_n);",
        "if (!_bvaOk) {",
        f"  pm.test('fixture: runId is seeded (name entropy source for {var})', "
        "() => pm.expect(_rid.length, 'runId').to.be.above(0));",
        f"  pm.test('fixture: BVA name is exactly {length} chars', "
        "() => pm.expect(_n.length, _n).to.eql(_len));",
        f"  pm.test('fixture: BVA name matches the product name form ({var})', "
        "() => pm.expect(_n).to.match(/^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/));",
        "  pm.execution.skipRequest();",
        "}",
    ]


CASES.append(Case(
    id="IAM-ACC-CR-BVA-NAME-MIN",
    # Контрактный минимум длины имени — ОДИН символ (RFC 1123), а не три: прежняя
    # форма iam была уже канона, и kacho#1279 её сняла. Здесь длина остаётся 3, и это
    # решение, а не недосмотр: имя аккаунта уникально на ВЕСЬ кластер
    # (`accounts_name_unique`), а односимвольных имён всего 26 — параллельные
    # прогоны и соседние арендаторы столкнулись бы на них детерминированно, и
    # кейс падал бы `409` по чужой причине.
    #
    # Единица как ГРАНИЦА утверждается там, где уникальность не мешает: доменный
    # тип (`internal/domain/resource_name_canon_test.go`), путь создания каждого
    # ресурса (`name_canon_test.go` рядом с каждым use-case) и ограничение живой
    # базы (`pkg/nameformdb`, образец «один символ»).
    title="Create с name len=3 → 200 OK",
    classes=["BVA"],
    priority="P2",
    steps=[
        *confirmed_creation(
            Step(
                name="cr-name-min",
                method="POST",
                path="/iam/v1/accounts",
                body={"name": "{{bvaMinName}}"},
                auth=_HUMAN_BVA_MIN,
                pre_script=_bva_name_script("bvaMinName", 3),
                test_script=[
                    *assert_status(200),
                    *assert_iam_operation_envelope(),
                    *save_from_response("j.id", "opId"),
                ],
            ),
            poll_operation_until_done(),
            result_var="bvaMinAccId", default_project_var="bvaMinPrjId",
        ),
        # Уборка: сперва дочерний проект (FK RESTRICT), затем аккаунт.
        *reliable_delete("teardown-bva-min-project", "/iam/v1/projects/{{bvaMinPrjId}}",
                         auth=_HUMAN_BVA_MIN_STEPUP, op_key="bvaMinPrj"),
        *reliable_delete("teardown-bva-min-account", "/iam/v1/accounts/{{bvaMinAccId}}",
                         auth=_HUMAN_BVA_MIN_STEPUP, op_key="bvaMinAcc"),
    ],
))


CASES.append(Case(
    id="IAM-ACC-CR-BVA-NAME-MAX",
    title="Create с name len=63 (max) → 200 OK",
    classes=["BVA"],
    priority="P2",
    steps=[
        *confirmed_creation(
            Step(
                name="cr-name-max",
                method="POST",
                path="/iam/v1/accounts",
                body={"name": "{{bvaMaxName}}"},
                auth=_HUMAN_BVA_MAX,
                pre_script=_bva_name_script("bvaMaxName", 63),
                test_script=[
                    *assert_status(200),
                    *assert_iam_operation_envelope(),
                    *save_from_response("j.id", "opId"),
                ],
            ),
            poll_operation_until_done(),
            result_var="bvaMaxAccId", default_project_var="bvaMaxPrjId",
        ),
        *reliable_delete("teardown-bva-max-project", "/iam/v1/projects/{{bvaMaxPrjId}}",
                         auth=_HUMAN_BVA_MAX_STEPUP, op_key="bvaMaxPrj"),
        *reliable_delete("teardown-bva-max-account", "/iam/v1/accounts/{{bvaMaxAccId}}",
                         auth=_HUMAN_BVA_MAX_STEPUP, op_key="bvaMaxAcc"),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-DL-NEG-NOTFOUND — Delete non-existent account → 404 or 403
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-DL-NEG-NOTFOUND",
    title="Delete non-existent account → 404 NotFound or 403 (no FGA path)",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="delete-notfound",
            method="DELETE",
            path="/iam/v1/accounts/acc00000000000notfnd",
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
# IAM-ACC-DL-NEG-HAS-CHILDREN — Delete account with active Project → FailedPrecondition
# Uses accountAId which already has projects (seeded by authz-fixtures).
#
# Отказ называет остаток и шаг (приёмка
# `deletion-refusals-name-the-remainder-and-the-step.md`, Р1, APPROVED на
# `b7a49bb0…`, kaname#725): «… : delete Project <P> first (projects: <N>)»,
# где <P> — наименьший `id` среди проектов аккаунта, <N> — их число. Проекты
# аккаунта A заводит не этот кейс (посев и соседние наборы), поэтому <P> и <N>
# спрашиваются у края ПЕРЕД снятием (`e2e-flow.md#catalog-values-from-edge`):
# литерал разошёлся бы с посадкой молча, а число — с порядком наборов.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-DL-NEG-HAS-CHILDREN",
    title="Delete account with active projects → Operation.error FAILED_PRECONDITION (9), "
          "the refusal names the first project and the count",
    classes=["NEG", "STATE"],
    priority="P1",
    steps=[
        Step(
            name="read-account-a-projects",
            method="GET",
            # pageSize=1000 и пустой nextPageToken: число <N> — весь набор, а не страница.
            path="/iam/v1/projects?accountId={{accountAId}}&pageSize=1000",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "const j = pm.response.json();",
                "const ps = j.projects || [];",
                "pm.test('account A carries at least one project — the condition of the refusal', () => "
                "pm.expect(ps.length, JSON.stringify(j)).to.be.above(0));",
                "pm.test('every listed project belongs to account A', () => "
                "pm.expect(ps.every(p => p.accountId === pm.environment.get('accountAId')), "
                "JSON.stringify(j)).to.eql(true));",
                "pm.test('the list is one page — the count is the whole set', () => "
                "pm.expect(j.nextPageToken || '', JSON.stringify(j)).to.eql(''));",
                "const ids = ps.map(p => p.id).sort();",
                "pm.environment.set('accHasChildrenFirstPrjId', ids.length ? ids[0] : '');",
                "pm.environment.set('accHasChildrenPrjCount', String(ids.length));",
            ],
        ),
        Step(
            name="delete-with-children",
            method="DELETE",
            path="/iam/v1/accounts/{{accountAId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *save_from_response("j.id", "opId"),
            ],
        ),
        assert_private_op_error(9, "FAILED_PRECONDITION"),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-DL-AUTHZ-ANON-DENY — Delete as anonymous → 401
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-DL-AUTHZ-ANON-DENY",
    title="Delete account as anonymous → 401 Unauthenticated",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="delete-anon",
            method="DELETE",
            path="/iam/v1/accounts/{{accountAId}}",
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
# IAM-ACC-DL-AUTHZ-NONOWNER-DENY — Delete accountA as jwtAccountAdminB (cross-account) → 403
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-DL-AUTHZ-NONOWNER-DENY",
    title="Delete accountAId as jwtAccountAdminB (no editor on A) → 403 PermissionDenied",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="delete-cross",
            method="DELETE",
            path="/iam/v1/accounts/{{accountAId}}",
            auth="jwtAccountAdminB",
            test_script=[
                "pm.test('CROSS: status 403', () => pm.expect(pm.response.code, JSON.stringify(pm.response.text())).to.equal(403));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('CROSS: grpc code 7 (PERMISSION_DENIED)', () => pm.expect(j && j.code, JSON.stringify(j)).to.equal(7));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-LSOP-CRUD-OK — ListOperations returns the account's recorded ops
#
# Self-contained (crudAccountId from IAM-ACC-CR-CRUD-OK is deleted by
# IAM-ACC-DL-CRUD-OK before this runs): create a fresh account, poll its Create
# Operation to done, then GET .../operations and assert the array is NON-EMPTY
# and contains an `iop`-prefixed op. This distinguishes the fixed handler from
# the prior bug, where AccountService.ListOperations was registered (proto +
# api-gateway route) but UNIMPLEMENTED in the Account handler → gRPC Unimplemented
# → REST 501 (assert_status(200) RED) — or, had it returned a no-op stub, an
# empty operations array. The non-empty assertion is the regression guard.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-LSOP-CRUD-OK",
    title="ListOperations for a freshly-created account → 200, operations array non-empty",
    classes=["CRUD"],
    priority="P1",
    steps=[
        *confirmed_creation(
            Step(
                name="create-for-lsop",
                method="POST",
                path="/iam/v1/accounts",
                body={"name": "lsop-{{runId}}", "description": "newman account list-ops test"},
                auth=_HUMAN_LSOP,
                test_script=[
                    *assert_status(200),
                    *assert_iam_operation_envelope(),
                    *save_from_response("j.id", "opId"),
                ],
            ),
            Step(
                name="poll-create-for-lsop",
                method="GET",
                path="/operations/{{opId}}",
                auth=_HUMAN_LSOP,
                test_script=[
                    "const j = pm.response.json();",
                    "if (pm.environment.get('_pollStarted') !== pm.info.requestName) { pm.environment.set('_pollCount', '0'); pm.environment.set('_pollStarted', pm.info.requestName); }",
                    "const pc = parseInt(pm.environment.get('_pollCount') || '0', 10);",
                    "if (!j.done && pc < 30) {",
                    "  pm.environment.set('_pollCount', String(pc + 1));",
                    "  const _ipd2 = Date.now(); while (Date.now() - _ipd2 < 500) void 0; /* real inter-poll delay: cap 30 x 500ms ~= 15s budget (testing.md) */",
                    "  pm.execution.setNextRequest(pm.info.requestName);",
                    "  return;",
                    "}",
                    "pm.environment.unset('_pollCount');",
                    "pm.environment.unset('_pollStarted');",
                ],
            ),
            result_var="lsopAccId", default_project_var="lsopPrjId",
        ),
        Step(
            name="list-ops",
            method="GET",
            path="/iam/v1/accounts/{{lsopAccId}}/operations",
            auth=_HUMAN_LSOP,
            test_script=[
                *assert_status(200),
                "pm.test('operations array present and non-empty', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.operations, 'operations field').to.be.an('array');",
                "  pm.expect(j.operations.length, 'at least the Create op recorded').to.be.above(0);",
                "  pm.expect(j.operations[0].id, 'op id prefix iop').to.match(/^iop[a-z0-9]+$/);",
                "});",
            ],
        ),
        # Уборка: аккаунт этого кейса больше никем не удаляется, а накопление
        # аккаунтов между прогонами двигает списочные контракты соседних кейсов.
        *reliable_delete("teardown-lsop-project", "/iam/v1/projects/{{lsopPrjId}}",
                         auth=_HUMAN_LSOP_STEPUP, op_key="lsopPrj"),
        *reliable_delete("teardown-lsop-account", "/iam/v1/accounts/{{lsopAccId}}",
                         auth=_HUMAN_LSOP_STEPUP, op_key="lsopAcc"),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-LSOP-NEG-NOTFOUND — ListOperations for non-existent account → 404 or 403
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-LSOP-NEG-NOTFOUND",
    title="ListOperations for non-existent account → 404 NotFound or 403",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="list-ops-notfound",
            method="GET",
            path="/iam/v1/accounts/acc00000000000notfnd/operations",
            auth="jwtAccountAdminA",
            test_script=[
                "pm.test('404 or 403', () => pm.expect(pm.response.code).to.be.oneOf([404, 403]));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-LSOP-AUTHZ-ANON-DENY — ListOperations as anonymous → 401
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ACC-LSOP-AUTHZ-ANON-DENY",
    title="ListOperations for accountAId as anonymous → 401 Unauthenticated",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="list-ops-anon",
            method="GET",
            path="/iam/v1/accounts/{{accountAId}}/operations",
            auth="anonymous",
            test_script=[
                "pm.test('ANON: status 401', () => pm.expect(pm.response.code, JSON.stringify(pm.response.text())).to.equal(401));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('ANON: grpc code 16', () => pm.expect(j && j.code, JSON.stringify(j)).to.equal(16));",
            ],
        ),
    ],
))


# ===========================================================================
# IAM-ACC-ID-* — ИДЕНТИФИКАТОР АККАУНТА МОЖНО УКАЗАТЬ ПРИ СОЗДАНИИ (kaname#549)
#
# Приёмка `docs/engineering/acceptance/account-id-may-be-supplied-at-create.md`,
# сценарии уровня E. Номер сценария — в идентификаторе кейса (`IAM-ACC-ID-<NN>`).
#
# ЛЮДИ — СЛОТЫ ВОЛНЫ ЦЕРЕМОНИИ (§6.2): арендаторы `AidTen*` без прав на кластере и
# администраторы облака `AidAdm*`, которым посев выдал `system_admin` и утвердил
# выдачу чтением посеянного служебного аккаунта. Один заводящий сценарий — один
# человек и не больше двух успешных заведений сверх регистрации.
#
# ИДЕНТИФИКАТОРЫ X, X2, Y, Z, N — СВЕЖИЕ НА КАЖДЫЙ ПРОГОН: выданный идентификатор
# повторно не выдаётся (Р5), и литерал сгорел бы после первого прогона. Они
# выводятся из `runId` в алфавит генератора; фикстура, не давшая формы генератора,
# роняет себя и запрос не отправляет.
#
# УБОРКА — только того, что заведено положительным шагом, и только по
# идентификатору, который кейс сам назначил либо прочёл из исхода успешной
# операции. Идентификатор из метаданных ОТВЕРГНУТОЙ операции не убирается
# никогда: после реализации он равен занятому чужому (посеянному, личному).
# ===========================================================================

#
# РЕДАКЦИЯ 7 (kaname#1052, sha256 a3dff53e…3e52): идентификатор, указанный
# администратором облака, — строка ЗАДАННОЙ формы Р2 (3–30 знаков: строчные
# буквы, цифры, одиночный дефис; первая буква; резерв (д)). Литералы владельца
# `dlputi1u`, `godjee` судятся на уровне I (своя база у каждой пробы); здесь —
# их производные Xl, Yl, Xg, N1, Sq: префикс и 6 знаков `[a-z0-9]` из `runId` и
# соли сценария, свежие на прогон (выданный идентификатор сгорает навсегда, Р5).
# Новые кейсы: IAM-ACC-ID-28, 30, 32, 37; изменены 05, 07, 08, 09, 12, 19.
_AID_TEN = {n: (f"jwtHumanAidTen{n}", f"jwtHumanAidTen{n}StepUp", f"humanAidTen{n}UserId")
            for n in ("01", "21", "23", "25", "32", "37", "Shared")}
_AID_ADM = {n: (f"jwtHumanAidAdm{n}", f"jwtHumanAidAdm{n}StepUp", f"humanAidAdm{n}UserId")
            for n in ("03", "04", "12", "13", "16", "19", "22", "28", "30", "32", "37", "Shared")}
_AID_SEEDED = "acc1a18042d81fb438d6"
_AID_FORM = "/^acc[0-9abcdefghjkmnpqrstvwxyz]{17}$/"
_AID_NAME_RESERVED = ("Illegal argument name: the account id form is reserved for the "
                      "account's own id")


def _aid_ids(**salts) -> list:
    """Пред-скрипт: свежие идентификаторы формы генератора из `runId` и соли."""
    out = [
        "const _rid = String(pm.environment.get('runId') || '');",
        "const _AL = '0123456789abcdefghjkmnpqrstvwxyz';",
        "const _aidId = (salt) => {",
        "  let a = 2166136261 >>> 0, b = 5381 >>> 0;",
        "  for (const c of _rid + ':' + salt) {",
        "    a = Math.imul(a ^ c.charCodeAt(0), 16777619) >>> 0;",
        "    b = ((b * 33) ^ c.charCodeAt(0)) >>> 0;",
        "  }",
        "  let s = 'acc';",
        "  for (let i = 0; i < 17; i++) {",
        "    a ^= a << 13; a >>>= 0; a ^= a >>> 17; a ^= a << 5; a >>>= 0;",
        "    b = (Math.imul(b, 1103515245) + 12345) >>> 0;",
        "    s += _AL[((a ^ b) >>> 0) % 32];",
        "  }",
        "  return s;",
        "};",
        "let _aidOk = _rid.length > 0;",
    ]
    for var, salt in salts.items():
        out += [
            f"if (!pm.environment.get({js_str(var)})) pm.environment.set({js_str(var)}, _aidId({js_str(salt)}));",
            f"_aidOk = _aidOk && {_AID_FORM}.test(pm.environment.get({js_str(var)}) || '');",
        ]
    out += [
        "if (!_aidOk) {",
        "  pm.test('fixture: runId is seeded and every derived id has the generator form', "
        "() => pm.expect(_aidOk, 'runId / derived ids').to.eql(true));",
        "  pm.execution.skipRequest();",
        "}",
    ]
    return out


_AID_STR_FORM = "/^[a-z](?:[a-z0-9]|-(?=[a-z0-9]))*[a-z0-9]$/"
_AID_STR_ALIEN = "/[ilou]/"


def _aid_str_ids(**specs) -> list:
    """Пред-скрипт: свежие идентификаторы ЗАДАННОЙ формы Р2 из `runId` и соли.

    `specs` — переменная → (префикс, соль); значение — префикс и 6 знаков
    `[a-z0-9]`. Фикстура сверяет каждое со своей формой (длина 3–30, набор знаков,
    края, одиночный дефис) и с наличием знака вне алфавита генератора (`i`, `l`,
    `o`, `u`), иначе роняет себя и запрос не отправляет.
    """
    out = [
        "const _srid = String(pm.environment.get('runId') || '');",
        "const _SAL = 'abcdefghijklmnopqrstuvwxyz0123456789';",
        "const _aidStr = (prefix, salt) => {",
        "  let a = 2166136261 >>> 0;",
        "  for (const c of _srid + ':' + salt) a = Math.imul(a ^ c.charCodeAt(0), 16777619) >>> 0;",
        "  let s = prefix;",
        "  for (let i = 0; i < 6; i++) { a ^= a << 13; a >>>= 0; a ^= a >>> 17; a ^= a << 5; a >>>= 0; s += _SAL[a % 36]; }",
        "  return s;",
        "};",
        "let _strOk = _srid.length > 0;",
    ]
    for var, (prefix, salt) in specs.items():
        out += [
            f"if (!pm.environment.get({js_str(var)})) pm.environment.set({js_str(var)}, _aidStr({js_str(prefix)}, {js_str(salt)}));",
            f"{{ const _v = pm.environment.get({js_str(var)}) || '';",
            f"  _strOk = _strOk && _v.length >= 3 && _v.length <= 30 && {_AID_STR_FORM}.test(_v) && {_AID_STR_ALIEN}.test(_v); }}",
        ]
    out += [
        "if (!_strOk) {",
        "  pm.test('fixture: runId is seeded and every derived id has the supplied form', "
        "() => pm.expect(_strOk, 'runId / derived supplied-form ids').to.eql(true));",
        "  pm.execution.skipRequest();",
        "}",
    ]
    return out


def _aid_form_text(value) -> str:
    """ФОРМА (§5, значения): нарушена форма (а)–(г)."""
    return ("invalid account id '" + value + "': an account id is 3 to 30 characters of lowercase letters, "
            "digits and single hyphens, starts with a letter and ends with a letter or digit")


def _aid_reserve_text(value) -> str:
    """РЕЗЕРВ (§5, значения): строка в резерве (д)."""
    return "invalid account id '" + value + "': this id has a reserved form and cannot be supplied"


def _aid_reset(*names) -> list:
    """Пред-скрипт первого шага: идентификаторы прогона чеканятся заново на кейс."""
    return [f"pm.environment.unset({js_str(n)});" for n in names]


def _aid_create(name, body, auth, pre=(), extra=()):
    """До завершения сохраняем только выданный идентификатор операции."""
    return Step(name=name, method="POST", path="/iam/v1/accounts", body=body, auth=auth,
                pre_script=list(pre), test_script=[
                    *assert_status(200), *assert_iam_operation_envelope(), *save_from_response("j.id", "opId"),
                    "pm.test('no provisional account details', () => {",
                    "  const issued = pm.response.json();",
                    "  pm.expect(!!(issued.metadata || issued.response || issued.description || issued.error)).to.eql(false);",
                    "});",
                    *extra,
                ])


def _aid_receipt(name, auth):
    return Step(name=name, method="GET", path="/operations/{{opId}}", auth=auth, op_var="opId",
                test_script=assert_status(200))


def _aid_sync_refusal(name, body, auth, http, code, message, field=None, pre=()) -> Step:
    script = [*assert_status(http), *assert_grpc_code(code, {3: "INVALID_ARGUMENT", 7: "PERMISSION_DENIED"}[code]),
              *assert_refusal_message(message),
              "pm.test('the answer is a status, not an Operation', () => "
              "pm.expect(String(pm.response.json().id || ''), pm.response.text()).to.not.match(/^iop/));"]
    if field:
        script.append(
            "pm.test('BadRequest.fieldViolations[0].field is the id field', () => {"
            " const det = (pm.response.json().details || []).find(d => (d['@type'] || '').includes('BadRequest'));"
            " pm.expect(det, pm.response.text()).to.be.an('object');"
            f" pm.expect(((det.fieldViolations || [])[0] || {{}}).field).to.eql({js_str(field)}); }});")
    return Step(name=name, method="POST", path="/iam/v1/accounts", body=body, auth=auth,
                pre_script=list(pre), test_script=script)


def _aid_get_account(name, var, auth, checks, fresh=True) -> Step:
    step = Step(name=name, method="GET", path="/iam/v1/accounts/{{" + var + "}}", auth=auth,
                test_script=[*assert_status(200), "const j = pm.response.json();", *checks])
    return retry_until_authorized(step) if fresh else step


def _aid_get_absent(name, var, auth) -> Step:
    return Step(name=name, method="GET", path="/iam/v1/accounts/{{" + var + "}}", auth=auth,
                test_script=[*assert_status(404), *assert_grpc_code(5, "NOT_FOUND"),
                             *assert_refusal_message("Account {{" + var + "}} not found")])


def _aid_teardown(tag, acc_var, prj_var, stepup) -> list:
    return [
        *reliable_delete(f"teardown-{tag}-project", "/iam/v1/projects/{{" + prj_var + "}}",
                         auth=stepup, op_key=f"{tag}Prj"),
        *reliable_delete(f"teardown-{tag}-account", "/iam/v1/accounts/{{" + acc_var + "}}",
                         auth=stepup, op_key=f"{tag}Acc"),
    ]


# ── без поля — генератор ───────────────────────────────────────────────────

_t1, _t1s, _t1u = _AID_TEN["01"]
CASES.append(Case(
    id="IAM-ACC-ID-01",
    title="AID-01: без id идентификатор чеканит генератор; пустой id неотличим от отсутствия",
    classes=["CRUD"],
    priority="P0",
    steps=[
        *confirmed_creation(
            _aid_create("create-without-id", {"name": "aid01-{{runId}}"}, _t1),
            poll_operation_until_done(),
            _aid_receipt("op-response", _t1),
            result_var="aid01Acc", default_project_var="aid01Prj",
            listed_checks=[
                f"pm.test('generated account id', () => pm.expect(r.id).to.match({_AID_FORM}));",
                f"pm.test('ownerUserId is the creating human', () => pm.expect(r.ownerUserId).to.eql(pm.environment.get({js_str(_t1u)})));",
            ],
        ),
        _aid_get_account("get-created", "aid01Acc", _t1, [
            "pm.test('same account', () => pm.expect(j.id).to.eql(pm.environment.get('aid01Acc')));"]),
        *confirmed_creation(
            _aid_create("create-empty-id", {"name": "aid01b-{{runId}}", "id": ""}, _t1),
            poll_operation_until_done(),
            _aid_receipt("op-response-empty-id", _t1),
            result_var="aid01bAcc", default_project_var="aid01bPrj",
            listed_checks=[
                f"pm.test('generated account id', () => pm.expect(r.id).to.match({_AID_FORM}));",
            ],
        ),
        *_aid_teardown("aid01", "aid01Acc", "aid01Prj", _t1s),
        *_aid_teardown("aid01b", "aid01bAcc", "aid01bPrj", _t1s),
    ],
))

# ── указанный идентификатор записан ровно он ───────────────────────────────

_a3, _a3s, _a3u = _AID_ADM["03"]
CASES.append(Case(
    id="IAM-ACC-ID-03",
    title="AID-03: администратор облака с корректным id получает аккаунт ровно с ним",
    classes=["CRUD"],
    priority="P0",
    steps=[
        *confirmed_creation(
            _aid_create("create-with-id", {"id": "{{aid03X}}", "name": "aid03-{{runId}}"}, _a3,
                        pre=[*_aid_reset("aid03X"), *_aid_ids(aid03X="aid03")]),
            poll_operation_until_done(),
            _aid_receipt("op-response", _a3),
            result_var="aid03Acc", default_project_var="aid03Prj",
            listed_checks=[
                "pm.test('listed resource.id = X', () => pm.expect(r.id).to.eql(pm.environment.get('aid03X')));",
                "pm.test('listed resource.name', () => pm.expect(r.name).to.eql('aid03-' + pm.environment.get('runId')));",
                f"pm.test('ownerUserId is the admin', () => pm.expect(r.ownerUserId).to.eql(pm.environment.get({js_str(_a3u)})));",
            ],
        ),
        _aid_get_account("get-x", "aid03X", _a3, [
            "pm.test('id = X', () => pm.expect(j.id).to.eql(pm.environment.get('aid03X')));"]),
        retry_until_authorized(Step(
            name="default-project-belongs-to-x", method="GET", path="/iam/v1/projects/{{aid03Prj}}", auth=_a3,
            test_script=[*assert_status(200),
                         "pm.test('project.accountId = X', () => pm.expect(pm.response.json().accountId)"
                         ".to.eql(pm.environment.get('aid03X')));"])),
        *_aid_teardown("aid03", "aid03Acc", "aid03Prj", _a3s),
    ],
))

_a4, _a4s, _a4u = _AID_ADM["04"]
CASES.append(Case(
    id="IAM-ACC-ID-04",
    title="AID-04: без имени имя аккаунта равно указанному идентификатору",
    classes=["CRUD"],
    priority="P1",
    steps=[
        *confirmed_creation(
            _aid_create("create-id-only", {"id": "{{aid04X}}"}, _a4,
                        pre=[*_aid_reset("aid04X"), *_aid_ids(aid04X="aid04")]),
            poll_operation_until_done(),
            _aid_receipt("op-response", _a4),
            result_var="aid04Acc", default_project_var="aid04Prj",
            listed_checks=[
                "pm.test('listed resource.id = X', () => pm.expect(r.id).to.eql(pm.environment.get('aid04X')));",
                "pm.test('listed resource.name = X', () => pm.expect(r.name).to.eql(pm.environment.get('aid04X')));",
            ],
        ),
        *_aid_teardown("aid04", "aid04Acc", "aid04Prj", _a4s),
    ],
))

# ── форма ──────────────────────────────────────────────────────────────────

_as, _ass, _asu = _AID_ADM["Shared"]
_hs, _hss, _hsu = _AID_TEN["Shared"]
# Таблица AID-05 редакции 7 дословно: значение, род отказа. Каждое отличается от
# годного близнеца ровно одним фактом; близнецы по сети не шлются (сгорели бы) —
# их судит AID-06 изнутри (`internal/apps/kaname/api/audit`).
_AID05_VALUES = (
    ("upper", "Godjee", "form"),
    ("leading-space", " godjee", "form"),
    ("trailing-space", "godjee ", "form"),
    ("underscore", "god_jee", "form"),
    ("dot", "god.jee", "form"),
    ("colon", "god:jee", "form"),
    ("hash", "god#jee", "form"),
    ("slash", "god/jee", "form"),
    ("double-hyphen", "god--jee", "form"),
    ("leading-hyphen", "-godjee", "form"),
    ("trailing-hyphen", "godjee-", "form"),
    ("leading-digit", "1godjee", "form"),
    ("len-2", "go", "form"),
    ("len-31", "abcdefghijklmnopqrstuvwxyz01234", "form"),
    ("cyrillic-e", "godjeе", "form"),
    ("project-form", "prj7m3k9q2x5v8b4n6t1", "reserve"),
    ("user-form", "usr7m3k9q2x5v8b4n6t1", "reserve"),
    ("account-hyphen-form", "acc-7m3k9q2x5v8b4n6t1", "reserve"),
    ("membership-hyphen-form", "mbr-7m3k9q2x5v8b4n6t1", "reserve"),
    ("seeded-role", "rol000000000sysviewer", "reserve"),
    ("seeded-admin", "rol000000000sysadmin", "reserve"),
    ("personal-space", "personal-cloud-godjee", "reserve"),
    ("unknown-prefix-form", "xyz7m3k9q2x5v8b4n6t1", "reserve"),
    ("digit-prefix-form", "e9b7m3k9q2x5v8b4n6t1", "reserve"),
    ("unknown-hyphen-form", "qq-7m3k9q2x5v8b4n6t1", "reserve"),
    ("long-hyphen-form", "abcdefghijkl-7m3k9q2x5v8b4n6t1", "reserve"),
    ("personal-space-folded", "pers0nal-c1oud-godjee", "reserve"),
)
CASES.append(Case(
    id="IAM-ACC-ID-05",
    title="AID-05: негодная форма и резерв отвергаются синхронно, до операции (27 значений, по одному факту)",
    classes=["NEG", "BVA", "VAL"],
    priority="P0",
    steps=[_aid_sync_refusal(f"create-{tag}", {"id": value, "name": "aid05-{{runId}}"}, _as, 400, 3,
                             _aid_form_text(value) if kind == "form" else _aid_reserve_text(value), field="id")
           for tag, value, kind in _AID05_VALUES],
))

CASES.append(Case(
    id="IAM-ACC-ID-07",
    title="AID-07: форма проверяется раньше права — не администратор получает тот же отказ формы",
    classes=["NEG"],
    priority="P1",
    steps=[_aid_sync_refusal("create-bad-form", {"id": "Godjee", "name": "aid07-{{runId}}"},
                             _hs, 400, 3, _aid_form_text("Godjee"), field="id")],
))

# ── право ──────────────────────────────────────────────────────────────────

CASES.append(Case(
    id="IAM-ACC-ID-08",
    title="AID-08: не администратор облака с корректной формой получает отказ права; аккаунта нет",
    classes=["AUTHZ", "NEG"],
    priority="P0",
    steps=[
        _aid_sync_refusal("create-not-admin", {"id": "{{aid08X}}", "name": "aid08-{{runId}}"}, _hs, 403, 7,
                          "permission denied", pre=[*_aid_reset("aid08X"), *_aid_str_ids(aid08X=("dlputi1u-", "aid08"))]),
        _aid_get_absent("admin-sees-no-account", "aid08X", _as),
    ],
))


def _aid09_step(name, var_expr_pre, body_id, store):
    return Step(name=name, method="POST", path="/iam/v1/accounts", auth=_hs,
                body={"id": body_id, "name": "aid09-{{runId}}"}, pre_script=list(var_expr_pre),
                test_script=[*assert_status(403), *assert_grpc_code(7, "PERMISSION_DENIED"),
                             *assert_refusal_message("permission denied"),
                             f"pm.environment.set({js_str(store)}, pm.response.text());"])


CASES.append(Case(
    id="IAM-ACC-ID-09",
    title="AID-09: отказ права побайтово один для невыданного, посеянного и личного идентификатора",
    classes=["AUTHZ", "NEG"],
    priority="P0",
    steps=[
        Step(name="own-personal-account", method="GET", path="/iam/v1/accounts?pageSize=1000", auth=_hs,
             test_script=[*assert_status(200),
                          "const own = (pm.response.json().accounts || []).filter(a => a.ownerUserId === "
                          f"pm.environment.get({js_str(_hsu)}));",
                          "pm.test('fixture: exactly one own (personal) account', () => pm.expect(own.length).to.eql(1));",
                          "pm.environment.set('aid09P', own.length === 1 ? own[0].id : '');"]),
        _aid09_step("create-never-issued", [*_aid_reset("aid09X"), *_aid_str_ids(aid09X=("dlputi1u-", "aid09"))], "{{aid09X}}", "aid09BodyX"),
        _aid09_step("create-seeded", [], _AID_SEEDED, "aid09BodySeeded"),
        Step(name="create-own-personal", method="POST", path="/iam/v1/accounts", auth=_hs,
             body={"id": "{{aid09P}}", "name": "aid09-{{runId}}"},
             test_script=[*assert_status(403), *assert_grpc_code(7, "PERMISSION_DENIED"),
                          "pm.test('three refusals are byte-equal', () => {",
                          "  pm.expect(pm.environment.get('aid09BodyX')).to.eql(pm.response.text());",
                          "  pm.expect(pm.environment.get('aid09BodySeeded')).to.eql(pm.response.text());",
                          "});"]),
    ],
))

CASES.append(Case(
    id="IAM-ACC-ID-10",
    title="AID-10: служебная учётка, держащая system_admin, аккаунт не заводит ни с id, ни без",
    classes=["NEG"],
    priority="P1",
    steps=[
        _aid_sync_refusal(
            "machine-with-id", {"id": "{{aid10X}}", "name": "aid10-{{runId}}"}, "jwtBootstrap", 400, 3,
            "Illegal argument ownerUserId (an Account is owned by a user; principal type is service_account)",
            pre=[*_aid_reset("aid10X"), *_aid_ids(aid10X="aid10")]),
        _aid_sync_refusal(
            "machine-without-id", {"name": "aid10b-{{runId}}"}, "jwtBootstrap", 400, 3,
            "Illegal argument ownerUserId (an Account is owned by a user; principal type is service_account)"),
    ],
))

# ── занятый и выданный идентификатор ───────────────────────────────────────

_a12, _a12s, _ = _AID_ADM["12"]
CASES.append(Case(
    id="IAM-ACC-ID-12",
    title="AID-12: занятый живой id — ALREADY_EXISTS в исходе операции, при имени и без",
    classes=["NEG"],
    priority="P0",
    steps=[
        *confirmed_creation(
            _aid_create("world-i-create", {"id": "{{aid12X}}", "name": "aid12-{{runId}}"}, _a12,
                        pre=[*_aid_reset("aid12X", "aid12X2"), *_aid_ids(aid12X="aid12"), *_aid_str_ids(aid12X2=("dlputi1u-", "aid12xl"))]),
            poll_operation_until_done(),
            _aid_receipt("world-i-created", _a12),
            result_var="aid12PrjAccount", default_project_var="aid12Prj",
            listed_checks=[
                "pm.test('listed resource.id = X', () => pm.expect(r.id).to.eql(pm.environment.get('aid12X')));",
            ],
        ),
        _aid_create("world-i-again", {"id": "{{aid12X}}", "name": "aid12b-{{runId}}"}, _a12),
        assert_private_op_error(6, "ALREADY_EXISTS"),
        *confirmed_creation(
            _aid_create("world-ii-create", {"id": "{{aid12X2}}"}, _a12),
            poll_operation_until_done(),
            _aid_receipt("world-ii-created", _a12),
            result_var="aid12Prj2Account", default_project_var="aid12Prj2",
            listed_checks=[
                "pm.test('listed resource.name = X2', () => pm.expect(r.name).to.eql(pm.environment.get('aid12X2')));",
            ],
        ),
        _aid_create("world-ii-again", {"id": "{{aid12X2}}"}, _a12),
        assert_private_op_error(6, "ALREADY_EXISTS"),
        _aid_get_account("x-unchanged", "aid12X", _a12, [
            "pm.test('name unchanged', () => pm.expect(j.name).to.eql('aid12-' + pm.environment.get('runId')));"]),
        _aid_get_account("x2-unchanged", "aid12X2", _a12, [
            "pm.test('name = X2', () => pm.expect(j.name).to.eql(pm.environment.get('aid12X2')));"]),
        *_aid_teardown("aid12", "aid12X", "aid12Prj", _a12s),
        *_aid_teardown("aid12b", "aid12X2", "aid12Prj2", _a12s),
    ],
))

_a13, _a13s, _ = _AID_ADM["13"]
CASES.append(Case(
    id="IAM-ACC-ID-13",
    title="AID-13: повтор того же запроса не создаёт второго и не возвращает существующего",
    classes=["IDM", "NEG"],
    priority="P1",
    steps=[
        *confirmed_creation(
            _aid_create("first", {"id": "{{aid13X}}", "name": "aid13-{{runId}}", "labels": {"k": "v1"}}, _a13,
                        pre=[*_aid_reset("aid13X"), *_aid_ids(aid13X="aid13")],
                        extra=["pm.environment.set('aid13FirstOp', pm.response.json().id || '');"]),
            poll_operation_until_done(),
            result_var="aid13PrjAccount", default_project_var="aid13Prj",
        ),
        _aid_get_account("first-state", "aid13X", _a13, [
            "pm.environment.set('aid13CreatedAt', j.createdAt || '');",
            "pm.test('labels', () => pm.expect(j.labels).to.eql({k: 'v1'}));"]),
        _aid_create("repeat", {"id": "{{aid13X}}", "name": "aid13-{{runId}}", "labels": {"k": "v1"}}, _a13),
        assert_private_op_error(6, "ALREADY_EXISTS"),
        # Первая операция читается ПОСЛЕ опроса её же переменной: шаг ниже — одиночный
        # GET, и без опроса той же операции его `done` судил бы расписание воркера
        # (kaname#948, проба op_read_awaits_done_test.py).
        assert_op_success(auth=_a13, op_var="aid13FirstOp"),
        Step(name="first-op-still-succeeded", method="GET", path="/operations/{{aid13FirstOp}}", auth=_a13,
             test_script=[*assert_status(200), "const j = pm.response.json();",
                          "pm.test('same successful operation without a private description', () => {",
                          "  pm.expect(j.id).to.eql(pm.environment.get('aid13FirstOp'));",
                          "  pm.expect(j.done).to.eql(true);",
                          "  pm.expect(j.error).to.not.exist;",
                          "  pm.expect(j.description || '').to.eql('');",
                          "  const r = j.response || {};",
                          "  if (r['@type'] === 'type.googleapis.com/google.protobuf.Empty') {",
                          "    pm.expect(" + empty_operation_result("r") + ").to.eql(true);",
                          "    pm.expect(j.metadata).to.not.exist;",
                          "  } else {",
                          "    pm.expect(r['@type']).to.eql('type.googleapis.com/kaname.cloud.iam.v1.Account');",
                          "    pm.expect(r.id).to.eql(pm.environment.get('aid13X'));",
                          "    pm.expect(j.metadata.accountId).to.eql(r.id);",
                          "  }",
                          "});"]),
        _aid_get_account("account-unchanged", "aid13X", _a13, [
            "pm.test('labels unchanged', () => pm.expect(j.labels).to.eql({k: 'v1'}));",
            "pm.test('createdAt unchanged', () => pm.expect(j.createdAt).to.eql(pm.environment.get('aid13CreatedAt')));"],
            fresh=False),
        *_aid_teardown("aid13", "aid13X", "aid13Prj", _a13s),
    ],
))

CASES.append(Case(
    id="IAM-ACC-ID-15",
    title="AID-15: посеянный служебный идентификатор не выдаётся",
    classes=["NEG"],
    priority="P0",
    steps=[
        # Имя посеянного аккаунта читается ДО попытки и сверяется ПОСЛЕ: литерал
        # посевной идентичности в дерево не пишется (перепись приёмки
        # seed-identity-names-its-own-service считает его остатком).
        Step(name="seeded-before", method="GET", path=f"/iam/v1/accounts/{_AID_SEEDED}", auth=_as,
             test_script=[*assert_status(200),
                          "pm.test('fixture: seeded account has a name', () => "
                          "pm.expect(pm.response.json().name || '').to.not.eql(''));",
                          "pm.environment.set('aid15SeededName', pm.response.json().name || '');"]),
        _aid_create("create-seeded-id", {"id": _AID_SEEDED, "name": "aid15-{{runId}}"}, _as),
        assert_private_op_error(6, "ALREADY_EXISTS"),
        Step(name="seeded-unchanged", method="GET", path=f"/iam/v1/accounts/{_AID_SEEDED}", auth=_as,
             test_script=[*assert_status(200),
                          "pm.test('seeded account keeps its name', () => pm.expect(pm.response.json().name)"
                          ".to.eql(pm.environment.get('aid15SeededName')));"]),
    ],
))

_a16, _a16s, _ = _AID_ADM["16"]
CASES.append(Case(
    id="IAM-ACC-ID-16",
    title="AID-16: идентификатор удалённого аккаунта не выдаётся повторно",
    classes=["NEG"],
    priority="P0",
    steps=[
        *confirmed_creation(
            _aid_create("create-x", {"id": "{{aid16X}}", "name": "aid16-{{runId}}"}, _a16,
                        pre=[*_aid_reset("aid16X", "aid16Y"), *_aid_ids(aid16X="aid16", aid16Y="aid16y")]),
            poll_operation_until_done(),
            _aid_receipt("x-created", _a16),
            result_var="aid16PrjAccount", default_project_var="aid16Prj",
            listed_checks=[
                "pm.test('listed resource.id = X', () => pm.expect(r.id).to.eql(pm.environment.get('aid16X')));",
            ],
        ),
        *reliable_delete("delete-x-project", "/iam/v1/projects/{{aid16Prj}}", auth=_a16s, op_key="aid16Prj",
                         terminal_codes=(200,), require_operation=True),
        *reliable_delete("delete-x", "/iam/v1/accounts/{{aid16X}}", auth=_a16s, op_key="aid16Acc",
                         terminal_codes=(200,), require_operation=True),
        _aid_get_absent("x-is-gone", "aid16X", _a16),
        _aid_create("create-x-again", {"id": "{{aid16X}}", "name": "aid16b-{{runId}}"}, _a16),
        assert_private_op_error(6, "ALREADY_EXISTS"),
        _aid_get_absent("x-still-gone", "aid16X", _a16),
        *confirmed_creation(
            _aid_create("twin-fresh-y", {"id": "{{aid16Y}}", "name": "aid16y-{{runId}}"}, _a16),
            poll_operation_until_done(),
            _aid_receipt("y-created", _a16),
            result_var="aid16PrjYAccount", default_project_var="aid16PrjY",
            listed_checks=[
                "pm.test('listed resource.id = Y', () => pm.expect(r.id).to.eql(pm.environment.get('aid16Y')));",
            ],
        ),
        *_aid_teardown("aid16y", "aid16Y", "aid16PrjY", _a16s),
    ],
))

# ── сокрытие существования и лента ─────────────────────────────────────────

_a19, _a19s, _ = _AID_ADM["19"]
_AID19_MASK = ("const _mask = (t, id) => String(t).split(id).join('<ID>');")
_AID_SYS_VIEW = "rol1bda80f2be4d3658e"


def _aid_pair(name, method, path, body, var, store, auth, first, extra=()):
    """Шаг постороннего на путь с идентификатором {{var}}.

    Первый шаг пары запоминает (статус, код, тело с меткой вместо присланного
    идентификатора), второй сверяет с первым. Нормализуется ровно присланный
    идентификатор, а не шаблон: шаблон не скрыл бы Xl и задел бы слово `account`.
    """
    if first:
        script = [_AID19_MASK,
                  "let c = null; try { c = pm.response.json().code; } catch (e) { c = null; }",
                  f"pm.environment.set({js_str(store)}, JSON.stringify({{s: pm.response.code, c: c, "
                  f"t: _mask(pm.response.text(), pm.environment.get({js_str(var)}))}}));"]
    else:
        script = [_AID19_MASK,
                  f"const x = JSON.parse(pm.environment.get({js_str(store)}) || '{{}}');",
                  "let c = null; try { c = pm.response.json().code; } catch (e) { c = null; }",
                  "pm.test('one (status, code) pair for the existing and the never-issued id', () => "
                  "pm.expect([pm.response.code, c]).to.eql([x.s, x.c]));",
                  "pm.test('bodies equal after masking the sent id', () => pm.expect(_mask(pm.response.text(), "
                  f"pm.environment.get({js_str(var)}))).to.eql(x.t));"]
    return Step(name=name, method=method, path=path, body=body, auth=auth, test_script=[*script, *extra])


def _aid_binding_body(subject_var, scope_var):
    return {"subjectType": "user", "subjectId": "{{" + subject_var + "}}", "roleId": _AID_SYS_VIEW,
            "scopeType": "iam.account", "scopeId": "{{" + scope_var + "}}", "target": {"allInScope": {}}}


CASES.append(Case(
    id="IAM-ACC-ID-19",
    title="AID-19: посторонний не отличает заданный идентификатор от невыданного — чтение, лента, "
          "создание проекта и создание привязки",
    classes=["AUTHZ", "NEG", "SEC"],
    priority="P0",
    steps=[
        *confirmed_creation(
            _aid_create("admin-creates-xl", {"id": "{{aid19X}}"}, _a19,
                        pre=[*_aid_reset("aid19X", "aid19Y"),
                             *_aid_str_ids(aid19X=("dlputi1u-", "aid19"), aid19Y=("dlputi1u-", "aid19y"))]),
            poll_operation_until_done(),
            _aid_receipt("xl-created", _a19),
            result_var="aid19PrjAccount", default_project_var="aid19Prj",
            listed_checks=[
                "pm.test('listed resource.id = Xl', () => pm.expect(r.id).to.eql(pm.environment.get('aid19X')));",
            ],
        ),
        _aid_get_account("twin-admin-reads-xl", "aid19X", _a19, [
            "pm.test('id = Xl', () => pm.expect(j.id).to.eql(pm.environment.get('aid19X')));"]),
        Step(name="stranger-get-xl", method="GET", path="/iam/v1/accounts/{{aid19X}}", auth=_hs,
             test_script=[*assert_status(404), *assert_grpc_code(5, "NOT_FOUND"),
                          *assert_refusal_message("Account {{aid19X}} not found"),
                          "pm.environment.set('aid19GetX', pm.response.text());"]),
        Step(name="stranger-get-yl", method="GET", path="/iam/v1/accounts/{{aid19Y}}", auth=_hs,
             test_script=[*assert_status(404), *assert_grpc_code(5, "NOT_FOUND"),
                          *assert_refusal_message("Account {{aid19Y}} not found"), _AID19_MASK,
                          "pm.test('get bodies equal after masking the id', () => pm.expect(_mask(pm.environment.get('aid19GetX'), "
                          "pm.environment.get('aid19X'))).to.eql(_mask(pm.response.text(), pm.environment.get('aid19Y'))));"]),
        _aid_pair("stranger-ledger-xl", "GET", "/iam/v1/accounts/{{aid19X}}/operations:all", None,
                  "aid19X", "aid19Ops", _hs, True,
                  extra=["pm.test('stranger is refused the ledger of Xl', () => pm.expect(pm.response.code).to.not.eql(200));"]),
        _aid_pair("stranger-ledger-yl", "GET", "/iam/v1/accounts/{{aid19Y}}/operations:all", None,
                  "aid19Y", "aid19Ops", _hs, False),
        _aid_pair("stranger-project-in-xl", "POST", "/iam/v1/projects",
                  {"accountId": "{{aid19X}}", "name": "aid19-{{runId}}"}, "aid19X", "aid19Prjc", _hs, True,
                  extra=["pm.test('stranger does not create a project in Xl', () => pm.expect(pm.response.code).to.not.eql(200));"]),
        _aid_pair("stranger-project-in-yl", "POST", "/iam/v1/projects",
                  {"accountId": "{{aid19Y}}", "name": "aid19-{{runId}}"}, "aid19Y", "aid19Prjc", _hs, False),
        # Создание привязки чувствительно (`required_acr_min = "2"` у
        # `AccessBindingService/Create` в каталоге): обычный вход край отвергает
        # `UNAUTHENTICATED` об уровне входа раньше вопроса о праве, и пара Xl/Yl
        # сошлась бы на отказе, не знающем об аккаунте. Посторонний поэтому идёт
        # поднятым входом — до вопроса о праве и сокрытии существования.
        _aid_pair("stranger-binding-on-xl", "POST", "/iam/v1/accessBindings", _aid_binding_body(_hsu, "aid19X"),
                  "aid19X", "aid19Ab", _hss, True,
                  extra=[*assert_status(403), *assert_grpc_code(7, "PERMISSION_DENIED"),
                         *assert_refusal_message("permission denied")]),
        _aid_pair("stranger-binding-on-yl", "POST", "/iam/v1/accessBindings", _aid_binding_body(_hsu, "aid19Y"),
                  "aid19Y", "aid19Ab", _hss, False,
                  extra=[*assert_status(403), *assert_grpc_code(7, "PERMISSION_DENIED"),
                         *assert_refusal_message("permission denied")]),
        # После успеха область выдачи сверяется по отдельному чтению.
        # Близнец меняет ровно субъекта: тот же поднятый уровень входа, что у постороннего.
        *confirmed_creation(
            Step(name="twin-admin-binding-on-xl", method="POST", path="/iam/v1/accessBindings",
                 body=_aid_binding_body(_hsu, "aid19X"), auth=_a19s,
                 test_script=[*assert_status(200), *assert_iam_operation_envelope(), *save_from_response("j.id", "opId")]),
            poll_operation_until_done(),
            _aid_receipt("twin-binding-created", _a19),
            result_var="aid19AbId",
            listed_checks=[
                "pm.test('listed resource.scopeId = Xl', () => pm.expect(r.scopeId).to.eql(pm.environment.get('aid19X')));",
            ],
        ),
        *reliable_delete("twin-admin-revokes-binding", "/iam/v1/accessBindings/{{aid19AbId}}", auth=_a19s,
                         op_key="aid19Ab"),
        *_aid_teardown("aid19", "aid19X", "aid19Prj", _a19s),
    ],
))

# ── заданная форма: аккаунт, проект, жизнь и неповторяемость ──────────────

_a28, _a28s, _a28u = _AID_ADM["28"]
CASES.append(Case(
    id="IAM-ACC-ID-28",
    title="AID-28: администратор облака заводит аккаунт заданной формы и проект в нём",
    classes=["CRUD", "CONF"],
    priority="P0",
    steps=[
        *confirmed_creation(
            _aid_create("create-xl", {"id": "{{aid28Xl}}"}, _a28,
                        pre=[*_aid_reset("aid28Xl"), *_aid_str_ids(aid28Xl=("dlputi1u-", "aid28"))]),
            poll_operation_until_done(),
            _aid_receipt("xl-created", _a28),
            result_var="aid28PrjAccount", default_project_var="aid28Prj",
            listed_checks=[
                "pm.test('listed resource.id = Xl', () => pm.expect(r.id).to.eql(pm.environment.get('aid28Xl')));",
                "pm.test('listed resource.name = Xl', () => pm.expect(r.name).to.eql(pm.environment.get('aid28Xl')));",
                f"pm.test('ownerUserId is the admin', () => pm.expect(r.ownerUserId).to.eql(pm.environment.get({js_str(_a28u)})));",
            ],
        ),
        _aid_get_account("get-xl", "aid28Xl", _a28, [
            "pm.test('id = Xl', () => pm.expect(j.id).to.eql(pm.environment.get('aid28Xl')));"]),
        retry_until_authorized(Step(
            name="default-project-belongs-to-xl", method="GET", path="/iam/v1/projects/{{aid28Prj}}", auth=_a28,
            test_script=[*assert_status(200),
                         "pm.test('project.accountId = Xl', () => pm.expect(pm.response.json().accountId)"
                         ".to.eql(pm.environment.get('aid28Xl')));"])),
        *confirmed_creation(
            Step(name="create-project-in-xl", method="POST", path="/iam/v1/projects", auth=_a28,
                 body={"accountId": "{{aid28Xl}}", "name": "aid28-{{runId}}"},
                 test_script=[*assert_status(200), *assert_iam_operation_envelope(), *save_from_response("j.id", "opId")]),
            poll_operation_until_done(),
            _aid_receipt("project-created", _a28),
            result_var="aid28Prj2",
            listed_checks=[
                "pm.test('listed resource.accountId = Xl', () => pm.expect(r.accountId).to.eql(pm.environment.get('aid28Xl')));",
                "pm.test('project id has the generator form', () => pm.expect(r.id).to.match(/^prj[0-9abcdefghjkmnpqrstvwxyz]{17}$/));",
            ],
        ),
        Step(name="list-projects-of-xl", method="GET", path="/iam/v1/projects?accountId={{aid28Xl}}&pageSize=1000",
             auth=_a28,
             test_script=[*assert_status(200),
                          "const ids = (pm.response.json().projects || []).map(p => p.id);",
                          "pm.test('both projects are listed', () => {",
                          "  pm.expect(ids, pm.response.text()).to.include(pm.environment.get('aid28Prj'));",
                          "  pm.expect(ids, pm.response.text()).to.include(pm.environment.get('aid28Prj2'));",
                          "});"]),
        *reliable_delete("teardown-aid28-project2", "/iam/v1/projects/{{aid28Prj2}}", auth=_a28s, op_key="aid28Prj2"),
        *_aid_teardown("aid28", "aid28Xl", "aid28Prj", _a28s),
    ],
))

_a30, _a30s, _ = _AID_ADM["30"]
CASES.append(Case(
    id="IAM-ACC-ID-30",
    title="AID-30: аккаунт заданной формы работает целиком и после удаления не выдаётся",
    classes=["CRUD", "NEG", "STATE"],
    priority="P0",
    steps=[
        *confirmed_creation(
            _aid_create("create-xg", {"id": "{{aid30Xg}}", "name": "aid30-{{runId}}"}, _a30,
                        pre=[*_aid_reset("aid30Xg"), *_aid_str_ids(aid30Xg=("godjee-", "aid30"))],
                        extra=["pm.environment.set('aid30CreateOp', pm.response.json().id || '');"]),
            poll_operation_until_done(),
            _aid_receipt("xg-created", _a30),
            result_var="aid30PrjAccount", default_project_var="aid30Prj",
            listed_checks=[
                "pm.test('listed resource.id = Xg', () => pm.expect(r.id).to.eql(pm.environment.get('aid30Xg')));",
            ],
        ),
        _aid_get_absent("stranger-before-grant", "aid30Xg", _hs),
        *confirmed_creation(
            Step(name="create-service-account-in-xg", method="POST", path="/iam/v1/serviceAccounts", auth=_a30,
                 body={"accountId": "{{aid30Xg}}", "name": "aid30-sa-{{runId}}"},
                 test_script=[*assert_status(200), *assert_iam_operation_envelope(), *save_from_response("j.id", "opId")]),
            poll_operation_until_done(),
            _aid_receipt("service-account-created", _a30),
            result_var="aid30Sa",
            listed_checks=[
                "pm.test('sa.accountId = Xg', () => pm.expect(r.accountId).to.eql(pm.environment.get('aid30Xg')));",
            ],
        ),
        *confirmed_creation(
            Step(name="create-group-in-xg", method="POST", path="/iam/v1/groups", auth=_a30,
                 body={"accountId": "{{aid30Xg}}", "name": "aid30-grp-{{runId}}"},
                 test_script=[*assert_status(200), *assert_iam_operation_envelope(), *save_from_response("j.id", "opId")]),
            poll_operation_until_done(),
            _aid_receipt("group-created", _a30),
            result_var="aid30Grp",
            listed_checks=[
                "pm.test('group.accountId = Xg', () => pm.expect(r.accountId).to.eql(pm.environment.get('aid30Xg')));",
            ],
        ),
        # Создание привязки чувствительно (acr>=2 по каталогу) → поднятый вход.
        *confirmed_creation(
            Step(name="grant-stranger-view-on-xg", method="POST", path="/iam/v1/accessBindings", auth=_a30s,
                 body=_aid_binding_body(_hsu, "aid30Xg"),
                 test_script=[*assert_status(200), *assert_iam_operation_envelope(), *save_from_response("j.id", "opId")]),
            poll_operation_until_done(),
            _aid_receipt("binding-created", _a30),
            result_var="aid30Ab",
            listed_checks=[
                "pm.test('binding.scopeId = Xg', () => pm.expect(r.scopeId).to.eql(pm.environment.get('aid30Xg')));",
            ],
        ),
        Step(name="relabel-xg", method="PATCH", path="/iam/v1/accounts/{{aid30Xg}}", auth=_a30,
             body={"labels": {"k": "v"}, "updateMask": "labels"},
             test_script=[*assert_status(200), *assert_iam_operation_envelope(), *save_from_response("j.id", "opId")]),
        assert_op_success(),
        Step(name="ledger-of-xg", method="GET", path="/iam/v1/accounts/{{aid30Xg}}/operations:all?pageSize=1000",
             auth=_a30,
             test_script=[*assert_status(200),
                          "const ops = (pm.response.json().operations || []);",
                          "pm.test('the creation operation is in the ledger of Xg', () => pm.expect(ops.some(o => "
                          "o.id === pm.environment.get('aid30CreateOp') && o.description === 'Create' && o.done && "
                          "!o.metadata && !o.createdBy && !o.principalId && !o.error), pm.response.text()).to.eql(true));"]),
        Step(name="memberships-of-xg", method="GET", path="/iam/v1/accounts/{{aid30Xg}}/memberships", auth=_a30,
             test_script=[*assert_status(200),
                          "pm.test('a list page, not a form refusal', () => pm.expect(pm.response.json(), "
                          "pm.response.text()).to.be.an('object'));"]),
        _aid_get_account("stranger-after-grant", "aid30Xg", _hs, [
            "pm.test('id = Xg', () => pm.expect(j.id).to.eql(pm.environment.get('aid30Xg')));"]),
        *reliable_delete("revoke-binding", "/iam/v1/accessBindings/{{aid30Ab}}", auth=_a30s, op_key="aid30Ab",
                         terminal_codes=(200,), require_operation=True),
        *reliable_delete("delete-group", "/iam/v1/groups/{{aid30Grp}}", auth=_a30s, op_key="aid30Grp",
                         terminal_codes=(200,), require_operation=True),
        *reliable_delete("delete-service-account", "/iam/v1/serviceAccounts/{{aid30Sa}}", auth=_a30s,
                         op_key="aid30Sa", terminal_codes=(200,), require_operation=True),
        *reliable_delete("delete-default-project", "/iam/v1/projects/{{aid30Prj}}", auth=_a30s, op_key="aid30Prj",
                         terminal_codes=(200,), require_operation=True),
        *reliable_delete("delete-xg", "/iam/v1/accounts/{{aid30Xg}}", auth=_a30s, op_key="aid30Acc",
                         terminal_codes=(200,), require_operation=True, retry_unapplied=True),
        _aid_get_absent("xg-is-gone", "aid30Xg", _a30),
        _aid_create("create-xg-again", {"id": "{{aid30Xg}}"}, _a30),
        assert_private_op_error(6, "ALREADY_EXISTS"),
    ],
))

# ── одна строка — один аккаунт ─────────────────────────────────────────────

_t32, _t32s, _ = _AID_TEN["32"]
_a32, _a32s, _ = _AID_ADM["32"]
CASES.append(Case(
    id="IAM-ACC-ID-32",
    title="AID-32: имя не равно чужому идентификатору, идентификатор не равен чужому имени",
    classes=["NEG", "CONF"],
    priority="P0",
    steps=[
        *confirmed_creation(
            _aid_create("tenant-creates-n1", {"name": "{{aid32N1}}"}, _t32,
                        pre=[*_aid_reset("aid32N1", "aid32Xl"),
                             *_aid_str_ids(aid32N1=("aid32n-", "aid32n"), aid32Xl=("dlputi1u-", "aid32"))]),
            poll_operation_until_done(),
            _aid_receipt("n1-created", _t32),
            result_var="aid32Ah", default_project_var="aid32PrjH",
            listed_checks=[
                "pm.test('listed resource.name = N1', () => pm.expect(r.name).to.eql(pm.environment.get('aid32N1')));",
            ],
        ),
        *confirmed_creation(
            _aid_create("admin-creates-xl", {"id": "{{aid32Xl}}", "name": "aid32-{{runId}}"}, _a32),
            poll_operation_until_done(),
            _aid_receipt("xl-created", _a32),
            result_var="aid32PrjAAccount", default_project_var="aid32PrjA",
            listed_checks=[
                "pm.test('listed resource.id = Xl', () => pm.expect(r.id).to.eql(pm.environment.get('aid32Xl')));",
            ],
        ),
        _aid_create("admin-id-equal-to-a-live-name", {"id": "{{aid32N1}}", "name": "aid32b-{{runId}}"}, _a32),
        assert_private_op_error(6, "ALREADY_EXISTS"),
        _aid_create("tenant-name-equal-to-a-live-id", {"name": "{{aid32Xl}}"}, _t32),
        assert_private_op_error(6, "ALREADY_EXISTS"),
        Step(name="tenant-renames-to-a-live-id", method="PATCH", path="/iam/v1/accounts/{{aid32Ah}}", auth=_t32,
             body={"name": "{{aid32Xl}}", "updateMask": "name"},
             test_script=[*assert_status(200), *assert_iam_operation_envelope(), *save_from_response("j.id", "opId")]),
        assert_private_op_error(6, "ALREADY_EXISTS"),
        _aid_get_account("tenant-account-unchanged", "aid32Ah", _t32, [
            "pm.test('name = N1', () => pm.expect(j.name).to.eql(pm.environment.get('aid32N1')));"], fresh=False),
        _aid_get_account("xl-unchanged", "aid32Xl", _a32, [
            "pm.test('name unchanged', () => pm.expect(j.name).to.eql('aid32-' + pm.environment.get('runId')));"],
            fresh=False),
        # Близнец отказа на правке: та же правка со свободным именем N1x.
        Step(name="twin-tenant-renames-to-a-free-name", method="PATCH", path="/iam/v1/accounts/{{aid32Ah}}",
             auth=_t32, body={"name": "{{aid32N1}}x", "updateMask": "name"},
             test_script=[*assert_status(200), *assert_iam_operation_envelope(), *save_from_response("j.id", "opId")]),
        assert_op_success(),
        _aid_get_account("tenant-renamed", "aid32Ah", _t32, [
            "pm.test('name = N1x', () => pm.expect(j.name).to.eql(pm.environment.get('aid32N1') + 'x'));"], fresh=False),
        *_aid_teardown("aid32h", "aid32Ah", "aid32PrjH", _t32s),
        *_aid_teardown("aid32a", "aid32Xl", "aid32PrjA", _a32s),
    ],
))

_t37, _t37s, _t37u = _AID_TEN["37"]
_a37, _a37s, _a37u = _AID_ADM["37"]
CASES.append(Case(
    id="IAM-ACC-ID-37",
    title="AID-37: строку, занятую чужим именем, администратор облака освобождает правкой имени и заводит аккаунт",
    classes=["NEG", "AUTHZ", "STATE"],
    priority="P0",
    steps=[
        *confirmed_creation(
            _aid_create("tenant-takes-sq-as-a-name", {"name": "{{aid37Sq}}"}, _t37,
                        pre=[*_aid_reset("aid37Sq", "aid37Fresh"),
                             *_aid_str_ids(aid37Sq=("dlputi1u-q", "aid37"), aid37Fresh=("dlputi1u-q", "aid37fresh"))]),
            poll_operation_until_done(),
            _aid_receipt("ah-created", _t37),
            result_var="aid37Ah", default_project_var="aid37PrjH",
            listed_checks=[
                "pm.test('listed resource.name = Sq', () => pm.expect(r.name).to.eql(pm.environment.get('aid37Sq')));",
            ],
        ),
        _aid_create("admin-sq-is-taken", {"id": "{{aid37Sq}}"}, _a37),
        assert_private_op_error(6, "ALREADY_EXISTS"),
        _aid_pair("stranger-renames-ah", "PATCH", "/iam/v1/accounts/{{aid37Ah}}",
                  {"name": "aid37r-{{runId}}", "updateMask": "name"}, "aid37Ah", "aid37Rn", _hs, True,
                  extra=["pm.test('stranger does not rename a foreign account', () => pm.expect(pm.response.code).to.not.eql(200));"]),
        _aid_pair("stranger-renames-a-never-issued-id", "PATCH", "/iam/v1/accounts/{{aid37Fresh}}",
                  {"name": "aid37r-{{runId}}", "updateMask": "name"}, "aid37Fresh", "aid37Rn", _hs, False),
        Step(name="admin-renames-ah", method="PATCH", path="/iam/v1/accounts/{{aid37Ah}}", auth=_a37,
             body={"name": "aid37r-{{runId}}", "updateMask": "name"},
             test_script=[*assert_status(200), *assert_iam_operation_envelope(), *save_from_response("j.id", "opId")]),
        poll_operation_until_done(),
        Step(name="ah-renamed", method="GET", path="/operations/{{opId}}", auth=_a37, op_var="opId",
             test_script=[*assert_status(200), "const j = pm.response.json();",
                          "pm.test('the rename completed', () => {",
                          "  pm.expect(j.id).to.eql(pm.environment.get('opId'));",
                          "  pm.expect(j.done && !!j.response && !j.error && !j.description).to.eql(true);",
                          "});"]),
        _aid_get_account("ah-renamed-read-confirmed", "aid37Ah", _a37, [
            "pm.test('id = Ah', () => pm.expect(j.id).to.eql(pm.environment.get('aid37Ah')));",
            "pm.test('name is the new name', () => pm.expect(j.name).to.eql('aid37r-' + pm.environment.get('runId')));",
            f"pm.test('ownerUserId is still the tenant', () => pm.expect(j.ownerUserId).to.eql(pm.environment.get({js_str(_t37u)})));",
        ], fresh=False),
        _aid_get_account("tenant-reads-renamed-ah", "aid37Ah", _t37, [
            "pm.test('tenant still reads Ah, under the new name', () => pm.expect(j.name).to.eql('aid37r-' + pm.environment.get('runId')));"],
            fresh=False),
        *confirmed_creation(
            _aid_create("admin-creates-sq", {"id": "{{aid37Sq}}"}, _a37),
            poll_operation_until_done(),
            _aid_receipt("sq-created", _a37),
            result_var="aid37PrjAAccount", default_project_var="aid37PrjA",
            listed_checks=[
                "pm.test('listed resource.id = Sq', () => pm.expect(r.id).to.eql(pm.environment.get('aid37Sq')));",
                "pm.test('listed resource.name = Sq', () => pm.expect(r.name).to.eql(pm.environment.get('aid37Sq')));",
                f"pm.test('ownerUserId is the admin', () => pm.expect(r.ownerUserId).to.eql(pm.environment.get({js_str(_a37u)})));",
            ],
        ),
        *_aid_teardown("aid37a", "aid37Sq", "aid37PrjA", _a37s),
        *_aid_teardown("aid37h", "aid37Ah", "aid37PrjH", _t37s),
    ],
))

_AID20_COUNT = ("const _ops = (pm.response.json().operations || []);"
                " pm.test('fixture: the ledger is read whole (one page)', () => "
                "pm.expect(pm.response.json().nextPageToken || '').to.eql(''));")
CASES.append(Case(
    id="IAM-ACC-ID-20",
    title="AID-20: неудавшаяся попытка занять id P не попадает в ленту существующего аккаунта P",
    classes=["AUTHZ"],
    priority="P2",
    steps=[
        Step(name="own-personal-account", method="GET", path="/iam/v1/accounts?pageSize=1000", auth=_hs,
             test_script=[*assert_status(200),
                          "const own = (pm.response.json().accounts || []).filter(a => a.ownerUserId === "
                          f"pm.environment.get({js_str(_hsu)}));",
                          "pm.test('fixture: exactly one own (personal) account', () => pm.expect(own.length).to.eql(1));",
                          "pm.environment.set('aid20P', own.length === 1 ? own[0].id : '');",
                          "if (own.length === 1) pm.environment.set('aid20Before', JSON.stringify("
                          "{name: own[0].name, labels: own[0].labels || {}, createdAt: own[0].createdAt}));"]),
        Step(name="ledger-before", method="GET", path="/iam/v1/accounts/{{aid20P}}/operations:all?pageSize=1000", auth=_hs,
             test_script=[*assert_status(200), _AID20_COUNT,
                          "pm.test('no ALREADY_EXISTS operation before', () => pm.expect(_ops.filter(o => o.error && o.error.code === 6).length).to.eql(0));",
                          "pm.environment.set('aid20Count', String(_ops.length));"]),
        _aid_create("admin-tries-p", {"id": "{{aid20P}}", "name": "aid20-{{runId}}"}, _as,
                    extra=["pm.environment.set('aid20Op', pm.response.json().id || '');"]),
        assert_private_op_error(6, "ALREADY_EXISTS"),
        Step(name="ledger-after", method="GET", path="/iam/v1/accounts/{{aid20P}}/operations:all?pageSize=1000", auth=_hs,
             test_script=[*assert_status(200), _AID20_COUNT,
                          "pm.test('a rejected create belongs to no existing account', () => {",
                          "  const attempt = pm.environment.get('aid20Op');",
                          "  pm.expect(attempt).to.match(/^iop[a-z0-9]+$/);",
                          "  pm.expect(_ops.length).to.eql(Number(pm.environment.get('aid20Count')));",
                          "  pm.expect(_ops.some(o => o.id === attempt)).to.eql(false);",
                          "});"]),
        Step(name="p-unchanged", method="GET", path="/iam/v1/accounts/{{aid20P}}", auth=_hs,
             test_script=[*assert_status(200), "const j = pm.response.json();",
                          "const b = JSON.parse(pm.environment.get('aid20Before') || '{}');",
                          "pm.test('name, labels, createdAt unchanged', () => pm.expect({name: j.name, labels: j.labels || {}, "
                          "createdAt: j.createdAt}).to.eql(b));"]),
    ],
))

# ── имя формы идентификатора ───────────────────────────────────────────────

_t21, _t21s, _ = _AID_TEN["21"]
CASES.append(Case(
    id="IAM-ACC-ID-21",
    title="AID-21: арендатор не может назвать аккаунт именем формы идентификатора",
    classes=["NEG"],
    priority="P0",
    steps=[
        _aid_sync_refusal("create-name-id-form", {"name": "{{aid21N}}"}, _t21, 400, 3, _AID_NAME_RESERVED,
                          pre=[*_aid_reset("aid21N", "aid21Twin"), *_aid_ids(aid21N="aid21"),
                               "pm.environment.set('aid21Twin', (pm.environment.get('aid21N') || '').slice(0, 19) + 'u');"]),
        *confirmed_creation(
            _aid_create("twin-last-char-u", {"name": "{{aid21Twin}}"}, _t21),
            poll_operation_until_done(),
            _aid_receipt("twin-created", _t21),
            result_var="aid21Acc", default_project_var="aid21Prj",
            listed_checks=[
                "pm.test('listed resource.name is the sent name', () => pm.expect(r.name).to.eql(pm.environment.get('aid21Twin')));",
            ],
        ),
        *_aid_teardown("aid21", "aid21Acc", "aid21Prj", _t21s),
    ],
))

_a22, _a22s, _ = _AID_ADM["22"]
CASES.append(Case(
    id="IAM-ACC-ID-22",
    title="AID-22: имя, равное собственному id, допустимо; равное другому — нет",
    classes=["NEG"],
    priority="P1",
    steps=[
        *confirmed_creation(
            _aid_create("name-equals-own-id", {"id": "{{aid22X}}", "name": "{{aid22X}}"}, _a22,
                        pre=[*_aid_reset("aid22X", "aid22Z", "aid22X2"),
                             *_aid_ids(aid22X="aid22", aid22Z="aid22z", aid22X2="aid22x2")]),
            poll_operation_until_done(),
            _aid_receipt("own-name-created", _a22),
            result_var="aid22PrjAccount", default_project_var="aid22Prj",
            listed_checks=[
                "pm.test('listed resource.id = X', () => pm.expect(r.id).to.eql(pm.environment.get('aid22X')));",
                "pm.test('listed resource.name = X', () => pm.expect(r.name).to.eql(pm.environment.get('aid22X')));",
            ],
        ),
        _aid_sync_refusal("name-is-another-id", {"id": "{{aid22Z}}", "name": "{{aid22X2}}"}, _a22, 400, 3,
                          _AID_NAME_RESERVED),
        _aid_get_absent("z-is-absent", "aid22Z", _a22),
        *_aid_teardown("aid22", "aid22X", "aid22Prj", _a22s),
    ],
))

_t23, _t23s, _t23u = _AID_TEN["23"]
CASES.append(Case(
    id="IAM-ACC-ID-23",
    title="AID-23: правка имени подчиняется правилу формы идентификатора, правка меток — нет",
    classes=["NEG"],
    priority="P1",
    steps=[
        *confirmed_creation(
            _aid_create("create-q", {"name": "aid23-{{runId}}"}, _t23,
                        pre=[*_aid_reset("aid23N"), *_aid_ids(aid23N="aid23")]),
            poll_operation_until_done(),
            result_var="aid23Q", default_project_var="aid23PrjQ",
        ),
        *confirmed_creation(
            _aid_create("create-r-unnamed", {}, _t23),
            poll_operation_until_done(),
            result_var="aid23R", default_project_var="aid23PrjR", unnamed_owner=_t23u,
        ),
        Step(name="rename-q-to-id-form", method="PATCH", path="/iam/v1/accounts/{{aid23Q}}", auth=_t23,
             body={"name": "{{aid23N}}", "updateMask": "name"},
             test_script=[*assert_status(400), *assert_grpc_code(3, "INVALID_ARGUMENT"),
                          *assert_refusal_message(_AID_NAME_RESERVED)]),
        _aid_get_account("q-name-unchanged", "aid23Q", _t23, [
            "pm.test('name of Q unchanged', () => pm.expect(j.name).to.eql('aid23-' + pm.environment.get('runId')));"]),
        Step(name="twin1-rename-q-to-own-id", method="PATCH", path="/iam/v1/accounts/{{aid23Q}}", auth=_t23,
             body={"name": "{{aid23Q}}", "updateMask": "name"},
             test_script=[*assert_status(200), *assert_iam_operation_envelope(), *save_from_response("j.id", "opId")]),
        assert_op_success(),
        _aid_get_account("q-named-q", "aid23Q", _t23, [
            "pm.test('name of Q is Q', () => pm.expect(j.name).to.eql(pm.environment.get('aid23Q')));"], fresh=False),
        Step(name="twin2-relabel-r", method="PATCH", path="/iam/v1/accounts/{{aid23R}}", auth=_t23,
             body={"labels": {"k": "v"}, "updateMask": "labels"},
             test_script=[*assert_status(200), *assert_iam_operation_envelope(), *save_from_response("j.id", "opId")]),
        assert_op_success(),
        _aid_get_account("r-keeps-its-name", "aid23R", _t23, [
            "pm.test('name of R is still R', () => pm.expect(j.name).to.eql(pm.environment.get('aid23R')));",
            "pm.test('labels applied', () => pm.expect(j.labels).to.eql({k: 'v'}));"], fresh=False),
        *_aid_teardown("aid23q", "aid23Q", "aid23PrjQ", _t23s),
        *_aid_teardown("aid23r", "aid23R", "aid23PrjR", _t23s),
    ],
))

_t25, _t25s, _ = _AID_TEN["25"]
CASES.append(Case(
    id="IAM-ACC-ID-25",
    title="AID-25: конфликт обычного имени отвечает прежним текстом",
    classes=["NEG"],
    priority="P1",
    steps=[
        *confirmed_creation(
            _aid_create("create-name", {"name": "aid25-{{runId}}"}, _t25),
            poll_operation_until_done(),
            result_var="aid25Acc", default_project_var="aid25Prj",
        ),
        _aid_create("create-same-name", {"name": "aid25-{{runId}}"}, _t25),
        assert_private_op_error(6, "ALREADY_EXISTS"),
        *confirmed_creation(
            _aid_create("twin-fresh-name", {"name": "aid25b-{{runId}}"}, _t25),
            poll_operation_until_done(),
            _aid_receipt("twin-created", _t25),
            result_var="aid25bAcc", default_project_var="aid25bPrj",
            listed_checks=[
                "pm.test('listed resource.name', () => pm.expect(r.name).to.eql('aid25b-' + pm.environment.get('runId')));",
            ],
        ),
        *_aid_teardown("aid25", "aid25Acc", "aid25Prj", _t25s),
        *_aid_teardown("aid25b", "aid25bAcc", "aid25bPrj", _t25s),
    ],
))


# ---------------------------------------------------------------------------
# Ф4-29, Ф4-30 — пространство имён личных аккаунтов зарезервировано
# (приёмка `registration-and-its-three-consequences.md`, Р9 п. 3; kaname#256)
# ---------------------------------------------------------------------------
#
# Префикс `personal-cloud-` — знак личного аккаунта, который заводит СИСТЕМА
# как следствие регистрации. Арендатор глаголами `Create` и `Update` в это
# пространство не входит: синхронный отказ до операции, `INVALID_ARGUMENT`,
# текст Р9 п. 3 побайтово. Каждое утверждение отказа стоит рядом с близнецом,
# отличающимся ОДНИМ фактом — дефисом на границе префикса: без близнеца отказ
# зеленел бы и на продукте, отвергающем любое имя.
#
# Человек — свой слот (`AccRsv`): положительный близнец Ф4-29 заводит аккаунт, а
# заведение списывается с темпа личности. Тот же аккаунт служит «Дано» Ф4-30.
# Второй положительный близнец Ф4-30 — правка прочих полей САМОГО личного
# аккаунта: это личный аккаунт человека церемонии (`ceremonyAccountId`, его
# завела регистрация), метка ставится и снимается тем же кейсом.
_HUMAN_RSV = "jwtHumanAccRsv"
_HUMAN_RSV_STEPUP = "jwtHumanAccRsvStepUp"
_RSV_REFUSAL = "Illegal argument name: prefix 'personal-cloud-' is reserved for personal accounts"


def _rsv_tail_script() -> list:
    """Хвост имён кейса из `runId`: строчные латиница и цифры, не длиннее 12.

    Фикстура не снисходительнее продукта: пустой хвост — не «имя без хвоста», а
    несозданное условие, и шаг снимается, назвав переменную.
    """
    return [
        "const _rid = String(pm.environment.get('runId') || '').toLowerCase().replace(/[^a-z0-9]/g, '');",
        "const _t = _rid.slice(-12);",
        "pm.environment.set('rsvTail', _t);",
        "pm.environment.set('rsvTailUpper', _t.toUpperCase() + 'X');",
        "if (_t.length === 0) {",
        "  pm.test('fixture: runId is seeded (name entropy source for rsvTail)', "
        "() => pm.expect(_t.length, 'runId').to.be.above(0));",
        "  pm.execution.skipRequest();",
        "}",
    ]


def _rsv_refused() -> list:
    return [
        *assert_status(400),
        *assert_grpc_code(3, "INVALID_ARGUMENT"),
        *assert_refusal_message(_RSV_REFUSAL),
        "pm.test('синхронный отказ: операции нет', () => {",
        "  const j = pm.response.json();",
        "  pm.expect(j.id, JSON.stringify(j)).to.be.undefined;",
        "});",
    ]


CASES.append(Case(
    id="IAM-ACC-F4-29-RESERVED-PREFIX-ON-CREATE",
    title="Ф4-29: Create с именем из пространства личных аккаунтов → 400 резерва; "
          "близнец без дефиса на границе → аккаунт заведён",
    classes=["NEG", "VAL"],
    priority="P1",
    steps=[
        Step(
            name="f429-create-reserved",
            method="POST",
            path="/iam/v1/accounts",
            body={"name": "personal-cloud-{{rsvTail}}"},
            auth=_HUMAN_RSV,
            pre_script=_rsv_tail_script(),
            test_script=_rsv_refused(),
        ),
        Step(
            name="f429-reserved-account-absent",
            method="GET",
            path="/iam/v1/accounts?pageSize=1000",
            auth=_HUMAN_RSV,
            test_script=[
                *assert_status(200),
                "pm.test('аккаунта с отвергнутым именем нет', () => {",
                "  const want = 'personal-cloud-' + pm.environment.get('rsvTail');",
                "  const names = (pm.response.json().accounts || []).map(a => a.name);",
                "  pm.expect(names, JSON.stringify(names)).to.not.include(want);",
                "});",
            ],
        ),
        # Порядок проверок: имя негодной ФОРМЫ с тем же префиксом получает прежний
        # отказ формы, а не отказ резерва.
        Step(
            name="f429-bad-form-keeps-the-form-refusal",
            method="POST",
            path="/iam/v1/accounts",
            body={"name": "personal-cloud-{{rsvTailUpper}}"},
            auth=_HUMAN_RSV,
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('отказ формы, а не резерва', () => {",
                "  const m = pm.response.json().message || '';",
                "  pm.expect(m, m).to.match(/^Illegal argument name: must match /);",
                "  pm.expect(m, m).to.not.include('is reserved for personal accounts');",
                "});",
            ],
        ),
        # Положительный близнец — одно различие: нет дефиса на границе префикса.
        *confirmed_creation(
            Step(
                name="f429-twin-create",
                method="POST",
                path="/iam/v1/accounts",
                body={"name": "personal-cloud{{rsvTail}}"},
                auth=_HUMAN_RSV,
                test_script=[
                    *assert_status(200),
                    *assert_iam_operation_envelope(),
                    *save_from_response("j.id", "opId"),
                ],
            ),
            poll_operation_until_done(),
            result_var="rsvAccId", default_project_var="rsvPrjId",
        ),
        Step(
            name="f429-twin-created",
            method="GET",
            path="/iam/v1/accounts/{{rsvAccId}}",
            auth=_HUMAN_RSV,
            test_script=[
                *assert_status(200),
                "pm.test('аккаунт заведён с именем близнеца', () => {",
                "  pm.expect(pm.response.json().name).to.eql('personal-cloud' + pm.environment.get('rsvTail'));",
                "});",
            ],
        ),
    ],
))


# Владелец из Ф4-29 читает статус на обоих уровнях входа.
# Второй фактор сам по себе не даёт ему полномочий оператора.
def _rsv_active_status(name, token):
    return Step(
        name=name,
        method="GET",
        path="/iam/v1/accounts/{{rsvAccId}}/suspensionStatus",
        auth=token,
        test_script=[
            *assert_status(200),
            "pm.test('active account, no suspension history', () => {",
            "  pm.expect(pm.response.json()).to.eql({",
            "    accountId: pm.environment.get('rsvAccId'), suspended: false, revision: '0', changedAt: null",
            "  });",
            "});",
        ],
    )


def _rsv_operator_only(command, reason, **fields):
    return Step(
        name=f"owner-cannot-{command}",
        method="POST",
        path="/iam/v1/accounts/{{rsvAccId}}:" + command,
        body={"reason": reason, "idempotencyKey": "owner-" + command + "-{{rsvTail}}", **fields},
        auth=_HUMAN_RSV_STEPUP,
        test_script=[
            *assert_status(403),
            *assert_grpc_code(7, "PERMISSION_DENIED"),
            "pm.test('no operation receipt', () => pm.expect(pm.response.json()).not.to.have.property('id'));",
            "pm.test('no step-up challenge', () => {",
            "  pm.expect(pm.response.text()).not.to.include('authz.step_up');",
            "  pm.expect(pm.response.headers.get('WWW-Authenticate') || '').not.to.include('insufficient_user_authentication');",
            "});",
        ],
    )


CASES.append(Case(
    id="IAM-ACC-SUSPENSION-OWNER",
    title="Владелец видит статус своего аккаунта, обе команды приостановки требуют полномочий оператора",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        _rsv_active_status("owner-sees-initial-status", _HUMAN_RSV),
        _rsv_operator_only("suspend", "REASON_ABUSE"),
        # Положительная ревизия отделяет отказ в праве от ошибки формы запроса.
        _rsv_operator_only("resume", "REASON_ABUSE_RESOLVED", expectedRevision="1"),
        _rsv_active_status("owner-sees-unchanged-status", _HUMAN_RSV_STEPUP),
    ],
))


CASES.append(Case(
    id="IAM-ACC-F4-30-RESERVED-PREFIX-ON-RENAME",
    title="Ф4-30: переименование в пространство личных аккаунтов → 400 резерва, имя прежнее; "
          "близнецы — переименование без дефиса, правка меток и повтор имени личного аккаунта",
    classes=["NEG", "VAL"],
    priority="P1",
    steps=[
        # «Дано» — аккаунт вызывающего, заведённый близнецом Ф4-29.
        Step(
            name="f430-rename-reserved",
            method="PATCH",
            path="/iam/v1/accounts/{{rsvAccId}}",
            body={"name": "personal-cloud-{{rsvTail}}", "updateMask": "name"},
            auth=_HUMAN_RSV,
            # Аккаунта нет — его не завёл близнец Ф4-29: находка о продукте или о
            # кейсе, а не о харнессе, поэтому без метки третьего исхода.
            pre_script=[
                "if (!pm.environment.get('rsvAccId')) {",
                *report_then_skip("«Дано» Ф4-30: аккаунт вызывающего заведён близнецом Ф4-29",
                                  "rsvAccId пуст — близнец Ф4-29 аккаунта не завёл", indent="  "),
                "}",
            ],
            test_script=_rsv_refused(),
        ),
        Step(
            name="f430-name-unchanged",
            method="GET",
            path="/iam/v1/accounts/{{rsvAccId}}",
            auth=_HUMAN_RSV,
            test_script=[
                *assert_status(200),
                "pm.test('имя аккаунта осталось прежним', () => {",
                "  pm.expect(pm.response.json().name).to.eql('personal-cloud' + pm.environment.get('rsvTail'));",
                "});",
            ],
        ),
        # Первый положительный близнец — одно различие: нет дефиса на границе.
        Step(
            name="f430-twin-rename",
            method="PATCH",
            path="/iam/v1/accounts/{{rsvAccId}}",
            body={"name": "personal-cloudz{{rsvTail}}", "updateMask": "name"},
            auth=_HUMAN_RSV,
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        Step(
            name="f430-twin-renamed",
            method="GET",
            path="/iam/v1/accounts/{{rsvAccId}}",
            auth=_HUMAN_RSV,
            test_script=[
                *assert_status(200),
                "pm.test('имя сменилось', () => {",
                "  pm.expect(pm.response.json().name).to.eql('personal-cloudz' + pm.environment.get('rsvTail'));",
                "});",
            ],
        ),
        # Второй положительный близнец — правка прочих полей САМОГО личного
        # аккаунта, чьё имя несёт префикс, и повтор его текущего имени.
        Step(
            name="f430-personal-account-read",
            method="GET",
            path="/iam/v1/accounts/{{ceremonyAccountId}}",
            auth=_HUMAN,
            pre_script=[
                "if (!pm.environment.get('ceremonyAccountId')) {",
                *precondition_not_met("«Дано» Ф4-30: личный аккаунт человека церемонии",
                                      "ceremonyAccountId пуст — волна церемонии его не записала",
                                      indent="  "),
                "}",
            ],
            test_script=[
                *assert_status(200),
                "const j = pm.response.json();",
                "pm.test('fixture: это личный аккаунт — имя несёт префикс', () => "
                "pm.expect(j.name, j.name).to.match(/^personal-cloud-/));",
                "pm.test('fixture: меток у личного аккаунта нет — кейс вернёт их пустыми', () => "
                "pm.expect(Object.keys(j.labels || {}), JSON.stringify(j.labels)).to.be.empty);",
                "pm.environment.set('rsvPersonalName', j.name);",
            ],
        ),
        Step(
            name="f430-personal-account-labels",
            method="PATCH",
            path="/iam/v1/accounts/{{ceremonyAccountId}}",
            body={"labels": {"f430": "{{rsvTail}}"}, "updateMask": "labels"},
            auth=_HUMAN,
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        Step(
            name="f430-personal-account-same-name",
            method="PATCH",
            path="/iam/v1/accounts/{{ceremonyAccountId}}",
            body={"name": "{{rsvPersonalName}}", "updateMask": "name"},
            auth=_HUMAN,
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        Step(
            name="f430-personal-account-after",
            method="GET",
            path="/iam/v1/accounts/{{ceremonyAccountId}}",
            auth=_HUMAN,
            test_script=[
                *assert_status(200),
                "const j = pm.response.json();",
                "pm.test('метка поставлена, имя прежнее', () => {",
                "  pm.expect(j.name).to.eql(pm.environment.get('rsvPersonalName'));",
                "  pm.expect((j.labels || {}).f430).to.eql(pm.environment.get('rsvTail'));",
                "});",
            ],
        ),
        Step(
            name="f430-personal-account-labels-restore",
            method="PATCH",
            path="/iam/v1/accounts/{{ceremonyAccountId}}",
            body={"labels": {}, "updateMask": "labels"},
            auth=_HUMAN,
            test_script=[
                *assert_status(200),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        # Уборка: сперва дочерний проект (FK RESTRICT), затем аккаунт.
        *reliable_delete("teardown-rsv-project", "/iam/v1/projects/{{rsvPrjId}}",
                         auth=_HUMAN_RSV_STEPUP, op_key="rsvPrj"),
        *reliable_delete("teardown-rsv-account", "/iam/v1/accounts/{{rsvAccId}}",
                         auth=_HUMAN_RSV_STEPUP, op_key="rsvAcc"),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ACC-IDP-R4-LIFECYCLE — IdentityProviderService (WORKLOAD lifecycle +
# HUMAN_LOGIN ACR3 step-up refusal + Account.Get compatibility; kaname#1185)
# ---------------------------------------------------------------------------
_HUMAN_STEPUP = "jwtHumanCeremonyStepUp"
_IDP_ED25519_PUB_K1 = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n"
    "-----END PUBLIC KEY-----\n"
)
_IDP_ED25519_PUB_K2 = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MCowBQYDK2VwAyEAPUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=\n"
    "-----END PUBLIC KEY-----\n"
)

CASES.append(Case(
    id="IAM-ACC-IDP-R4-LIFECYCLE",
    title="IdentityProviderService: WORKLOAD create/list/get/test/preparePolicy/revokeKey/disable/retire, "
          "Account.Get compatibility, and HUMAN_LOGIN ACR3 step-up refusal on updateConfig/enable",
    classes=["CRUD", "AUTHZ"],
    priority="P0",
    steps=[
        Step(
            name="idp-create",
            method="POST",
            path="/iam/v1/identityProviders",
            body={
                "accountId": "{{ceremonyAccountId}}",
                "name": "idp-r4-{{runId}}",
                "purpose": "WORKLOAD",
                "idempotencyKey": "idp-cr-{{runId}}",
                "workload": {
                    "issuer": "https://idp-r4-{{runId}}.internal",
                    "profile": "KUBERNETES",
                    "trustMode": "PINNED",
                    "allowedAlgorithms": ["EdDSA"],
                    "pinnedKeys": [{
                        "kid": "k1",
                        "algorithm": "EdDSA",
                        "publicKeyPem": _IDP_ED25519_PUB_K1,
                    }],
                },
            },
            auth=_HUMAN_STEPUP,
            pre_script=[
                "pm.environment.unset('r4IdpId');",
                "pm.environment.unset('r4IdpEtag');",
                "pm.environment.unset('r4IdpKeyId');",
                "if (!pm.environment.get('ceremonyAccountId')) {",
                *precondition_not_met("«Дано» IdentityProvider: личный аккаунт человека церемонии",
                                      "ceremonyAccountId пуст — волна церемонии его не записала",
                                      indent="  "),
                "}",
            ],
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                "pm.test('WORKLOAD provider creation operation succeeded', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.done, JSON.stringify(j)).to.eql(true);",
                "  pm.expect(j.error, JSON.stringify(j.error || {})).to.not.exist;",
                "  pm.expect(Boolean(j.response), JSON.stringify(j)).to.eql(true);",
                "});",
            ],
        ),
        Step(
            name="idp-list",
            method="GET",
            path="/iam/v1/identityProviders?accountId={{ceremonyAccountId}}&purpose=WORKLOAD&pageSize=200",
            auth=_HUMAN_STEPUP,
            test_script=[
                *assert_status(200),
                "pm.test('list contains created WORKLOAD provider READY with assertionAudience', () => {",
                "  const j = pm.response.json();",
                "  const wantName = pm.variables.replaceIn('idp-r4-{{runId}}');",
                "  const items = j.identityProviders || [];",
                "  const hit = items.find(x => x.name === wantName);",
                "  pm.expect(hit, 'provider missing from list').to.be.an('object');",
                "  pm.expect(hit.id).to.match(/^wip_/);",
                "  pm.expect(hit.purpose).to.eql('WORKLOAD');",
                "  pm.expect(hit.state).to.eql('ACTIVE');",
                "  pm.expect(hit.readiness).to.eql('READY');",
                "  pm.expect((hit.workload || {}).assertionAudience || '').to.be.a('string').and.not.empty;",
                "  pm.expect(hit.etag || '').to.be.a('string').and.not.empty;",
                "  pm.environment.set('r4IdpId', hit.id);",
                "  pm.environment.set('r4IdpEtag', hit.etag);",
                "});",
            ],
        ),
        Step(
            name="idp-get",
            method="GET",
            path="/iam/v1/identityProviders/{{r4IdpId}}",
            auth=_HUMAN_STEPUP,
            test_script=[
                *assert_status(200),
                "pm.test('get returns created WORKLOAD provider with versioned policy', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.id).to.eql(pm.environment.get('r4IdpId'));",
                "  pm.expect(j.purpose).to.eql('WORKLOAD');",
                "  pm.expect(j.readiness).to.eql('READY');",
                "  pm.expect(((j.workload || {}).policies || []).length).to.be.at.least(1);",
                "});",
            ],
        ),
        Step(
            name="idp-test",
            method="POST",
            path="/iam/v1/identityProviders/{{r4IdpId}}:test",
            body={"policyVersion": "1"},
            auth=_HUMAN_STEPUP,
            test_script=[
                *assert_status(200),
                "pm.test('test probe reports passed with confirmed keys', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.passed).to.eql(true);",
                "  pm.expect((j.keysCheck || {}).status).to.eql('PASSED');",
                "});",
            ],
        ),
        Step(
            name="idp-prepare-policy",
            method="POST",
            path="/iam/v1/identityProviders/{{r4IdpId}}:preparePolicy",
            body={
                "expectedEtag": "{{r4IdpEtag}}",
                "idempotencyKey": "idp-pp-{{runId}}",
                "trustMode": "PINNED",
                "allowedAlgorithms": ["EdDSA"],
                "pinnedKeys": [{
                    "kid": "k2",
                    "algorithm": "EdDSA",
                    "publicKeyPem": _IDP_ED25519_PUB_K2,
                }],
            },
            auth=_HUMAN_STEPUP,
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                "pm.test('preparePolicy operation succeeded', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.done, JSON.stringify(j)).to.eql(true);",
                "  pm.expect(j.error, JSON.stringify(j.error || {})).to.not.exist;",
                "  pm.expect(Boolean(j.response), JSON.stringify(j)).to.eql(true);",
                "});",
            ],
        ),
        Step(
            name="idp-get-after-prepare",
            method="GET",
            path="/iam/v1/identityProviders/{{r4IdpId}}",
            auth=_HUMAN_STEPUP,
            test_script=[
                *assert_status(200),
                "pm.test('preparePolicy created v2 and advanced etag', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.etag).to.be.a('string').and.not.empty;",
                "  pm.expect(j.etag).to.not.eql(pm.environment.get('r4IdpEtag'));",
                "  pm.expect(((j.workload || {}).policies || []).length).to.be.at.least(2);",
                "  pm.environment.set('r4IdpEtag', j.etag);",
                "});",
            ],
        ),
        Step(
            name="idp-account-get-compat",
            method="GET",
            path="/iam/v1/accounts/{{ceremonyAccountId}}?includeExternalIssuers=true&externalIssuerProviderId={{r4IdpId}}",
            auth=_HUMAN_STEPUP,
            test_script=[
                *assert_status(200),
                "pm.test('Account.Get compat projection exposes provider and keys', () => {",
                "  const j = pm.response.json();",
                "  const items = (j.externalIssuers || {}).items || [];",
                "  pm.expect(items.length).to.eql(1);",
                "  pm.expect(items[0].id).to.eql(pm.environment.get('r4IdpId'));",
                "  const keys = items[0].keys || [];",
                "  pm.expect(keys.length).to.be.at.least(1);",
                "  pm.environment.set('r4IdpKeyId', keys[0].id);",
                "});",
            ],
        ),
        Step(
            name="idp-revoke-key",
            method="POST",
            path="/iam/v1/identityProviders/{{r4IdpId}}:revokeKey",
            body={
                "expectedEtag": "{{r4IdpEtag}}",
                "idempotencyKey": "idp-rk-{{runId}}",
                "keyId": "{{r4IdpKeyId}}",
                "reason": "newman key revocation probe",
            },
            auth=_HUMAN_STEPUP,
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                "pm.test('revokeKey operation succeeded', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.done, JSON.stringify(j)).to.eql(true);",
                "  pm.expect(j.error, JSON.stringify(j.error || {})).to.not.exist;",
                "  pm.expect(Boolean(j.response), JSON.stringify(j)).to.eql(true);",
                "});",
            ],
        ),
        Step(
            name="idp-get-after-revoke-key",
            method="GET",
            path="/iam/v1/identityProviders/{{r4IdpId}}",
            auth=_HUMAN_STEPUP,
            test_script=[
                *assert_status(200),
                "pm.test('revokeKey advanced etag', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.etag).to.be.a('string').and.not.empty;",
                "  pm.expect(j.etag).to.not.eql(pm.environment.get('r4IdpEtag'));",
                "  pm.environment.set('r4IdpEtag', j.etag);",
                "});",
            ],
        ),
        Step(
            name="idp-update-config-acr3-refused",
            method="POST",
            path="/iam/v1/identityProviders/{{r4IdpId}}:updateConfig",
            body={
                "expectedEtag": "{{r4IdpEtag}}",
                "idempotencyKey": "idp-uc-acr3-{{runId}}",
                "oidc": {
                    "issuer": "https://human-idp-{{runId}}.internal",
                    "clientId": "newman-web",
                },
            },
            auth=_HUMAN_STEPUP,
            test_script=[
                *assert_status(403),
                "pm.test('updateConfig refuses ACR2 caller with ACR3 step-up', () => {",
                "  pm.expect(pm.response.json().code).to.eql(7);",
                "  pm.expect(pm.response.text()).to.include('acr_values:3');",
                "});",
            ],
        ),
        Step(
            name="idp-enable-acr3-refused",
            method="POST",
            path="/iam/v1/identityProviders/{{r4IdpId}}:enable",
            body={
                "expectedEtag": "{{r4IdpEtag}}",
                "idempotencyKey": "idp-en-acr3-{{runId}}",
            },
            auth=_HUMAN_STEPUP,
            test_script=[
                *assert_status(403),
                "pm.test('enable refuses ACR2 caller with ACR3 step-up', () => {",
                "  pm.expect(pm.response.json().code).to.eql(7);",
                "  pm.expect(pm.response.text()).to.include('acr_values:3');",
                "});",
            ],
        ),
        Step(
            name="idp-disable",
            method="POST",
            path="/iam/v1/identityProviders/{{r4IdpId}}:disable",
            body={
                "expectedEtag": "{{r4IdpEtag}}",
                "idempotencyKey": "idp-dis-{{runId}}",
            },
            auth=_HUMAN_STEPUP,
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                "pm.test('disable operation succeeded', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.done, JSON.stringify(j)).to.eql(true);",
                "  pm.expect(j.error, JSON.stringify(j.error || {})).to.not.exist;",
                "  pm.expect(Boolean(j.response), JSON.stringify(j)).to.eql(true);",
                "});",
            ],
        ),
        Step(
            name="idp-get-after-disable",
            method="GET",
            path="/iam/v1/identityProviders/{{r4IdpId}}",
            auth=_HUMAN_STEPUP,
            test_script=[
                *assert_status(200),
                "pm.test('disable transitioned provider to DISABLED', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.state).to.eql('DISABLED');",
                "  pm.expect(j.etag).to.be.a('string').and.not.empty;",
                "  pm.expect(j.etag).to.not.eql(pm.environment.get('r4IdpEtag'));",
                "  pm.environment.set('r4IdpEtag', j.etag);",
                "});",
            ],
        ),
        Step(
            name="idp-retire",
            method="POST",
            path="/iam/v1/identityProviders/{{r4IdpId}}:retire",
            body={
                "expectedEtag": "{{r4IdpEtag}}",
                "idempotencyKey": "idp-ret-{{runId}}",
            },
            auth=_HUMAN_STEPUP,
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                "pm.test('retire operation succeeded', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.done, JSON.stringify(j)).to.eql(true);",
                "  pm.expect(j.error, JSON.stringify(j.error || {})).to.not.exist;",
                "  pm.expect(Boolean(j.response), JSON.stringify(j)).to.eql(true);",
                "});",
            ],
        ),
        Step(
            name="idp-get-after-retire",
            method="GET",
            path="/iam/v1/identityProviders/{{r4IdpId}}",
            auth=_HUMAN_STEPUP,
            test_script=[
                *assert_status(200),
                "pm.test('retire transitioned provider to RETIRED', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.state).to.eql('RETIRED');",
                "});",
            ],
        ),
    ],
))


# Все шаги — на собственный публичный фронт службы (e2e-flow.md §7а; kaname#398):
# предъявители людей куёт своя церемония службы на автономном стенде
# (`tests/authz-fixtures/seed_ceremony.py --wave`), и краю платформы здесь
# отвечать не на что.
CASES = address_own_front(CASES, "собственный публичный REST-фронт службы; без него у "
                                 "волны церемонии нет поверхности, которую она судит")
