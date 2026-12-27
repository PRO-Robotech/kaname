# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Case-set authz-failclosed — отказ при ошибке чтения отметок AddressGate.

Коллекция обращается к собственному публичному фронту автономного стенда.
Волна `stand` (`e2e-newman.yml`, `stand-own.sh failclosed-prepare`) создаёт
селективный отказ чтения отметок адреса при работающей проверке отзыва.
Коллекция предъявляет исходный машинный `jwtAccountAdminA` для `accountAId`.
Даже для машины AddressGate читает отметки, чтобы определить, есть ли у
принципала строка человека. Ошибка этого чтения после проверки удостоверения
даёт 503 / gRPC 14 с фиксированным сообщением `TextAddressGateUnavailable`.

Коллекция сверяет точный отказ на чтении своего аккаунта и на семи List.
Для List сохраняется отдельная проверка, что запрос не получил успешную
пустую страницу (kacho#645). Близнец на том же List проектов меняет только
`kid` и сверяет отказ проверки удостоверения: 401 / gRPC 16.

Отдельно `stand-own.sh` проверяет полную остановку PostgreSQL: с тем же
машинным удостоверением остановка даёт 401 / gRPC 16 на проверке отзыва.
Запрос до остановки и после запуска проверяет доступ к тому же аккаунту.
Селективный отказ восстанавливается при завершении волны.
"""

# ДОМ МОДУЛЯ — репозиторий его ПРЕДМЕТА (e2e-flow.md §7а, решение владельца
# 2026-09-12). Сверяется с деревом гейтом `scripts/case_home_test.py`: домены
# выводятся из REST-путей этого же модуля, и объявление обязано с ними сходиться.
HOME = "kaname"

CASES = []

# Фиксированный текст отказа операции, когда рубеж не смог прочесть свою отметку
# в базе (`internal/authzguard/address_gate.go`, `TextAddressGateUnavailable`).
_STORE_UNREACHABLE_TEXT = "request not performed; try again later"
# Текст рубежа предъявителя на удостоверении, которого фронт не принимает
# (`internal/presentedcred/reader.go`): им служба отвечает и на подделку, и на
# отозванное, и на ключ, которого нет в её наборе.
_CREDENTIAL_REFUSAL_TEXT = "credential is not accepted"


def _refusal_head() -> list:
    """Разбор ответа: тело. Ставится в начало test-скрипта шага."""
    return [
        "let _j; try { _j = pm.response.json(); } catch (_) { _j = {}; }",
        "const _body = pm.response.text();",
    ]


def _unavailable_pair(label: str) -> list:
    """Пара «HTTP-статус + код `google.rpc.Status`».

    Пара, а не один из них: 503 приходит только от UNAVAILABLE, но код несёт
    смысл, а статус — механическое следствие (api-conventions.md).
    """
    return [
        f"pm.test('[FAIL-CLOSED] {label}: 503 Unavailable', () => {{",
        "  pm.expect(pm.response.code, _body).to.eql(503);",
        "});",
        f"pm.test('[FAIL-CLOSED] {label}: grpc code 14 (Unavailable)', () => {{",
        "  pm.expect(_j.code, _body).to.eql(14);",
        "});",
    ]


def _store_unreachable_text(label: str) -> list:
    """Производитель и запрет утечки ОДНИМ утверждением: текст дословно."""
    return [
        f"pm.test('[FAIL-CLOSED] {label}: отказ — фиксированный текст рубежа, которому "
        "нужна база, без эха причины', () => {",
        f"  pm.expect(_j.message, 'текст отказа не тот: либо ответил ДРУГОЙ производитель, "
        "либо в сообщение доехала причина (драйвер базы, адрес, код состояния) — ' + _body)"
        f".to.eql({_STORE_UNREACHABLE_TEXT!r});",
        "});",
    ]


def _never_empty_page(label: str, field: str) -> list:
    """Утверждение о ЗАПРЕЩЁННОМ исходе.

    Не дублирует утверждения об исходе и производителе: те говорят, каким ответ
    обязан быть, это — каким он обязан НЕ быть, и падает с текстом, называющим
    именно ту подмену, ради которой кейс написан.
    """
    return [
        f"pm.test('[FAIL-CLOSED] {label}: never a successful empty page', () => {{",
        "  const _emptyOk = pm.response.code === 200"
        f" && Array.isArray(_j.{field}) && _j.{field}.length === 0;",
        "  pm.expect(_emptyOk, 'answered 200 with an empty array while the store "
        "was unreachable: a tenant cannot tell that from \"nothing has been "
        "granted to you\" — ' + _body).to.eql(false);",
        "});",
    ]


# ---------------------------------------------------------------------------
# AUTHZ-FAILCLOSED-OPENFGA-DOWN
#
# Запрос выбран самый обычный (чтение своего аккаунта): предмет — НЕ конкретный
# метод, а поведение службы без её базы; на разрешённом в норме запросе отличие
# «отказал, потому что не смог спросить» от «отказал, потому что не положено»
# видно чище всего — в норме этот же запрос отвечает 200. Имя кейса — прежнее:
# его называют каталог кейсов и записи прогона, а предмет — отказ без вердикта —
# тот же.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="AUTHZ-FAILCLOSED-OPENFGA-DOWN",
    title="the service's own front returns 503 Unavailable when its store is unreachable (fail-closed), never 200",
    classes=["AUTHZ", "FLOW", "FAIL_CLOSED"],
    priority="P0",
    steps=[
        Step(
            name="get-own-account-during-store-outage",
            method="GET",
            path="/iam/v1/accounts/{{accountAId}}",
            auth="jwtAccountAdminA",
            test_script=(
                [
                    "// Проверка отзыва машины проходит. Чтение отметок AddressGate",
                    "// недоступно, поэтому запрос получает 503 Unavailable / gRPC 14.",
                    "// Условие создаёт stand-own.sh failclosed-prepare в задании stand.",
                ]
                + _refusal_head()
                + _unavailable_pair("get-account")
                + _store_unreachable_text("get-account")
            ),
        ),
    ],
))


# ---------------------------------------------------------------------------
# AUTHZ-FAILCLOSED-LIST-NEVER-EMPTY-200 — ни один список НЕ отвечает пустой
# страницей, когда AddressGate не может прочесть отметки (задача kacho#645).
#
# ЗАЧЕМ ОТДЕЛЬНО ОТ СОСЕДА ВЫШЕ. Предмет здесь — СЕМЬ поверхностей разом, а не
# одна: инвариант принадлежит классу, и точечный кейс его не ловит. До задачи kacho#645
# привязки доступа отвечали на непровязанный порт отношений пустой страницей, а
# шесть соседей — отказом. Одна поверхность из семи, ведущая себя иначе, и есть
# та форма дефекта, которую перечень ловит, а точечный кейс нет.
#
# ЧТО ИМЕННО УТВЕРЖДАЕТСЯ. Пустая страница и отказ — разные ответы, и арендатор
# обязан их различать. `200 {}` на списке означает «тебе ничего не выдано»;
# именно так выглядел бы стенд, на котором вердикта взять неоткуда, — то есть
# сломанное развёртывание было бы неотличимо от корректно запертого. Поэтому
# утверждается ПАРА (HTTP-статус И код `google.rpc.Status`), отдельно — что ответ
# не является успехом с пустым массивом, и отдельно — чей это отказ (текст).
# ---------------------------------------------------------------------------

_LIST_SURFACES = [
    ("projects", "/iam/v1/projects?accountId={{accountAId}}", "projects"),
    ("accounts", "/iam/v1/accounts", "accounts"),
    ("users", "/iam/v1/users?accountId={{accountAId}}", "users"),
    ("groups", "/iam/v1/groups?accountId={{accountAId}}", "groups"),
    ("service-accounts", "/iam/v1/serviceAccounts?accountId={{accountAId}}", "serviceAccounts"),
    ("roles", "/iam/v1/roles?accountId={{accountAId}}", "roles"),
    ("access-bindings", "/iam/v1/accessBindings", "accessBindings"),
]

CASES.append(Case(
    id="AUTHZ-FAILCLOSED-LIST-NEVER-EMPTY-200",
    title="every iam List on the service's own front refuses (503/14) while its store is unreachable — never 200 with an empty page",
    classes=["AUTHZ", "FLOW", "FAIL_CLOSED", "NEG"],
    priority="P0",
    steps=[
        Step(
            name=f"list-{slug}-during-store-outage",
            method="GET",
            path=path,
            auth="jwtAccountAdminA",
            test_script=(
                _refusal_head()
                + _unavailable_pair(slug)
                + _store_unreachable_text(slug)
                + _never_empty_page(slug, field)
            ),
        )
        for slug, path, field in _LIST_SURFACES
    ],
))


# ---------------------------------------------------------------------------
# AUTHZ-FAILCLOSED-UNKNOWN-KEY-TWIN — ЗАКОННЫЙ БЛИЗНЕЦ ТОЙ ЖЕ ВОЛНЫ.
#
# Тот же путь списка проектов и тот же машинный предъявитель при селективном
# отказе чтения отметок. Отличается только `kid`: служба не публикует ключ с
# этим идентификатором. Проверка удостоверения возвращает 401 до AddressGate.
# ---------------------------------------------------------------------------

# Идентификатор ключа, которого служба не публикует.
_LANE_PROBE_KID = "kaname-lane-probe-no-such-key"

CASES.append(Case(
    id="AUTHZ-FAILCLOSED-UNKNOWN-KEY-TWIN",
    title="under the same store outage the same Bearer with an unpublished key id is refused 401 by the front's credential rubezh — not 503, not 200",
    classes=["AUTHZ", "AUTHN", "FLOW", "FAIL_CLOSED", "NEG"],
    priority="P0",
    steps=[
        Step(
            name="list-projects-with-a-key-id-the-service-does-not-publish",
            method="GET",
            path="/iam/v1/projects?accountId={{accountAId}}",
            # auth НЕ задаётся: заголовок ставит пред-скрипт ниже — он несёт
            # СВОЙ страж настройки харнесса, потому что предъявляется не
            # переменная, а производное от неё.
            pre_script=[
                "// base64url ↔ текст. Восемь строк без продуктовой семантики:",
                "// разойтись такой копии не с чем — расхождение не разбиралось бы",
                "// вовсе, а роняло бы разбор заголовка на месте.",
                "function _b64urlToText(s) {",
                "  var t = String(s).replace(/-/g, '+').replace(/_/g, '/');",
                "  while (t.length % 4 !== 0) { t += '='; }",
                "  return CryptoJS.enc.Base64.parse(t).toString(CryptoJS.enc.Utf8);",
                "}",
                "function _b64urlFromText(s) {",
                "  return CryptoJS.enc.Base64.stringify(CryptoJS.enc.Utf8.parse(s))",
                "    .replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');",
                "}",
                "const _real = pm.environment.get('jwtAccountAdminA')",
                "  || pm.variables.get('jwtAccountAdminA') || '';",
                "const _parts = String(_real).split('.');",
                "let _hdr = null;",
                "if (_parts.length === 3 && _parts[0] !== '') {",
                "  try { _hdr = JSON.parse(_b64urlToText(_parts[0])); } catch (_) { _hdr = null; }",
                "}",
                "if (!_hdr || typeof _hdr.alg !== 'string' || _hdr.alg === '') {",
                # СТРАЖ НАСТРОЙКИ ХАРНЕССА, та же форма, что у per-step auth в
                # gen.py: отсутствующий предмет = ОТКАЗ С ИМЕНЕМ, потом пропуск.
                # Отправить шаг без заголовка значило бы проверить анонимного
                # вызывающего — он получил бы 401 по ДРУГОЙ причине, и близнец
                # прошёл бы, ни разу не предъявив чужой ключ.
                # Форма берётся у ПРОИЗВОДИТЕЛЯ, а не переписывается здесь: метку
                # третьего исхода файл кейса ставить не вправе (её единственность
                # держит scripts/precondition_mark_test.py).
                *precondition_not_met(
                    'harness config: jwtAccountAdminA is a JWT this probe can derive from',
                    'jwtAccountAdminA отсутствует либо не разбирается как JWT — '
                    'производное удостоверение построить не из чего. Отправить шаг без заголовка '
                    'нельзя: анонимный вызывающий получил бы 401 по другой причине, и близнец '
                    'прошёл бы, ни разу не предъявив чужой ключ.',
                    indent="  "),
                "} else {",
                f"  _hdr.kid = {_LANE_PROBE_KID!r};",
                "  _parts[0] = _b64urlFromText(JSON.stringify(_hdr));",
                "  pm.request.headers.upsert({",
                "    key: 'Authorization', value: 'Bearer ' + _parts.join('.')",
                "  });",
                "}",
            ],
            test_script=(
                _refusal_head()
                + [
                    "pm.test('[FAIL-CLOSED] unknown-key twin: 401 — refused by the credential "
                    "rubezh before any rubezh that reads the store', () => {",
                    "  pm.expect(pm.response.code, _body).to.eql(401);",
                    "});",
                    "pm.test('[FAIL-CLOSED] unknown-key twin: grpc code 16 (Unauthenticated)', () => {",
                    "  pm.expect(_j.code, _body).to.eql(16);",
                    "});",
                    "pm.test('[FAIL-CLOSED] unknown-key twin: the refusal is the credential "
                    "rubezh text, not the store-unreachable one', () => {",
                    f"  pm.expect(_j.message, _body).to.eql({_CREDENTIAL_REFUSAL_TEXT!r});",
                    "});",
                ]
            ),
        ),
    ],
))


# ДОМ И ПОВЕРХНОСТЬ: каждый шаг — на собственный публичный фронт службы, потому что
# производитель каждого утверждения — она сама (шапка модуля).
CASES = address_own_front(CASES, "собственный публичный REST-фронт службы; без него у "
                                 "отказа без вердикта нет производителя на автономном "
                                 "стенде, и кейс проверял бы край платформы вместо службы")
