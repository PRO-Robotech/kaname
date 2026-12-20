# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Case-set публичного близнеца `ClusterService` — администраторы кластера на
публичной поверхности (kaname#661; приёмка ADM-CA,
`docs/engineering/acceptance/cluster-admins-on-the-public-surface.md`, §5 S1 п.8).

Covered RPCs (публичный фронт службы):
  ClusterService.Get         (GET    /iam/v1/cluster)
  ClusterService.ListAdmins  (GET    /iam/v1/cluster/admins)
  ClusterService.GrantAdmin  (POST   /iam/v1/cluster/admins)
  ClusterService.RevokeAdmin (DELETE /iam/v1/cluster/admins/{subject_id})

Что здесь проверяется по существу
---------------------------------
Близнец исполняет ТЕ ЖЕ сценарии, что внутренняя служба, и закрыт тем же правом
`system_admin` на синглтоне кластера с тем же порогом уверенности (чтение «1»,
назначение и снятие «2»). Каждый отказ стоит в паре с близнецом, отличающимся
одним фактом: кортежем права (CAP-07), уровнем того же человека (CAP-08),
наличием удостоверения (CAP-09), фронтом, на котором стоит путь (CAP-21).

ПРОИЗВОДИТЕЛЬ УТВЕРЖДЕНИЙ — СЛУЖБА. Все шаги идут на собственный публичный
фронт (`ownRestBaseUrl`), CAP-21 — ещё и на собственный внутренний
(`ownInternalRestBaseUrl`). Края платформы здесь нет: порог на крае — предмет
набора края (CAP-25, `kacho#3093`); на публичном слушателе службы порог
предъявленного удостоверения судит её политика вызывающего по своей копии
каталога. Недостаток уровня там — УКАЗАНИЕ повысить уровень той же формой, что
край (решение Р11 одобренной приёмки уровня уверенности, редакция 9,
`kaname#511`): `401`, тело `{"code":16,"message":"<текст Р11>","details":[]}`,
вызов `Bearer` с `error="insufficient_user_authentication"`, `acr_values` и
`error_description`, называющим требуемый и предъявленный уровни. Прежний
ответ `403` / `7` `permission denied` Р11 отвергла (п. «б»), и CAP-08
утверждает новую форму, а не прежнюю.

Аудит с публичной поверхности не наблюдаем: утверждения о строках аудита
(CAP-04, 05, 06, 17, 19) — в интеграционных пробах службы
(`internal/apps/kaname/api/cluster/public_twin_integration_test.go`).

ЧЕГО НАБОР НЕ УТВЕРЖДАЕТ — СКАЗАНО ВСЛУХ. Внутренние ноги CAP-20 (чтение и
снятие внутренним путём) и ответ `200` внутреннего пути на внутреннем фронте на
автономном стенде не конструируемы by construction: внутренние глаголы
администраторов кластера допускают только край
(`authzguard.GatewayFrontedInternalRPCs`), а внутренний фронт службы идёт к
своему слушателю СВОИМ удостоверением и кругом края не становится (Р8, З22
приёмки). Поэтому близнец CAP-21 утверждает здесь ответ ВЛАДЕЛЬЦА на этом пути —
отказ круга края: `403`, `code = 7`, `message = "permission denied"`, `ErrorInfo`
с `reason = AUTHZ_DENIED` и `fqn` внутреннего глагола, следующий шаг —
`authz.grant_required`, а не `authz.step_up` порога уверенности, стоящего позади
круга (оба отказа — `403 AUTHZ_DENIED` одним текстом). Положительный ответ
внутреннего пути — предмет набора края (CAP-26, близнец), «назначено одним путём
— видно другим» держит интеграционная проба
`TestClusterPublic_CAP20_OneWritePathBothTransports`.

CRUD fixture dependency (посев `tests/authz-fixtures/seed_ceremony.py --wave`):
  jwtBootstrap                         — `m-admin`, машинный `system_admin` (машинный посев);
  jwtHumanCapAdmin / …StepUp / humanCapAdminUserId / ceremonyCapAdminEmail /
  ceremonyCapAdminAccountId            — `h-admin/1`, `h-admin/2`: один человек с выдачей;
  jwtHumanCapPlainStepUp               — `h-plain/2`: человек без выдач, уровень «2»;
  ceremonyCapTargetUserId / …Email / …DisplayName — `target` с непустым именем;
  ceremonyCapSvaTargetId               — `sva-target`, включённая служебная учётка;
  ceremonyCapBlockedUserId             — человек, которого CAP-12 блокирует и разблокирует.

Каждый кейс оставляет `target` и `sva-target` без выдачи, как нашёл: набор
назначает и снимает, и выдача, пережившая кейс, сделала бы вердикт соседа
функцией порядка.

verifies: CAP-01…CAP-14, CAP-17, CAP-20, CAP-21.
"""

HOME = "kaname"

CASES = []

M = "jwtBootstrap"
HA1 = "jwtHumanCapAdmin"
HA2 = "jwtHumanCapAdminStepUp"
HP2 = "jwtHumanCapPlainStepUp"
ANON = "anonymous"

CODE_INVALID_ARGUMENT = 3
CODE_NOT_FOUND = 5
CODE_PERMISSION_DENIED = 7
CODE_FAILED_PRECONDITION = 9
CODE_UNAUTHENTICATED = 16

ADMINS = "/iam/v1/cluster/admins"
TARGET = "{{ceremonyCapTargetUserId}}"
SVA_TARGET = "{{ceremonyCapSvaTargetId}}"
GHOST_USER = "usrzzzzzzzzzzzzzzzzz"
GHOST_SVA = "svazzzzzzzzzzzzzzzzz"
TS_RE = r"/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/"
CAG_RE = r"/^cag_[0-9a-hjkmnp-tv-z]{17}$/"

# Внутренний перечень администраторов — по строке своей копии каталога
# (`permission`, `fqn`); ярус отказа — `cluster` (`scopeTier`).
INTERNAL_LIST_ACTION = "iam.cluster_admins.list"
INTERNAL_LIST_FQN = "kaname.cloud.iam.v1.InternalClusterService/ListAdmins"

_INTERNAL_WHY = ("собственный внутренний REST-фронт службы; без него CAP-21 не различает, "
                 "на каком фронте стоит путь")


def _q(text):
    """Строковый литерал JavaScript."""
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'").replace("\n", " ") + "'"


def _pair(status, code, label):
    """Утверждается ПАРА: HTTP-статус и код `google.rpc.Status`."""
    return [
        *assert_status(status),
        f"pm.test({_q(label + ': grpc code ' + str(code))}, () => {{",
        "  let j; try { j = pm.response.json(); } catch (e) { j = null; }",
        f"  pm.expect(j && j.code, pm.response.text()).to.eql({code});",
        "});",
    ]


def _message(text_js, label):
    """Сообщение отказа ДОСЛОВНО — тон отказа часть контракта."""
    return [
        f"pm.test({_q(label + ': сообщение дословно')}, () => {{",
        "  const j = pm.response.json();",
        f"  pm.expect(j.message, JSON.stringify(j)).to.eql({text_js});",
        "});",
    ]


def _field_violation(field, label, description=None):
    lines = [
        f"pm.test({_q(label + ': нарушение поля ' + field)}, () => {{",
        "  const j = pm.response.json();",
        "  const br = (j.details || []).find(d => (d['@type'] || '').endsWith('google.rpc.BadRequest'));",
        "  pm.expect(br, JSON.stringify(j)).to.exist;",
        f"  const fv = (br.fieldViolations || []).find(v => v.field === {_q(field)});",
        "  pm.expect(fv, JSON.stringify(j)).to.exist;",
    ]
    if description is not None:
        lines.append(f"  pm.expect(fv.description, JSON.stringify(fv)).to.eql({_q(description)});")
    lines.append("});")
    return lines


def _op_ok(label):
    """Мутация близнеца — `Operation` `iop…`, завершённая без отказа тем же ответом."""
    return [
        *assert_status(200),
        f"pm.test({_q(label + ': Operation iop… done без error')}, () => {{",
        "  const j = pm.response.json();",
        "  pm.expect(j.id).to.match(/^iop[a-z0-9]+$/);",
        "  pm.expect(j.response).to.eql({'@type':'type.googleapis.com/google.protobuf.Empty'});",
        "  pm.expect(!!(j.metadata || j.description || j.createdBy || j.principalType || j.principalId || j.principalDisplayName)).to.eql(false);",
        "  pm.expect(j.done, JSON.stringify(j)).to.eql(true);",
        "  pm.expect(j.error, JSON.stringify(j)).to.not.exist;",
        "});",
    ]


def _grant(name, auth, subject_id, subject_type="USER", tests=()):
    return Step(
        name=name, method="POST", path=ADMINS,
        body={"subjectType": subject_type, "subjectId": subject_id},
        auth=auth, test_script=[*tests],
    )


def _revoke(name, auth, subject_id, query="", tests=()):
    return Step(
        name=name, method="DELETE", path=ADMINS + "/" + subject_id + query,
        auth=auth, test_script=[*tests],
    )


def _list(name, auth, tests=()):
    return Step(name=name, method="GET", path=ADMINS, auth=auth,
                test_script=[*assert_status(200), *tests])


def _entries_for(var_js, label, count):
    """Ровно `count` записей перечня с subjectId = значение переменной окружения."""
    return [
        f"pm.test({_q(label)}, () => {{",
        "  const j = pm.response.json();",
        "  pm.expect(j.admins, JSON.stringify(j)).to.be.an('array');",
        f"  const want = {var_js};",
        "  pm.expect(want, 'ключ посева').to.be.a('string').and.not.empty;",
        f"  pm.expect(j.admins.filter(a => a.subjectId === want).length, JSON.stringify(j)).to.eql({count});",
        "});",
    ]


def _target_grant(var, *, capture=False, by=None):
    """Идентификатор выдачи подтверждает перечень администраторов под собственным допуском."""
    return [
        "{",
        f"  const wanted = {_env('ceremonyCapTargetUserId')};",
        "  const rows = (pm.response.json().admins || []).filter(row => row.subjectId === wanted);",
        "  const grant = rows[0] || {};",
        "  const exact = pm.response.code === 200 && !!wanted && rows.length === 1 && grant.subjectType === 'USER' &&",
        *([f"    !!{_env(by)} && grant.grantedByUserId === {_env(by)} &&"] if by else []),
        "    typeof grant.clusterAdminGrantId === 'string' && !!grant.clusterAdminGrantId;",
        "  pm.test('the target has exactly one active user grant', () => pm.expect(exact).to.eql(true));",
        *([f"  pm.environment.unset({_q(var)});",
           f"  if (exact) pm.environment.set({_q(var)}, grant.clusterAdminGrantId);"] if capture else [
               f"  pm.test('the grant ID survived the transition', () => pm.expect(exact && grant.clusterAdminGrantId === {_env(var)}).to.eql(true));",
        ]),
        "}",
    ]


def _env(name):
    return f"pm.environment.get({_q(name)})"


def _poll(op_var, auth, *, minimal=False):
    """Опрос операции с НАСТОЯЩЕЙ паузой между поллами; предмет создан, только
    если операция завершилась без отказа."""
    return Step(
        name=f"poll-{op_var}", method="GET", path="/operations/{{" + op_var + "}}",
        auth=auth, op_var=op_var,
        test_script=[
            "pm.test('poll status 200', () => pm.expect(pm.response.code).to.eql(200));",
            "const j = pm.response.json();",
            "if (pm.environment.get('_pollStarted') !== pm.info.requestName) { pm.environment.set('_pollCount', '0'); pm.environment.set('_pollStarted', pm.info.requestName); }",
            "const pc = parseInt(pm.environment.get('_pollCount') || '0', 10);",
            "if (!j.done && pc < 60) {",
            "  pm.environment.set('_pollCount', String(pc + 1));",
            "  const _pd = Date.now(); while (Date.now() - _pd < 500) { /* пауза между поллами */ }",
            "  pm.execution.setNextRequest(pm.info.requestName);",
            "  return;",
            "}",
            "pm.environment.unset('_pollCount');",
            "pm.environment.unset('_pollStarted');",
            "pm.test('ПРЕДМЕТ КЕЙСА — операция завершилась без отказа', () => {",
            f"  pm.expect(j.id).to.eql({_env(op_var)});",
            "  pm.expect(j.done, JSON.stringify(j)).to.eql(true);",
            "  pm.expect(j.error, JSON.stringify(j)).to.not.exist;",
            "});",
            *(assert_empty_operation_receipt(op_var) if minimal else []),
        ],
    )


def _cleanup_target(tag, auth=HA2):
    """Уборка: `target` уходит из кейса без выдачи. Исход утверждается."""
    return _revoke(f"{tag}-cleanup-revoke-target", auth, TARGET,
                   tests=_op_ok(f"{tag} уборка: target снят"))


# ---------------------------------------------------------------------------
# Класс A
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="CAP-01-LIST-ADMINS",
    title="m-admin читает перечень: запись машинного администратора, поля заполнены",
    classes=["CRUD", "HAPPY"], priority="P0",
    steps=[
        Step(name="cap01-whoami-m-admin", method="GET", path="/iam/v1/me", auth=M,
             test_script=[
                 *assert_status(200),
                 "pm.test('m-admin — служебная учётка', () => {",
                 "  const j = pm.response.json();",
                 "  pm.expect(j.subject, JSON.stringify(j)).to.match(/^service_account:sva/);",
                 "  pm.environment.set('capMachineAdminId', j.subject.split(':')[1]);",
                 "});",
             ]),
        _list("cap01-list", M, [
            "pm.test('admins содержит машинного администратора как SERVICE_ACCOUNT', () => {",
            "  const j = pm.response.json();",
            f"  const e = (j.admins || []).find(a => a.subjectId === {_env('capMachineAdminId')});",
            "  pm.expect(e, JSON.stringify(j)).to.exist;",
            "  pm.expect(e.subjectType, JSON.stringify(e)).to.eql('SERVICE_ACCOUNT');",
            "});",
            "pm.test('у каждой записи заполнены clusterAdminGrantId (cag_<17>), subjectId, grantedAt', () => {",
            "  pm.response.json().admins.forEach(a => {",
            f"    pm.expect(a.clusterAdminGrantId, JSON.stringify(a)).to.match({CAG_RE});",
            "    pm.expect(a.subjectId, JSON.stringify(a)).to.be.a('string').and.not.empty;",
            f"    pm.expect(a.grantedAt, JSON.stringify(a)).to.match({TS_RE});",
            "  });",
            "});",
        ]),
    ],
))

CASES.append(Case(
    id="CAP-02-GET-CLUSTER",
    title="m-admin читает кластер: id cluster_root, createdAt — целые секунды",
    classes=["CRUD", "HAPPY"], priority="P1",
    steps=[
        Step(name="cap02-get", method="GET", path="/iam/v1/cluster", auth=M,
             test_script=[
                 *assert_status(200),
                 "pm.test('id = cluster_root, createdAt усечён до секунд', () => {",
                 "  const j = pm.response.json();",
                 "  pm.expect(j.id, JSON.stringify(j)).to.eql('cluster_root');",
                 f"  pm.expect(j.createdAt, JSON.stringify(j)).to.match({TS_RE});",
                 "});",
             ]),
    ],
))

CASES.append(Case(
    id="CAP-03-GRANT-HUMAN",
    title="h-admin/2 назначает target: Operation done, перечень подтверждает выдачу, имя и почту",
    classes=["CRUD", "HAPPY"], priority="P0",
    steps=[
        _grant("cap03-grant", HA2, TARGET, tests=[
            *_op_ok("CAP-03"),
            *save_from_response("j.id", "cap03OpId"),
        ]),
        _poll("cap03OpId", HA2, minimal=True),
        _list("cap03-list", HA1, [
            *_target_grant("capTargetGrantId", capture=True, by="humanCapAdminUserId"),
            *_entries_for(_env("ceremonyCapTargetUserId"), "в перечне ровно одна запись target", 1),
            "pm.test('subjectEmail — адрес target, subjectDisplayName непуст и равен имени, grantedByEmail — адрес h-admin', () => {",
            f"  const e = pm.response.json().admins.find(a => a.subjectId === {_env('ceremonyCapTargetUserId')});",
            f"  pm.expect(e.subjectEmail, JSON.stringify(e)).to.eql({_env('ceremonyCapTargetEmail')});",
            "  pm.expect(e.subjectDisplayName, JSON.stringify(e)).to.be.a('string').and.not.empty;",
            f"  pm.expect(e.subjectDisplayName, JSON.stringify(e)).to.eql({_env('ceremonyCapTargetDisplayName')});",
            f"  pm.expect(e.grantedByEmail, JSON.stringify(e)).to.eql({_env('ceremonyCapAdminEmail')});",
            "});",
        ]),
    ],
))

CASES.append(Case(
    id="CAP-04-REGRANT-IDEMPOTENT",
    title="Повтор назначения target — тот же clusterAdminGrantId, запись одна",
    classes=["IDM"], priority="P1",
    steps=[
        _grant("cap04-regrant", HA2, TARGET, tests=_op_ok("CAP-04")),
        _list("cap04-list", HA1, [
            *_entries_for(_env("ceremonyCapTargetUserId"), "в перечне ровно одна запись target", 1),
            *_target_grant("capTargetGrantId"),
        ]),
    ],
))

CASES.append(Case(
    id="CAP-05-REVOKE",
    title="h-admin/2 снимает target: Operation done, подтверждённая выдача исчезает из перечня",
    classes=["CRUD", "HAPPY"], priority="P0",
    steps=[
        _list("cap05-grant-before", HA1, _target_grant("capTargetGrantId")),
        _revoke("cap05-revoke", HA2, TARGET, tests=_op_ok("CAP-05")),
        _list("cap05-list", HA1, _entries_for(_env("ceremonyCapTargetUserId"), "перечень записи target не содержит", 0)),
    ],
))

CASES.append(Case(
    id="CAP-06-REGRANT-AFTER-REVOKE",
    title="Повторное назначение после снятия — тот же clusterAdminGrantId, выдача активна",
    classes=["IDM"], priority="P1",
    steps=[
        _grant("cap06-regrant", HA2, TARGET, tests=_op_ok("CAP-06")),
        _list("cap06-list", HA1, [
            *_entries_for(_env("ceremonyCapTargetUserId"), "выдача target активна", 1),
            *_target_grant("capTargetGrantId"),
        ]),
        _cleanup_target("cap06"),
    ],
))

# ---------------------------------------------------------------------------
# Класс B
# ---------------------------------------------------------------------------

_DENY_PLAIN = "CAP-07 h-plain/2"
CASES.append(Case(
    id="CAP-07-NO-GRANT-NO-ACCESS",
    title="h-plain/2 без кортежа на cluster — 403 на четырёх глаголах; h-admin/2 тем же уровнем — проходит",
    classes=["AUTHZ", "NEG"], priority="P0",
    steps=[
        Step(name="cap07-plain-get", method="GET", path="/iam/v1/cluster", auth=HP2,
             test_script=_pair(403, CODE_PERMISSION_DENIED, _DENY_PLAIN + " Get")),
        Step(name="cap07-plain-list", method="GET", path=ADMINS, auth=HP2,
             test_script=_pair(403, CODE_PERMISSION_DENIED, _DENY_PLAIN + " ListAdmins")),
        _grant("cap07-plain-grant", HP2, TARGET, tests=_pair(403, CODE_PERMISSION_DENIED, _DENY_PLAIN + " GrantAdmin")),
        _revoke("cap07-plain-revoke", HP2, TARGET, tests=_pair(403, CODE_PERMISSION_DENIED, _DENY_PLAIN + " RevokeAdmin")),
        _list("cap07-list-after-denied-grant", HA2,
              _entries_for(_env("ceremonyCapTargetUserId"), "отказанное назначение выдачи не создало", 0)),
        Step(name="cap07-twin-get", method="GET", path="/iam/v1/cluster", auth=HA2,
             test_script=[*assert_status(200)]),
        _grant("cap07-twin-grant", HA2, TARGET, tests=_op_ok("CAP-07 близнец GrantAdmin")),
        _revoke("cap07-twin-revoke", HA2, TARGET, tests=_op_ok("CAP-07 близнец RevokeAdmin")),
    ],
))

# Текст указания Р11 — дословно, как его объявляет служба
# (`internal/errors/step_up.go`, `TextStepUpRequired`).
STEP_UP_TEXT = ("authentication level is insufficient: step up with a second factor, "
                "or present a credential of another kind")


def _step_up(label, required, presented):
    """Указание повысить уровень (Р11): пара `401`/`16`, текст дословно и вызов
    `WWW-Authenticate`, разобранный ПО ПАРАМЕТРАМ, а не сравнением строки."""
    return [
        *_pair(401, CODE_UNAUTHENTICATED, label),
        *_message(_q(STEP_UP_TEXT), label),
        f"pm.test({_q(label + ': вызов Bearer называет шаг и уровни')}, () => {{",
        "  const h = pm.response.headers.get('WWW-Authenticate') || '';",
        r"  pm.expect(h, 'WWW-Authenticate').to.match(/^Bearer\s/);",
        "  const params = {};",
        r"""  h.replace(/^Bearer\s+/, '').replace(/([a-z_]+)="([^"]*)"/g, (m, k, v) => { params[k] = v; return m; });""",
        "  pm.expect(params.error, h).to.eql('insufficient_user_authentication');",
        f"  pm.expect(params.acr_values, h).to.eql({_q(required)});",
        f"  pm.expect(params.error_description, h).to.include({_q('Required ACR ' + required)});",
        f"  pm.expect(params.error_description, h).to.include({_q('presented ACR ' + presented)});",
        "});",
    ]


_DENY_L1 = "CAP-08 h-admin/1"
CASES.append(Case(
    id="CAP-08-ASSURANCE-FLOOR",
    title="Порог назначения и снятия «2», чтения «1»: h-admin/1 — указание повысить уровень на мутациях, 200 на чтениях; h-admin/2 — проходит",
    classes=["AUTHZ", "NEG"], priority="P0",
    steps=[
        _grant("cap08-l1-grant", HA1, TARGET, tests=_step_up(_DENY_L1 + " GrantAdmin", "2", "1")),
        _list("cap08-l1-list", HA1,
              _entries_for(_env("ceremonyCapTargetUserId"), "назначение уровнем «1» выдачи не создало; чтение уровнем «1» — 200", 0)),
        Step(name="cap08-l1-get", method="GET", path="/iam/v1/cluster", auth=HA1,
             test_script=[*assert_status(200)]),
        _grant("cap08-l2-grant", HA2, TARGET, tests=_op_ok("CAP-08 близнец GrantAdmin")),
        _revoke("cap08-l1-revoke", HA1, TARGET, tests=_step_up(_DENY_L1 + " RevokeAdmin", "2", "1")),
        _list("cap08-list-after-denied-revoke", HA1,
              _entries_for(_env("ceremonyCapTargetUserId"), "снятие уровнем «1» выдачу не тронуло", 1)),
        _revoke("cap08-l2-revoke", HA2, TARGET, tests=_op_ok("CAP-08 близнец RevokeAdmin")),
    ],
))

_ANON = "CAP-09 anon"
CASES.append(Case(
    id="CAP-09-ANONYMOUS",
    title="Без Authorization — 401 на четырёх глаголах; m-admin — проходит",
    classes=["AUTHZ", "NEG"], priority="P0",
    steps=[
        Step(name="cap09-anon-get", method="GET", path="/iam/v1/cluster", auth=ANON,
             test_script=_pair(401, CODE_UNAUTHENTICATED, _ANON + " Get")),
        Step(name="cap09-anon-list", method="GET", path=ADMINS, auth=ANON,
             test_script=_pair(401, CODE_UNAUTHENTICATED, _ANON + " ListAdmins")),
        _grant("cap09-anon-grant", ANON, TARGET, tests=_pair(401, CODE_UNAUTHENTICATED, _ANON + " GrantAdmin")),
        _revoke("cap09-anon-revoke", ANON, TARGET, tests=_pair(401, CODE_UNAUTHENTICATED, _ANON + " RevokeAdmin")),
        Step(name="cap09-twin-get", method="GET", path="/iam/v1/cluster", auth=M,
             test_script=[*assert_status(200)]),
        _list("cap09-twin-list", M, _entries_for(_env("ceremonyCapTargetUserId"), "анонимное назначение выдачи не создало", 0)),
        _grant("cap09-twin-grant", M, TARGET, tests=_op_ok("CAP-09 близнец GrantAdmin")),
        _revoke("cap09-twin-revoke", M, TARGET, tests=_op_ok("CAP-09 близнец RevokeAdmin")),
    ],
))

CASES.append(Case(
    id="CAP-10-MALFORMED-INPUT",
    title="Негодный вход назначения — 400/3 с нарушением поля subject_id; годный — успех",
    classes=["VAL", "NEG"], priority="P1",
    steps=[
        _grant("cap10-kind-mismatch", M, TARGET, subject_type="SERVICE_ACCOUNT", tests=[
            *_pair(400, CODE_INVALID_ARGUMENT, "CAP-10 (а)"),
            *_field_violation("subject_id", "CAP-10 (а)"),
        ]),
        Step(name="cap10-missing-id", method="POST", path=ADMINS, auth=M,
             body={"subjectType": "USER"},
             test_script=[
                 *_pair(400, CODE_INVALID_ARGUMENT, "CAP-10 (б)"),
                 *_field_violation("subject_id", "CAP-10 (б)", "required"),
             ]),
        _grant("cap10-underscore", M, "usr_aaaaaaaaaaaaaaaaa", tests=[
            *_pair(400, CODE_INVALID_ARGUMENT, "CAP-10 (в)"),
            *_field_violation("subject_id", "CAP-10 (в)"),
        ]),
        _list("cap10-list", M, _entries_for(_env("ceremonyCapTargetUserId"), "ни одной выдачи от негодного входа", 0)),
        _grant("cap10-twin", M, TARGET, tests=_op_ok("CAP-10 близнец")),
        _cleanup_target("cap10", auth=M),
    ],
))

CASES.append(Case(
    id="CAP-11-ABSENT-HUMAN",
    title="Назначение несуществующего человека годной формы — 400/3 `User <id> not found`",
    classes=["NEG"], priority="P1",
    steps=[
        _grant("cap11-ghost", M, GHOST_USER, tests=[
            *_pair(400, CODE_INVALID_ARGUMENT, "CAP-11"),
            *_message(_q(f"User {GHOST_USER} not found"), "CAP-11"),
        ]),
        _grant("cap11-twin", M, TARGET, tests=_op_ok("CAP-11 близнец")),
        _cleanup_target("cap11", auth=M),
    ],
))

def _cap12_disable_steps():
    # Bind the retry to the admitted operation. The separately authorized
    # read, not a provisional admission ID, proves the disable took effect.
    subject = [
        "const subject = pm.environment.get('capSvaOffId');",
        "const account = pm.environment.get('ceremonyCapAdminAccountId');",
    ]
    disable = Step(
        name="cap12-sa-disable", method="POST",
        path="/iam/v1/serviceAccounts/{{capSvaOffId}}:disable", body={}, auth=HA2,
        pre_script=[
            "pm.environment.unset('cap12DisableOpId');",
            "pm.environment.unset('cap12DisabledSvaId');",
            "pm.environment.unset('cap12ConfirmedDisable');",
        ],
        test_script=[
            *assert_status(200), "if (pm.response.code !== 200) return;", *assert_operation_envelope(),
            "const j = pm.response.json();",
            *subject,
            "const retired = JSON.parse(pm.environment.get('_cap12DisableOpIdUnapplied') || '[]');",
            "const accepted = !!subject && !!account && typeof j.id === 'string' && /^iop[a-z0-9]+$/.test(j.id) &&",
            "  j.done === false && !j.metadata && !j.response && !j.error && !retired.includes(j.id);",
            "pm.test('CAP-12 received a fresh Disable operation without private details', () =>",
            "  pm.expect(accepted).to.eql(true));",
            "if (accepted) pm.environment.set('cap12DisableOpId', j.id);",
        ],
    )
    poll = assert_op_success(auth=HA2, op_var="cap12DisableOpId", poll_cap=60,
                             retry_unapplied_to=disable.name, retry_unapplied_delays_ms=(1000,))
    poll.name = "poll-cap12DisableOpId"
    poll.pre_script[:0] = [
        "if (!pm.environment.get('cap12DisableOpId')) {",
        "  pm.environment.unset('_cap12DisableOpIdUnapplied');",
        "  pm.environment.unset('_opOkCount');",
        "  pm.environment.unset('_opOkStarted');",
        "}",
    ]
    poll.test_script += [
        *subject,
        "const minimal = !j.metadata && j.response?.['@type'] === 'type.googleapis.com/google.protobuf.Empty' &&",
        "  Object.keys(j.response).length === 1;",
        "const detailed = j.metadata?.['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.DisableServiceAccountMetadata' &&",
        "  j.metadata.serviceAccountId === subject && j.metadata.accountId === account &&",
        "  j.response?.['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.ServiceAccount' &&",
        "  j.response.id === subject && j.response.accountId === account && j.response.enabled === false;",
        "const confirmed = !!subject && !!account && j.done === true && !j.error &&",
        "  !j.description && !j.createdBy && !j.principalType && !j.principalDisplayName && !j.principalId && (minimal || detailed);",
        "pm.test('CAP-12 confirms the operation without trusting a provisional ID', () => pm.expect(confirmed).to.eql(true));",
        "if (confirmed) pm.environment.set('cap12ConfirmedDisable', JSON.stringify([j.id, account, subject]));",
    ]
    read = Step(
        name="cap12-read-disabled", method="GET", path="/iam/v1/serviceAccounts/{{capSvaOffId}}", auth=HA2,
        test_script=[
            *subject,
            "const op = pm.environment.get('cap12DisableOpId'), service = pm.response.json();",
            "const disabled = !!op && !!account && !!subject && pm.response.code === 200 &&",
            "  pm.environment.get('cap12ConfirmedDisable') === JSON.stringify([op, account, subject]) &&",
            "  service.id === subject && service.accountId === account && service.enabled === false;",
            "pm.test('CAP-12 Disable committed enabled=false for the original service account', () =>",
            "  pm.expect(disabled).to.eql(true));",
            "pm.environment.unset('cap12ConfirmedDisable');",
            "if (disabled) pm.environment.set('cap12DisabledSvaId', service.id);",
        ],
    )

    grant = _grant("cap12-grant-sva-off", M, "{{capSvaOffId}}", subject_type="SERVICE_ACCOUNT", tests=[
        *_pair(400, CODE_FAILED_PRECONDITION, "CAP-12 sva-off"),
        *_message("'ServiceAccount ' + " + _env("capSvaOffId") + " + ' is disabled'", "CAP-12 sva-off"),
    ])
    grant.pre_script = [
        "const disabled = pm.environment.get('cap12DisabledSvaId');",
        "if (!disabled || disabled !== pm.environment.get('capSvaOffId')) {",
        *report_then_skip("CAP-12 grant requires the disabled service account", "Disable did not commit enabled=false for this account", indent="  "),
        "}",
    ]
    return [disable, poll, read, grant]


CASES.append(Case(
    id="CAP-12-SUBJECT-BARRED",
    title="Назначение заблокированному, неподтверждённому и выключенной учётке — 400/9 с причиной; активным — успех",
    classes=["NEG", "STATE"], priority="P1",
    steps=[
        Step(name="cap12-block", method="POST",
             path="/iam/v1/users/{{ceremonyCapBlockedUserId}}:block", body={}, auth=HA2,
             test_script=[*assert_status(200), *save_from_response("j.id", "cap12BlockOpId")]),
        _poll("cap12BlockOpId", HA2),
        _grant("cap12-grant-blocked", M, "{{ceremonyCapBlockedUserId}}", tests=[
            *_pair(400, CODE_FAILED_PRECONDITION, "CAP-12 blocked"),
            *_message("'User ' + " + _env("ceremonyCapBlockedUserId") + " + ' is blocked'", "CAP-12 blocked"),
        ]),
        *confirmed_invitation(
            Step(name="cap12-invite-pending", method="POST", path="/iam/v1/users:invite",
                 pre_script=[
                     "const __dom = (pm.environment.get('ceremonyCapTargetEmail') || '').split('@')[1] || '';",
                     "pm.environment.set('capPendingEmail', 'cap-pending-' + pm.variables.get('runId') + '@' + __dom);",
                 ],
                 body={"accountId": "{{ceremonyCapAdminAccountId}}", "email": "{{capPendingEmail}}"},
                 auth=HA2,
                 test_script=[
                     *assert_status(200),
                     *save_from_response("j.id", "cap12InviteOpId"),
                 ]),
            _poll("cap12InviteOpId", HA2), op_var="cap12InviteOpId", result_var="capPendingUserId",
        ),
        _grant("cap12-grant-pending", M, "{{capPendingUserId}}", tests=[
            *_pair(400, CODE_FAILED_PRECONDITION, "CAP-12 pending"),
            *_message("'User ' + " + _env("capPendingUserId") + " + ' is not active'", "CAP-12 pending"),
        ]),
        *confirmed_creation(
            Step(name="cap12-sa-create", method="POST", path="/iam/v1/serviceAccounts",
                 body={"accountId": "{{ceremonyCapAdminAccountId}}", "name": "cap-sva-off-{{runId}}"},
                 auth=HA2,
                 test_script=[
                     *assert_status(200),
                     *save_from_response("j.id", "cap12SaOpId"),
                 ]),
            _poll("cap12SaOpId", HA2), op_var="cap12SaOpId", result_var="capSvaOffId",
        ),
        *_cap12_disable_steps(),
        _list("cap12-list", M, [
            "pm.test('ни одной выдачи barred-субъектам', () => {",
            "  const ids = pm.response.json().admins.map(a => a.subjectId);",
            "  ['ceremonyCapBlockedUserId', 'capPendingUserId', 'capSvaOffId'].forEach(k =>",
            "    pm.expect(ids, k).to.not.include(pm.environment.get(k)));",
            "});",
        ]),
        _grant("cap12-twin-target", M, TARGET, tests=_op_ok("CAP-12 близнец target")),
        _grant("cap12-twin-sva", M, SVA_TARGET, subject_type="SERVICE_ACCOUNT",
               tests=_op_ok("CAP-12 близнец sva-target")),
        _cleanup_target("cap12", auth=M),
        _revoke("cap12-cleanup-revoke-sva", M, SVA_TARGET, query="?subjectType=SERVICE_ACCOUNT",
                tests=_op_ok("CAP-12 уборка: sva-target снят")),
        Step(name="cap12-cleanup-unblock", method="POST",
             path="/iam/v1/users/{{ceremonyCapBlockedUserId}}:unblock", body={}, auth=HA2,
             test_script=[*assert_status(200), *save_from_response("j.id", "cap12UnblockOpId")]),
        _poll("cap12UnblockOpId", HA2),
        Step(name="cap12-cleanup-delete-pending", method="DELETE",
             path="/iam/v1/users/{{capPendingUserId}}", auth=HA2,
             test_script=[*assert_status(200), *save_from_response("j.id", "cap12DelUserOpId")]),
        _poll("cap12DelUserOpId", HA2),
        Step(name="cap12-cleanup-delete-sva-off", method="DELETE",
             path="/iam/v1/serviceAccounts/{{capSvaOffId}}", auth=HA2,
             test_script=[*assert_status(200), *save_from_response("j.id", "cap12DelSaOpId")]),
        _poll("cap12DelSaOpId", HA2),
    ],
))

CASES.append(Case(
    id="CAP-13-REVOKE-NON-ADMIN",
    title="Снятие того, кто администратором не является, — 404/5 с текстом; снятие активной выдачи — успех",
    classes=["NEG"], priority="P1",
    steps=[
        _revoke("cap13-revoke-non-admin", M, TARGET, tests=[
            *_pair(404, CODE_NOT_FOUND, "CAP-13"),
            *_message("'User ' + " + _env("ceremonyCapTargetUserId") + " + ' is not an active cluster admin'", "CAP-13"),
        ]),
        _grant("cap13-twin-grant", M, TARGET, tests=_op_ok("CAP-13 близнец: назначение")),
        _revoke("cap13-twin-revoke", M, TARGET, tests=_op_ok("CAP-13 близнец: снятие активной выдачи")),
    ],
))

CASES.append(Case(
    id="CAP-14-NO-SELF-REVOKE",
    title="h-admin/2 не снимает себя — 400/9 `cannot revoke own cluster admin grant`; снимает target — успех",
    classes=["NEG", "STATE"], priority="P0",
    steps=[
        _grant("cap14-grant-target", HA2, TARGET, tests=_op_ok("CAP-14 первый шаг")),
        _revoke("cap14-self", HA2, "{{humanCapAdminUserId}}", tests=[
            *_pair(400, CODE_FAILED_PRECONDITION, "CAP-14"),
            *_message(_q("cannot revoke own cluster admin grant"), "CAP-14"),
        ]),
        _revoke("cap14-twin-revoke-target", HA2, TARGET, tests=_op_ok("CAP-14 близнец")),
        _list("cap14-list", HA2, [
            *_entries_for(_env("ceremonyCapTargetUserId"), "записи target нет", 0),
            *_entries_for(_env("humanCapAdminUserId"), "запись h-admin на месте", 1),
        ]),
    ],
))

CASES.append(Case(
    id="CAP-17-MACHINE-SUBJECT",
    title="Служебная учётка назначается и снимается тем же путём; без рода снятие — 400/3; несуществующая — 400/3",
    classes=["CRUD", "NEG"], priority="P1",
    steps=[
        _grant("cap17-grant-sva", M, SVA_TARGET, subject_type="SERVICE_ACCOUNT",
               tests=_op_ok("CAP-17 назначение")),
        _list("cap17-list-has", M, [
            *_entries_for(_env("ceremonyCapSvaTargetId"), "запись sva-target в перечне", 1),
            "pm.test('род записи — SERVICE_ACCOUNT', () => {",
            f"  const e = pm.response.json().admins.find(a => a.subjectId === {_env('ceremonyCapSvaTargetId')});",
            "  pm.expect(e.subjectType, JSON.stringify(e)).to.eql('SERVICE_ACCOUNT');",
            "});",
        ]),
        _revoke("cap17-revoke-without-kind", M, SVA_TARGET, tests=[
            *_pair(400, CODE_INVALID_ARGUMENT, "CAP-17 без subjectType"),
            *_field_violation("subject_id", "CAP-17 без subjectType"),
        ]),
        _revoke("cap17-revoke-sva", M, SVA_TARGET, query="?subjectType=SERVICE_ACCOUNT",
                tests=_op_ok("CAP-17 снятие")),
        _list("cap17-list-gone", M, _entries_for(_env("ceremonyCapSvaTargetId"), "после снятия записи нет", 0)),
        _grant("cap17-ghost-sva", M, GHOST_SVA, subject_type="SERVICE_ACCOUNT", tests=[
            *_pair(400, CODE_INVALID_ARGUMENT, "CAP-17 несуществующая"),
            *_message(_q(f"ServiceAccount {GHOST_SVA} not found"), "CAP-17 несуществующая"),
        ]),
    ],
))

# ---------------------------------------------------------------------------
# Класс C
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="CAP-20-ONE-WRITE-PATH",
    title="Назначенное публичным путём видно публичным перечнем; повторное назначение после снятия — тот же id",
    classes=["CRUD", "IDM"], priority="P1",
    steps=[
        _grant("cap20-grant", M, TARGET, tests=_op_ok("CAP-20 назначение")),
        _list("cap20-list", M, [
            *_entries_for(_env("ceremonyCapTargetUserId"), "запись target видна", 1),
            *_target_grant("cap20GrantId", capture=True),
        ]),
        _revoke("cap20-revoke", M, TARGET, tests=_op_ok("CAP-20 снятие")),
        _list("cap20-list-gone", M, _entries_for(_env("ceremonyCapTargetUserId"), "после снятия записи нет", 0)),
        _grant("cap20-regrant", M, TARGET, tests=_op_ok("CAP-20 повторное назначение")),
        _list("cap20-grant-after", M, _target_grant("cap20GrantId")),
        _cleanup_target("cap20", auth=M),
    ],
))


def _routing_miss(label):
    """Промах маршрутизатора фронта: 404, JSON, `code = 5`, `message = "Not Found"`."""
    return [
        *assert_status(404),
        f"pm.test({_q(label + ': промах маршрутизатора, а не ответ владельца')}, () => {{",
        "  pm.expect(pm.response.headers.get('Content-Type') || '', 'Content-Type').to.include('application/json');",
        "  const j = pm.response.json();",
        "  pm.expect(j.code, JSON.stringify(j)).to.eql(5);",
        "  pm.expect(j.message, JSON.stringify(j)).to.eql('Not Found');",
        "});",
    ]


CASES.append(Case(
    id="CAP-21-FRONT-SEPARATION",
    title="Внутренний путь на публичном фронте и публичный на внутреннем — промах маршрутизатора; публичный на публичном — обслужен, внутренний на внутреннем — отказ владельца",
    classes=["SEC", "NEG"], priority="P0",
    steps=[
        Step(name="cap21-internal-path-on-public", method="GET",
             path="/iam/v1/internal/cluster/admins", auth=M,
             test_script=_routing_miss("CAP-21 внутренний путь на публичном фронте")),
        Step(name="cap21-public-path-on-internal", method="GET", path=ADMINS, auth=M,
             pre_script=require_env_url("ownInternalRestBaseUrl", ADMINS, _INTERNAL_WHY),
             test_script=_routing_miss("CAP-21 публичный путь на внутреннем фронте")),
        _list("cap21-twin-public-on-public", M),
        Step(name="cap21-twin-internal-on-internal", method="GET",
             path="/iam/v1/internal/cluster/admins", auth=M,
             pre_script=require_env_url("ownInternalRestBaseUrl", "/iam/v1/internal/cluster/admins",
                                        _INTERNAL_WHY),
             test_script=[
                 # Внутренний путь на СВОЁМ фронте доходит до владельца, и ответ
                 # владельца — отказ круга края (Р8, З22 приёмки): хоп фронта
                 # краем не становится. Утверждается сам отказ — код, текст и
                 # причина, — а не «что-нибудь, кроме промаха маршрутизатора»:
                 # такое утверждение зеленело бы и на обслуживании (`200`),
                 # которого этот путь давать не вправе.
                 *assert_scoped_authz_deny(INTERNAL_LIST_ACTION, scope="cluster"),
                 *_message(_q("permission denied"), "CAP-21 близнец, внутренний путь на внутреннем фронте"),
                 # Отказал ВНУТРЕННИЙ глагол, а не публичный близнец того же
                 # действия: `fqn` — функция метода (deny_details.go), и только
                 # он различает два глагола с общим правом.
                 "pm.test('CAP-21 близнец: отказ назван внутренним глаголом', () => {",
                 "  const j = pm.response.json();",
                 "  const info = (j.details || []).find(d => (d['@type'] || '').includes('ErrorInfo'));",
                 "  pm.expect(info, JSON.stringify(j)).to.be.an('object');",
                 f"  pm.expect((info.metadata || {{}}).fqn, JSON.stringify(j)).to.eql({_q(INTERNAL_LIST_FQN)});",
                 "});",
                 # Отказал КРУГ КРАЯ, а не порог уверенности позади него. Оба
                 # отказа — `403 AUTHZ_DENIED` с тем же текстом; различает их
                 # следующий шаг: у отказа порога он `authz.step_up`, и совет
                 # «запросите право» тогда не прикладывается (deny_details.go).
                 # Измерено инъекцией: хоп, допущенный мимо круга края, получает
                 # отказ порога, и без этого утверждения набор зеленел бы на нём.
                 "pm.test('CAP-21 близнец: отказ круга края, а не порога уверенности', () => {",
                 "  const j = pm.response.json();",
                 "  const types = (j.details || [])",
                 "    .filter(d => (d['@type'] || '').includes('PreconditionFailure'))",
                 "    .flatMap(d => (d.violations || []).map(v => v.type));",
                 "  pm.expect(types, JSON.stringify(j)).to.eql(['authz.grant_required']);",
                 "});",
             ]),
    ],
))


# Все шаги, кроме адресованных кейсом (внутренний фронт CAP-21), — на
# собственный публичный фронт службы (e2e-flow.md §7а).
CASES = address_own_front(CASES, "собственный публичный REST-фронт службы — поверхность "
                                 "публичного близнеца ClusterService")
