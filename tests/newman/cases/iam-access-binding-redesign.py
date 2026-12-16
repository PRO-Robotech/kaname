# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Case-set для AccessBindingService — IAM-1 REDESIGN (authz-core: scope+target+revoke).

Покрывает tenant-facing редизайн AccessBinding (docs/specs/sub-phase-IAM-1-tenancy-
authz-core-acceptance.md, F7/F8/F9/F10/F11). Собственный публичный REST-фронт
службы (`address_own_front`, e2e-flow.md §7а); мутации →
IAM Operation (id-prefix `iop`).

Трассировка IAM-1-NN (verifies-аннотация в title):
  F7 scope-anchor rename resourceType/Id→scopeType(dotted)/scopeId; immutable (18/19) ·
     [scopeType prefix-derivation IAM-1-18/20 — PHASE-0-GATED B3, scopeType сейчас ОБЯЗАТЕЛЕН] ·
  F8 target REQUIRED (allInScope{} | resources[ResourceRef{type,id}], без name; тип — живой в
     каталоге платформы, kaname#904); no-target → INVALID_ARGUMENT; тип без живой строки
     каталога → INVALID_ARGUMENT; RoleCoversType (21/22/23/24) ·
  F9 3 sync-гейта (scope-XOR/IsRoleAssignable/RoleCoversType) первыми стейтментами до Operation;
     malformed scopeId; missing anchor (24/25/26) ·
  F10 Delete=hard (Get→existence-hide 403/404) / :revoke=soft (status REVOKED, revokedAt);
      re-grant после revoke → новая ACTIVE-строка; идентичный при ACTIVE → ALREADY_EXISTS (27/28/29) ·
  F11 List format-validate ДО authz (garbage token/pageSize>1000 → 400); whitelist-filter
      subject/role/scope/scopeId; unknown key → 400 (32).

Техники (testing-product-coach): ECP (scope-tier класс; target allInScope vs per-object),
decision-table (roleTier×scopeAnchor → assignable; roleRules×targetType → covers), BVA
(pageSize 1000/1001, pageToken garbage), state-transition (Operation done; ACTIVE→REVOKED
terminal; immutable-scope на Update; hard-delete gone), error-guessing (no-target, unknown
resource-type, malformed scopeId, re-grant race), conformance (scopeType dotted, target
двойная вложенность resources.resources[], ResourceRef без name, existence-hide byte-parity).

Дисциплина (testing.md): read-your-writes → retry_until_authorized / get_until_gone на
ПЕРВЫЙ доступ к своему свежему binding; async op-poll с задержкой; negatives (no-target,
unknown-type, gate-FP, malformed) НЕ оборачиваются; authz-first → oneOf([400,403,404]) где
gateway scope_extractor короткозамыкает недоступный/absent target; per-case self-seed
свежей custom-роли (run-unique tuple → нет UNIQUE-коллизии на повторном прогоне) + cleanup.

Grounded в landed-коде (internal/apps/kaname/api/access_binding):
  delta_input.go:27 target required · :47 unknown target type · :63 scopeType required ·
  structural_gates.go:73 IsRoleAssignable · :100 RoleCoversType · :144 invalid scope id ·
  update.go:56-75 immutable per-field · revoke.go status REVOKED+revokedAt · get.go:63
  existence-hide 403 on Delete-gone · handler.go:236/240/259 List format-before-authz + whitelist.
"""

# ДОМ МОДУЛЯ — репозиторий его ПРЕДМЕТА (e2e-flow.md §7а, решение владельца
# 2026-09-12). Сверяется с деревом гейтом `scripts/case_home_test.py`: домены
# выводятся из REST-путей этого же модуля, и объявление обязано с ними сходиться.
HOME = "kaname"

CASES = []

# System-role ids (deterministic seed). SYS_ADMIN rules cover `*.*.*` (covers any
# target type); SYS_VIEW is read-only. Custom roles are self-seeded per-case for
# tier control + run-unique grant tuples.
SYS_VIEW = "rol1bda80f2be4d3658e"
SYS_ADMIN = "rol21232f297a57a5a74"

# A well-formed compute.instance target id (existence is NOT checked by IAM — target
# ResourceRef is a graceful-dangling cross-DB soft-ref; only the type is validated — against
# the LIVE platform catalog, kaname#904). {{runId}} keeps the (subject,role,scope,target)
# tuple run-unique.
_TGT_INSTANCE = {"type": "compute.instance", "id": "ins-rdacb{{runId}}"}


def assert_iam_op():
    return [
        "pm.test('IAM Operation envelope (iop)', () => {",
        "  const j = pm.response.json();",
        "  pm.expect(j.id, 'operation.id must start with iop').to.match(/^iop[a-z0-9]+$/);",
        "  pm.expect(j.done, 'operation.done present').to.be.a('boolean');",
        "});",
    ]


def _seed_role(suffix, save_var, tier_type="iam.account", tier_id="{{accountAId}}", rules=None):
    """Create a fixture role and capture its committed id after at most one confirmed rollback."""
    if rules is None:
        rules = [{"module": "compute", "resources": ["instance"], "verbs": ["get", "list", "update"]}]
    create_name = f"seed-role-{suffix}"
    op_var = save_var + "OpId"
    create = Step(name=create_name, method="POST", path="/iam/v1/roles",
             body={"name": f"rdacbr{suffix}{{{{runId}}}}",
                   "definitionTier": {"tierType": tier_type, "tierId": tier_id},
                   "rules": rules},
             auth="jwtAccountAdminA",
             pre_script=[f"pm.environment.unset({js_str(op_var)});",
                         f"pm.environment.unset({js_str(save_var)});"],
             test_script=[*assert_status(200), "if (pm.response.code !== 200) return;",
                          *assert_iam_op(), *save_from_response("j.id", op_var)])
    completion = assert_op_success(op_var=op_var, retry_unapplied_to=create_name)
    completion.test_script += [
        "if (!(j.done === true && j.response && !j.error)) return;",
        *save_from_response("j.response.id", save_var),
    ]
    return [create, completion]


def _cleanup_role(save_var, name="cleanup-role"):
    # Best-effort teardown: the DELETE may legitimately be refused (403/404) for a
    # role another suite already removed, in which case there is no Operation to
    # poll — required=False so a teardown detail is not reported as a defect of the
    # case under test. (`opId` is cleared before every capture, so an empty value
    # here means exactly "this DELETE returned nothing", never a stale id.)
    return [Step(name=name, method="DELETE", path="/iam/v1/roles/{{" + save_var + "}}",
                 auth="jwtAccountAdminA", test_script=[*save_from_response("j.id", "opId")]),
            poll_operation_until_done(required=False)]


def _acb_body(role_var, target, scope_type="iam.account", scope_id="{{accountAId}}",
              subj="{{userNOBId}}"):
    b = {"subjectType": "user", "subjectId": subj, "roleId": "{{" + role_var + "}}"}
    if scope_type is not None:
        b["scopeType"] = scope_type
    b["scopeId"] = scope_id
    if target is not None:
        b["target"] = target
    return b


def _create_binding(name, body, save_var, *, retry_before_operation=False):
    assertions = [*assert_iam_op(), *save_from_response("j.id", "opId"),
                  *save_from_response("j.metadata && j.metadata.accessBindingId", save_var)]
    if retry_before_operation:
        # A fixture for a later operation may replay KN-RTX-02 before acceptance.
        create = retry_binding_create_before_operation(
            name, body, "jwtAccountAdminA",
            [*assert_status(200), "if (pm.response.code !== 200) return;", *assertions],
            pre_script=["pm.environment.unset('opId');", f"pm.environment.unset({js_str(save_var)});"],
            retry_cap=1,
        )
    else:
        create = Step(name=name, method="POST", path="/iam/v1/accessBindings", body=body,
                      auth="jwtAccountAdminA", test_script=[*assert_status(200), *assertions])
    return [create, poll_operation_until_done(), assert_op_success()]


def _cleanup_binding(save_var, name="cleanup-binding"):
    # Best-effort teardown — see _cleanup_role.
    return [Step(name=name, method="DELETE", path="/iam/v1/accessBindings/{{" + save_var + "}}",
                 auth="jwtAccountAdminA", test_script=[*save_from_response("j.id", "opId")]),
            poll_operation_until_done(required=False)]


# ===========================================================================
# F7 + F8 — scopeType/scopeId + target.allInScope (IAM-1-18/21)
# ===========================================================================

CASES.append(Case(
    id="IAM-ACB-RD-CR-SCOPE-ALLINSCOPE-OK",
    title="IAM-1-18/21: Create scopeType=iam.account, scopeId=accountA, target.allInScope{} → op → "
          "Get: scopeType=='iam.account', scopeId==accountA, target.allInScope задан; ответ НЕ несёт "
          "resourceType/resourceId (имя 'resource' отдано target'у — единственная scope-проекция)",
    classes=["CRUD", "CONF"],
    priority="P0",
    steps=[
        *_seed_role("as", "rdRoleAs"),
        *_create_binding("cr-allinscope", _acb_body("rdRoleAs", {"allInScope": {}}), "rdAcbAs"),
        retry_until_authorized(Step(
            name="get-allinscope",
            method="GET",
            path="/iam/v1/accessBindings/{{rdAcbAs}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('scopeType dotted iam.account', () => pm.expect(pm.response.json().scopeType).to.eql('iam.account'));",
                "pm.test('scopeId == accountA', () => pm.expect(pm.response.json().scopeId).to.eql(pm.environment.get('accountAId')));",
                "pm.test('target.allInScope present', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.target, JSON.stringify(j)).to.be.an('object');",
                "  pm.expect(j.target.allInScope, JSON.stringify(j.target)).to.be.an('object');",
                "});",
                "pm.test('no resourceType/resourceId on wire (F7 rename)', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j).to.not.have.property('resourceType');",
                "  pm.expect(j).to.not.have.property('resourceId');",
                "});",
            ],
        )),
        Step(
            name="list-allinscope-operations",
            method="GET",
            path="/iam/v1/accessBindings/{{rdAcbAs}}/operations?pageSize=10",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('binding operations include the completed create', () => {",
                "  const operations = pm.response.json().operations;",
                "  const createId = pm.environment.get('opId');",
                "  pm.expect(createId).to.be.a('string').and.to.match(/^iop[a-z0-9]+$/);",
                "  pm.expect(operations).to.be.an('array');",
                "  const create = operations.find(operation => operation.id === createId);",
                "  pm.expect(create).to.be.an('object');",
                "  pm.expect(create.done).to.eql(true);",
                "});",
            ],
        ),
        Step(
            name="list-account-assignable-roles",
            method="GET",
            # Include the fresh account role after the seeded system-role catalog.
            path="/iam/v1/accessBindings:listAssignableRoles?scopeType=iam.account&scopeId={{accountAId}}"
                 "&resourceType=account&resourceId={{accountAId}}&pageSize=1000",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('assignable roles include the seeded account role', () => {",
                "  const roles = pm.response.json().roles;",
                "  const roleId = pm.environment.get('rdRoleAs');",
                "  pm.expect(roleId).to.be.a('string').and.to.match(/^rol[a-z0-9]+$/);",
                "  pm.expect(roles).to.be.an('array');",
                "  const role = roles.find(candidate => candidate.roleId === roleId);",
                "  pm.expect(role).to.be.an('object');",
                "  pm.expect(role.scopeGroup).to.eql('ACCOUNT');",
                "});",
            ],
        ),
        *_cleanup_binding("rdAcbAs"),
        *_cleanup_role("rdRoleAs"),
    ],
))


CASES.append(Case(
    id="IAM-ACB-RD-CR-TARGET-RESOURCES-OK",
    title="IAM-1-21/23: Create target.resources=[ResourceRef{compute.instance, ins-…}] (per-object, "
          "role covers *) → op → Get target.resources.resources[0].type=='compute.instance', id совпал, "
          "БЕЗ поля name (ResourceRef — пара {type,id})",
    classes=["CRUD", "CONF"],
    priority="P1",
    steps=[
        # Self-seed a custom account-tier role that COVERS compute.instance (so RoleCoversType
        # gate-3 passes) and is grantable by jwtAccountAdminA on accountA.
        *_seed_role("po", "rdRolePo"),
        *_create_binding(
            "cr-perobj",
            _acb_body("rdRolePo", {"resources": {"resources": [dict(_TGT_INSTANCE)]}}),
            "rdAcbPo",
        ),
        retry_until_authorized(Step(
            name="get-perobj",
            method="GET",
            path="/iam/v1/accessBindings/{{rdAcbPo}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('target.resources.resources[0] is compute.instance ResourceRef', () => {",
                "  const j = pm.response.json();",
                "  const refs = ((j.target||{}).resources||{}).resources||[];",
                "  pm.expect(refs.length, JSON.stringify(j.target)).to.be.above(0);",
                "  pm.expect(refs[0].type).to.eql('compute.instance');",
                "  pm.expect(refs[0].id, JSON.stringify(refs[0])).to.include('ins-rdacb');",
                "  pm.expect(refs[0]).to.not.have.property('name');",
                "});",
            ],
        )),
        *_cleanup_binding("rdAcbPo"),
        *_cleanup_role("rdRolePo"),
    ],
))


# ===========================================================================
# F8 — target REQUIRED + тип из живого каталога (IAM-1-22/23, kaname#904)
# ===========================================================================

CASES.append(Case(
    id="IAM-ACB-RD-CR-NO-TARGET-NEG",
    title="IAM-1-22: Create БЕЗ target (ни resources, ни allInScope) → sync 400 INVALID_ARGUMENT "
          "'target is required; use target.allInScope{} to grant all objects under the anchor' "
          "(least-privilege spine — самый широкий грант только явным allInScope opt-in)",
    classes=["NEG"],
    priority="P0",
    steps=[
        *_seed_role("nt", "rdRoleNt"),
        Step(
            name="cr-no-target",
            method="POST",
            path="/iam/v1/accessBindings",
            body=_acb_body("rdRoleNt", None),  # target omitted
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('target required text', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.include('target is required; use target.allInScope{}'));",
            ],
        ),
        *_cleanup_role("rdRoleNt"),
    ],
))


CASES.append(Case(
    id="IAM-ACB-RD-CR-TARGET-UNKNOWN-TYPE-NEG",
    title="IAM-1-23: target.resources=[{type:'unknown.thing',id}] (типа нет в живом каталоге платформы) → "
          "sync 400 INVALID_ARGUMENT 'Illegal argument target.resources[].type' (тип судит живой каталог)",
    classes=["NEG"],
    priority="P1",
    steps=[
        # The target type is judged against the LIVE catalog snapshot as the FIRST statement of
        # the Create use-case (kaname#904), before it reads the role or checks authority — so a
        # plain existing roleId (SYS_VIEW) and a valid dotted scopeType suffice to reach it.
        Step(
            name="cr-unknown-type",
            method="POST",
            path="/iam/v1/accessBindings",
            body={"subjectType": "user", "subjectId": "{{userNOBId}}", "roleId": SYS_VIEW,
                  "scopeType": "iam.account", "scopeId": "{{accountAId}}",
                  "target": {"resources": {"resources": [{"type": "unknown.thing", "id": "x"}]}}},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('unknown target type text', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.include('Illegal argument target.resources[].type'));",
            ],
        ),
    ],
))


# kaname#1004, приёмка `access-target-object-id-follows-the-object-grammar.md`, DoD п.3 — край
# ATI-02 (и строки «перевод строки» ATI-03). Отрицание и близнец различаются ровно хвостом
# идентификатора «перевод строки + `compute.instance:<id>-2`»: одна строка идентификатора не
# выдаёт себя за два объекта. Текст отказа — ATI-02 дословно: негодный элемент один, позиция
# [0], склейки отказов нет.
_ATI02 = ("Illegal argument target.resources[0].id (not a valid object id: space, tab, newline, "
          "'#' and ':' are not allowed)")

CASES.append(Case(
    id="IAM-ACB-RD-CR-TARGET-OBJECT-ID-GRAMMAR-NEG",
    title="kaname#1004 ATI-02: target.resources=[{compute.instance, id с переводом строки и вторым "
          "двоеточием}] → sync 400 INVALID_ARGUMENT, текст ATI-02 дословно; близнец — тот же "
          "идентификатор без хвоста → op done=true без error",
    classes=["NEG"],
    priority="P1",
    steps=[
        *_seed_role("og", "rdRoleOg"),
        Step(
            name="cr-object-id-newline",
            method="POST",
            path="/iam/v1/accessBindings",
            body=_acb_body("rdRoleOg", {"resources": {"resources": [
                {"type": "compute.instance",
                 "id": "ins-rdacb{{runId}}\ncompute.instance:ins-rdacb{{runId}}-2"}]}}),
            auth="jwtAccountAdminA",
            test_script=[
                # Сборка без проверки формы примет вызов и заведёт выдачу. Её id берётся
                # только с принятого ответа, чтобы уборка ниже сняла и её.
                "pm.environment.unset('rdAcbOgLeak');",
                "try {",
                "  const j = pm.response.json();",
                "  if (pm.response.code === 200 && j.metadata && j.metadata.accessBindingId) {",
                "    pm.environment.set('rdAcbOgLeak', String(j.metadata.accessBindingId));",
                "  }",
                "} catch (e) {}",
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                *assert_refusal_message(_ATI02, "ATI-02 refusal text verbatim"),
            ],
        ),
        *_create_binding(
            "cr-object-id-twin",
            _acb_body("rdRoleOg", {"resources": {"resources": [
                {"type": "compute.instance", "id": "ins-rdacb{{runId}}"}]}}),
            "rdAcbOg",
        ),
        *_cleanup_binding("rdAcbOg"),
        Step(name="cleanup-binding-accepted-negative", method="DELETE",
             path="/iam/v1/accessBindings/{{rdAcbOgLeak}}", auth="jwtAccountAdminA",
             pre_script=[
                 "// Выдача отрицания есть, только если сборка его приняла.",
                 "if (!pm.environment.get('rdAcbOgLeak')) { pm.execution.skipRequest(); }",
             ],
             test_script=[*save_from_response("j.id", "opId")]),
        poll_operation_until_done(required=False),
        *_cleanup_role("rdRoleOg"),
    ],
))


# Т1 приёмки `access-target-names-live-catalog-types.md` (Р3) дословно: префикс до
# скобки — прежний текст, продление называет адрес перечня годных типов.
def _t1(typ):
    return ('Illegal argument target.resources[].type "' + typ + '" (not a live entry of the platform '
            'resource catalog; grantable types are published by GET /iam/v1/permissionCatalog)')


_TGT_ADDRESS_POOL = {"type": "vpc.addressPool", "id": "ap1"}
_POOL_RULES = [{"module": "vpc", "resources": ["addressPool"], "verbs": ["get"]}]


CASES.append(Case(
    id="IAM-ACB-RD-CR-TARGET-LIVE-CATALOG-OK",
    title="ATC-E1 (kaname#904, verifies https://github.com/PRO-Robotech/kaname/issues/904): "
          "target.resources=[{vpc.addressPool, ap1}] — тип живой в каталоге платформы, вне прежнего "
          "закрытого перечня → 200 Operation → done без error; GET отдаёт цель дословно",
    classes=["CRUD", "CONF"],
    priority="P1",
    steps=[
        *_seed_role("lc", "rdRoleLc", rules=_POOL_RULES),
        *_create_binding(
            "cr-live-catalog",
            _acb_body("rdRoleLc", {"resources": {"resources": [dict(_TGT_ADDRESS_POOL)]}}),
            "rdAcbLc",
        ),
        retry_until_authorized(Step(
            name="get-live-catalog",
            method="GET",
            path="/iam/v1/accessBindings/{{rdAcbLc}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('target.resources verbatim [{vpc.addressPool, ap1}]', () => {",
                "  const j = pm.response.json();",
                "  const refs = ((j.target||{}).resources||{}).resources||[];",
                "  pm.expect(refs, JSON.stringify(j.target)).to.eql([{type: 'vpc.addressPool', id: 'ap1'}]);",
                "});",
            ],
        )),
        *_cleanup_binding("rdAcbLc"),
        *_cleanup_role("rdRoleLc"),
    ],
))


CASES.append(Case(
    id="IAM-ACB-RD-CR-TARGET-MISSPELLED-TYPE-NEG",
    title="ATC-E2 (kaname#904, verifies https://github.com/PRO-Robotech/kaname/issues/904): "
          "тот же запрос с типом 'vpc.address_pool' (опечатка написания) → sync 400, code 3, message — "
          "Т1 дословно с адресом перечня GET /iam/v1/permissionCatalog",
    classes=["NEG"],
    priority="P1",
    steps=[
        *_seed_role("lm", "rdRoleLm", rules=_POOL_RULES),
        Step(
            name="cr-misspelled-type",
            method="POST",
            path="/iam/v1/accessBindings",
            body=_acb_body("rdRoleLm", {"resources": {"resources": [{"type": "vpc.address_pool", "id": "ap1"}]}}),
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('T1 verbatim', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.eql("
                + js_str(_t1("vpc.address_pool")) + "));",
            ],
        ),
        *_cleanup_role("rdRoleLm"),
    ],
))


# ===========================================================================
# F7 — scopeType required (pre-Phase-0; prefix-derivation B3-gated) (IAM-1-18/26)
# ===========================================================================

CASES.append(Case(
    id="IAM-ACB-RD-CR-SCOPETYPE-REQUIRED-NEG",
    title="IAM-1-18: scopeType опущен → sync 400 'scopeType is required'; bare 'account' (не dotted) → "
          "sync 400 'Illegal argument scopeType' (pre-Phase-0 scopeType ОБЯЗАТЕЛЕН и dotted — "
          "prefix-derivation B3-gated)",
    classes=["NEG"],
    priority="P1",
    steps=[
        *_seed_role("st", "rdRoleSt"),
        Step(
            name="cr-scopetype-missing",
            method="POST",
            path="/iam/v1/accessBindings",
            body=_acb_body("rdRoleSt", {"allInScope": {}}, scope_type=None),  # scopeType omitted
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                # Дословно: владелец пишет `scopeType` смешанным регистром, и приведение
                # регистра не различало бы этого ни при каком ответе.
                "pm.test('scopeType required text', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.eql('scopeType is required'));",
            ],
        ),
        Step(
            name="cr-scopetype-bare",
            method="POST",
            path="/iam/v1/accessBindings",
            body=_acb_body("rdRoleSt", {"allInScope": {}}, scope_type="account"),  # bare, not dotted
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('Illegal argument scopeType text', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.include('Illegal argument scopeType'));",
            ],
        ),
        *_cleanup_role("rdRoleSt"),
    ],
))


# ===========================================================================
# F7 — scope/subjects immutable via Update (IAM-1-19)
# ===========================================================================

CASES.append(Case(
    id="IAM-ACB-RD-UP-SCOPE-IMMUTABLE-NEG",
    title="IAM-1-19: Update updateMask=[scopeId] → sync 400 'scopeId is immutable after AccessBinding."
          "Create'; updateMask=[subjects] → 'subjects is immutable…' (mutable-set = {deletionProtection,labels})",
    classes=["NEG"],
    priority="P1",
    steps=[
        *_seed_role("im", "rdRoleIm"),
        *_create_binding("cr-for-immutable", _acb_body("rdRoleIm", {"allInScope": {}}), "rdAcbIm",
                         retry_before_operation=True),
        # ОКНО ПРАВ НА СВЕЖЕЙ ВЫДАЧЕ ЗАКРЫВАЕТ ЧТЕНИЕ, А НЕ ПОВТОР ОТРИЦАНИЯ
        # (kaname#393): у правки цель проверки прав — сама выдача, и до
        # материализации её прав владельца шлюз ответил бы 403 вместо 400
        # предмета. Отрицание ниже уходит один раз и читается с первого ответа.
        retry_until_authorized(Step(
            name="get-for-immutable",
            method="GET",
            path="/iam/v1/accessBindings/{{rdAcbIm}}",
            auth="jwtAccountAdminA",
            test_script=[*assert_status(200)],
        )),
        Step(
            name="up-scopeid-immutable",
            method="PATCH",
            path="/iam/v1/accessBindings/{{rdAcbIm}}",
            # FieldMask → comma-separated STRING in proto3 JSON, not an array.
            # `scopeId` is not a field of UpdateAccessBindingRequest — the mask alone
            # drives the immutable-switch; a body key here would be discarded.
            body={"updateMask": "scopeId"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('scopeId immutable text', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.include('scopeId is immutable after AccessBinding.Create'));",
            ],
        ),
        Step(
            name="up-subjects-immutable",
            method="PATCH",
            path="/iam/v1/accessBindings/{{rdAcbIm}}",
            # FieldMask → comma-separated STRING in proto3 JSON, not an array.
            # `subjects` is not a field of UpdateAccessBindingRequest — the mask alone
            # drives the immutable-switch; a body key here would be discarded.
            body={"updateMask": "subjects"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('subjects immutable text', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.include('subjects is immutable after AccessBinding.Create'));",
            ],
        ),
        *_cleanup_binding("rdAcbIm"),
        *_cleanup_role("rdRoleIm"),
    ],
))


# ===========================================================================
# F9 — 3 sync structural gates first-statement (IAM-1-24/25/26)
# ===========================================================================

CASES.append(Case(
    id="IAM-ACB-RD-CR-ROLECOVERSTYPE-NEG",
    title="IAM-1-24: role покрывает только vpc.*, target.resources=[compute.instance] → sync "
          "FAILED_PRECONDITION 'role <id> does not grant verbs on compute.instance; target type must be "
          "covered by role.rules' (3-й sync-гейт RoleCoversType, ДО Operation)",
    classes=["NEG"],
    priority="P1",
    steps=[
        # vpc-only role (account-tier, assignable on accountA — gate-2 passes; gate-3 fails on compute type).
        *_seed_role("rc", "rdRoleRc",
                    rules=[{"module": "vpc", "resources": ["network"], "verbs": ["get", "list", "update"]}]),
        Step(
            name="cr-rolecoverstype",
            method="POST",
            path="/iam/v1/accessBindings",
            body=_acb_body("rdRoleRc", {"resources": {"resources": [dict(_TGT_INSTANCE)]}}),
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(9, "FAILED_PRECONDITION"),
                "pm.test('RoleCoversType text', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.include('does not grant verbs on compute.instance'));",
                "pm.test('actionable tail', () => pm.expect(pm.response.json().message||'').to.include('target type must be covered by role.rules'));",
            ],
        ),
        *_cleanup_role("rdRoleRc"),
    ],
))


CASES.append(Case(
    id="IAM-ACB-RD-CR-ROLE-NOTASSIGNABLE-NEG",
    title="IAM-1-25: project-tier роль (на projectA1) назначаемая на account-anchor accountA → sync "
          "FAILED_PRECONDITION 'is not assignable on iam.account:…; assign at … tier of this account' "
          "(2-й sync-гейт IsRoleAssignable — project-роль assignable только на своём проекте)",
    classes=["NEG"],
    priority="P1",
    steps=[
        # project-tier role → assignable ONLY on its own project; on the account anchor → not-assignable.
        *_seed_role("na", "rdRoleNa", tier_type="iam.project", tier_id="{{projectA1Id}}"),
        Step(
            name="cr-notassignable",
            method="POST",
            path="/iam/v1/accessBindings",
            body=_acb_body("rdRoleNa", {"allInScope": {}}, scope_type="iam.account", scope_id="{{accountAId}}"),
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(9, "FAILED_PRECONDITION"),
                "pm.test('IsRoleAssignable text', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.include('is not assignable on iam.account'));",
            ],
        ),
        *_cleanup_role("rdRoleNa"),
    ],
))


CASES.append(Case(
    id="IAM-ACB-RD-CR-SCOPEID-MALFORMED-NEG",
    title="IAM-1-26: malformed scopeId '!!!' → sync 400 INVALID_ARGUMENT 'invalid access binding scope "
          "id' (1-й sync-гейт corevalidate.ResourceID первым стейтментом); well-formed-но-нет anchor → "
          "NOT_FOUND/authz-first (tolerant 400|403|404)",
    classes=["NEG"],
    priority="P1",
    steps=[
        *_seed_role("mf", "rdRoleMf"),
        Step(
            name="cr-scopeid-malformed",
            method="POST",
            path="/iam/v1/accessBindings",
            body=_acb_body("rdRoleMf", {"allInScope": {}}, scope_type="iam.project", scope_id="!!!"),
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('invalid scope id text', () => pm.expect((pm.response.json().message||'').toLowerCase(), JSON.stringify(pm.response.json())).to.include('invalid access binding scope id'));",
            ],
        ),
        # Well-formed-but-nonexistent project anchor. NOT_FOUND per direct-read lane; but the
        # gateway scope_extractor can fail-closed 403 on an unresolvable target → authz-first
        # tolerance (never 200). NOT wrapped in a retry (negative).
        Step(
            name="cr-scopeid-missing-anchor",
            method="POST",
            path="/iam/v1/accessBindings",
            body=_acb_body("rdRoleMf", {"allInScope": {}}, scope_type="iam.project",
                           scope_id="prj00000000000missng"),
            auth="jwtAccountAdminA",
            test_script=[
                "pm.test('missing anchor rejected (authz-first tolerant), never 200', () => "
                "pm.expect(pm.response.code, JSON.stringify(pm.response.text())).to.be.oneOf([400, 403, 404]));",
            ],
        ),
        *_cleanup_role("rdRoleMf"),
    ],
))


# ===========================================================================
# F10 — Delete=hard / :revoke=soft; re-grant (IAM-1-27/28/29)
# ===========================================================================

CASES.append(Case(
    id="IAM-ACB-RD-DL-HARD-OK",
    title="IAM-1-27: Delete = физическое удаление → Get → gone (existence-hide 403 или 404). "
          "product-parity hard-delete (тот же смысл, что compute/vpc/nlb)",
    classes=["CRUD"],
    priority="P0",
    steps=[
        *_seed_role("dh", "rdRoleDh"),
        *_create_binding("cr-for-delete", _acb_body("rdRoleDh", {"allInScope": {}}), "rdAcbDh",
                         retry_before_operation=True),
        retry_until_authorized(Step(
            name="delete-hard",
            method="DELETE",
            path="/iam/v1/accessBindings/{{rdAcbDh}}",
            auth="jwtAccountAdminA",
            test_script=[*assert_status(200), *assert_iam_op(), *save_from_response("j.id", "opId")],
        )),
        poll_operation_until_done(),
        # Get after hard-delete → gone. get.go hides existence → 403 (or 404) — both accepted.
        get_until_gone("/iam/v1/accessBindings/{{rdAcbDh}}", "AccessBinding hard-deleted"),
        *_cleanup_role("rdRoleDh"),
    ],
))


_soft_revoke = retry_until_authorized(Step(
    name="revoke-soft",
    method="POST",
    path="/iam/v1/accessBindings/{{rdAcbRv}}:revoke",
    body={},
    auth="jwtAccountAdminA",
    pre_script=["pm.environment.unset('rdSoftRevokeOpId');"],
    test_script=[*assert_status(200), "if (pm.response.code !== 200) return;",
                 *assert_iam_op(), *save_from_response("j.id", "rdSoftRevokeOpId")],
))

CASES.append(Case(
    id="IAM-ACB-RD-REVOKE-SOFT-OK",
    title="IAM-1-28: :revoke = soft-revoke (POST …:revoke → Operation) → Get ВСЁ ЕЩЁ возвращает row "
          "со status=='REVOKED' (terminal), revokedAt° set (audit-retention — в отличие от Delete)",
    classes=["CRUD", "CONF"],
    priority="P0",
    steps=[
        *_seed_role("rv", "rdRoleRv"),
        *_create_binding("cr-for-revoke", _acb_body("rdRoleRv", {"allInScope": {}}), "rdAcbRv",
                         retry_before_operation=True),
        _soft_revoke,
        assert_op_success(auth="jwtAccountAdminA", op_var="rdSoftRevokeOpId",
            retry_unapplied_to=f"IAM-ACB-RD-REVOKE-SOFT-OK :: {_soft_revoke.name}"),
        # Row RETAINED with status REVOKED + revokedAt set (Get still returns it, unlike hard-delete).
        retry_until_authorized(Step(
            name="get-revoked-row",
            method="GET",
            path="/iam/v1/accessBindings/{{rdAcbRv}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('status == REVOKED (terminal)', () => pm.expect(pm.response.json().status, JSON.stringify(pm.response.json())).to.eql('REVOKED'));",
                "pm.test('revokedAt° set (audit-retention)', () => pm.expect(pm.response.json().revokedAt, JSON.stringify(pm.response.json())).to.be.a('string').and.not.empty);",
            ],
        )),
        *_cleanup_binding("rdAcbRv"),
        *_cleanup_role("rdRoleRv"),
    ],
))


def _rg_receipt(op_var, operation_type, expected_var, receipt_var, status, *, retry_unapplied_to=None):
    """Record the exact binding from the matching terminal Operation."""
    finish = assert_op_success(op_var=op_var, retry_unapplied_to=retry_unapplied_to)
    receipt = [
        "if (!(j.done === true && j.response && !j.error)) return;",
        f"const expected = pm.environment.get({js_str(expected_var)});",
        "const committed = pm.response.code === 200 &&",
        f"  j.id === pm.environment.get({js_str(op_var)}) && /^acb[a-z0-9]+$/.test(expected || '') &&",
        f"  j.metadata && j.metadata['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.{operation_type}Metadata' &&",
        "  j.metadata.accessBindingId === expected &&",
        "  j.response['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.AccessBinding' &&",
        f"  j.response.id === expected && j.response.status === {js_str(status)};",
        f"pm.test({js_str('RG: matching committed binding is ' + status)}, () => pm.expect(Boolean(committed)).to.eql(true));",
        f"if (committed) pm.environment.set({js_str(receipt_var)}, expected);",
    ]
    # The retry guard's expected ID is for the Operation. Scope the binding ID to the receipt.
    finish.test_script += ["{", *("  " + line for line in receipt), "}"] if retry_unapplied_to else receipt
    return [poll_operation_until_done(op_var=op_var), finish]


def _rg_create(name, save_var, *, after_revoke=False):
    body = _acb_body("rdRoleRg", {"allInScope": {}})
    op_var = save_var + "OpId"
    candidate_var = save_var + "Candidate"
    pre = [f"pm.environment.unset({js_str(var)});" for var in (op_var, candidate_var, save_var)]
    accepted = [
        *assert_status(200), "if (pm.response.code !== 200) return;",
        *assert_iam_op(), *save_from_response("j.id", op_var),
        *save_from_response("j.metadata && j.metadata.accessBindingId", candidate_var),
    ]
    if after_revoke:
        pre += [
            "const first = pm.environment.get('rdAcbRg1');",
            "if (!first || first !== pm.environment.get('rdAcbRgRevoked')) {",
            *report_then_skip("re-grant follows the committed revoke of the first binding",
                              "RG must revoke its original binding before submitting the same tuple again.",
                              indent="  "),
            "}",
        ]
        create = Step(name=name, method="POST", path="/iam/v1/accessBindings", body=body,
                      auth="jwtAccountAdminA", pre_script=pre, test_script=accepted)
    else:
        create = retry_binding_create_before_operation(
            name, body, "jwtAccountAdminA", accepted,
            pre_script=pre, retry_cap=1, reject_operation_metadata=True,
        )
    return [create, *_rg_receipt(op_var, "CreateAccessBinding", candidate_var, save_var, "ACTIVE")]


rg_cleanup_first = _cleanup_binding("rdAcbRg1", name="cleanup-binding-revoked")
rg_cleanup_second = _cleanup_binding("rdAcbRg2")
for cleanup in (rg_cleanup_first, rg_cleanup_second):
    cleanup[0].pre_script.append("pm.environment.unset('opId');")


_rg_revoke = retry_until_authorized(Step(
    name="rg-revoke",
    method="POST",
    path="/iam/v1/accessBindings/{{rdAcbRg1}}:revoke",
    body={},
    auth="jwtAccountAdminA",
    pre_script=["pm.environment.unset('rdAcbRgRevokeOpId');",
                "pm.environment.unset('rdAcbRgRevoked');"],
    test_script=[*assert_status(200), *save_from_response("j.id", "rdAcbRgRevokeOpId")],
))


CASES.append(Case(
    id="IAM-ACB-RD-REGRANT-AFTER-REVOKE-OK",
    title="IAM-1-29: после :revoke идентичный Create → новая ACTIVE-строка (новый acb-id; REVOKED слот "
          "не занимает — partial UNIQUE WHERE revoked_at IS NULL); тот же Create при уже-ACTIVE → "
          "Operation.error ALREADY_EXISTS (идемпотентность grant)",
    classes=["IDM", "EDGE"],
    priority="P1",
    steps=[
        *_seed_role("rg", "rdRoleRg"),
        *_rg_create("rg-cr1", "rdAcbRg1"),
        # revoke the first grant → frees the active-grant UNIQUE slot.
        _rg_revoke,
        *_rg_receipt("rdAcbRgRevokeOpId", "RevokeAccessBinding", "rdAcbRg1", "rdAcbRgRevoked", "REVOKED",
                     retry_unapplied_to=f"IAM-ACB-RD-REGRANT-AFTER-REVOKE-OK :: {_rg_revoke.name}"),
        # re-grant identical (subject,role,scope,target) → NEW ACTIVE row, new id.
        *_rg_create("rg-cr2", "rdAcbRg2", after_revoke=True),
        Step(
            name="rg-assert-new-id",
            method="GET",
            path="/iam/v1/accessBindings/{{rdAcbRg2}}",
            auth="jwtAccountAdminA",
            pre_script=[
                "// self-retry over read-your-writes (owner-tuple) window; assert distinct id.",
                "if (pm.environment.get('_rgStarted') !== pm.info.requestName) { pm.environment.set('_rgCount','0'); pm.environment.set('_rgStarted', pm.info.requestName); }",
            ],
            test_script=[
                "const _rc = parseInt(pm.environment.get('_rgCount')||'0',10);",
                f"if ([403,404].includes(pm.response.code) && _rc < 15) {{ pm.environment.set('_rgCount', String(_rc+1)); const _d=Date.now(); while(Date.now()-_d<400){{}} const _ipd1 = Date.now(); while (Date.now() - _ipd1 < 500) void 0; /* real inter-poll delay: cap 15 x 500ms ~= 7s budget (testing.md) */ pm.execution.setNextRequest(pm.info.requestName); return; }}",
                "pm.environment.unset('_rgCount'); pm.environment.unset('_rgStarted');",
                *assert_status(200),
                "pm.test('re-grant is a NEW ACTIVE row (distinct id, ACTIVE)', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.id).to.not.eql(pm.environment.get('rdAcbRg1'));",
                "  pm.expect(j.status).to.eql('ACTIVE');",
                "});",
            ],
        ),
        # identical Create while an ACTIVE row exists → op.error ALREADY_EXISTS.
        Step(
            name="rg-cr-dup-active",
            method="POST",
            path="/iam/v1/accessBindings",
            body=_acb_body("rdRoleRg", {"allInScope": {}}),
            auth="jwtAccountAdminA",
            pre_script=[
                "pm.environment.unset('opId');",
                "const first = pm.environment.get('rdAcbRg1');",
                "const second = pm.environment.get('rdAcbRg2');",
                "if (!first || !second || second === first) {",
                *report_then_skip("duplicate follows a committed distinct re-grant",
                                  "RG must commit a new active binding before testing the duplicate request.",
                                  indent="  "),
                "}",
            ],
            test_script=[*assert_status(200), *save_from_response("j.id", "opId")],
        ),
        # Вхождением, а не равенством: хвост зависит от того, разобралась ли
        # подсказка области («…granted to %s on %s» против «…granted to %s»), и
        # статически он не вычисляется. Утверждается при этом ВЕСЬ текст
        # владельца до подстановки, а не общая часть тона «already granted» (kacho#1748).
        assert_op_error(6, "ALREADY_EXISTS",
                        msg_text_contains="these permissions are already granted to {{userNOBId}}"),
        # Уборка снимает ОБЕ выдачи, а не только действующую. Отзыв — переход
        # состояния, а не удаление: строка `rdAcbRg1` остаётся с status=REVOKED как
        # запись о бывшей выдаче, и внешний ключ роли (ON DELETE RESTRICT) считает её
        # наравне с действующей. Освобождает ссылку только жёсткое удаление выдачи,
        # поэтому «отозвал» здесь не заменяет «убрал»: без этого шага удаление роли
        # получает законный отказ «role is in use by access bindings», а роль
        # переживает прогон. Свойство держит deploy/scripts/assert-teardown-frees-parent.py.
        *rg_cleanup_first,
        *rg_cleanup_second,
        *_cleanup_role("rdRoleRg"),
    ],
))


# ===========================================================================
# F11 — List format-validate BEFORE authz + whitelist-filter (IAM-1-32)
# ===========================================================================

CASES.append(Case(
    id="IAM-ACB-RD-LS-PAGETOKEN-GARBAGE-NEG",
    title="IAM-1-32: List ?pageToken=<garbage> → 400 INVALID_ARGUMENT (format-validate ДО listauthz "
          "empty-grant short-circuit — единый порядок format-validate → authz → repo)",
    classes=["NEG", "PAGE"],
    priority="P1",
    steps=[
        Step(
            name="ls-garbage-token",
            method="GET",
            path="/iam/v1/accessBindings?pageToken=%25%25%25not-base64%25%25%25",
            auth="jwtAccountAdminA",
            test_script=[*assert_status(400), *assert_grpc_code(3, "INVALID_ARGUMENT")],
        ),
    ],
))


CASES.append(Case(
    id="IAM-ACB-RD-LS-PAGESIZE-OVER-NEG",
    title="IAM-1-32: List ?pageSize=2000 (>1000) → 400 INVALID_ARGUMENT 'page_size must be in [0..1000]' "
          "(отвергается, НЕ clamp'ится)",
    classes=["NEG", "BVA", "PAGE"],
    priority="P1",
    steps=[
        Step(
            name="ls-pagesize-over",
            method="GET",
            path="/iam/v1/accessBindings?pageSize=2000",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                # the specific range text lives in details[].fieldViolations[].description
                # (top-level message is the generic 'invalid argument') → match the full body.
                "pm.test('page_size range text', () => pm.expect(JSON.stringify(pm.response.json()).toLowerCase(), pm.response.text()).to.include('page_size must be in [0..1000]'));",
            ],
        ),
    ],
))


# ОТРИЦАТЕЛЬНЫЙ page_size — вторая половина диапазона, и до сих пор её не отправлял
# НИКТО. Суффикс -NEG у соседнего кейса означает «негативная проба», а не
# «отрицательное значение»: единственный его шаг посылает 2000. Отрицательная граница
# при этом вела себя иначе, чем верхняя — она НЕ отвергалась: сужение int64→int32
# насыщало её в 0, а 0 в контракте значит «применить умолчание», поэтому вызывающий
# получал первую страницу и об этом не узнавал.
#
# Шесть полос ListBy* того же сервиса несли ту же дыру и в придачу отвечали на
# мусорную страницу кодом ПРАВ, а не кодом формата. Здесь их шагов нет намеренно:
# у этой сюиты нет переменной с чужим субъектом, а шаг с неподставленным
# `{{...}}` вернул бы 400 по РАЗБОРУ ссылки и зеленел бы, ничего не проверив.
# Транспортную границу всех шести держат пробы Go
# (.../access_binding/list_page_size_rejected_test.go).
CASES.append(Case(
    id="IAM-ACB-RD-LS-PAGESIZE-NEGATIVE-VALUE-NEG",
    title="IAM-1-32: pageSize=-1 → 400 INVALID_ARGUMENT "
          "'page_size must be in [0..1000]' (отвергается, НЕ схлопывается в 0)",
    classes=["NEG", "BVA", "PAGE"],
    priority="P1",
    steps=[
        Step(
            name="ls-pagesize-negative",
            method="GET",
            path="/iam/v1/accessBindings?pageSize=-1",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('page_size range text', () => pm.expect(JSON.stringify(pm.response.json()).toLowerCase(), pm.response.text()).to.include('page_size must be in [0..1000]'));",
            ],
        ),
        # Положительный контроль рядом: ГРАНИЦА диапазона обязана проходить. Без него
        # «стало 400 на всё» читалось бы как успех.
        Step(
            name="ls-pagesize-upper-boundary-ok",
            method="GET",
            path="/iam/v1/accessBindings?pageSize=1000",
            auth="jwtAccountAdminA",
            test_script=[*assert_status(200)],
        ),
    ],
))


CASES.append(Case(
    id="IAM-ACB-RD-LS-FILTER-UNKNOWN-KEY-NEG",
    title="IAM-1-32: List ?filter=bogus=\"x\" (ключ вне whitelist subject/role/scope/scopeId) → 400 "
          "INVALID_ARGUMENT (closed whitelist)",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="ls-filter-unknown-key",
            method="GET",
            path="/iam/v1/accessBindings?filter=bogus%3D%22x%22",
            auth="jwtAccountAdminA",
            test_script=[*assert_status(400), *assert_grpc_code(3, "INVALID_ARGUMENT")],
        ),
    ],
))


CASES.append(Case(
    id="IAM-ACB-RD-LS-FILTER-WHITELIST-OK",
    title="IAM-1-32: List whitelist-filter — ?filter=scopeId=\"accountA\" (retry-until-present) содержит "
          "свой свежий binding; ?filter=scope=\"iam.account\" → 200 (whitelist принимается)",
    classes=["CRUD", "CONF"],
    priority="P1",
    steps=[
        *_seed_role("lf", "rdRoleLf"),
        *_create_binding("cr-for-list", _acb_body("rdRoleLf", {"allInScope": {}}), "rdAcbLf",
                         retry_before_operation=True),
        poll_request_until_status(
            name="ls-filter-scopeid",
            method="GET",
            path="/iam/v1/accessBindings?filter=scopeId%3D%22{{accountAId}}%22&pageSize=1000",
            auth="jwtAccountAdminA",
            retry_predicate="(() => { const j = pm.response.json(); const id = pm.environment.get('rdAcbLf'); "
                            "return id && !((j.accessBindings)||[]).some(b => b.id === id); })()",
            test_script=[
                *assert_status(200),
                "pm.test('filter scopeId returns own fresh binding', () => {",
                "  const j = pm.response.json();",
                "  const id = pm.environment.get('rdAcbLf');",
                "  pm.expect(((j.accessBindings)||[]).some(b => b.id === id), JSON.stringify(j)).to.eql(true);",
                "});",
                "pm.test('all returned bindings match the scopeId filter', () => {",
                "  const j = pm.response.json();",
                "  const acc = pm.environment.get('accountAId');",
                "  for (const b of (j.accessBindings)||[]) pm.expect(b.scopeId).to.eql(acc);",
                "});",
            ],
        ),
        Step(
            name="ls-filter-scope-dotted",
            method="GET",
            path="/iam/v1/accessBindings?filter=scope%3D%22iam.account%22&pageSize=100",
            auth="jwtAccountAdminA",
            test_script=[*assert_status(200)],
        ),
        *_cleanup_binding("rdAcbLf"),
        *_cleanup_role("rdRoleLf"),
    ],
))

# Все шаги — на собственный публичный фронт службы (e2e-flow.md §7а; см. шапку).
CASES = address_own_front(CASES, "собственный публичный REST-фронт службы; без него у "
                                 "ресурса нет адреса на автономном стенде, и кейс "
                                 "проверял бы край платформы вместо предмета")
