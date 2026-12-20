# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Case-set для RoleService — IAM-1 REDESIGN (authz-core: definitionTier + catalog).

Покрывает tenant-facing редизайн Role (docs/specs/sub-phase-IAM-1-tenancy-authz-core-
acceptance.md, F4/F5/F6). Public :8080 через api-gateway; мутации → IAM Operation
(id-prefix `iop`). Compiled `permissions` — Internal-only (:9091 GetRoleCompiled, вне
black-box reach) → здесь проверяется public field-ABSENCE (two-projection tenant-side).

Трассировка IAM-1-NN (verifies-аннотация в title):
  F4 definitionTier{tierType,tierId} dotted; isSystem° derived (10) · XOR/empty-tierType
     neg (11) · [IAM-1-12 tierType prefix-derivation — PHASE-0-GATED B3, tierType сейчас
     ОБЯЗАТЕЛЕН → см. RESULTS] ·
  F5 compiled permissions[] НЕ на public Get/List (13); client-sent permissions[] reject +
     пустой rules[] reject (14) ·
  F6 canonical system-catalog view→edit→admin→owner first-in-order; edit.effectiveVerbs°
     включает delete* + verbNotes (15); system-роль Update/Delete → FAILED_PRECONDITION
     (16) · [IAM-1-17 hyphen-id — PHASE-0-GATED B3, seed non-hyphen md5-id → см. RESULTS].

Техники (testing-product-coach): ECP (system vs custom tier; assignable-anchor класс),
decision-table (verbs×tier → editorTier delete*-qualifier), state-transition (Operation
done; system-role immutable), error-guessing (output-only permissions reject, empty rules,
malformed tier), conformance (definitionTier dotted проекция, isSystem derived, catalog
order/effectiveVerbs честный, field-absence compiled permissions).

Дисциплина (testing.md): read-your-writes → retry на ПЕРВЫЙ Get своей свежей роли;
negatives НЕ оборачиваются; per-case self-seed + cleanup; {{runId}}-имена.

Grounded в landed-коде: role/handler.go:49 permissions reject · create.go:102 rules
non-empty · handler.go:182 Illegal argument definitionTier · role_definition_tier.go:52
isSystem derived · list.go:111 catalog rank view<edit<admin<owner · role_effective_verbs.go
delete*/note · update.go:124 System role read-only · role_repo.go:472 cannot be deleted.
Seed (migrations 0001/0031/0040/0035): edit rules verbs=[get,list,update] (editor-tier),
view=[read,list,get], admin=[*], owner=[*.*].

ПОВЕРХНОСТЬ — СОБСТВЕННЫЙ ПУБЛИЧНЫЙ REST-ФРОНТ СЛУЖБЫ (`{{ownRestBaseUrl}}`),
а не край платформы (e2e-flow.md §7а). Все шаги, включая опрос операций,
переадресованы `address_own_front`; предъявителей и аккаунт пишет посев
автономного стенда. Производитель каждого утверждения — сама служба: форма
роли, `definitionTier`, отсутствие скомпилированных прав и полей области,
порядок каталога, тексты отказов обработчика и исполнителя операций. Из трёх
свойств края (таблица §7а) до модуля доходило одно — извлечение области до
валидации тела, у кейса с пустым tierType; на собственном фронте его
производит рубеж службы, и кейс переутверждён по нему (причина — у кейса).
"""

# ДОМ МОДУЛЯ — репозиторий его ПРЕДМЕТА (e2e-flow.md §7а, решение владельца
# 2026-09-12). Сверяется с деревом гейтом `scripts/case_home_test.py`: домены
# выводятся из REST-путей этого же модуля, и объявление обязано с ними сходиться.
HOME = "kaname"

CASES = []

# System-role seeded ids (deterministic 'rol'||substr(md5(name),1,17); migrations
# 0001 + 0035). Hyphen-id form (rol-viewer/…) is PHASE-0-GATED B3.
SYS_VIEW = "rol1bda80f2be4d3658e"
SYS_EDIT = "rolde95b43bceeb4b998"
SYS_ADMIN = "rol21232f297a57a5a74"
SYS_OWNER = "rol72122ce96bfec66e2"

# Exact editor delete*-qualifier note (domain.EditorDeleteNote).
EDITOR_DELETE_NOTE = "co-materialized on in-scope leaf objects, NOT on the account/project anchor itself"


def assert_iam_op():
    return [
        "pm.test('IAM Operation envelope (iop)', () => {",
        "  const j = pm.response.json();",
        "  pm.expect(j.id, 'operation.id must start with iop').to.match(/^iop[a-z0-9]+$/);",
        "  pm.expect(j.done, 'operation.done present').to.be.a('boolean');",
        "});",
    ]


# ===========================================================================
# F4 — Role.definitionTier{tierType,tierId} dotted; isSystem° derived (IAM-1-10/11)
# ===========================================================================

CASES.append(Case(
    id="IAM-ROL-RD-CR-DEFINITIONTIER-OK",
    title="IAM-1-10: Role.Create с definitionTier{iam.account,accountA}+rules → Get: definitionTier."
          "tierType=='iam.account', tierId==accountA, isSystem°==false (derived tier!=iam.cluster); "
          "ответ НЕ несёт поля scope/scopeType/scopeId (зарезервировано за AccessBinding); rules roundtrip",
    classes=["CRUD", "CONF"],
    priority="P0",
    steps=[
        *confirmed_creation(
            Step(
                name="create-role-tier",
                method="POST",
                path="/iam/v1/roles",
                body={
                    "name": "rdtier{{runId}}",
                    "definitionTier": {"tierType": "iam.account", "tierId": "{{accountAId}}"},
                    # `create` из набора снят: на `compute_instance` он инертен — тип не
                    # объявляет пообъектного `v_create`, а ярус записи уже даёт `update`.
                    "rules": [{"module": "compute", "resources": ["instance"],
                               "verbs": ["get", "list", "update"]},
                              {"module": "storage", "resources": ["volumes"],
                               "verbs": ["get", "list"]}],
                },
                auth="jwtAccountAdminA",
                test_script=[
                    *assert_status(200), *assert_iam_op(),
                    *save_from_response("j.id", "opId"),
                ],
            ),
            poll_operation_until_done(),
            assert_op_success(),
            result_var='rdRoleId',
        ),
        retry_until_authorized(Step(
            name="get-role-tier",
            method="GET",
            path="/iam/v1/roles/{{rdRoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('definitionTier dotted projection', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.definitionTier, JSON.stringify(j)).to.be.an('object');",
                "  pm.expect(j.definitionTier.tierType).to.eql('iam.account');",
                "  pm.expect(j.definitionTier.tierId).to.eql(pm.environment.get('accountAId'));",
                "});",
                "pm.test('isSystem° derived false (custom account-tier)', () => pm.expect(pm.response.json().isSystem).to.eql(false));",
                "pm.test('no scope/scopeType/scopeId field on Role (reserved for AccessBinding)', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j).to.not.have.property('scope');",
                "  pm.expect(j).to.not.have.property('scopeType');",
                "  pm.expect(j).to.not.have.property('scopeId');",
                "});",
                "pm.test('rules roundtrip (public surface)', () => {",
                "  const j = pm.response.json();",
                "  pm.expect((j.rules||[]).length, JSON.stringify(j)).to.be.above(0);",
                "  pm.expect(j.rules[0].module).to.eql('compute');",
                "  pm.expect(j.rules[0].resources).to.include('instance');",
                "});",
            ],
        )),
        Step(name="cleanup-role-tier", method="DELETE", path="/iam/v1/roles/{{rdRoleId}}",
             auth="jwtAccountAdminA", test_script=[*save_from_response("j.id", "opId")]),
        # Best-effort teardown — a refused DELETE mints no Operation.
        poll_operation_until_done(required=False),
    ],
))


CASES.append(Case(
    id="IAM-ROL-RD-CR-DEFINITIONTIER-EMPTY-TIERTYPE-NEG",
    title="IAM-1-11/12: definitionTier с tierId но БЕЗ tierType → синхронный отказ ДО операции: "
          "области не извлечь, рубеж службы отвечает 403 AUTHZ_DENIED (pre-Phase-0 tierType "
          "ОБЯЗАТЕЛЕН — prefix-derivation B3-gated; ровно один валидный anchor)",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="create-role-empty-tiertype",
            method="POST",
            path="/iam/v1/roles",
            body={"name": "rdbadtier{{runId}}",
                  "definitionTier": {"tierId": "{{accountAId}}"},
                  "rules": [{"module": "compute", "resources": ["instance"], "verbs": ["get"]}]},
            auth="jwtAccountAdminA",
            test_script=[
                # ПРОИЗВОДИТЕЛЬ ОТКАЗА НА ЭТОЙ ПОВЕРХНОСТИ — РУБЕЖ САМОЙ СЛУЖБЫ, и он
                # ОДИН. На краю здесь стояла толерантность `400|403`: пустой
                # tierType не даёт извлечь область, и край мог отказать 403 ДО
                # обработчика, а мог пропустить к его синхронному 400 — две полосы
                # с разными производителями (строка «извлечение области до
                # валидации тела» таблицы e2e-flow.md §7а). На собственном фронте
                # порядок детерминирован: рубеж службы спрашивает право на
                # области, которой нет, и отказывает раньше обработчика —
                # замерено ответом стенда (403, code 7, AUTHZ_DENIED, scope
                # account). Полоса 400 здесь производителя НЕ ИМЕЕТ, поэтому
                # утверждается одна пара, а не перечень, в котором один исход
                # бывает, а другой нет. Положительный близнец — кейс
                # IAM-ROL-RD-CR-DEFINITIONTIER-OK: с названным tierType тот же
                # предъявитель создаёт роль, значит отказ не вакуумен.
                *assert_status(403),
                *assert_grpc_code(7, "PERMISSION_DENIED"),
                "pm.test('отказ несёт причину рубежа AUTHZ_DENIED и не несёт операции', () => {",
                "  const j = pm.response.json();",
                "  const info = (j.details || []).find(d => (d['@type'] || '').endsWith('google.rpc.ErrorInfo')) || {};",
                "  pm.expect(info.reason, JSON.stringify(j)).to.eql('AUTHZ_DENIED');",
                "  pm.expect(j.done, 'синхронный отказ — не конверт операции').to.equal(undefined);",
                "});",
            ],
        ),
    ],
))


CASES.append(Case(
    id="IAM-ROL-RD-CR-LEGACY-BOTH-SCOPES-XOR-NEG",
    title="IAM-1-11: legacy accountId И projectId оба непустые → sync 400 INVALID_ARGUMENT XOR "
          "('exactly one of account_id / project_id') — ровно один anchor",
    classes=["NEG"],
    priority="P2",
    steps=[
        Step(
            name="create-role-both-scopes",
            method="POST",
            path="/iam/v1/roles",
            body={"name": "rdxor{{runId}}", "accountId": "{{accountAId}}", "projectId": "{{projectA1Id}}",
                  "rules": [{"module": "compute", "resources": ["instance"], "verbs": ["get"]}]},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('XOR scope text', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.eql('Illegal argument: exactly one of account_id / project_id (a custom role is account- XOR project-scoped)'));",
            ],
        ),
    ],
))


# ===========================================================================
# F5 — compiled permissions[] Internal-only (two-projection) (IAM-1-13/14)
# ===========================================================================

CASES.append(Case(
    id="IAM-ROL-RD-GT-NO-COMPILED-PERMISSIONS",
    title="IAM-1-13: public Role.Get несёт rules[] (authored), НЕ несёт compiled permissions[] "
          "(two-projection — compiled M.R.rn.V только Internal GetRoleCompiled :9091, field-absence на public)",
    classes=["CONF", "SEC"],
    priority="P0",
    steps=[
        *confirmed_creation(
            Step(
                name="seed-role-for-projection",
                method="POST",
                path="/iam/v1/roles",
                body={"name": "rdproj{{runId}}", "accountId": "{{accountAId}}",
                      "rules": [{"module": "compute", "resources": ["instance"], "verbs": ["get", "list"]}]},
                auth="jwtAccountAdminA",
                test_script=[*assert_status(200), *assert_iam_op(), *save_from_response("j.id", "opId"),
                             ],
            ),
            poll_operation_until_done(),
            assert_op_success(),
            result_var='projRoleId',
        ),
        retry_until_authorized(Step(
            name="get-role-no-compiled",
            method="GET",
            path="/iam/v1/roles/{{projRoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('rules[] present (authored public surface)', () => pm.expect((pm.response.json().rules||[]).length).to.be.above(0));",
                "pm.test('compiled permissions[] absent/empty on public Get', () => {",
                "  const j = pm.response.json();",
                "  pm.expect((j.permissions||[]).length, JSON.stringify(j)).to.eql(0);",
                "});",
            ],
        )),
        Step(name="cleanup-role-proj", method="DELETE", path="/iam/v1/roles/{{projRoleId}}",
             auth="jwtAccountAdminA", test_script=[*save_from_response("j.id", "opId")]),
        # Best-effort teardown — a refused DELETE mints no Operation.
        poll_operation_until_done(required=False),
    ],
))


CASES.append(Case(
    id="IAM-ROL-RD-CR-PERMISSIONS-INPUT-REJECT-NEG",
    title="IAM-1-14: client-sent compiled permissions[] в Create-body → sync 400 INVALID_ARGUMENT "
          "'Illegal argument permissions' (output-only compiled-проекция; политика только через rules[])",
    classes=["NEG", "SEC"],
    priority="P1",
    steps=[
        Step(
            name="create-role-with-permissions",
            method="POST",
            path="/iam/v1/roles",
            body={"name": "rdperm{{runId}}", "accountId": "{{accountAId}}",
                  "permissions": ["compute.instance.*.get"],
                  "rules": [{"module": "compute", "resources": ["instance"], "verbs": ["get"]}]},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                # Дословно: владелец пишет `Illegal argument permissions (compiled/output-only)`.
                "pm.test('Illegal argument permissions text', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.eql('Illegal argument permissions (compiled/output-only)'));",
            ],
        ),
    ],
))


CASES.append(Case(
    id="IAM-ROL-RD-CR-EMPTY-RULES-REJECT-NEG",
    title="IAM-1-14: Create БЕЗ rules[] (пустой) → sync 400 INVALID_ARGUMENT "
          "'Illegal argument rules (must be non-empty)' — legacy permissions-only отклоняется",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="create-role-empty-rules",
            method="POST",
            path="/iam/v1/roles",
            body={"name": "rdnorules{{runId}}", "accountId": "{{accountAId}}", "rules": []},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                # Дословно и целиком: `rules` в нижнем регистре зеленело на ЛЮБОМ
                # отказе, называющем это поле, — и заглавной `I` не различало вовсе.
                "pm.test('rules must be non-empty text', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.eql('Illegal argument rules (must be non-empty)'));",
            ],
        ),
    ],
))


# ===========================================================================
# F6 — canonical system-role catalog + effectiveVerbs° (IAM-1-15/16)
# ===========================================================================

CASES.append(Case(
    id="IAM-ROL-RD-LS-CANONICAL-CATALOG-OK",
    title="IAM-1-15: RoleService.List → system-роли первыми в порядке view→edit→admin→owner "
          "(first-in-order rank); каждая isSystem°==true; edit.authoredVerbs°==[get,list,update], "
          "effectiveVerbs°==[get,list,update,delete*] (честный editor delete*-qualifier), "
          "verbNotes[delete*] дословно; view НЕ несёт delete*",
    classes=["CONF"],
    priority="P0",
    steps=[
        Step(
            name="list-catalog",
            method="GET",
            path="/iam/v1/roles?pageSize=1000",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "const j = pm.response.json();",
                "const roles = j.roles || [];",
                "const names = roles.map(r => r.name);",
                "pm.test('catalog leads with view→edit→admin→owner (first-in-order)', () => {",
                "  pm.expect(names.slice(0,4), JSON.stringify(names)).to.eql(['view','edit','admin','owner']);",
                "});",
                "pm.test('canonical four are isSystem° true (derived cluster-tier)', () => {",
                "  for (const n of ['view','edit','admin','owner']) {",
                "    const r = roles.find(x => x.name === n);",
                "    pm.expect(r && r.isSystem, n).to.eql(true);",
                "  }",
                "});",
                "pm.test('edit.authoredVerbs° == [get,list,update]', () => {",
                "  const e = roles.find(x => x.name === 'edit');",
                "  pm.expect(e.authoredVerbs, JSON.stringify(e)).to.eql(['get','list','update']);",
                "});",
                "pm.test('edit.effectiveVerbs° includes delete* (honest editor co-materialization)', () => {",
                "  const e = roles.find(x => x.name === 'edit');",
                "  pm.expect(e.effectiveVerbs, JSON.stringify(e)).to.eql(['get','list','update','delete*']);",
                "});",
                f"pm.test('edit.verbNotes[delete*] verbatim', () => {{",
                "  const e = roles.find(x => x.name === 'edit');",
                f"  pm.expect((e.verbNotes||{{}})['delete*'], JSON.stringify(e)).to.eql('{EDITOR_DELETE_NOTE}');",
                "});",
                "pm.test('view.effectiveVerbs° does NOT include delete* (not editor-tier)', () => {",
                "  const v = roles.find(x => x.name === 'view');",
                "  pm.expect(v.effectiveVerbs||[], JSON.stringify(v)).to.not.include('delete*');",
                "});",
            ],
        ),
    ],
))


CASES.append(Case(
    id="IAM-ROL-RD-UP-SYSTEM-IMMUTABLE-NEG",
    title="IAM-1-16: Update system-роли (cluster-tier 'edit') → sync FAILED_PRECONDITION "
          "'System role is read-only and cannot be updated' (seed/system immutable)",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="update-system-role",
            method="PATCH",
            path=f"/iam/v1/roles/{SYS_EDIT}",
            # google.protobuf.FieldMask serialises to a COMMA-SEPARATED STRING in
            # proto3 JSON, not an array — `["description"]` → grpc-gateway
            # "proto: syntax error unexpected token [".
            body={"updateMask": "description", "description": "hacked-{{runId}}"},
            auth="jwtBootstrap",
            test_script=[
                # System-role read-only fires SYNC (FAILED_PRECONDITION) before the Operation is minted.
                "pm.test('sync FAILED_PRECONDITION (9)', () => {",
                "  pm.expect(pm.response.code, JSON.stringify(pm.response.text())).to.eql(400);",
                "  pm.expect(pm.response.json().code).to.eql(9);",
                "});",
                # Дословно: владелец пишет `System role is read-only and cannot be updated`.
                "pm.test('read-only system role text', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.eql('System role is read-only and cannot be updated'));",
            ],
        ),
    ],
))


CASES.append(Case(
    id="IAM-ROL-RD-DL-SYSTEM-NEG",
    title="IAM-1-16: Delete system-роли (cluster-tier 'view') → Operation.error FAILED_PRECONDITION "
          "'System role <id> cannot be deleted'",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="delete-system-role",
            method="DELETE",
            path=f"/iam/v1/roles/{SYS_VIEW}",
            auth="jwtBootstrap",
            test_script=[
                # Delete → async Operation; system-role guard surfaces as op.error (repo, worker path).
                # Tolerant of a sync-reject too (some guards fire pre-mint) — either way FAILED_PRECONDITION.
                "let j; try { j = pm.response.json(); } catch(e) { j = {}; }",
                "if (pm.response.code === 200 && (j.id||'').match(/^iop/)) {",
                "  pm.environment.set('opId', j.id);",
                "  pm.test('async Delete accepted (op minted)', () => pm.expect(true).to.eql(true));",
                "} else {",
                "  pm.environment.set('opId', '');",
                "  pm.test('sync FAILED_PRECONDITION', () => pm.expect(pm.response.code).to.eql(400));",
                "  pm.test('sync code 9', () => pm.expect(j.code).to.eql(9));",
                "}",
            ],
        ),
        # If an Operation was minted, assert it terminates with FAILED_PRECONDITION.
        Step(
            name="assert-system-delete-op-error",
            method="GET",
            path="/operations/{{opId}}",
            auth="jwtBootstrap",
            pre_script=["if (!pm.environment.get('opId')) { pm.execution.skipRequest(); }"],
            test_script=[
                "if (pm.environment.get('opId')) {",
                "  const j = pm.response.json();",
                "  if (pm.environment.get('_sysDelStarted') !== pm.info.requestName) { pm.environment.set('_sysDelCount','0'); pm.environment.set('_sysDelStarted', pm.info.requestName); }",
                "  const pc = parseInt(pm.environment.get('_sysDelCount')||'0',10);",
                f"  if (!j.done && pc < {POLL_CAP}) {{ pm.environment.set('_sysDelCount', String(pc+1)); const _d=Date.now(); while(Date.now()-_d<500){{}} const _ipd1 = Date.now(); while (Date.now() - _ipd1 < 100) void 0; /* real inter-poll delay: cap 500 x 100ms ~= 50s budget (testing.md) */ pm.execution.setNextRequest(pm.info.requestName); return; }}",
                "  pm.environment.unset('_sysDelCount'); pm.environment.unset('_sysDelStarted');",
                "  pm.test('operation done', () => pm.expect(j.done, JSON.stringify(j)).to.eql(true));",
                "  pm.test('op.error FAILED_PRECONDITION (9)', () => pm.expect(j.error && j.error.code, JSON.stringify(j)).to.eql(9));",
                # Текст владельца ЦЕЛИКОМ и с различением регистра: «cannot be
                # deleted» несут одиннадцать разных отказов iam, и утверждение об
                # общей части проходило на любом из них (kacho#1748). Имя доступа
                # `opMsg` — то же, что у общего слоя: по нему гейт производителя
                # узнаёт объявленный текст.
                "  const opMsg = (j.error && j.error.message) || '';",
                # Текст едет СЕРИАЛИЗАТОРОМ, а не вклейкой в литерал (kacho#1181).
                # Значение — имя системной роли, и подставлять его прямо в
                # JS-строку значит доверять его форме: апостроф либо обратный слэш
                # в имени порвал бы литерал, и проба сломалась бы РАЗБОРОМ, а не
                # утверждением. `js_str` отдаёт готовый литерал целиком, поэтому
                # подстановка попадает в КОД, а не внутрь строки.
                f"  pm.test('op refusal is the owner verbatim tone', () => pm.expect(opMsg, JSON.stringify(j)).to.eql({js_str(f'System role {SYS_VIEW} cannot be deleted')}));",
                "}",
            ],
        ),
    ],
))


# ===========================================================================
# Grantable-token gate — a rule's (module,resource) must be in the published
# catalog, not merely grammar-valid.
#
# Before this gate an authoring typo produced a role that looked perfectly
# healthy (Create 200, AccessBinding.Create 200) but reconciled to ZERO tuples,
# so the grantee got 403 forever with no signal anywhere. The spelling cannot be
# guessed — it is deliberately non-uniform across modules (compute.instance and
# iam.serviceAccount are singular; storage.volumes, registry.registries,
# loadbalancer.networkLoadBalancers are plural) — so the reject names the token
# AND points at GET /iam/v1/permissionCatalog, which publishes exactly the set
# this gate accepts.
# ===========================================================================

CASES.append(Case(
    id="IAM-ROL-RD-CR-UNKNOWN-RESOURCE-TOKEN-NEG",
    title="Create с неизвестным (module,resource) — 'instances' вместо 'instance' → sync 400 "
          "INVALID_ARGUMENT с указанием токена и публичного каталога; НЕ 200 с молча-пустым грантом",
    classes=["NEG"],
    priority="P0",
    steps=[
        Step(
            name="create-role-typo-resource",
            method="POST",
            path="/iam/v1/roles",
            body={"name": "rdbadres{{runId}}", "accountId": "{{accountAId}}",
                  "rules": [{"module": "compute", "resources": ["instances"], "verbs": ["get", "list"]}]},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('names the offending token', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.include('compute.instances'));",
                "pm.test('points at the public grantable catalog', () => pm.expect(pm.response.json().message||'', JSON.stringify(pm.response.json())).to.include('/iam/v1/permissionCatalog'));",
            ],
        ),
    ],
))

# NOTE — no separate "catalog token accepted" newman case: the very first case in
# this file (IAM-ROL-RD-CR-DEFINITIONTIER-OK) already creates a role with the
# canonical tokens compute.instance/storage.volumes end-to-end — two modules and
# both spellings the catalog uses (singular and plural) — so it goes RED if the
# gate ever over-rejects a grantable token. The exhaustive both-ways conformance
# (every published catalog pair is accepted) is locked in Go —
# role/rules_catalog_test.go::TestRuleCatalogGate_AcceptsEveryPublishedCatalogToken.


# Все шаги — на собственный публичный фронт службы (e2e-flow.md §7а; см. шапку).
CASES = address_own_front(CASES, "собственный публичный REST-фронт службы; без него у "
                                 "ресурса нет адреса на автономном стенде, и кейс "
                                 "проверял бы край платформы вместо предмета")
