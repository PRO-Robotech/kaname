# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Case-set для RoleService.

Covered RPCs:  Create, Get, List, Update, Delete, ListOperations.

CRUD fixture dependency:
  Reuses vars from crud-fixture/setup.sh (superset: authz-fixtures/setup.sh):
    jwtAccountAdminA  — служебная учётка, admin @ accountAId (НЕ предъявитель userAAAId)
    jwtAccountAdminB  — служебная учётка, admin @ accountBId
    jwtNoBindings     — authenticated, no account membership
    accountAId        — pre-seeded account for custom role scope
    accountBId        — cross-account (for isolation probes)

  ПОЧЕМУ `user*Id` НЕ ПРЕДЪЯВИТЕЛИ. Это ЦЕЛИ ПРИВЯЗКИ — строки пользователей,
  заведённые, чтобы разрешился триггер существования субъекта. Ни один выдаваемый
  предъявитель ими не аутентифицируется, и не может: машинный харнесс получает
  `client_credentials`, то есть служебную учётку. Привязать роль к `{{user*Id}}` и
  читать `{{jwt*}}` значит завести канал, который не разрешится ни при каком
  бюджете, а выглядеть это будет таймаутом шестью шагами позже. Набор объявлен
  ДАННЫМИ (`tests/authz-fixtures/principal_pairings.py`, `BINDING_TARGET_ONLY_IDS`)
  и сверяется гейтом `scripts/case_header_principal_claim_test.py`.

  System roles are seeded with deterministic ids: `rol` + substr(md5(<name>),1,17).
  See authz-deny.py constants (ROLE_ADMIN, ROLE_VIEW).

  Custom roles are account-scoped (account_id NOT NULL, is_system=false).
  Name unique per-account (partial UNIQUE `roles_custom_unique`).

  No additional env vars are needed beyond what crud-fixture provides.
  The suite creates/deletes fresh custom roles per runId to avoid pollution.

Operation envelope:
  All mutations return `operation.Operation` with id prefix `iop`.
  Poll hits /operations/{id} on the service's own front (iop* → kaname).

ГДЕ ГОНЯЕТСЯ (e2e-flow.md §7а; kaname#415). Производитель каждого утверждения —
служба: CRUD роли и её операций — её глаголы, а пин отказа — `md.scope` СВОЕЙ
двери (`assert_unscoped_rejected`, `assert_scoped_authz_deny`, коммит #50), тогда
как `md.resource` ставит только край и здесь не читается. Поэтому шаги идут на
собственный публичный фронт (`ownRestBaseUrl`, `address_own_front` в конце
модуля), и гоняет модуль задание `stand` процесса `e2e-newman.yml`. Все ключи
окружения пишет посев автономного стенда
(`tests/authz-fixtures/seed_own_stand.py --minted-keys`).

Case IDs follow the IAM-ROL-<RPC>-<CLASS>[-detail] scheme.

Authz semantics:
  - RoleService.List (GET /iam/v1/roles) — catalog-read: every authenticated
    user can list roles (system + their account's custom). Returns ALLOW for
    all authenticated subjects.
  - RoleService.Get — catalog-read: same as List.
  - RoleService.Create/Update/Delete — cluster-role-mutate (for system roles)
    or account-editor-mutate (for custom roles). Creating a custom role in
    account-A requires editor on account-A.
  - Deleting a system role → FailedPrecondition "System role cannot be deleted".
  - Deleting a custom role that is in use (has AccessBindings) → FailedPrecondition.

System role ids used in this suite (deterministic catalog):
  ROLE_VIEW = "rol1bda80f2be4d3658e"   # md5('view')[:17]

Test-first note (strict TDD):
  These cases are written RED-first. They will fail until the corresponding
  RoleService RPCs are correctly implemented. Do not weaken assertions.

verifies: RoleService Create / Get / Delete acceptance scenarios from
iam-role.py spec (custom-role CRUD, system-role read-only, FailedPrecondition
on deleting a system role).
"""

# ДОМ МОДУЛЯ — репозиторий его ПРЕДМЕТА (e2e-flow.md §7а, решение владельца
# 2026-09-12). Сверяется с деревом гейтом `scripts/case_home_test.py`: домены
# выводятся из REST-путей этого же модуля, и объявление обязано с ними сходиться.
HOME = "kaname"

CASES = []

# System role ids — deterministic catalog (`rol` + md5(<name>)[:17]).
# Matches authz-deny.py constants exactly.
ROLE_VIEW  = "rol1bda80f2be4d3658e"   # md5('view')[:17]
ROLE_ADMIN = "rol21232f297a57a5a74"   # md5('admin')[:17]

# A non-existent role id for negative probes.
GARBAGE_ROLE = "rol00000000000notfnd"


# ---------------------------------------------------------------------------
# Helpers: IAM operation envelope assert (prefix `iop`)
# ---------------------------------------------------------------------------

def assert_iam_operation_envelope():
    return [
        "pm.test('IAM Operation envelope returned', () => {",
        "  const j = pm.response.json();",
        "  pm.expect(j.id, 'operation.id must start with iop').to.match(/^iop[a-z0-9]+$/);",
        "  pm.expect(j.done, 'operation.done present').to.be.a('boolean');",
        "});",
    ]


# ---------------------------------------------------------------------------
# IAM-ROL-CR-CRUD-OK — Create custom role → Operation done → Get confirms
#
# Role.Get/List enforce per-object via ListObjects(v_list, iam_role). Because
# `v_list` has NO tier→v_* bridge in the FGA model, a role's own
# creator/account-admin (jwtAccountAdminA) did not resolve it on the role they just
# created → own Get returned 404. Role.Get/List enforcement uses
# the `viewer` TIER relation (cascades from account-tier, consistent with
# account/project List); the owner now resolves their own role → get-confirms 200.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-CR-CRUD-OK",
    title="Create custom role in accountAId → Operation(iop) done → Get confirms id prefix `rol`, isSystem=false",
    classes=["CRUD"],
    priority="P0",
    steps=[
        Step(
            name="create",
            method="POST",
            path="/iam/v1/roles",
            body={
                "accountId": "{{accountAId}}",
                "name": "custom_reader_{{runId}}",
                "description": "newman custom-role create probe",
                "rules": [
                    {"module": "iam", "resources": ["user"], "verbs": ["get"]},
                    {"module": "vpc", "resources": ["network"], "verbs": ["get"]},
                ],
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
                *save_from_response("j.metadata && j.metadata.roleId", "crudRoleId"),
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
                "if (j.response && j.response.id && !pm.environment.get('crudRoleId')) {",
                "  pm.environment.set('crudRoleId', j.response.id);",
                "}",
            ],
        ),
        retry_until_authorized(Step(
            name="get-confirms",
            method="GET",
            path="/iam/v1/roles/{{crudRoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('Role.id prefix rol', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.id, 'id must start with rol').to.match(/^rol[a-z0-9]+$/);",
                "});",
                "pm.test('Role.isSystem=false (custom role)', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.isSystem, 'custom role: isSystem must be false').to.eql(false);",
                "});",
                "pm.test('Role.accountId matches accountAId', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.accountId).to.eql(pm.environment.get('accountAId'));",
                "});",
                # RBAC contract: authored field is `rules`;
                # the compiled `permissions` form is output-only and is ALWAYS
                # empty on the public surface (internal compiled representation).
                "pm.test('Role.rules length=2', () => {",
                "  const j = pm.response.json();",
                "  pm.expect((j.rules || []).length).to.eql(2);",
                "});",
                # Each rule carries a SCALAR `module` (string) — there is no
                # array `modules` field on the public surface.
                "pm.test('Role.rules[].module is a scalar string, no modules array', () => {",
                "  const j = pm.response.json();",
                "  (j.rules || []).forEach((r) => {",
                "    pm.expect(r.module, 'rule.module must be a string').to.be.a('string');",
                "    pm.expect(r.modules, 'array modules must be absent').to.not.exist;",
                "  });",
                "  pm.expect((j.rules || []).map((r) => r.module)).to.have.members(['iam', 'vpc']);",
                "});",
                "pm.test('Role.permissions empty on public surface (compiled/output-only)', () => {",
                "  const j = pm.response.json();",
                "  pm.expect((j.permissions || []).length).to.eql(0);",
                "});",
                *assert_created_at_seconds("pm.response.json().createdAt"),
            ],
        )),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-CR-NEG-NAME-INVALID — invalid role name (hyphen / uppercase) → 400
# Role name must match ^[a-z][a-z0-9_]{0,40}$ (hyphen is invalid for roles
# per authz-deny.py ESC-3 note; underscore is valid).
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-CR-NEG-NAME-INVALID",
    title="Create custom role with hyphen in name (invalid: ^[a-z][a-z0-9_]{0,40}$) → 400 InvalidArgument",
    classes=["NEG", "VAL"],
    priority="P1",
    steps=[
        Step(
            name="create-bad-name",
            method="POST",
            path="/iam/v1/roles",
            body={"accountId": "{{accountAId}}", "name": "bad-role-name-{{runId}}", "rules": [{"module": "iam", "resources": ["user"], "verbs": ["get"]}]},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-CR-NEG-RULE-INVALID — invalid rule (malformed module token) → 400 InvalidArgument
# RBAC rules model: the authored field is `rules`, an array of
# Rule objects. `module` is a required SCALAR string; resources/verbs are required
# string arrays; tokens must match the segment regex (lowercase identifiers, no
# spaces/uppercase). A bad module token like "VPC UPPER!" fails Rule.Validate
# SYNCHRONOUSLY (before the Operation is created) → sync 400 INVALID_ARGUMENT
# ("invalid token"). (Was: invalid permission string format; permissions are no
# longer accepted on input.)
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-CR-NEG-RULE-INVALID",
    title="Create custom role with an invalid rule (malformed module token) → 400 InvalidArgument (sync rule validation)",
    classes=["NEG", "VAL"],
    priority="P1",
    steps=[
        Step(
            name="create-bad-rule",
            method="POST",
            path="/iam/v1/roles",
            body={
                "accountId": "{{accountAId}}",
                "name": "badrole_{{runId}}",
                "rules": [{"module": "VPC UPPER!", "resources": ["subnet"], "verbs": ["get"]}],
            },
            auth="jwtAccountAdminA",
            test_script=[
                # Rule validation is SYNC (before the Operation envelope) → 400.
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-CR-NEG-MODULE-UNKNOWN — unknown module (grammar-valid, not in the closed
# platform set) → 400 InvalidArgument.
# `module:"banana"` matches the module-token grammar (^[a-z][a-z0-9-]*$) but is NOT
# a member of the closed set {iam,vpc,compute,loadbalancer}, so domain.IsKnownModule
# rejects it on the request-path (sync, before the Operation) with the stable text
# "unknown module 'banana'". A member like `vpc` is accepted (positive counter-
# example covered by the CRUD happy case).
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-CR-NEG-MODULE-UNKNOWN",
    title="Create custom role with an unknown module token (banana) → 400 InvalidArgument (closed-set reject)",
    classes=["NEG", "VAL"],
    priority="P1",
    steps=[
        Step(
            name="create-unknown-module",
            method="POST",
            path="/iam/v1/roles",
            body={
                "accountId": "{{accountAId}}",
                "name": "unkmodrole_{{runId}}",
                "rules": [{"module": "banana", "resources": ["subnet"], "verbs": ["get"]}],
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('message: unknown module', () => {",
                "  const j = pm.response.json();",
                "  pm.expect((j.message || '').toLowerCase(), JSON.stringify(j)).to.contain('unknown module');",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-CR-NEG-PERMISSIONS-REJECTED — body carries the output-only `permissions`
# field → 400 InvalidArgument "Illegal argument permissions (compiled/output-only)".
# `permissions` is the
# COMPILED form and is output-only. Create/Update reject any non-empty
# `permissions` on input SYNCHRONOUSLY (before the Operation is created).
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-CR-NEG-PERMISSIONS-REJECTED",
    title="Create custom role with output-only `permissions` field populated → 400 INVALID_ARGUMENT (compiled/output-only)",
    classes=["NEG", "VAL"],
    priority="P0",
    steps=[
        Step(
            name="create-with-permissions",
            method="POST",
            path="/iam/v1/roles",
            body={
                "accountId": "{{accountAId}}",
                "name": "permrole_{{runId}}",
                "rules": [{"module": "iam", "resources": ["user"], "verbs": ["get"]}],
                "permissions": ["iam.user.*.read"],
            },
            auth="jwtAccountAdminA",
            test_script=[
                # `permissions` is compiled/output-only → rejected SYNC (before Operation).
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('message: permissions is compiled/output-only', () => {",
                "  const j = pm.response.json();",
                "  pm.expect((j.message || '').toLowerCase(), JSON.stringify(j)).to.contain('compiled/output-only');",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-CR-AUTHZ-FOREIGN-ACCOUNT-DENY — Create a custom role scoped to a
# foreign / non-existent account → sync 403 PERMISSION_DENIED, before any
# existence-check.
#
# `accountId` IS the authz scope of RoleService.Create (account-editor-mutate;
# see the suite header "Creating a custom role in account-A requires editor on
# account-A"). The authz interceptor runs InternalIAMService.Check on
# `iam.role.create` @ `account:<accountId>` BEFORE the use-case body. The body
# here is `acc00000000000notfnd` — well-formed (`acc`+17 chars, so it passes the
# sync ValidateResourceID guard, NOT a malformed-id 400) but a foreign /
# non-existent account over which jwtAccountAdminA (admin of accountA only) holds
# no relation. Check therefore DENIES → sync 403 PERMISSION_DENIED (code 7), and
# the request never reaches the use-case, never enqueues an Operation, never
# touches the roles_account_fk INSERT. This is the secure contract: the API does
# not leak the existence of a foreign/non-existent account behind a
# FailedPrecondition — authority is denied first.
#
# Why the prior "non-existent account → async FAILED_PRECONDITION (FK 23503)"
# expectation was wrong here: the roles_account_fk existence-check lives in the
# async doCreate INSERT, reachable ONLY after the authz Check passes. But the
# Check scope IS the account in the body, so a caller can never be authorized
# over an account that does not exist (no FGA hierarchy tuple resolves to a
# phantom `account:notfnd`). The FK-existence path is thus not reachable through
# the public API for a non-existent account — the 403 supersedes it. Test design:
# error-guessing (foreign vs own scope) + decision-table (caller × account-scope).
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-CR-AUTHZ-FOREIGN-ACCOUNT-DENY",
    title="Create custom role scoped to a foreign/non-existent account as jwtAccountAdminA → 403 PermissionDenied",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="create-foreign-account",
            method="POST",
            path="/iam/v1/roles",
            body={"accountId": "acc00000000000notfnd", "name": "badaccrole_{{runId}}", "rules": [{"module": "iam", "resources": ["user"], "verbs": ["get"]}]},
            auth="jwtAccountAdminA",
            test_script=[
                "pm.test('FOREIGN-ACCOUNT: status 403', () => pm.expect(pm.response.code, JSON.stringify(pm.response.text())).to.equal(403));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('FOREIGN-ACCOUNT: grpc code 7 (PERMISSION_DENIED)', () => pm.expect(j && j.code, JSON.stringify(j)).to.equal(7));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-CR-AUTHZ-ANON-DENY — Create as anonymous → 401
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-CR-AUTHZ-ANON-DENY",
    title="Create role as anonymous → 401 Unauthenticated",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="create-anon",
            method="POST",
            path="/iam/v1/roles",
            body={"accountId": "{{accountAId}}", "name": "anonrole_{{runId}}", "rules": [{"module": "iam", "resources": ["user"], "verbs": ["get"]}]},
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
# IAM-ROL-CR-AUTHZ-NONADMIN-DENY — Create as jwtNoBindings (no editor on accountA) → 403
# cluster-role-mutate / account-editor-mutate: NOB has no binding on accountA.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-CR-AUTHZ-NONADMIN-DENY",
    title="Create custom role as jwtNoBindings (no editor on accountAId) → 403 PermissionDenied",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="create-nonadmin",
            method="POST",
            path="/iam/v1/roles",
            body={"accountId": "{{accountAId}}", "name": "nonadminrole_{{runId}}", "rules": [{"module": "iam", "resources": ["user"], "verbs": ["get"]}]},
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
# IAM-ROL-GT-CRUD-OK — Get a system role by id → 200 + isSystem=true
# catalog-read: every authenticated user can Get a system role.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-GT-CRUD-OK",
    title="Get system role ROLE_VIEW → 200, isSystem=true, id matches",
    classes=["CRUD"],
    priority="P0",
    steps=[
        Step(
            name="get-system",
            method="GET",
            path=f"/iam/v1/roles/{ROLE_VIEW}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('Role.id matches ROLE_VIEW', () => {",
                f"  const j = pm.response.json();",
                f"  pm.expect(j.id).to.eql('{ROLE_VIEW}');",
                "});",
                "pm.test('Role.isSystem=true', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.isSystem, 'system role: isSystem must be true').to.eql(true);",
                "});",
                "pm.test('Role.accountId absent/null (system role has no account)', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.accountId || '', 'system role has no accountId').to.eql('');",
                "});",
                *assert_created_at_seconds("pm.response.json().createdAt"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-GT-NEG-NOTFOUND — Get non-existent role → 404 NotFound
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-GT-NEG-NOTFOUND",
    title="Get non-existent role id → 404 NotFound",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="get-notfound",
            method="GET",
            path=f"/iam/v1/roles/{GARBAGE_ROLE}",
            auth="jwtAccountAdminA",
            test_script=[
                # Garbage role id: no FGA tuple → 403; or 404 if repo check runs first.
                "pm.test('404 or 403', () => pm.expect(pm.response.code).to.be.oneOf([404, 403]));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('code 5 or 7', () => pm.expect(j && j.code).to.be.oneOf([5, 7]));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-GT-NEG-FOREIGN-CUSTOM-404 — Get a foreign account's CUSTOM role,
# ungranted → 404 NotFound (no existence leak).
#
# crudRoleId is accountA's custom role (created by IAM-ROL-CR-CRUD-OK, isSystem=false).
# jwtAccountAdminB is admin of accountB and has NO v_list grant on accountA's role.
# RoleService.Get enforces custom roles per-object via the same FGA v_list set as List,
# so an ungranted custom role → NOT_FOUND (NOT 403 — must not confirm existence), and
# rules[] is NOT leaked (read==enforce parity with List, which already hides it).
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-GT-NEG-FOREIGN-CUSTOM-404",
    title="Get accountA custom role (crudRoleId) as jwtAccountAdminB (ungranted) → 404 NotFound, no rules[] leak",
    classes=["NEG", "CONF"],
    priority="P0",
    steps=[
        Step(
            name="get-foreign-custom-ungranted",
            method="GET",
            path="/iam/v1/roles/{{crudRoleId}}",
            auth="jwtAccountAdminB",
            test_script=[
                # read==enforce + no existence leak: an ungranted custom role MUST be
                # NOT_FOUND (gRPC code 5), NEVER 403 (which would confirm it exists).
                "pm.test('404 NotFound (no existence leak, NOT 403)', () => {",
                "  pm.expect(pm.response.code, 'ungranted custom Get must be 404, not 403').to.eql(404);",
                "});",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('gRPC code 5 (NOT_FOUND)', () => pm.expect(j && j.code).to.eql(5));",
                # no-leak: the error body must NOT carry the foreign role's policy (rules[]).
                "pm.test('no rules[] leak in error body', () => {",
                "  pm.expect(j && j.rules, 'error body must not expose the foreign policy rules[]').to.be.oneOf([undefined, null]);",
                "  pm.expect(j && j.isSystem, 'error body must not expose role fields').to.be.oneOf([undefined, null]);",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-LS-SYSTEM-ONLY-NO-ACCOUNT — List without accountId → system roles only
# catalog-read: every authenticated user can list. At least 12 system roles from migration.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-LS-SYSTEM-ONLY-NO-ACCOUNT",
    title="List roles (no accountId) → 200, ≥12 system roles returned (catalog-read)",
    classes=["CRUD"],
    priority="P0",
    steps=[
        Step(
            name="list-system",
            method="GET",
            path="/iam/v1/roles",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('roles array present', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.roles, 'roles field').to.be.an('array');",
                "});",
                # At least 12 system roles seeded by migration 0001/0008.
                "pm.test('at least 12 system roles in catalog', () => {",
                "  const j = pm.response.json();",
                "  pm.expect((j.roles || []).length, 'at least 12 system roles').to.be.at.least(12);",
                "});",
                "pm.test('ROLE_VIEW present in catalog', () => {",
                "  const j = pm.response.json();",
                f"  pm.expect((j.roles || []).some(r => r.id === '{ROLE_VIEW}'), 'ROLE_VIEW in catalog').to.be.true;",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-LS-SYSTEM-PLUS-CUSTOM-WITH-ACCOUNT — List ?accountId=accountAId →
# system roles + accountA's custom roles (incl. crudRoleId).
#
# Contract: the accountId query param scopes the result to system + THAT account's
# custom roles; without accountId only system roles (cluster catalog).
# RoleService.List is scope-filtered per-object. crudRoleId is created by
# IAM-ROL-CR-CRUD-OK.
#
# The handler honours account_id and the pg repo scopes to
# `(is_system OR account_id = $acc)`; the per-object FGA filter resolves via the
# `viewer` TIER relation so the account-admin sees their own custom role (proven by
# IAM-ROL-CR-CRUD-OK get-confirms, which Gets crudRoleId directly → 200 using the
# SAME resolver).
#
# PAGINATION (test-only): the catalog floor is 56 system roles (seeded, created_at =
# migration time → they sort FIRST under `ORDER BY created_at ASC, id ASC`).
# crudRoleId is a custom role created during the run (created_at = NOW() → sorts LAST).
# With the default page size of 50 the response is the first 50 system roles and
# crudRoleId lands on page 2+, so the unpaginated list never contained it even though
# the role IS visible (read==enforce holds: Get with the same resolver returns 200).
# This is a page-boundary defect in the CASE, not a product List/Get divergence.
# Requesting pageSize=1000 (contract max, accountA has < 1000 roles) returns all of
# accountA's roles on one page.
# verifies: account-scoped Role.List returns system roles + the account's own custom
# role, scope-filtered per-object via the viewer tier (read==enforce parity with Get).
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-LS-SYSTEM-PLUS-CUSTOM-WITH-ACCOUNT",
    title="List roles ?accountId=accountAId → 200, contains system roles + crudRoleId",
    classes=["CRUD"],
    priority="P1",
    steps=[
        Step(
            name="list-with-account",
            # pageSize=1000 (contract max): the catalog floor is 56 system roles which
            # sort first (created_at = migration time); crudRoleId is a run-created
            # custom role (created_at = NOW()) and lands past the default-50 boundary.
            # A single max-size page returns all of accountA's roles deterministically
            # so the account's own custom role is present (it has always been visible —
            # read==enforce — this just defeats the page boundary).
            method="GET",
            path="/iam/v1/roles?accountId={{accountAId}}&pageSize=1000",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('roles array present', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.roles, 'roles field').to.be.an('array');",
                "});",
                # crudRoleId is set by IAM-ROL-CR-CRUD-OK (create→poll succeed; the
                # role exists). Assert unconditionally — the account-scoped List MUST
                # return the account's own custom role: the
                # per-object filter uses the `viewer` tier (cascades from account-tier),
                # so the account-admin resolves their own role. pageSize=1000 ensures
                # the role is on the (single) page despite the 56-system-role floor.
                "pm.test('crudRoleId in roles list', () => {",
                "  const j = pm.response.json();",
                "  const rid = pm.environment.get('crudRoleId');",
                "  pm.expect(rid, 'crudRoleId captured by IAM-ROL-CR-CRUD-OK').to.be.a('string').and.not.empty;",
                "  pm.expect((j.roles || []).some(r => r.id === rid), 'crudRoleId present').to.be.true;",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-LS-NEG-NO-FOREIGN-CUSTOM — List with cross-account accountId → custom roles filtered out
# jwtAccountAdminA listing ?accountId=accountBId should NOT see accountB's custom roles.
# System roles are visible (catalog-read). Custom roles of B are scoped to B.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-LS-NEG-NO-FOREIGN-CUSTOM",
    title="List roles ?accountId=accountBId as jwtAccountAdminA → system roles only, not accountB custom",
    classes=["NEG", "SCOPE"],
    priority="P1",
    steps=[
        Step(
            name="list-foreign-account",
            method="GET",
            path="/iam/v1/roles?accountId={{accountBId}}",
            auth="jwtAccountAdminA",
            test_script=[
                # jwtAccountAdminA cannot see accountB's custom roles (scoped to B).
                # System roles are still returned (catalog-read).
                *assert_status(200),
                "pm.test('roles array present', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.roles, 'roles field').to.be.an('array');",
                "});",
                "pm.test('crudRoleId (accountA custom) NOT in accountB list', () => {",
                "  const j = pm.response.json();",
                "  const rid = pm.environment.get('crudRoleId');",
                "  if (rid) {",
                "    pm.expect((j.roles || []).some(r => r.id === rid), 'accountA custom role leaked into B list').to.be.false;",
                "  }",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-LS-AUTHZ-ANON — List as anonymous → 401
# catalog-read is still blocked by IAM anti-anon interceptor for anonymous.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-LS-AUTHZ-ANON",
    title="List roles as anonymous → 401 Unauthenticated",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="list-anon",
            method="GET",
            path="/iam/v1/roles",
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
# IAM-ROL-LS-BVA-PAGESIZE-0 — pageSize=0 → 200 (default applied)
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-LS-BVA-PAGESIZE-0",
    title="List roles pageSize=0 → 200 (default page size applied)",
    classes=["BVA", "PAGE"],
    priority="P2",
    steps=[
        Step(
            name="ls-ps0",
            method="GET",
            path="/iam/v1/roles?pageSize=0",
            auth="jwtAccountAdminA",
            test_script=[*assert_status(200)],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-LS-BVA-PAGESIZE-1 — pageSize=1 → ≤1 item
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-LS-BVA-PAGESIZE-1",
    title="List roles pageSize=1 → ≤1 item returned",
    classes=["BVA", "PAGE"],
    priority="P2",
    steps=[
        Step(
            name="ls-ps1",
            method="GET",
            path="/iam/v1/roles?pageSize=1",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('at most 1 item', () => { const j = pm.response.json(); pm.expect((j.roles||[]).length).to.be.at.most(1); });",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-LS-BVA-PAGESIZE-MAX — pageSize=1000 → 200
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-LS-BVA-PAGESIZE-MAX",
    title="List roles pageSize=1000 (boundary max) → 200",
    classes=["BVA", "PAGE"],
    priority="P2",
    steps=[
        Step(
            name="ls-ps1000",
            method="GET",
            path="/iam/v1/roles?pageSize=1000",
            auth="jwtAccountAdminA",
            test_script=[*assert_status(200)],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-LS-BVA-PAGESIZE-OVER — pageSize=1001 (over-max) → 400 InvalidArgument
#
# BVA upper boundary (max+1). Convention (corevalidate.PageSize): page_size > 1000 →
# InvalidArgument, NOT a silent clamp ("Не silent fallback — это нарушение контракта"
# — corelib comment). The reference impl kacho-vpc rejects via validate.PageSize.
#
# IAM List RPCs do not silently clamp page_size>1000 — the pg repos' effectivePageSize
# rejects with ErrInvalidArg → INVALID_ARGUMENT (400), parity with kacho-vpc
# corevalidate.PageSize.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-LS-BVA-PAGESIZE-OVER",
    title="List roles pageSize=1001 (over-max) → 400 InvalidArgument",
    classes=["BVA", "VAL"],
    priority="P1",
    steps=[
        Step(
            name="ls-ps1001",
            method="GET",
            path="/iam/v1/roles?pageSize=1001",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-UP-CRUD-OK — Update custom role description → Operation done, Get confirms
#
# Same resolver as IAM-ROL-CR-CRUD-OK — an account-admin could not Get the role
# they own when per-object Get-enforce had no tier→v_list bridge. Role.Get/List
# enforcement uses the `viewer` tier (cascades from account-tier) → get-confirms-update
# is 200.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-UP-CRUD-OK",
    title="Update crudRoleId description (updateMask=description) → Operation done, Get confirms",
    classes=["CRUD"],
    priority="P0",
    steps=[
        Step(
            name="update",
            method="PATCH",
            path="/iam/v1/roles/{{crudRoleId}}",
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
            path="/iam/v1/roles/{{crudRoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('Role.description updated', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.description, 'description must include updated-').to.include('updated-');",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-UP-NEG-SYSTEM-NO-PATH — системная роль недостижима тенантному субъекту
# System roles are immutable (name, is_system are hard-immutable).
# ---------------------------------------------------------------------------

# IAM-ROL-UP-NEG-SYSTEM-NO-PATH — тенантный субъект до системной роли не доходит
#
# Неизменяемость системной роли и НЕДОСТУПНОСТЬ системной роли — разные утверждения, и
# этот кейс проверяет второе. Запись каталога прав для обновления роли требует `v_update`
# на объекте `iam_role`; у типа `iam_role` в модели нет ни каскада от кластера, ни
# wildcard — только прямая выдача и `super_admin: admin from account`. У системной роли
# аккаунта нет вовсе (`account_id` пуст), значит вторая ветка недостижима, а прямой выдачи
# у `jwtAccountAdminA` нет. Отказ терминальный и выносится рубежом прав самой службы
# (`internal/authzguard`) ДО обработчика, и её страж «System role is read-only» на этом
# пути НЕ исполняется.
#
# ДЕЙСТВИЕ ОТКАЗ НАЗЫВАЕТ В ДЕТАЛЯХ, А НЕ В ТЕКСТЕ. Текст отказа службы дословный
# «permission denied» на каждом отказе (`internal/authzguard/deny_details.go`: различимый
# текст и есть оракул существования), а действие и ярус несёт `ErrorInfo.metadata`. Здесь
# стояло вхождение `iam.roles.update` в `message` — утверждение, написанное против края, и
# на собственном фронте оно падало на верном ответе (job 108572398281, сборка 435). Пин
# теперь общий дискриминатор `assert_scoped_authz_deny`: действие плюс ярус `resource`,
# потому что строка каталога `RoleService/Update` спрашивает `v_update` на объекте
# `iam_role`, а `scopeTier()` сводит такой объект в ярус `resource`.
#
# Сам страж покрыт отдельно и правильно — `IAM-ROL-RD-UP-SYSTEM-IMMUTABLE-NEG` идёт под
# `jwtBootstrap`, действительно доходит до сервиса и пинит точный текст. Прежний заголовок
# здесь обещал ровно это, чего кейс сделать не мог, а `oneOf([400, 403, 200])` принимало
# все три исхода — включая приём обновления системной роли.
CASES.append(Case(
    id="IAM-ROL-UP-NEG-SYSTEM-NO-PATH",
    title="Update system role as a tenant-tier subject → 403 PERMISSION_DENIED at the service's door "
          "(immutability itself is pinned by IAM-ROL-RD-UP-SYSTEM-IMMUTABLE-NEG under jwtBootstrap)",
    classes=["NEG", "AUTHZ"],
    priority="P1",
    steps=[
        Step(
            name="update-system",
            method="PATCH",
            path=f"/iam/v1/roles/{ROLE_VIEW}",
            body={"description": "trying to update system role", "updateMask": "description"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_scoped_authz_deny("iam.roles.update", "resource"),
                # Отказ не должен раскрывать, что роль системная: это свойство объекта,
                # а вызывающему нечего о нём знать без доступа.
                "pm.test('отказ не раскрывает свойства роли', () => "
                "  pm.expect((pm.response.json().message||'').toLowerCase()).to.not.contain('system role'));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-UP-NEG-NOTFOUND — Update non-existent role → 404 or 403
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-UP-NEG-NOTFOUND",
    title="Update non-existent role → 404 NotFound or 403 (no FGA path)",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="update-notfound",
            method="PATCH",
            path=f"/iam/v1/roles/{GARBAGE_ROLE}",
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
# IAM-ROL-UP-AUTHZ-NONADMIN-DENY — Update custom role as jwtNoBindings → 403
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-UP-AUTHZ-NONADMIN-DENY",
    title="Update crudRoleId as jwtNoBindings (no editor on accountA) → 403 or 404",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="update-nonadmin",
            method="PATCH",
            path="/iam/v1/roles/{{crudRoleId}}",
            body={"description": "nonadmin", "updateMask": "description"},
            auth="jwtNoBindings",
            test_script=[
                "pm.test('NONADMIN: 403 or 404', () => pm.expect(pm.response.code).to.be.oneOf([403, 404]));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('NONADMIN: code 7 or 5', () => pm.expect(j && j.code).to.be.oneOf([7, 5]));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-DL-CRUD-OK — Delete the crud custom role (not in use) → Operation done, Get 404/403
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-DL-CRUD-OK",
    title="Delete crudRoleId (custom, not in use) → Operation done, Get returns 404 or 403",
    classes=["CRUD"],
    priority="P0",
    steps=[
        Step(
            name="delete",
            method="DELETE",
            path="/iam/v1/roles/{{crudRoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        # Poll the GET until the role is actually gone (async delete + FGA
        # tuple removal can lag the Operation→done a beat).
        get_until_gone("/iam/v1/roles/{{crudRoleId}}", "Role"),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-DL-NEG-SYSTEM — Delete system role → Operation.error FAILED_PRECONDITION
# ---------------------------------------------------------------------------

# The subject under test is the SYSTEM-ROLE guard ("a seeded role is immutable"),
# so the delete must be issued by a principal that gets PAST the cluster-role-mutate
# authz gate. As jwtAccountAdminA it never did: ROLE_VIEW is a CLUSTER-scope role and
# every account-level subject is denied on it (authz-deny EXPECT: cluster-role-mutate
# → DENY for all six subjects), so the request stopped at a 403 that says nothing
# about system roles. Worse, the 403 branch left `opId` holding the PREVIOUS case's
# successful delete, which defeated the `if (!opId) skipRequest()` guard below and
# made the poll assert FAILED_PRECONDITION against that unrelated, SUCCESSFUL
# operation. Issued as jwtBootstrap (cluster admin) the guard is genuinely reached:
# 200 + Operation → done with error 9 "System role <id> cannot be deleted".
CASES.append(Case(
    id="IAM-ROL-DL-NEG-SYSTEM",
    title="Delete system role ROLE_VIEW as cluster-admin → Operation.error FAILED_PRECONDITION (9) 'System role cannot be deleted'",
    classes=["NEG"],
    priority="P1",
    steps=[
        Step(
            name="delete-system",
            method="DELETE",
            path=f"/iam/v1/roles/{ROLE_VIEW}",
            auth="jwtBootstrap",
            test_script=[
                # ИСХОД ЗДЕСЬ ОДИН, и он установлен кодом, а не стендом.
                # `DeleteRoleUseCase.Execute` синхронно делает ровно три вещи —
                # проверяет аутентификацию, формат id и существование роли, — после
                # чего ЧЕКАНИТ Operation и уходит в воркер; сам запрет системной роли
                # живёт в писателе (`roleWriter.Delete`) и доезжает ТОЛЬКО ошибкой
                # операции. Системная роль существует, id корректен, актор
                # аутентифицирован — значит синхронная полоса это 200 и конверт
                # Operation, а прежнее `oneOf([200, 400])` перечисляло синхронный
                # отказ, которого у этого глагола нет ни при каком входе: 400 здесь
                # означало бы, что запрет переехал на путь запроса, и утверждение
                # обязано это ПОКАЗАТЬ, а не проглотить.
                "pm.test('sync 200: Operation minted', () => pm.expect(pm.response.code, pm.response.text()).to.eql(200));",
                "const j = pm.response.json();",
                "pm.test('sync body is an Operation envelope', () => pm.expect(j.id, pm.response.text()).to.be.a('string').and.to.have.length.above(0));",
                # Захват — общим помощником, а не своей строкой: он СНИМАЕТ имя операции
                # перед записью, и это не стилистика. Если чеканка почему-то не состоялась,
                # унесённый id предыдущего кейса заставил бы опрос ниже подтвердить ЧУЖУЮ,
                # давно завершённую операцию — зелёный пришёл бы быстро и уверенно.
                # Свойство держит гейт `deploy/scripts/assert-delete-operation-outcome.py`.
                *save_from_response("j.id", "opId"),
            ],
        ),
        Step(
            name="poll-system-delete",
            method="GET",
            path="/operations/{{opId}}",
            # OperationService.Get is principal-scoped: only the minting principal
            # sees the operation, so this must be the same jwtBootstrap.
            auth="jwtBootstrap",
            pre_script=[
                "// Предусловие, а не послабление. Шаг выше УТВЕРЖДАЕТ чеканку (200 и",
                "// непустой id), поэтому пустое значение здесь означает провал этого",
                "// предусловия — и о нём надо сказать ОДИН раз по имени переменной,",
                "// а не уходить литералом и хоронить причину под тридцатью опросами.",
                "if (!pm.environment.get('opId')) {",
                "  pm.test('предусловие: opId не захвачен — delete-system не вернул Operation', () => {",
                "    pm.expect.fail('opId пуст: синхронная полоса этого глагола — только 200 + Operation');",
                "  });",
                "  pm.execution.skipRequest();",
                "}",
            ],
            test_script=[
                "const j = pm.response.json();",
                # Ограниченный поллинг, а не однократное чтение. Гарантия здесь живёт в
                # АСИНХРОННОМ воркере (шаг выше это и говорит: «200 + Operation»), поэтому
                # утверждение `done === true` на ПЕРВОМ же чтении — гонка по построению:
                # оно проходило, только пока воркер успевал раньше поллера, и краснело под
                # нагрузкой на предмете, к которому отношения не имеет (2026-08-05: op
                # вернулся `done:false`, и все три утверждения кейса упали разом).
                # Утверждения НЕ ослаблены: бюджет конечен (30 x 500ms ~= 15s), и по его
                # исчерпании `done` остаётся false — кейс краснеет ровно как прежде.
                # Идиома — та же, что у соседних поллеров этого файла; задержка настоящая
                # (busy-wait), потому что newman вызывает setNextRequest до setTimeout.
                "if (pm.environment.get('_pollStarted') !== pm.info.requestName) { pm.environment.set('_pollCount', '0'); pm.environment.set('_pollStarted', pm.info.requestName); }",
                "const pc = parseInt(pm.environment.get('_pollCount') || '0', 10);",
                "if (!j.done && pc < 30) { pm.environment.set('_pollCount', String(pc + 1)); const _ipd = Date.now(); while (Date.now() - _ipd < 500) void 0; /* real inter-poll delay: cap 30 x 500ms ~= 15s budget (testing.md) */ pm.execution.setNextRequest(pm.info.requestName); return; }",
                "pm.environment.unset('_pollCount'); pm.environment.unset('_pollStarted');",
                "pm.test('operation done', () => pm.expect(j.done, JSON.stringify(j)).to.eql(true));",
                "pm.test('error code 9 (FAILED_PRECONDITION — system role)', () => {",
                "  pm.expect(j.error && j.error.code, JSON.stringify(j)).to.eql(9);",
                "});",
                "pm.test('error message contains system role', () => {",
                "  pm.expect((j.error && j.error.message || '').toLowerCase()).to.satisfy(",
                "    m => m.includes('system') || m.includes('cannot'), 'message: ' + (j.error && j.error.message));",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-DL-NEG-IN-USE — Delete a CUSTOM role carrying an AccessBinding →
# async FAILED_PRECONDITION "role is in use by access bindings" (FK 23503
# RESTRICT). AccessBindingService.Delete is a HARD delete (the row is
# purged, not soft-revoked) — so after deleting (purging) the binding the FK
# child is gone and the same Role.Delete succeeds, then Get → NotFound. Full
# self-contained flow: create role → bind it → delete role (fail) → delete
# (purge) binding → delete role (ok) → get (404).
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-DL-NEG-IN-USE",
    title="Delete custom role with a binding → async FAILED_PRECONDITION (role is in use); purge binding → delete OK → Get 404",
    classes=["NEG", "STATE", "CRUD"],
    priority="P0",
    steps=[
        # 1. create a fresh custom role to bind.
        Step(
            name="a16-create-role",
            method="POST",
            path="/iam/v1/roles",
            body={
                "accountId": "{{accountAId}}",
                "name": "inuse_{{runId}}",
                "rules": [{"module": "iam", "resources": ["user"], "verbs": ["get"]}],
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *save_from_response("j.id", "opId"),
                *save_from_response("j.metadata && j.metadata.roleId", "a16RoleId"),
            ],
        ),
        poll_operation_until_done(),
        # 2. bind the role on account-A (creates the FK child that blocks delete).
        Step(
            name="a16-create-binding",
            method="POST",
            path="/iam/v1/accessBindings",
            body={
                "subjectType": "user",
                "subjectId": "{{userNOBId}}",
                "roleId": "{{a16RoleId}}",
                "scopeType": "iam.account",
                "scopeId": "{{accountAId}}",
                "target": {"allInScope": {}},
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *save_from_response("j.id", "opId"),
                *save_from_response("j.metadata && j.metadata.accessBindingId", "a16AcbId"),
            ],
        ),
        poll_operation_until_done(),
        # 3. delete the role while it carries the binding → async FAILED_PRECONDITION.
        Step(
            name="a16-delete-in-use",
            method="DELETE",
            path="/iam/v1/roles/{{a16RoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *save_from_response("j.id", "opId"),
            ],
        ),
        Step(
            name="a16-poll-delete-in-use",
            method="GET",
            path="/operations/{{opId}}",
            auth="jwtAccountAdminA",
            test_script=[
                "pm.test('poll status 200', () => pm.expect(pm.response.code).to.eql(200));",
                "const j = pm.response.json();",
                "if (pm.environment.get('_pollStarted') !== pm.info.requestName) { pm.environment.set('_pollCount', '0'); pm.environment.set('_pollStarted', pm.info.requestName); }",
                "const pc = parseInt(pm.environment.get('_pollCount') || '0', 10);",
                "if (!j.done && pc < 30) { pm.environment.set('_pollCount', String(pc + 1)); const _ipd2 = Date.now(); while (Date.now() - _ipd2 < 500) void 0; /* real inter-poll delay: cap 30 x 500ms ~= 15s budget (testing.md) */ pm.execution.setNextRequest(pm.info.requestName); return; }",
                "pm.environment.unset('_pollCount'); pm.environment.unset('_pollStarted');",
                "pm.test('operation done', () => pm.expect(j.done, JSON.stringify(j)).to.eql(true));",
                "pm.test('error FAILED_PRECONDITION (code 9)', () => pm.expect(j.error && j.error.code, JSON.stringify(j)).to.eql(9));",
                "pm.test('message: role is in use by access bindings', () => {",
                "  pm.expect((j.error && j.error.message || '').toLowerCase(), JSON.stringify(j)).to.contain('role is in use by access bindings');",
                "});",
            ],
        ),
        # 4. role still exists (delete was refused).
        Step(
            name="a16-role-still-present",
            method="GET",
            path="/iam/v1/roles/{{a16RoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('role still present after refused delete', () => pm.expect(pm.response.json().id).to.eql(pm.environment.get('a16RoleId')));",
            ],
        ),
        # 5. delete (purge) the binding — AccessBindingService.Delete is a HARD
        #    delete, so the FK child row is removed (not soft-revoked).
        Step(
            name="a16-purge-binding",
            method="DELETE",
            path="/iam/v1/accessBindings/{{a16AcbId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        # 6. delete the role again → now succeeds.
        Step(
            name="a16-delete-ok",
            method="DELETE",
            path="/iam/v1/roles/{{a16RoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *save_from_response("j.id", "opId"),
            ],
        ),
        Step(
            name="a16-poll-delete-ok",
            method="GET",
            path="/operations/{{opId}}",
            auth="jwtAccountAdminA",
            test_script=[
                "pm.test('poll status 200', () => pm.expect(pm.response.code).to.eql(200));",
                "const j = pm.response.json();",
                "if (pm.environment.get('_pollStarted') !== pm.info.requestName) { pm.environment.set('_pollCount', '0'); pm.environment.set('_pollStarted', pm.info.requestName); }",
                "const pc = parseInt(pm.environment.get('_pollCount') || '0', 10);",
                "if (!j.done && pc < 30) { pm.environment.set('_pollCount', String(pc + 1)); const _ipd3 = Date.now(); while (Date.now() - _ipd3 < 500) void 0; /* real inter-poll delay: cap 30 x 500ms ~= 15s budget (testing.md) */ pm.execution.setNextRequest(pm.info.requestName); return; }",
                "pm.environment.unset('_pollCount'); pm.environment.unset('_pollStarted');",
                "pm.test('operation done', () => pm.expect(j.done, JSON.stringify(j)).to.eql(true));",
                "pm.test('delete succeeded after revoke (no error)', () => pm.expect(j.error, JSON.stringify(j)).to.not.exist);",
            ],
        ),
        # 7. role is gone → Get 404.
        Step(
            name="a16-get-after-delete",
            method="GET",
            path="/iam/v1/roles/{{a16RoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                "pm.test('Get after delete → 404 or 403', () => pm.expect(pm.response.code).to.be.oneOf([404, 403]));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-DL-AUTHZ-NONADMIN-DENY — Delete crudRoleId as jwtNoBindings → 403 or 404
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-DL-AUTHZ-NONADMIN-DENY",
    title="Delete crudRoleId as jwtNoBindings (no editor on accountA) → 403 or 404",
    classes=["AUTHZ", "NEG"],
    priority="P1",
    steps=[
        Step(
            name="delete-nonadmin",
            method="DELETE",
            # crudRoleId was deleted by IAM-ROL-DL-CRUD-OK above. Use GARBAGE_ROLE
            # for the non-admin deny probe (FGA: no path → 403).
            path=f"/iam/v1/roles/{GARBAGE_ROLE}",
            auth="jwtNoBindings",
            test_script=[
                "pm.test('NONADMIN: 403 or 404', () => pm.expect(pm.response.code).to.be.oneOf([403, 404]));",
                "let j; try { j = pm.response.json(); } catch(e) { j = null; }",
                "pm.test('NONADMIN: code 7 or 5', () => pm.expect(j && j.code).to.be.oneOf([7, 5]));",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-LSOP-CRUD-OK — ListOperations for a role → 200, operations array
# Create a fresh custom role to list its operations.
# ---------------------------------------------------------------------------

def _create_role_with_receipt(name, body, prefix, poll_name, *, poll_cap=POLL_CAP, committed_op_var=None):
    """Publish a role only after the accepted CreateRole commits for account A."""
    operation = prefix + "CreateOpId"
    accepted_role = js_str(prefix + "AcceptedRoleId")
    retired = prefix + "CreateOpUnapplied"
    pending = js_str(retired + "Pending")
    committed_vars = [(js_str(prefix + "RoleId"), "j.response.id")]
    if committed_op_var is not None:
        committed_vars.insert(0, (js_str(committed_op_var), "j.id"))

    create = Step(
        name=name,
        method="POST",
        path="/iam/v1/roles",
        body=body,
        auth="jwtAccountAdminA",
        pre_script=[
            f"if (pm.environment.get({pending}) !== '1') pm.environment.unset({js_str(retired)});",
            f"pm.environment.unset({pending});",
            f"pm.environment.unset({js_str(operation)}); pm.environment.unset({accepted_role});",
            " ".join(f"pm.environment.unset({var});" for var, _ in committed_vars),
        ],
        test_script=[
            *assert_status(200),
            "if (pm.response.code !== 200) return;",
            *assert_iam_operation_envelope(),
            "const j = pm.response.json();",
            "const typed = j?.metadata?.['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.CreateRoleMetadata' &&",
            "  typeof j.id === 'string' && /^iop[a-z0-9]+$/.test(j.id) && typeof j.done === 'boolean' &&",
            "  typeof j.metadata.roleId === 'string' && /^rol[a-z0-9]+$/.test(j.metadata.roleId);",
            "pm.test('response is a typed CreateRole Operation', () => pm.expect(typed).to.eql(true));",
            "if (typed) {",
            f"  pm.environment.set({js_str(operation)}, j.id);",
            f"  pm.environment.set({accepted_role}, j.metadata.roleId);",
            "}",
        ],
    )
    completion = assert_op_success(
        auth="jwtAccountAdminA", op_var=operation, poll_cap=poll_cap,
        retry_unapplied_to=name, retry_once_var=retired,
    )
    completion.name = poll_name
    parse, *checks = completion.test_script
    assert parse.startswith("const j = ")
    completion.test_script = [
        "const j = (() => { try { const candidate = pm.response.json();",
        "  const matches = candidate?.metadata?.['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.CreateRoleMetadata' &&",
        f"    candidate.metadata.roleId === pm.environment.get({accepted_role});",
        "  return matches ? candidate : undefined; } catch { return undefined; } })();",
        *checks,
        f"pm.environment.unset({accepted_role});",
        "if (!(j.done === true && !j.error && j.response)) return;",
        "const committed = j.response['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.Role' &&",
        "  j.response.id === j.metadata.roleId && j.response.accountId === pm.environment.get('accountAId');",
        "pm.test('committed Role matches the Create Operation metadata and account', () => pm.expect(committed).to.eql(true));",
        "if (committed) {",
        *(f"  pm.environment.set({var}, {expr});" for var, expr in committed_vars),
        "}",
    ]
    return [create, completion]


CASES.append(Case(
    id="IAM-ROL-LSOP-CRUD-OK",
    title="ListOperations for a custom role → 200, returns the create Operation (not an empty no-op list)",
    classes=["CRUD"],
    priority="P1",
    steps=[
        # Create a temp role to have its operations listed.
        *_create_role_with_receipt(
            "create-for-lsop",
            {"accountId": "{{accountAId}}", "name": "lsop_role_{{runId}}",
             "rules": [{"module": "iam", "resources": ["user"], "verbs": ["get"]}]},
            "lsop", "poll-create-lsop", poll_cap=30, committed_op_var="lsopOpId",
        ),
        Step(
            name="list-ops",
            method="GET",
            path="/iam/v1/roles/{{lsopRoleId}}/operations",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('operations array present', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.operations, 'operations field').to.be.an('array');",
                "});",
                # Regression guard: the handler was a no-op returning [] even when
                # operations existed. The create-Operation for this role MUST appear.
                "pm.test('create Operation present (not the empty no-op list)', () => {",
                "  const j = pm.response.json();",
                "  const want = pm.environment.get('lsopOpId');",
                "  pm.expect((j.operations || []).length, 'at least the create op').to.be.at.least(1);",
                "  pm.expect((j.operations || []).some(o => o.id === want), 'create op id in list').to.be.true;",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-LSOP-NEG-PAGE-TOKEN-GARBAGE — ListOperations bad pageToken → 400
# Opaque cursor token; garbage must yield InvalidArgument (never INTERNAL/200).
#
# The subject is PAGE-TOKEN VALIDATION, so the request has to reach the handler.
# It used to list the operations of ROLE_VIEW — a CLUSTER-scope system role on which
# every account-level subject is denied (`no authorization path to the resource`,
# reason AUTHZ_DENIED) — so it never got past the authz gate and the case "passed"
# only in the sense that it never tested a page token at all. Self-seeded own role
# instead: authz resolves, the handler runs, and `invalid page_token` is observable.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-LSOP-NEG-PAGE-TOKEN-GARBAGE",
    title="ListOperations of an OWN role with a garbage pageToken → 400 InvalidArgument 'invalid page_token'",
    classes=["NEG", "PAGE", "VAL"],
    priority="P1",
    steps=[
        Step(
            name="seed-lsop-role",
            method="POST",
            path="/iam/v1/roles",
            body={"accountId": "{{accountAId}}", "name": "lsoptok_{{runId}}",
                  "rules": [{"module": "iam", "resources": ["project"], "verbs": ["get"]}]},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
                *save_from_response("j.metadata && j.metadata.roleId", "lsopTokRoleId"),
            ],
        ),
        poll_operation_until_done(),
        assert_op_success(),
        # ОКНО ПРАВ НА СВЕЖЕЙ РОЛИ ЗАКРЫВАЕТ ЧТЕНИЕ ТОГО ЖЕ ПЕРЕЧНЯ БЕЗ МАРКЕРА, а не
        # повтор отрицания (kaname#393): цель проверки прав — сама роль, и до
        # материализации её прав владельца шлюз ответил бы 403/404 вместо 400
        # предмета. Отрицание ниже уходит один раз и читается с первого ответа.
        retry_until_authorized(Step(
            name="lsop-warm-read",
            method="GET",
            path="/iam/v1/roles/{{lsopTokRoleId}}/operations?pageSize=10",
            auth="jwtAccountAdminA",
            test_script=[*assert_status(200)],
        ), retry_on=(403, 404)),
        Step(
            name="lsop-bad-token",
            method="GET",
            path="/iam/v1/roles/{{lsopTokRoleId}}/operations?pageSize=10&pageToken=not-a-real-token",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                # Pin the rejection to the token, so an authz/route regression that
                # also 4xx-es cannot satisfy this negative.
                #
                # Утверждается МАШИНОЧИТАЕМАЯ деталь, а не проза сообщения. Прежняя
                # редакция искала подстроку `page_token` в `message` и падала на
                # корректном отказе: сообщение приходит от общего построителя ошибок
                # corelib (`coreerrors.InvalidArgument()` → «invalid argument»), а имя
                # поля живёт там, где ему и положено, — в `google.rpc.BadRequest`.
                # `api-conventions.md` прямо запрещает клиенту ключеваться на прозу
                # («тон message стабилен, но не парсибелен»), так что проба требовала
                # от продукта ровно того, чего конвенция от него не хочет.
                #
                # Замена строже, а не мягче: сверяется ТОЧНОЕ имя поля в детали, а не
                # вхождение подстроки в текст, — отказ по другому полю (page_size) эту
                # пробу больше не удовлетворяет.
                "pm.test('деталь отказа называет именно page_token', () => {",
                "  const j = pm.response.json();",
                "  const fields = (j.details || [])",
                "    .flatMap(d => d.fieldViolations || [])",
                "    .map(v => v.field);",
                "  pm.expect(fields, JSON.stringify(j)).to.include('page_token');",
                "});",
            ],
        ),
        Step(name="cleanup-lsop-role", method="DELETE", path="/iam/v1/roles/{{lsopTokRoleId}}",
             auth="jwtAccountAdminA", test_script=[*save_from_response("j.id", "opId")]),
        poll_operation_until_done(required=False),
    ],
))


# ===========================================================================
# RBAC rules model — rule-validation negatives (validation is SYNC, before the
# Operation → 400 INVALID_ARGUMENT).
# ===========================================================================

# verb-`*` in a custom role is ALLOWED ("all verbs of the type").
CASES.append(Case(
    id="IAM-ROL-CR-RULES-VERB-STAR-OK",
    title="Create custom role with verbs:['*'] → Operation done; Get shows rules[0].verbs==['*'], permissions empty",
    classes=["CRUD"],
    priority="P1",
    steps=[
        *_create_role_with_receipt(
            "create-verb-star",
            {
                "accountId": "{{accountAId}}",
                "name": "verbstar_{{runId}}",
                "rules": [{"module": "compute", "resources": ["instance"], "verbs": ["*"]}],
            },
            "verbStar", "poll-op",
        ),
        Step(
            name="get-verb-star",
            method="GET",
            path="/iam/v1/roles/{{verbStarRoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('rules[0].verbs == [*] (verb-* preserved as authority)', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.rules && j.rules[0] && j.rules[0].verbs, JSON.stringify(j)).to.eql(['*']);",
                "});",
                "pm.test('permissions empty on public surface (compiled internal)', () => {",
                "  const j = pm.response.json();",
                "  pm.expect((j.permissions || []).length, JSON.stringify(j)).to.eql(0);",
                "});",
            ],
        ),
    ],
))


# module-`*` / resource-`*` in a custom role → 400 (wildcard is system-only).
CASES.append(Case(
    id="IAM-ROL-CR-RULES-MODULE-STAR-DENY",
    title="Create custom role with module:'*' → 400 INVALID_ARGUMENT (wildcard system-only)",
    classes=["NEG", "VAL"],
    priority="P1",
    steps=[
        Step(
            name="create-module-star",
            method="POST",
            path="/iam/v1/roles",
            body={
                "accountId": "{{accountAId}}",
                "name": "modstar_{{runId}}",
                "rules": [{"module": "*", "resources": ["instance"], "verbs": ["get"]}],
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                # Текст владельца целиком (internal/domain/rule.go), а не
                # часть «system-only»: её несут ДВА разных отказа iam — про модуль и про
                # произвольное поле, — и подмену одного другим шаг не различал (kacho#1520).
                # Вхождением, а не равенством: `Validate` накапливает нарушения, и число
                # слагаемых в сообщении зависит от входа.
                *assert_refusal_message_contains(
                    "Illegal argument module (wildcard '*' is system-only)"),
            ],
        ),
    ],
))

CASES.append(Case(
    id="IAM-ROL-CR-RULES-RESOURCE-STAR-DENY",
    title="Create custom role with resources:['*'] → 400 INVALID_ARGUMENT (wildcard system-only)",
    classes=["NEG", "VAL"],
    priority="P2",
    steps=[
        Step(
            name="create-resource-star",
            method="POST",
            path="/iam/v1/roles",
            body={
                "accountId": "{{accountAId}}",
                "name": "resstar_{{runId}}",
                "rules": [{"module": "compute", "resources": ["*"], "verbs": ["get"]}],
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
            ],
        ),
    ],
))


# Unified label-scope: matchLabels on an iam content type (iam.role) is now ACCEPTED
# (feed-gate reversed — iam.role/user/serviceAccount/group/accessBinding are
# label-selectable, materialized iam-direct same-DB from own-table labels).
# verifies: a matchLabels rule on an iam content type (iam.role) is accepted on Create.
#
# ГЛАГОЛ — ЖИВОЙ ГЛАГОЛ ТИПА. Здесь стоял `get`: его сняли с `iam.role` вместе с
# отношением без читателя (kacho#1922, миграция
# 20260914120000_role_read_relation_leaves_the_catalog), и операция отвечала
# «verbs: get is not a live verb of resource role» (code 9, REFERENCE_MISSING, job
# 108572398281, сборка 435). Предмет кейса — приём matchLabels на типе iam, а не выбор
# глагола; живые пообъектные глаголы типа — `list`, `update`, `delete`, и `list` —
# тот, которым поимённо читается роль. Та же правка и та же причина — у близнеца
# RBACLBL-IAMTYPE-ACCEPTED (`iam-rbac-rules-labels.py`), и на том же стенде он зелёный.
CASES.append(Case(
    id="IAM-ROL-CR-RULES-FEEDGATE-IAMROLE-OK",
    title="Create custom role with matchLabels on iam content type (iam.role) → Operation succeeds (feed-gate reversed)",
    classes=["CRUD"],
    priority="P1",
    steps=[
        Step(
            name="create-feedgate-iamrole",
            method="POST",
            path="/iam/v1/roles",
            body={
                "accountId": "{{accountAId}}",
                "name": "feedgate_iamrole_{{runId}}",
                "rules": [{"module": "iam", "resources": ["role"], "verbs": ["list"],
                           "matchLabels": {"tier": "gold"}}],
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *save_from_response("j.id", "feedgateIamRoleOpId"),
            ],
        ),
        Step(
            name="poll-feedgate-iamrole",
            method="GET",
            path="/operations/{{feedgateIamRoleOpId}}",
            auth="jwtAccountAdminA",
            test_script=[
                "const j = pm.response.json();",
                "if (pm.environment.get('_pollStarted') !== pm.info.requestName) { pm.environment.set('_pollCount', '0'); pm.environment.set('_pollStarted', pm.info.requestName); }",
                "const pc = parseInt(pm.environment.get('_pollCount') || '0', 10);",
                "if (!j.done && pc < 30) {",
                "  pm.environment.set('_pollCount', String(pc + 1));",
                "  const _ipd5 = Date.now(); while (Date.now() - _ipd5 < 500) void 0; /* real inter-poll delay: cap 30 x 500ms ~= 15s budget (testing.md) */",
                "  pm.execution.setNextRequest(pm.info.requestName);",
                "  return;",
                "}",
                "pm.environment.unset('_pollCount');",
                "pm.environment.unset('_pollStarted');",
                "pm.test('operation done', () => pm.expect(j.done, JSON.stringify(j)).to.eql(true));",
                "pm.test('operation no error (feed-gate reversed — iam.role is label-selectable)', () => pm.expect(j.error, JSON.stringify(j)).to.not.exist);",
            ],
        ),
    ],
))

CASES.append(Case(
    id="IAM-ROL-CR-RULES-FEEDGATE-IAMPROJECT-OK",
    title="Create label-only custom role (single matchLabels rule on iam.project) → Operation succeeds, Get returns rules[]",
    classes=["CRUD"],
    priority="P1",
    steps=[
        # Label-only: the role's ONLY rule is ARM_LABELS, so it
        # compiles to an EMPTY permission set. It MUST still be
        # accepted — the operation must finish WITHOUT error (not merely done),
        # and Get must return the authored rules[] with an empty permissions[].
        Step(
            name="create-label-only",
            method="POST",
            path="/iam/v1/roles",
            body={
                "accountId": "{{accountAId}}",
                "name": "feedok_{{runId}}",
                "rules": [{"module": "iam", "resources": ["project"], "verbs": ["get"],
                           "matchLabels": {"tier": "gold"}}],
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        ),
        poll_operation_until_done(),
        # The operation must have SUCCEEDED (response present, no error) — a
        # label-only role that was falsely rejected would finish done WITH an error.
        assert_op_success(),
        Step(
            name="get-label-only",
            method="GET",
            path="/iam/v1/roles/{{lastOpResponseRoleId}}",
            auth="jwtAccountAdminA",
            pre_script=[
                "// the create Operation's response is the Role — pull its id.",
                "const r = JSON.parse(pm.environment.get('lastOpResponse') || '{}');",
                "pm.environment.set('lastOpResponseRoleId', r.id || '');",
            ],
            test_script=[
                *assert_status(200),
                "const j = pm.response.json();",
                "pm.test('role carries the authored rules[]', () => pm.expect((j.rules||[]).length, JSON.stringify(j)).to.eql(1));",
                "pm.test('rule is the matchLabels arm', () => pm.expect(j.rules[0].matchLabels && j.rules[0].matchLabels.tier, JSON.stringify(j)).to.eql('gold'));",
                "pm.test('label-only role has empty compiled permissions[]', () => pm.expect((j.permissions||[]).length, JSON.stringify(j)).to.eql(0));",
            ],
        ),
    ],
))


# Cardinality / XOR — resourceNames AND matchLabels in one rule → 400.
CASES.append(Case(
    id="IAM-ROL-CR-RULES-XOR-DENY",
    title="Create custom role with both resourceNames and matchLabels in one rule → 400 (mutually exclusive)",
    classes=["NEG", "VAL"],
    priority="P1",
    steps=[
        Step(
            name="create-xor",
            method="POST",
            path="/iam/v1/roles",
            body={
                "accountId": "{{accountAId}}",
                "name": "xorrule_{{runId}}",
                "rules": [{"module": "vpc", "resources": ["subnet"], "verbs": ["get"],
                           "resourceNames": ["sub5"], "matchLabels": {"env": "prod"}}],
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                # Текст владельца целиком (internal/domain/rule.go), а не
                # часть «mutually exclusive»: её несёт и отказ про цель привязки
                # (`allInScope and resources`), то есть о ДРУГОМ предмете (kacho#1520).
                *assert_refusal_message_contains(
                    "Illegal argument: resourceNames and matchLabels are mutually exclusive"),
            ],
        ),
    ],
))

# Empty rules[] → 400 (must be non-empty).
CASES.append(Case(
    id="IAM-ROL-CR-RULES-EMPTY-DENY",
    title="Create custom role with empty rules[] → 400 INVALID_ARGUMENT (must be non-empty)",
    classes=["NEG", "VAL"],
    priority="P1",
    steps=[
        Step(
            name="create-empty-rules",
            method="POST",
            path="/iam/v1/roles",
            body={"accountId": "{{accountAId}}", "name": "emptyrules_{{runId}}", "rules": []},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
            ],
        ),
    ],
))


# Rules are validated against the CLOSED permission catalog.
#
# This case used to send 16 synthetic resource tokens per module (`ra`..`rp`,
# `sa`..`sp`) purely to inflate the compiled-permission count past the ≤1024 cap.
# Those tokens predate the closed-catalog check, which now runs FIRST and rejects
# every one of them by name — so the request never reached the compiler and the
# `exceed 1024` assertion could not pass. Nor can it ever: the entire grantable
# universe published by GET /iam/v1/permissionCatalog is 28 resource types x 5
# closed verbs = 140 compiled permissions, and a custom role may not use a
# module/resource wildcard (`moduleResourceWildcardSystemOnly: true`), so >1024 is
# UNREACHABLE through the public API by construction. The numeric cap stays locked
# where it is reachable — domain unit test TestPermissions_Validate_CapRaise1024
# (1024 accepted / 1025 rejected) — and this black-box case is re-pointed at the
# gate that actually guards this input class, asserting its verbatim text so it
# cannot pass on some other rejection.
def _uncatalogued_rules():
    """Rules whose resource tokens are absent from the published catalog."""
    return [
        {"module": "iam", "resources": ["ra", "rb"], "verbs": ["get"]},
        {"module": "vpc", "resources": ["rc"], "verbs": ["get"]},
    ]


CASES.append(Case(
    id="IAM-ROL-CR-RULES-CAP-OVER-DENY",
    title="Create custom role with resource types outside the published catalog → 400 INVALID_ARGUMENT "
          "naming each unknown type and pointing at GET /iam/v1/permissionCatalog",
    classes=["NEG", "VAL", "BVA"],
    priority="P1",
    steps=[
        Step(
            name="create-over-cap",
            method="POST",
            path="/iam/v1/roles",
            body={"accountId": "{{accountAId}}", "name": "overcap_{{runId}}", "rules": _uncatalogued_rules()},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                "pm.test('rejection names the offending type and the catalog endpoint', () => {",
                "  const j = pm.response.json();",
                "  const m = j.message || '';",
                "  pm.expect(m, JSON.stringify(j)).to.contain(\"Illegal argument resources (unknown type 'iam.ra'\");",
                "  pm.expect(m, JSON.stringify(j)).to.contain('GET /iam/v1/permissionCatalog');",
                "});",
                "pm.test('EVERY unknown type is reported, not just the first', () => {",
                "  const m = pm.response.json().message || '';",
                "  ['iam.ra', 'iam.rb', 'vpc.rc'].forEach(t =>",
                "    pm.expect(m, 'missing ' + t + ' in: ' + m).to.contain(\"unknown type '\" + t + \"'\"));",
                "});",
            ],
        ),
    ],
))


# ===========================================================================
# RBAC rules model: rules[] is the only writable policy surface; the compiled
# `permissions` field is OUTPUT-only (empty/absent on the public Get/List
# projection) and is REJECTED if supplied to Create. Black-box through
# the service's own front. Do not weaken assertions.
# ===========================================================================


# ---------------------------------------------------------------------------
# IAM-ROLE-F52-RULES-PUBLIC — resolve a SYSTEM role via Role.List, then
# Role.Get on it → non-empty `rules`, empty/absent `permissions` on the public
# surface (rules[] is the policy contract; permissions is compiled/internal).
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROLE-F52-RULES-PUBLIC",
    title="Role.Get on a system role → non-empty rules[], empty/absent permissions (rules is the public policy surface)",
    classes=["CONF", "CLEANCUT"],
    priority="P0",
    steps=[
        # resolve a system role id from the catalog
        Step(
            name="list-roles-resolve-system",
            method="GET",
            path="/iam/v1/roles",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('roles catalog returned', () => pm.expect(pm.response.json().roles).to.be.an('array'));",
                f"pm.test('system role ROLE_VIEW resolvable in catalog', () => {{",
                "  const j = pm.response.json();",
                f"  const r = (j.roles || []).find(x => x.id === '{ROLE_VIEW}' && x.isSystem === true);",
                "  pm.expect(r, JSON.stringify(j)).to.exist;",
                "  pm.environment.set('f52SysRoleId', r.id);",
                "});",
            ],
        ),
        Step(
            name="get-system-role-rules-public",
            method="GET",
            path="/iam/v1/roles/{{f52SysRoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('system Role.Get carries non-empty rules[]', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.rules, JSON.stringify(j)).to.be.an('array');",
                "  pm.expect(j.rules.length, 'rules[] must be non-empty (public policy surface)').to.be.greaterThan(0);",
                "});",
                "pm.test('permissions empty/absent on public surface (compiled/output-only)', () => {",
                "  const j = pm.response.json();",
                "  pm.expect((j.permissions || []).length, JSON.stringify(j)).to.eql(0);",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROLE-F52-PERMS-REJECTED — Role.Create with a non-empty `permissions`
# array in the body → 400 INVALID_ARGUMENT (permissions is compiled/output-only;
# rules[] is the only writable policy surface).
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROLE-F52-PERMS-REJECTED",
    title="Role.Create with non-empty permissions[] in the body → 400 INVALID_ARGUMENT (permissions write-rejected)",
    classes=["NEG", "VAL", "CLEANCUT"],
    priority="P0",
    steps=[
        # permissions is write-rejected; rules is the only writable surface
        Step(
            name="create-role-with-permissions",
            method="POST",
            path="/iam/v1/roles",
            body={
                "accountId": "{{accountAId}}",
                "name": "f52permrole_{{runId}}",
                "rules": [{"module": "iam", "resources": ["user"], "verbs": ["get"]}],
                "permissions": ["iam.user.*.read"],
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-CR-PROJECT-SCOPED — a custom role can be created PROJECT-scoped via the
# public API (CreateRoleRequest.project_id), so the project-anchor materialization
# path is reachable from the public surface.
#
# Flow: create a fresh project under accountA → create a role with `projectId`
# (no accountId) → poll → Get confirms the role carries projectId (not
# accountId) and isSystem=false. The end-to-end project-anchor Check is
# covered by the project-anchor case in iam-invite-grant-fga.py.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-CR-PROJECT-SCOPED",
    title="Create PROJECT-scoped custom role (CreateRoleRequest.project_id) → Operation done → Get confirms projectId set, accountId empty, isSystem=false",
    classes=["CRUD"],
    priority="P0",
    steps=[
        # 1. fresh project under accountA to scope the role to.
        Step(
            name="create-project-212",
            method="POST",
            path="/iam/v1/projects",
            body={"accountId": "{{accountAId}}", "name": "prj212-{{runId}}", "description": "newman project-scoped role host"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *save_from_response("j.id", "opId"),
                *save_from_response("j.metadata && j.metadata.projectId", "projectId212"),
            ],
        ),
        poll_operation_until_done("jwtAccountAdminA"),
        # carry the project id forward (poll may have surfaced it in response.id).
        Step(
            name="stash-project-212",
            method="GET",
            path="/iam/v1/projects/{{projectId212}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('project id prefix prj', () => pm.expect(pm.response.json().id).to.match(/^prj[a-z0-9]+$/));",
            ],
        ),
        # 2. create a PROJECT-scoped role — projectId set, NO accountId.
        Step(
            name="create-project-role",
            method="POST",
            path="/iam/v1/roles",
            body={
                "projectId": "{{projectId212}}",
                "name": "prj_role_{{runId}}",
                "description": "newman project-scoped custom role",
                "rules": [
                    {"module": "iam", "resources": ["project"], "verbs": ["get", "list"]},
                ],
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
                *save_from_response("j.metadata && j.metadata.roleId", "prjRoleId212"),
            ],
        ),
        poll_operation_until_done("jwtAccountAdminA"),
        Step(
            name="get-confirms-project-scope",
            method="GET",
            path="/iam/v1/roles/{{prjRoleId212}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('Role.id prefix rol', () => pm.expect(pm.response.json().id).to.match(/^rol[a-z0-9]+$/));",
                "pm.test('Role.isSystem=false', () => pm.expect(pm.response.json().isSystem).to.eql(false));",
                "pm.test('Role.projectId matches the project (project-scoped)', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.projectId, JSON.stringify(j)).to.eql(pm.environment.get('projectId212'));",
                "});",
                "pm.test('Role.accountId empty for a project-scoped role', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.accountId || '', JSON.stringify(j)).to.eql('');",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-CR-NEG-BOTH-SCOPES — scope XOR: account_id AND project_id both set →
# 400 INVALID_ARGUMENT (a custom role is account- XOR project-scoped). No role.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-CR-NEG-BOTH-SCOPES",
    title="Create role with BOTH accountId and projectId → 400 INVALID_ARGUMENT (scope XOR)",
    classes=["NEG", "VAL"],
    priority="P0",
    steps=[
        Step(
            name="create-both-scopes",
            method="POST",
            path="/iam/v1/roles",
            body={
                "accountId": "{{accountAId}}",
                "projectId": "prj0000000000000abcd",
                "name": "bothscope_{{runId}}",
                "rules": [{"module": "iam", "resources": ["project"], "verbs": ["get"]}],
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# IAM-ROL-CR-NEG-NO-SCOPE — scope XOR: neither accountId nor projectId → REJECTED.
#
# The case hard-expected 400 INVALID_ARGUMENT, i.e. that the request reaches the
# backend's scope validation. It does not, and by design: with no scope in the body
# the door's scope extractor has nothing to resolve for the anti-BOLA check, so it
# fail-closes on the unscoped anchor FIRST (403 AUTHZ_DENIED) — the platform-wide
# authz-before-validation ordering (security.md). Both doors order it this way; on
# the service's own front the pinned tier is `md.scope = account`.
#
# So: tolerate 400 OR 403 — but PIN the refusal. A bare "403 or 400" would also be
# satisfied by a permission-catalog miss or a malformed body, which is exactly the
# class of negative-passing-for-the-wrong-reason this suite keeps finding; the
# action/anchor assertion makes the tolerance harmless.
# ---------------------------------------------------------------------------

CASES.append(Case(
    id="IAM-ROL-CR-NEG-NO-SCOPE",
    title="Create role with NEITHER accountId nor projectId → rejected: 403 on the unscoped "
          "`account:*` anchor (authz-first) or 400 INVALID_ARGUMENT (scope required)",
    classes=["NEG", "VAL", "AUTHZ"],
    priority="P0",
    steps=[
        Step(
            name="create-no-scope",
            method="POST",
            path="/iam/v1/roles",
            body={
                "name": "noscope_{{runId}}",
                "rules": [{"module": "iam", "resources": ["project"], "verbs": ["get"]}],
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_unscoped_rejected("iam.roles.create", "account"),
                # And the role must NOT have been created either way.
                "pm.test('no Operation was minted for an unscoped create', () => {",
                "  let j; try { j = pm.response.json(); } catch (e) { j = {}; }",
                "  pm.expect(j.id, JSON.stringify(j)).to.not.match(/^iop/);",
                "});",
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# Role own-resource `labels`.
#
# Role.labels (own-resource tenant-facing метки) делают Role label-selectable
# наравне с account/project; их НЕ путать с Rule.matchLabels (object-selector
# внутри грант-правила). labels — mutable через update_mask=labels.
#
# verifies: own-resource labels round-trip via update_mask=labels (happy), and
# invalid labels → INVALID_ARGUMENT.
# ---------------------------------------------------------------------------

# `crudRoleId` is NOT usable here: IAM-ROL-DL-CRUD-OK deletes that role earlier in
# this very collection, so every step below ran against a `rol…` id whose row was
# already gone — PATCH 404, Get 404, List "not present" — five failing assertions
# that never touched the labels round-trip they were written for. The case now seeds
# its own role (run-unique name → idempotent across runs) and cleans it up.
CASES.append(Case(
    id="IAM-ROL-UP-T33-LABELS-OK",
    title="Update a freshly-created role's labels (updateMask=labels) → Operation done, Get confirms own-resource labels",
    classes=["CRUD"],
    priority="P0",
    steps=[
        Step(
            name="seed-labels-role",
            method="POST",
            path="/iam/v1/roles",
            body={"accountId": "{{accountAId}}", "name": "t33lbl_{{runId}}",
                  "rules": [{"module": "iam", "resources": ["project"], "verbs": ["get"]}]},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
                *save_from_response("j.metadata && j.metadata.roleId", "t33RoleId"),
            ],
        ),
        poll_operation_until_done(),
        assert_op_success(),
        retry_until_authorized(Step(
            name="update-labels",
            method="PATCH",
            path="/iam/v1/roles/{{t33RoleId}}",
            body={"labels": {"team": "payments", "tier": "gold"}, "updateMask": "labels"},
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                *assert_iam_operation_envelope(),
                *save_from_response("j.id", "opId"),
            ],
        )),
        poll_operation_until_done(),
        assert_op_success(),
        Step(
            name="get-confirms-labels",
            method="GET",
            path="/iam/v1/roles/{{t33RoleId}}",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('Role.labels persisted (own-resource)', () => {",
                "  const j = pm.response.json();",
                "  pm.expect(j.labels, 'labels map present').to.be.an('object');",
                "  pm.expect(j.labels.team, JSON.stringify(j.labels)).to.eql('payments');",
                "  pm.expect(j.labels.tier).to.eql('gold');",
                "});",
            ],
        ),
        Step(
            name="list-roles-visible",
            method="GET",
            path="/iam/v1/roles?accountId={{accountAId}}&pageSize=1000",
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(200),
                "pm.test('account-admin lists own custom role (viewer-tier, List unaffected)', () => {",
                "  const j = pm.response.json();",
                "  const ids = (j.roles || []).map(r => r.id);",
                "  const rid = pm.environment.get('t33RoleId');",
                "  pm.expect(rid, 't33RoleId captured by seed-labels-role').to.be.a('string').and.not.empty;",
                "  pm.expect(ids, JSON.stringify(ids)).to.include(rid);",
                "});",
            ],
        ),
        Step(name="cleanup-t33-role", method="DELETE", path="/iam/v1/roles/{{t33RoleId}}",
             auth="jwtAccountAdminA", test_script=[*save_from_response("j.id", "opId")]),
        poll_operation_until_done(required=False),
    ],
))


CASES.append(Case(
    id="IAM-ROL-CR-T33-NEG-BADLABELS",
    title="Create role with invalid labels (uppercase/special) → 400 INVALID_ARGUMENT (request-layer annotation parity)",
    classes=["NEG", "VAL"],
    priority="P1",
    steps=[
        Step(
            name="create-bad-labels",
            method="POST",
            path="/iam/v1/roles",
            body={
                "accountId": "{{accountAId}}",
                "name": "badlbl_{{runId}}",
                "rules": [{"module": "iam", "resources": ["project"], "verbs": ["get"]}],
                "labels": {"Team": "PROD!"},
            },
            auth="jwtAccountAdminA",
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
            ],
        ),
    ],
))


# ---------------------------------------------------------------------------
# SRCI — системные роли адресуются id канонической формы
# (docs/engineering/acceptance/system-roles-carry-canonical-ids.md, kaname#543).
#
# Новые id кейс берёт у List по имени роли — не литералом: их значение — предмет
# изменения. Прежние id — переменными `systemAdminRolePrevId` /
# `systemViewerRolePrevId`: их пишет посев стенда разбором свода миграций
# (`tests/authz-fixtures/seed_own_stand.py`, MINTED_TREE_FACTS), потому что
# литерала прежних id в дереве вне миграций быть не должно (DoD п.6 приёмки).
# Кластерный администратор — `jwtBootstrap`; получатель выдачи — `userNOBId`.
# ---------------------------------------------------------------------------

# Форма id фундамента: префикс `rol` и 17 знаков алфавита (corelib ids.HasKnownPrefix).
_SRCI_CANON = r"^rol[0-9abcdefghjkmnpqrstvwxyz]{17}$"
_SRCI_GLOBAL_RULE = "GLOBAL scope requires names or labels selector for non-cluster-admin roles"


def _srci_list_system_roles(name):
    """List ролей → id system.admin и system.viewer в srciAdminRoleId / srciViewerRoleId."""
    return Step(
        name=name, method="GET", path="/iam/v1/roles?pageSize=1000", auth="jwtAccountAdminA",
        test_script=[
            *assert_status(200),
            "const j = pm.response.json();",
            "const by = {}; (j.roles || []).forEach(r => { by[r.name] = r; });",
            "pm.test('список дочитан одной страницей', () => pm.expect(j.nextPageToken || '', JSON.stringify(j.nextPageToken)).to.eql(''));",
            "pm.test('system.admin и system.viewer в списке', () => {",
            "  pm.expect(by['system.admin'], 'system.admin').to.be.an('object');",
            "  pm.expect(by['system.viewer'], 'system.viewer').to.be.an('object');",
            "});",
            "if (by['system.admin']) pm.environment.set('srciAdminRoleId', by['system.admin'].id); else pm.environment.unset('srciAdminRoleId');",
            "if (by['system.viewer']) pm.environment.set('srciViewerRoleId', by['system.viewer'].id); else pm.environment.unset('srciViewerRoleId');",
            f"const canon = new RegExp({js_str(_SRCI_CANON)});",
            "pm.test('SRCI-01: id system.admin канонической формы', () => pm.expect((by['system.admin'] || {}).id).to.match(canon));",
            "pm.test('SRCI-01: id system.viewer канонической формы', () => pm.expect((by['system.viewer'] || {}).id).to.match(canon));",
        ],
    )


def _srci_prev_ids_guard():
    return [
        "if (!pm.environment.get('systemAdminRolePrevId') || !pm.environment.get('systemViewerRolePrevId')) {",
        *precondition_not_met(
            "посев стенда: systemAdminRolePrevId и systemViewerRolePrevId заданы",
            "прежние id системных ролей пишет посев стенда разбором свода миграций — "
            "без них кейс не знает, какой id утверждать отвергнутым",
            indent="  "),
        "}",
    ]


def _srci_captured_guard(var):
    """Id роли, захваченный списком: без него шаг ушёл бы с `{{…}}` в адресе либо теле."""
    return [
        f"if (!pm.environment.get({js_str(var)})) {{",
        *report_then_skip(f"{var} захвачен списком", "List не отдал системную роль", indent="  "),
        "}",
    ]


def _srci_get_role(name, var, role_name):
    return Step(
        name=name, method="GET", path="/iam/v1/roles/{{" + var + "}}", auth="jwtAccountAdminA",
        pre_script=_srci_captured_guard(var),
        test_script=[
            *assert_status(200),
            "const j = pm.response.json();",
            f"pm.test('id равен запрошенному', () => pm.expect(j.id).to.eql(pm.environment.get({js_str(var)})));",
            f"pm.test({js_str('name ' + role_name)}, () => pm.expect(j.name).to.eql({js_str(role_name)}));",
            "pm.test('isSystem', () => pm.expect(j.isSystem).to.eql(true));",
            f"pm.test('SRCI-03: id канонической формы', () => pm.expect(j.id).to.match(new RegExp({js_str(_SRCI_CANON)})));",
        ],
    )


def _srci_cluster_body(role_expr):
    return {"subjectType": "user", "subjectId": "{{userNOBId}}", "roleId": role_expr,
            "scopeType": "iam.cluster", "scopeId": "cluster_root", "target": {"allInScope": {}}}


CASES.append(Case(
    id="IAM-ROL-GET-SRCI03-NEW-ID-OK",
    title="SRCI-03: системные роли читаются по НОВОМУ id канонической формы — 200, id, name, isSystem",
    classes=["CRUD", "CONF"],
    priority="P0",
    steps=[
        _srci_list_system_roles("srci03-list"),
        _srci_get_role("srci03-get-admin", "srciAdminRoleId", "system.admin"),
        _srci_get_role("srci03-get-viewer", "srciViewerRoleId", "system.viewer"),
    ],
))


CASES.append(Case(
    id="IAM-ROL-GET-SRCI04-OLD-ID-REFUSED",
    title="SRCI-04. Прежние id системных ролей недоступны. Get admin возвращает 404, Get viewer возвращает 400, выдача на прежний id admin в FULL возвращает 403 без операции",
    classes=["NEG", "VAL"],
    priority="P0",
    steps=[
        Step(
            name="srci04-get-old-admin", method="GET", path="/iam/v1/roles/{{systemAdminRolePrevId}}",
            auth="jwtAccountAdminA", pre_script=_srci_prev_ids_guard(),
            test_script=[
                *assert_status(404),
                *assert_grpc_code(5, "NOT_FOUND"),
                *assert_refusal_message("Role {{systemAdminRolePrevId}} not found"),
            ],
        ),
        Step(
            name="srci04-get-old-viewer", method="GET", path="/iam/v1/roles/{{systemViewerRolePrevId}}",
            auth="jwtAccountAdminA", pre_script=_srci_prev_ids_guard(),
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                *assert_refusal_message("invalid role id '{{systemViewerRolePrevId}}'"),
            ],
        ),
        # В подписанном FULL проверка права читает роль до структурных ворот.
        # По kaname#1034 отсутствие источника выдачи даёт общий отказ в доступе.
        # Ответ 400 из исходной SRCI-04 сохраняется для неподписанного Go-харнесса.
        Step(
            name="srci04-grant-old-admin", method="POST", path="/iam/v1/accessBindings",
            auth="jwtBootstrap", pre_script=_srci_prev_ids_guard(),
            body=_srci_cluster_body("{{systemAdminRolePrevId}}"),
            test_script=[
                *assert_status(403),
                *assert_grpc_code(7, "PERMISSION_DENIED"),
                *assert_refusal_message("permission denied"),
                "pm.test('Operation не возвращена', () => { const j = pm.response.json(); pm.expect(j.id, JSON.stringify(j)).to.not.exist; pm.expect(j.done, JSON.stringify(j)).to.not.exist; });",
                # Выдача всё же принята (красное этого шага): её операция и выдача
                # запоминаются, чтобы кейс убрал за собой и не оставил соседнему
                # кейсу занятую пару «субъект, роль, кластер».
                "if (pm.response.code === 200) {",
                *["  " + s for s in save_from_response("j.id", "srci04LeakOpId")],
                *["  " + s for s in save_from_response("j.metadata && j.metadata.accessBindingId", "srci04LeakAcbId")],
                "} else { pm.environment.unset('srci04LeakOpId'); pm.environment.unset('srci04LeakAcbId'); }",
            ],
        ),
        poll_operation_until_done(auth="jwtBootstrap", required=False, op_var="srci04LeakOpId"),
        Step(
            name="srci04-cleanup-leak", method="DELETE", path="/iam/v1/accessBindings/{{srci04LeakAcbId}}",
            auth="jwtBootstrap",
            pre_script=["if (!pm.environment.get('srci04LeakAcbId')) { pm.execution.skipRequest(); }"],
            test_script=[
                "pm.test('уборка: снята (200) либо уже нет (404)', () => pm.expect(pm.response.code, pm.response.text()).to.be.oneOf([200, 404]));",
                "pm.environment.unset('srci04LeakAcbId');",
                "if (pm.response.code === 200) {",
                *["  " + s for s in save_from_response("j.id", "srci04LeakDelOpId")],
                "} else { pm.environment.unset('srci04LeakDelOpId'); }",
            ],
        ),
        poll_operation_until_done(auth="jwtBootstrap", required=False, op_var="srci04LeakDelOpId"),
    ],
))


CASES.append(Case(
    id="IAM-ROL-AB-SRCI08-SUPERUSER-NEW-ID",
    title="SRCI-08: выдача system.admin новым id на кластер со всей областью принята; близнец SRCI-08б — system.viewer новым id отвергнут правилом ствола",
    classes=["AUTHZ", "STATE", "NEG"],
    priority="P0",
    steps=[
        _srci_list_system_roles("srci08-list"),
        Step(
            name="srci08b-viewer-refused", method="POST", path="/iam/v1/accessBindings",
            auth="jwtBootstrap", body=_srci_cluster_body("{{srciViewerRoleId}}"),
            pre_script=_srci_captured_guard("srciViewerRoleId"),
            test_script=[
                *assert_status(400),
                *assert_grpc_code(3, "INVALID_ARGUMENT"),
                *assert_refusal_message(_SRCI_GLOBAL_RULE),
                "pm.test('Operation не создана', () => { const j = pm.response.json(); pm.expect(j.done, JSON.stringify(j)).to.not.exist; });",
            ],
        ),
        Step(
            name="srci08-admin-granted", method="POST", path="/iam/v1/accessBindings",
            auth="jwtBootstrap", body=_srci_cluster_body("{{srciAdminRoleId}}"),
            pre_script=_srci_captured_guard("srciAdminRoleId"),
            test_script=[
                *assert_status(200),
                *save_from_response("j.id", "srci08OpId"),
                *save_from_response("j.metadata && j.metadata.accessBindingId", "srci08AcbId"),
            ],
        ),
        assert_op_success(auth="jwtBootstrap", op_var="srci08OpId"),
        Step(
            name="srci08-get-binding", method="GET", path="/iam/v1/accessBindings/{{srci08AcbId}}",
            auth="jwtBootstrap",
            pre_script=[
                "if (!pm.environment.get('srci08AcbId')) {",
                *report_then_skip("выдача SRCI-08 создана", "Create не назвал выдачу в metadata", indent="  "),
                "}",
            ],
            test_script=[
                *assert_status(200),
                "const j = pm.response.json();",
                "pm.test('SRCI-08: roleId выдачи — новый id system.admin', () => pm.expect(j.roleId).to.eql(pm.environment.get('srciAdminRoleId')));",
                f"pm.test('SRCI-08: roleId канонической формы', () => pm.expect(j.roleId).to.match(new RegExp({js_str(_SRCI_CANON)})));",
            ],
        ),
        Step(
            name="srci08-cleanup", method="DELETE", path="/iam/v1/accessBindings/{{srci08AcbId}}",
            auth="jwtBootstrap",
            pre_script=["if (!pm.environment.get('srci08AcbId')) { pm.execution.skipRequest(); }"],
            test_script=[*assert_status(200), *save_from_response("j.id", "srci08DelOpId")],
        ),
        assert_op_success(auth="jwtBootstrap", op_var="srci08DelOpId"),
    ],
))


# Все шаги — на собственный публичный фронт службы (e2e-flow.md §7а; см. шапку).
CASES = address_own_front(CASES, "собственный публичный REST-фронт службы; без него у "
                                 "ресурса нет адреса на автономном стенде, и кейс "
                                 "проверял бы край платформы вместо предмета")
