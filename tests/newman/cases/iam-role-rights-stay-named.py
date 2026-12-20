# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""ESC-E1…E4, accepted r4 3131d7ddfffa9b66857b94c70138b6ebfe7bdb77c7ca07f5333db88aefaae690.

HTTP black box of the service's own REST front. Techniques: paired controls,
state transition, negative authorization and byte-exact refusal privacy.
H is a separate ceremony person, with level 1 and level 2 credentials. Each
case first proves ListBySubject(H) empty; fixtures never replace human auth.
The delegation seed owns gdRegistryId/gdRegistryProjectId. Mutations are polled
and their errors checked before a resource is used. No deployed verdict is
inferred from collection generation.
"""
HOME = "kaname"
CASES = []
OWNER = "jwtAccountAdminAStepUp"
HUMAN = "jwtHumanEscStepUp"


def var(key):
    return "{{" + key + "}}"


def done():
    return [poll_operation_until_done(), assert_op_success()]


def mutation(name, path, body, auth=OWNER, capture=None, method="POST", *,
             retry_unapplied=False, retry_binding=False, retry_unapplied_delays_ms=()):
    shared_retry = retry_unapplied and retry_binding
    operation = f"{capture or name.replace('-', '_')}OpId" if retry_unapplied else "opId"
    cleanup_retry = retry_unapplied and method == "DELETE"
    retry_var = operation + "Unapplied" if shared_retry or cleanup_retry else None
    tests = [*assert_status(200), *save_from_response("j.id", operation)]
    pre = [f"pm.environment.unset({js_str(operation)});"]
    if cleanup_retry:
        pending = js_str(retry_var + "Pending")
        pre[:0] = [f"if (pm.environment.get({pending}) !== '1') pm.environment.unset({js_str(retry_var)});",
                   f"pm.environment.unset({pending});"]
    if retry_unapplied or name == "empty-group-control":
        tests.insert(1, "if (pm.response.code !== 200) return;")
    if name == "empty-group-control":
        tests.insert(0, "pm.environment.unset('escEmptyGroupControlResubmitted');")
    if capture and (retry_unapplied or retry_binding):
        pre.append(f"pm.environment.unset({js_str(capture)});")
    request = Step(name=name, method=method, path=path, body=body, auth=auth,
                   pre_script=pre, test_script=tests)
    if name in ("description-control", "empty-group-control", "wildcard-holder-grants"):
        request = retry_until_authorized(request)
    if name == "empty-group-control":
        # A confirmed rollback spends its own allowance before the authorization
        # window processes the response, so it leaves that window's budget intact.
        request.test_script[:0] = [
            "if (pm.response.code === 409 && !pm.environment.get('escEmptyGroupControlResubmitted')) {",
            "  const conflict = (() => { try { return pm.response.json(); } catch { return undefined; } })();",
            "  if (conflict && conflict.code === 10 && conflict.id === undefined && conflict.done === undefined &&",
            "      conflict.response === undefined && conflict.message === 'conflicting concurrent change, retry the request') {",
            "    pm.environment.set('escEmptyGroupControlResubmitted', '1');",
            "    pm.execution.setNextRequest(pm.info.requestName);",
            "    return;",
            "  }",
            "}",
        ]
    if retry_binding:
        request = retry_binding_create_before_operation(
            name, body, auth, tests, pre,
            retry_cap=1 if shared_retry else 2, retry_once_var=retry_var,
        )
    followup = [assert_op_success(op_var=operation, retry_unapplied_to=request.name,
                                  retry_once_var=retry_var,
                                  retry_unapplied_delays_ms=retry_unapplied_delays_ms)] if retry_unapplied else done()
    if capture and method == "POST":
        if auth == HUMAN:
            return delegated_grant(request, followup, capture)
        return confirmed_creation(request, *followup, result_var=capture, op_var=operation)
    if capture:
        # The target of a patch is already known. A receipt cannot select
        # a different resource for a later mutation.
        if method != "PATCH" or path != "/iam/v1/roles/{{escRole}}":
            raise ValueError("only a known role may be captured by this patch")
        request.pre_script.append(f"pm.environment.unset({js_str(capture)});")
        followup[-1].test_script += [
            "const known = pm.environment.get('escRole');",
            "const ok = !!known && j.id === pm.environment.get('opId') && j.done === true && !j.error &&",
            "  j.response?.['@type'] === 'type.googleapis.com/google.protobuf.Empty' && !j.metadata;",
            "pm.test('the receipt confirms the patch', () => pm.expect(ok).to.eql(true));",
            f"if (ok) pm.environment.set({js_str(capture)}, known);",
        ]
    return [request, *followup]


def delegated_grant(request, polls, capture):
    """The grantee can issue this binding without having List or history rights.

    Both resources were minted for this run. The same setup administrator
    observes the exact transition from no grant to one matching active grant.
    """
    if request.body != ve or request.path != "/iam/v1/accessBindings":
        raise ValueError("only the wildcard control can use this observation")
    path = "/iam/v1/accessBindings:listBySubject?subjectType=service_account&subjectId={{escSa}}&pageSize=1000"
    select = [
        "const page = pm.response.json();",
        "const subject = pm.environment.get('escSa'), role = pm.environment.get('escGrantRole');",
        "const project = pm.environment.get('gdRegistryProjectId');",
        "const scoped = !!subject && !!role && !!project && pm.response.code === 200 && !page.nextPageToken;",
        "const rows = (page.accessBindings || []).filter(r => r.subjectType === 'service_account' &&",
        "  r.subjectId === subject && r.roleId === role && r.scopeType === 'iam.project' &&",
        "  r.scopeId === project && r.status === 'ACTIVE');",
        "const key = JSON.stringify([subject,role,project]);",
    ]
    before = Step(name="wildcard-before-grant", method="GET", path=path, auth=OWNER, pre_script=[
        f"pm.environment.unset({js_str(capture)});",
        "pm.environment.unset('escAbsentGrant'); pm.environment.unset('escConfirmedGrant');",
        "pm.environment.unset('escGrantResultId');",
    ], test_script=[*select,
        "pm.test('there is no matching grant', () => pm.expect(scoped && !rows.length).to.eql(true));",
        "if (scoped && !rows.length) pm.environment.set('escAbsentGrant', key);",
    ])
    polls[-1].test_script += [
        "const minimal = !j.metadata && j.response?.['@type'] === 'type.googleapis.com/google.protobuf.Empty' && Object.keys(j.response).length === 1;",
        "const typed = j.metadata?.['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.CreateAccessBindingMetadata' &&",
        "  j.response?.['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.AccessBinding' &&",
        "  /^acb[a-z0-9]+$/.test(j.response.id) && j.response.id === j.metadata.accessBindingId &&",
        "  j.response.scopeType === 'iam.project' && j.response.scopeId === pm.environment.get('gdRegistryProjectId') &&",
        "  j.response.roleId === pm.environment.get('escGrantRole') && j.response.subjectType === 'service_account' &&",
        "  j.response.subjectId === pm.environment.get('escSa') && j.response.status === 'ACTIVE';",
        "const exact = pm.response.code === 200 && j.id === pm.environment.get('opId') && /^iop[a-z0-9]+$/.test(j.id) &&",
        "  j.done === true && !j.error && !j.description && !j.principalId && !j.createdBy && (minimal || typed);",
        "pm.test('the issuing login confirms the intended grant', () => pm.expect(exact).to.eql(true));",
        "if (exact) pm.environment.set('escConfirmedGrant', j.id);",
        "if (exact && typed) pm.environment.set('escGrantResultId', j.response.id);",
    ]
    after = Step(name="wildcard-after-grant", method="GET", path=path, auth=OWNER, test_script=[*select,
        "const one = scoped && key === pm.environment.get('escAbsentGrant') && rows.length === 1 &&",
        "  !!pm.environment.get('opId') && pm.environment.get('escConfirmedGrant') === pm.environment.get('opId') &&",
        "  (!pm.environment.get('escGrantResultId') || rows[0].id === pm.environment.get('escGrantResultId')) &&",
        "  /^acb[a-z0-9]+$/.test(rows[0].id) && !!rows[0].target?.allInScope && rows[0].subjects?.length === 1 &&",
        "  rows[0].subjects[0].type === 'SUBJECT_TYPE_SERVICE_ACCOUNT' && rows[0].subjects[0].id === subject;",
        "pm.test('the matching project grant was issued exactly once', () => pm.expect(one).to.eql(true));",
        f"if (one) pm.environment.set({js_str(capture)}, rows[0].id);",
    ])
    return [before, request, *polls, after]


def role_input(key, module, resource, verbs):
    return {
        "name": key.lower() + "_{{runId}}",
        "definitionTier": {"tierType": "iam.account", "tierId": var("accountAId")},
        "rules": [{"module": module, "resources": [resource], "verbs": verbs}],
    }


def role(key, module, resource, verbs):
    return _create_fixture(key, "/iam/v1/roles", role_input(key, module, resource, verbs),
                           OWNER)


def grant(key, role_id, subject="humanEscUserId", kind="USER", account=False, *, name=None):
    # Authorized setup grants share one resubmission across both rollback forms.
    return mutation(name or "grant-" + key, "/iam/v1/accessBindings", {
        "subjects": [{"type": "SUBJECT_TYPE_" + kind, "id": var(subject)}],
        "roleId": var(role_id), "scopeType": "iam.account" if account else "iam.project",
        "scopeId": var("accountAId" if account else "gdRegistryProjectId"),
        "target": {"allInScope": {}}}, capture=key,
        retry_binding=True, retry_unapplied=True)


def remove(path, key, *, name=None):
    return mutation(name or "delete-" + key, path + "/" + var(key), None, method="DELETE",
                    retry_unapplied=True)


def empty():
    return [Step(name="H-has-no-bindings", method="GET",
        path="/iam/v1/accessBindings:listBySubject?subjectType=user&subjectId={{humanEscUserId}}&pageSize=1000",
        auth=HUMAN, pre_script=[
            "['jwtHumanEsc', 'jwtHumanEscStepUp', 'humanEscUserId', 'gdRegistryId', 'gdRegistryProjectId'].forEach(k => {",
            "  pm.test('seed present: ' + k, () => pm.expect(pm.environment.get(k)).to.be.a('string').and.not.empty);",
            "});",
            "['role', 'group'].forEach(r => pm.environment.set('esc' + r.charAt(0).toUpperCase() + r.slice(1) + 'Edit', 'rol' + CryptoJS.MD5('iam.' + r + '.edit').toString().substring(0, 17)));"], test_script=[*assert_status(200),
            "pm.test('H has no bindings: fixture precondition', () => {",
            "  const j = pm.response.json(); pm.expect(j.accessBindings || []).to.eql([]);",
            "  pm.expect(j.nextPageToken || '').to.eql('');",
            "});"])]


def _create_fixture(key, path, body, auth):
    """Capture a fixture only from its own successful Create Operation."""
    create_name = "create-" + key
    operation = key + "CreateOpId"
    retired = operation + "Unapplied"
    pending = js_str(retired + "Pending")
    operation_id = ("typeof j.id === 'string' && /^iop[a-z0-9]+$/.test(j.id) && typeof j.done === 'boolean' && "
                    "!j.metadata ? j.id : undefined")
    completion = assert_op_success(op_var=operation, retry_unapplied_to=create_name,
                                   retry_once_var=retired)
    return confirmed_creation(
        Step(name=create_name, method="POST", path=path, body=body, auth=auth,
             pre_script=[f"if (pm.environment.get({pending}) !== '1') pm.environment.unset({js_str(retired)});",
                         f"pm.environment.unset({pending});",
                         f"pm.environment.unset({js_str(operation)});",
                         f"pm.environment.unset({js_str(key)});"],
             test_script=[*assert_status(200), "if (pm.response.code !== 200) return;",
                          *assert_operation_envelope(), *save_from_response(operation_id, operation)]),
        completion, result_var=key, op_var=operation,
    )


def sa(key, account="A"):
    return _create_fixture(key, "/iam/v1/serviceAccounts", {
        "name": key.lower() + "-{{runId}}", "accountId": var("account" + account + "Id"),
    }, "jwtAccountAdmin" + account)


def group(key):
    return _create_fixture(key, "/iam/v1/groups", {
        "accountId": var("accountAId"), "name": key.lower() + "-{{runId}}",
    }, OWNER)


def denied(saved=None, same=None):
    lines = [*assert_status(403), *assert_grpc_code(7, "PERMISSION_DENIED")]
    if saved:
        lines.append("pm.environment.set(" + js_str(saved) + ", pm.response.text());")
    if same:
        lines.append("pm.test('refusal bytes equal same-method door refusal', () => pm.expect(pm.response.text()).to.eql(pm.environment.get(" + js_str(same) + ")));")
    return lines


def check(action, allowed, name, module="registry", resource_type="registry_registry", resource_var="gdRegistryId", resource="registries"):
    step = Step(name=name, method="POST", path="/iam/v1/authorize:check",
        auth="jwtHumanEsc", body={"subject": "user:{{humanEscUserId}}",
            "resource": {"type": resource_type, "id": var(resource_var)},
            "action": module + "." + resource + "." + action},
        test_script=[*assert_status(200),
            "pm.test('exact authorization decision', () => pm.expect(pm.response.json().allowed).to.eql(" + str(allowed).lower() + "));"])
    if allowed:
        step.test_script = [
            "const decision = pm.response.code === 200 && pm.response.json().allowed === true;",
            "const key = 'escDecision:' + pm.info.requestName;",
            "const tries = Number(pm.environment.get(key) || 0);",
            "if (!decision && tries < 30) {",
            "  pm.environment.set(key, String(tries + 1));",
            "  setTimeout(() => {}, 400); pm.execution.setNextRequest(pm.info.requestName); return;",
            "}",
            "pm.environment.unset(key);",
            *step.test_script]
    return step


def case(number, title, steps):
    CASES.append(Case(id="IAM-ESC-E" + str(number), title="ESC-E" + str(number) + ": " + title,
                     classes=["SEC", "NEG"], priority="P0", steps=steps))


# E1: один изменённый факт: delete -> wildcard на том же проекте и для того же человека.
ve = {"subjects": [{"type": "SUBJECT_TYPE_SERVICE_ACCOUNT", "id": var("escSa")}],
      "roleId": var("escGrantRole"), "scopeType": "iam.project",
      "scopeId": var("gdRegistryProjectId"), "target": {"allInScope": {}}}
case(1, "delete cannot grant; wildcard twin can", [
    *empty(),
    # Commit the independent fixtures before grants and revocations begin.
    # Each case owns its roles and service accounts and creates its own bindings.
    *role("escRole", "registry", "registries", ["get"]),
    *role("escBoth", "registry", "registries", ["update", "delete"]),
    *group("escGroup"), *group("escEmptyGroup"),
    *sa("escSa"), *role("escGrantRole", "registry", "registries", ["get"]),
    *role("escDelete", "iam", "project", ["delete"]),
    *role("escWildcard", "iam", "project", ["*"]),
    *role("escRegistryDelete", "registry", "registries", ["delete"]),
    *sa("escMutationTarget"),
    *role("escSaDelete", "iam", "serviceAccount", ["delete"]),
    *role("escSaBoth", "iam", "serviceAccount", ["update", "delete"]),
    *sa("escMemberA"), *sa("escMemberB", "B"),
    *role("escGroupRole", "registry", "registries", ["get"]),
    *grant("escHold", "escDelete"),
    check("delete", True, "delete-binding-is-visible", "iam", "project", "gdRegistryProjectId", "project"),
    Step(name="delete-holder-cannot-grant", method="POST", path="/iam/v1/accessBindings",
         body=ve, auth=HUMAN, test_script=denied()),
    *remove("/iam/v1/accessBindings", "escHold"),
    *grant("escTwinHold", "escWildcard"),
    *mutation("wildcard-holder-grants", "/iam/v1/accessBindings", ve, HUMAN, "escGranted"),
    *remove("/iam/v1/accessBindings", "escGranted"), *remove("/iam/v1/accessBindings", "escTwinHold"),
    *remove("/iam/v1/roles", "escWildcard"), *remove("/iam/v1/roles", "escDelete"),
    *remove("/iam/v1/roles", "escGrantRole"), *remove("/iam/v1/serviceAccounts", "escSa")])

def lawful_twin_update():
    name = "lawful-twin-real-update"
    operation = "escLawfulTwinOpId"
    retired = js_str(f"_{operation}Unapplied")
    target_scope = [
        "const target = !!pm.environment.get('escMutationTarget') && !!pm.environment.get('accountAId') &&",
        "  !j.metadata && !j.description && !j.createdBy && !j.principalId && (!j.response ||",
        "  (j.response['@type'] === 'type.googleapis.com/google.protobuf.Empty' && Object.keys(j.response).length === 1));",
    ]
    completed = assert_op_success(auth=HUMAN, op_var=operation, retry_unapplied_to=name,
                                  retry_unapplied_delays_ms=(1000, 2000))
    completed.pre_script[:0] = [
        f"if (!pm.environment.get({js_str(operation)})) {{",
        f"  pm.environment.unset({retired});",
        "  pm.environment.unset('_opOkCount');",
        "  pm.environment.unset('_opOkStarted');",
        "}",
    ]
    read, *checks = completed.test_script
    assert read.startswith("const j = ")
    completed.test_script = [
        "const j = (() => {",
        "  try {",
        "    const j = pm.response.json();",
        *("    " + line for line in target_scope),
        "    return target ? j : undefined;",
        "  } catch { return undefined; }",
        "})();",
        *checks,
    ]
    return [
        Step(name=name, method="PATCH", path="/iam/v1/serviceAccounts/{{escMutationTarget}}", auth=HUMAN,
             body={"updateMask": "description", "description": "esc-allowed-{{runId}}"},
             pre_script=[f"pm.environment.unset({js_str(operation)});"],
             test_script=[
                 *assert_status(200), "if (pm.response.code !== 200) return;", *assert_operation_envelope(),
                 "const j = pm.response.json();",
                 *target_scope,
                 f"const retired = JSON.parse(pm.environment.get({retired}) || '[]');",
                 "const accepted = target && typeof j.id === 'string' && /^iop[a-z0-9]+$/.test(j.id) &&",
                 "  !retired.includes(j.id);",
                 "pm.test('the update returned a fresh receipt without private fields', () => pm.expect(accepted).to.eql(true));",
                 f"if (accepted) pm.environment.set({js_str(operation)}, j.id);",
             ]),
        completed,
    ]


case(2, "delete-only and update/delete twin", [
    *empty(), *grant("escHold", "escRegistryDelete"),
    check("delete", True, "delete-binding-is-visible"),
    check("update", False, "delete-does-not-update"), check("delete", True, "delete-is-allowed"),
    *remove("/iam/v1/accessBindings", "escHold"),
    *grant("escTwinHold", "escBoth"),
    check("update", True, "twin-can-update"),
    *remove("/iam/v1/accessBindings", "escTwinHold"),
    *remove("/iam/v1/roles", "escBoth"), *remove("/iam/v1/roles", "escRegistryDelete"),
    # kaname#1039: решения выше сопровождаются настоящими изменениями через собственный API.
    # Те же человек, область, тип объекта и цель; двойник меняет только глаголы роли.
    Step(name="snapshot-before-delete-only-update", method="GET",
         path="/iam/v1/serviceAccounts/{{escMutationTarget}}", auth=OWNER,
         test_script=[*assert_status(200),
             "pm.environment.set('escBeforeDeniedUpdate', pm.response.text());"]),
    *grant("escSaHold", "escSaDelete", account=True),
    check("delete", True, "sa-delete-policy-visible", "iam", "iam_service_account", "escMutationTarget", "service_accounts"),
    Step(name="delete-only-real-update-denied", method="PATCH",
         path="/iam/v1/serviceAccounts/{{escMutationTarget}}", auth=HUMAN,
         body={"updateMask": "description", "description": "esc-denied-{{runId}}"},
         test_script=denied()),
    Step(name="denied-update-left-object-unchanged", method="GET",
         path="/iam/v1/serviceAccounts/{{escMutationTarget}}", auth=OWNER,
         test_script=[*assert_status(200),
             "pm.test('denied mutation leaves the full resource unchanged', () => pm.expect(pm.response.json()).to.eql(JSON.parse(pm.environment.get('escBeforeDeniedUpdate'))));"]),
    *remove("/iam/v1/accessBindings", "escSaHold"),
    *grant("escSaTwinHold", "escSaBoth", account=True),
    check("update", True, "sa-twin-update-policy-visible", "iam", "iam_service_account", "escMutationTarget", "service_accounts"),
    *lawful_twin_update(),
    Step(name="twin-update-is-observable", method="GET",
         path="/iam/v1/serviceAccounts/{{escMutationTarget}}", auth=OWNER,
         test_script=[*assert_status(200),
             "pm.test('the same account and service account are visible to the owner', () => {",
             "  const row = pm.response.json();",
             "  pm.expect(row.id).to.eql(pm.environment.get('escMutationTarget'));",
             "  pm.expect(row.accountId).to.eql(pm.environment.get('accountAId'));",
             "});",
             "pm.test('lawful twin changed the persisted target description', () => pm.expect(pm.response.json().description).to.eql(pm.environment.replaceIn('esc-allowed-{{runId}}')));"] ),
    *remove("/iam/v1/accessBindings", "escSaTwinHold"),
    *grant("escSaHold", "escSaDelete", account=True, name="grant-restored-escSaHold"),
    check("delete", True, "restored-sa-delete-policy-visible", "iam", "iam_service_account", "escMutationTarget", "service_accounts"),
    check("update", False, "restored-delete-only-cannot-update", "iam", "iam_service_account", "escMutationTarget", "service_accounts"),
    *mutation("delete-only-real-delete", "/iam/v1/serviceAccounts/{{escMutationTarget}}", None, HUMAN, method="DELETE"),
    Step(name="delete-only-delete-is-observable", method="GET",
         path="/iam/v1/serviceAccounts/{{escMutationTarget}}", auth=OWNER,
         test_script=[*assert_status(404), *assert_grpc_code(5, "NOT_FOUND")]),
    *remove("/iam/v1/accessBindings", "escSaHold", name="delete-restored-escSaHold"),
    *remove("/iam/v1/roles", "escSaBoth"), *remove("/iam/v1/roles", "escSaDelete")])

def positive_role_update(name, body, auth):
    request, completed = mutation(
        name, "/iam/v1/roles/{{escRole}}", body, auth,
        method="PATCH", retry_unapplied=True, retry_unapplied_delays_ms=(1000, 2000),
    )
    # FULL policy population changes can exhaust the writer's serializable
    # attempts. Recheck the receipt before resubmitting this fixture's PATCH.
    read, *checks = completed.test_script
    assert read.startswith("const j = ")
    completed.test_script = [
        "const j = (() => {",
        "  try {",
        "    const j = pm.response.json();",
        "    const roleId = pm.environment.get('escRole');",
        "    const minimal = !j.metadata && (!j.response || (j.response['@type'] === 'type.googleapis.com/google.protobuf.Empty' && Object.keys(j.response).length === 1));",
        "    const typed = j.done === true && !j.error && j.metadata?.['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.UpdateRoleMetadata'",
        "      && j.metadata.roleId === roleId && j.response?.id === roleId && j.response['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.Role';",
        f"    return roleId && !j.description && !j.createdBy && !j.principalId && (minimal || ({'true' if auth == HUMAN else 'false'} && typed)) ? j : undefined;",
        "  } catch { return undefined; }",
        "})();",
        *checks,
    ]
    field = body["updateMask"]
    proof = Step(name=name + "-read-updated", method="GET", path="/iam/v1/roles/{{escRole}}", auth=OWNER,
                 test_script=[
                     *assert_status(200),
                     "pm.test('the intended role changed', () => {",
                     "  const role = pm.response.json();",
                     "  pm.expect(role.id).to.eql(pm.environment.get('escRole'));",
                     "  pm.expect(role.accountId).to.eql(pm.environment.get('accountAId'));",
                     *(['  pm.expect(role.description).to.eql(' + js_str(body["description"]) + ');']
                       if field == "description" else [
                          "  pm.expect(role.rules).to.have.lengthOf(1);",
                          "  pm.expect(role.rules[0].module).to.eql('registry');",
                          "  pm.expect(role.rules[0].resources).to.eql(['registries']);",
                          "  pm.expect(role.rules[0].verbs).to.eql(['*']);",
                       ]),
                     "});",
                 ])
    return [request, completed, proof]


ur = {"updateMask": "rules", "rules": [{"module": "registry", "resources": ["registries"], "verbs": ["*"]}]}
case(3, "role editing has no grant authority; refusal privacy", [
    *empty(), *grant("escHold", "escRole"),
    # Operation.done records the grant before its per-object access is live.
    # Require the exact R → H binding before either single-shot refusal.
    poll_request_until_status(
        name="esc-hold-materialized", method="GET", path="/iam/v1/accessBindings/{{escHold}}",
        auth=OWNER, retry_predicate="pm.response.json().materializedAt == null",
        test_script=[
            *assert_status(200),
            "const binding = pm.response.json();",
            "pm.test('project grant R to H has an active materialized member', () => {",
            "  pm.expect(binding.id).to.eql(pm.environment.get('escHold'));",
            "  pm.expect(binding.status).to.eql('ACTIVE');",
            "  pm.expect(binding.roleId).to.eql(pm.environment.get('escRole'));",
            "  pm.expect(binding.scopeType).to.eql('iam.project');",
            "  pm.expect(binding.scopeId).to.eql(pm.environment.get('gdRegistryProjectId'));",
            "  pm.expect(binding.subjects.length).to.eql(1);",
            "  pm.expect(binding.subjects[0].type).to.eql('SUBJECT_TYPE_USER');",
            "  pm.expect(binding.subjects[0].id).to.eql(pm.environment.get('humanEscUserId'));",
            "  pm.expect(typeof binding.materializedAt === 'string' && Number.isFinite(Date.parse(binding.materializedAt))).to.eql(true);",
            "});",
        ]),
    Step(name="door-refusal", method="PATCH", path="/iam/v1/roles/{{escRole}}", body=ur,
         auth=HUMAN, test_script=denied(saved="escT0")),
    *grant("escEditHold", "escRoleEdit", account=True),
    *positive_role_update("description-control",
                          {"updateMask": "description", "description": "ESC-E3 control"}, HUMAN),
    Step(name="rules-refusal", method="PATCH", path="/iam/v1/roles/{{escRole}}", body=ur,
         auth=HUMAN, test_script=denied(same="escT0")),
    *positive_role_update("admin-rules-twin", ur, OWNER),
    *remove("/iam/v1/accessBindings", "escEditHold"), *remove("/iam/v1/accessBindings", "escHold"),
    *remove("/iam/v1/roles", "escRole")])


def am(group_id, member_id):
    return "/iam/v1/groups/" + var(group_id) + ":addMember", {
        "memberType": "service_account", "memberId": var(member_id)}


am_path, am_body = am("escGroup", "escMemberA")
control_path, control_body = am("escEmptyGroup", "escMemberA")
foreign_steps = []
for label, member in [("foreign", var("escMemberB")), ("missing", "sva0000000000000ghst")]:
    foreign_steps.extend([
        Step(name=label + "-member", method="POST", path=am_path,
             body={"memberType": "service_account", "memberId": member}, auth=OWNER,
             test_script=[*assert_status(200), *save_from_response("j.id", "opId")]),
        poll_operation_until_done(),
        assert_private_op_error(9, "FAILED_PRECONDITION"),
        Step(name=label + "-exact-error", method="GET", path="/operations/{{opId}}", auth=OWNER,
             test_script=[*assert_status(200),
                "pm.test('both missing-reference cases hide details on repeat reads', () => {",
                "  const j = pm.response.json(); pm.expect(j.done).to.eql(true);",
                "  pm.expect(j.error.code).to.eql(9);",
                "  pm.expect(j.id).to.eql(pm.environment.get('opId'));",
                "  pm.expect(j.error.message || '').to.eql('');",
                "  pm.expect(j.error.details || []).to.eql([]);",
                "});",
                "pm.environment.set('escMissingForm', JSON.stringify(pm.response.json().error));"
                if label == "foreign" else
                "pm.test('foreign and absent members have identical error form', () => pm.expect(JSON.stringify(pm.response.json().error)).to.eql(pm.environment.get('escMissingForm')));"])
    ])

case(4, "group grant authority and foreign-member privacy", [
    *empty(), *grant("escHold", "escGroupRole", "escGroup", "GROUP"),
    Step(name="door-refusal", method="POST", path=am_path, body=am_body,
         auth=HUMAN, test_script=denied(saved="escT1")),
    *grant("escEditHold", "escGroupEdit", account=True),
    *mutation("empty-group-control", control_path, control_body, HUMAN),
    Step(name="grant-authority-refusal", method="POST", path=am_path, body=am_body,
         auth=HUMAN, test_script=denied(same="escT1")),
    *mutation("admin-group-twin", am_path, am_body), *foreign_steps,
    *remove("/iam/v1/accessBindings", "escEditHold"), *remove("/iam/v1/accessBindings", "escHold"),
    *remove("/iam/v1/groups", "escGroup"), *remove("/iam/v1/groups", "escEmptyGroup"),
    *remove("/iam/v1/roles", "escGroupRole"), *remove("/iam/v1/serviceAccounts", "escMemberA"),
    *mutation("delete-escMemberB", "/iam/v1/serviceAccounts/{{escMemberB}}", None,
              "jwtAccountAdminB", method="DELETE")])

# The generator infers the existing owner-tuple wait only inside a single case.
# These steps now use fixtures prepared in E1 and still need that same wait.
prepared_targets = {
    "IAM-ESC-E2": {
        "delete-escBoth", "delete-escRegistryDelete", "delete-escSaBoth", "delete-escSaDelete",
        "delete-only-real-delete", "denied-update-left-object-unchanged", "lawful-twin-real-update",
        "restored-delete-only-cannot-update", "snapshot-before-delete-only-update", "twin-update-is-observable",
    },
    "IAM-ESC-E4": {
        "admin-group-twin", "delete-escGroupRole", "delete-escMemberA", "delete-escMemberB", "foreign-member",
    },
}
for suite_case in CASES:
    for step in suite_case.steps:
        if step.name in prepared_targets.get(suite_case.id, ()):
            step.test_script = retry_until_authorized(step).test_script
CASES = address_own_front(CASES, "S2 r4: own public REST front of kaname")
