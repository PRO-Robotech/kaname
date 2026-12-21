# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""SAC-E1…E5 (kaname#1003), own public REST, S2 approved acceptance.

Source: docs/engineering/acceptance/service-account-creation-is-its-own-right.md.
Techniques: decision table, positive controls, one-fact scope/target twins.
Ordered world: E1 grants; E2 lifecycle; E3 admin controls; E4/E5 denies.
Seed: saCreatorId/jwtSaCreator (client_credentials, separate account, no grant),
ceremonyAccountId/jwtHumanCeremonyStepUp (a personal account and its owner),
and accountBId. The foreign service account is created in the personal account,
so the key refusal varies the creator while holding the account fixed.
Scenario cleanup is in this collection; namespace teardown covers interruption.
Live response probe and RED/GREEN evidence require an assigned own stand.
"""
HOME = "kaname"
CASES = []
CREATOR = "jwtSaCreator"
ADMIN = "jwtHumanCeremonyStepUp"
TARGET_ACCOUNT = "{{ceremonyAccountId}}"
KEY_BODY = {"credentialKind": "CREDENTIAL_KIND_SECRET", "ttlSeconds": 3600}


def mutation(name, method, path, body=None, auth=ADMIN, capture=None, first=False):
    """Захват ресурса только после успешного исхода операции."""
    reset = ["pm.environment.unset('opId');"]
    if capture:
        reset.append(f"pm.environment.unset({js_str(capture[1])});")
    request = Step(name=name, method=method, path=path, body=body, auth=auth,
                   pre_script=reset,
                   test_script=[*assert_status(200),
                                "pm.test('operation id', () => pm.expect(pm.response.json().id).to.match(/^iop[a-z0-9-]+$/));",
                                *save_from_response("j.id", "opId")])
    if first:
        request = retry_until_authorized(request)
    result = assert_op_success(auth=auth)
    result.name = name + "-done"
    result.test_script.extend(assert_status(200))
    if capture and capture[0] == "id":
        return confirmed_creation(request, result, result_var=capture[1])
    if capture:
        if capture[0] != "keyId" or body != KEY_BODY or auth != CREATOR:
            raise ValueError(f"{name}: unexpected credential fixture")
        var = js_str(capture[1])
        request.pre_script += ["pm.environment.unset('sacIssuedKey');", "pm.environment.unset('sacIssuedOperation');"]
        request.test_script += [
            "{",
            "  const issued = pm.response.json(), response = issued.response;",
            "  const owner = pm.environment.get('sacOwnId');",
            "  const valid = pm.response.code === 200 && !!owner && issued.id === pm.environment.get('opId') &&",
            "    issued.done === true && !issued.error && !issued.metadata && !issued.description &&",
            "    response?.['@type'] === 'type.googleapis.com/kaname.cloud.iam.v1.IssueSAKeyResponse' &&",
            "    response.key?.svaId === owner && !!response.keyId && response.keyId === response.key.id &&",
            "    response.keyId === response.clientId && !response.privateKeyPem && !response.clientSecret &&",
            f"    /{credential_secret_pattern('serviceAccountKey', where='SAC-E2/issue-own-key')}/.test(response.secret || '');",
            "  pm.test('the immediate issue reply contains the intended one-time key', () => pm.expect(valid).to.eql(true));",
            "  if (valid) {",
            "    pm.environment.set('sacIssuedKey', response.keyId);",
            "    pm.environment.set('sacIssuedOperation', issued.id);",
            "  }",
            "}",
        ]
        result = confirmed_receipt(result, "opId", "sacConfirmedOperation")
        result.pre_script.append("pm.environment.unset('sacConfirmedOperation');")
        result.test_script += [
            "{",
            "  const key = pm.environment.get('sacIssuedKey');",
            "  const issued = pm.environment.get('sacIssuedOperation');",
            "  const confirmed = !!key && !!issued && issued === pm.environment.get('sacConfirmedOperation');",
            "  pm.test('the receipt confirms the same issuance', () => pm.expect(confirmed).to.eql(true));",
            f"  if (confirmed) pm.environment.set({var}, key);",
            "  for (const k of ['sacIssuedKey','sacIssuedOperation','sacConfirmedOperation']) pm.environment.unset(k);",
            "}",
        ]
    return [request, result]


def denied(name, path, body):
    return Step(name=name, method="POST", path=path, body=body, auth=CREATOR,
                test_script=[*assert_status(403), *assert_grpc_code(7, "PERMISSION_DENIED"),
                             *assert_refusal_message("permission denied")])


CASES.append(Case(
    id="IAM-SAC-GR-AUTHZ-E1", title="SAC-E1: admin grants creator role through REST",
    classes=["AUTHZ"], priority="P0", steps=[
        Step(name="discover-creator-role", method="GET", path="/iam/v1/roles?pageSize=1000", auth=ADMIN,
             test_script=[*assert_status(200),
                          "const roles = (pm.response.json().roles || []).filter(r => r.name === 'iam.service_account.creator' && !r.accountId);",
                          "pm.test('one built-in creator role', () => pm.expect(roles.length).to.eql(1));",
                          "pm.environment.unset('sacRoleId');",
                          "if (roles.length === 1) pm.environment.set('sacRoleId', roles[0].id);"]),
        # A foreign account in the same scope makes E4 differ only in creator.
        *mutation("seed-foreign-sa", "POST", "/iam/v1/serviceAccounts",
                  {"accountId": TARGET_ACCOUNT, "name": "foreign-{{runId}}"},
                  capture=("id", "sacForeignId")),
        *mutation("grant-creator", "POST", "/iam/v1/accessBindings", {
            "subjectType": "service_account", "subjectId": "{{saCreatorId}}",
            "roleId": "{{sacRoleId}}", "scopeType": "iam.account", "scopeId": TARGET_ACCOUNT,
            "target": {"allInScope": {}}}, capture=("id", "sacBindingId")),
    ]))
CASES.append(Case(
    id="IAM-SAC-CR-CRUD-E2", title="SAC-E2: creator creates SA, issues/revokes key, deletes own SA",
    classes=["CRUD", "AUTHZ"], priority="P0", steps=[
        *mutation("create-own-sa", "POST", "/iam/v1/serviceAccounts",
                  {"accountId": TARGET_ACCOUNT, "name": "cr-{{runId}}"}, CREATOR,
                  ("id", "sacOwnId"), first=True),
        *mutation("issue-own-key", "POST", "/iam/v1/serviceAccounts/{{sacOwnId}}/keys",
                  KEY_BODY, CREATOR, ("keyId", "sacKeyId"), first=True),
        *mutation("revoke-own-key", "DELETE", "/iam/v1/serviceAccounts/{{sacOwnId}}/keys/{{sacKeyId}}", auth=CREATOR),
        *mutation("delete-own-sa", "DELETE", "/iam/v1/serviceAccounts/{{sacOwnId}}", auth=CREATOR),
    ]))
_controls = []
for resource, prefix, var, extra in (
    ("projects", "p", "sacProjectId", {}),
    ("groups", "g", "sacGroupId", {}),
    ("roles", "r", "sacCustomRoleId", {"rules": [{"module": "iam", "resources": ["project"], "verbs": ["get"]}]}),
):
    body = {"accountId": TARGET_ACCOUNT,
            "name": prefix + ("" if resource == "roles" else "-") + "{{runId}}", **extra}
    path = "/iam/v1/" + resource
    _controls.extend([
        denied("creator-denied-" + resource, path, body),
        *mutation("admin-create-" + resource, "POST", path, body, capture=("id", var)),
        *mutation("admin-cleanup-" + resource, "DELETE", path + "/{{" + var + "}}"),
    ])
CASES.append(Case(
    id="IAM-SAC-CR-AUTHZ-E3", title="SAC-E3: project/group/role denied; same request by admin succeeds",
    classes=["AUTHZ", "NEG"], priority="P0", steps=_controls))
CASES.append(Case(
    id="IAM-SAC-KEY-AUTHZ-E4", title="SAC-E4: foreign SA key denied (positive twin E2)",
    classes=["AUTHZ", "NEG"], priority="P0", steps=[
        denied("foreign-sa-key-denied", "/iam/v1/serviceAccounts/{{sacForeignId}}/keys", KEY_BODY),
    ]))
CASES.append(Case(
    id="IAM-SAC-CR-AUTHZ-E5", title="SAC-E5: foreign account create denied (positive twin E2)",
    classes=["AUTHZ", "NEG"], priority="P0", steps=[
        denied("foreign-account-denied", "/iam/v1/serviceAccounts",
               {"accountId": "{{accountBId}}", "name": "cr-{{runId}}"}),
        *mutation("cleanup-creator-binding", "DELETE", "/iam/v1/accessBindings/{{sacBindingId}}"),
        *mutation("cleanup-foreign-sa", "DELETE", "/iam/v1/serviceAccounts/{{sacForeignId}}"),
    ]))
CASES = address_own_front(CASES, "SAC-E1…E5 assert the service's own public REST front")
