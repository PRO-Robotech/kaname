# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Public Child registration and Catalog publication in the owned FULL fixture."""

HOME = "kaname"
MODULE_PATH = "/iam/v1/catalog/modules/erp:"
AUTH = "jwtRIDOperator"
REGISTERED = "publishedFullChildRegistered"
STATE_TOKEN = "publishedFullStateToken"
APPLY_STATE_TOKEN = "publishedFullApplyStateToken"
MODEL_DIGEST = "publishedFullModelDigest"
DOCUMENT = "{{publishedFullDocumentBase64}}"
STATUS_OK = "pm.test('HTTP 200', () => pm.expect(pm.response.code).to.eql(200));"
READ_JSON = "const body = (() => { try { return pm.response.json(); } catch { return undefined; } })();"


CASES = [
    Case(
        id="IAM-PUBLISHED-FULL-POSITIVE",
        title="Published FULL. Регистрация Child, планирование и применение публикации ERP",
        classes=["CRUD"],
        priority="P0",
        steps=[
            Step(
                name="register-child",
                method="POST",
                path="/iam/v1/childRegistrations:register",
                body={"resourceType": "registry.childProbeChildren", "resourceId": "{{publishedFullChildId}}"},
                auth=AUTH,
                pre_script=[f"pm.environment.unset('{REGISTERED}');"],
                test_script=[
                    STATUS_OK, READ_JSON,
                    "const version = body?.version;",
                    r"const validVersion = typeof version === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3}|\.\d{6}|\.\d{9})?Z$/.test(version) && version.slice(0, 4) !== '0000' && Number.isFinite(Date.parse(version)) && new Date(version).toISOString().slice(0, 19) === version.slice(0, 19);",
                    "pm.test('Child version is a protobuf JSON timestamp', () => pm.expect(validVersion).to.eql(true));",
                    f"if (pm.response.code === 200 && validVersion) pm.environment.set('{REGISTERED}', 'true');",
                ],
            ),
            Step(
                name="plan-publication",
                method="POST",
                path=MODULE_PATH + "planPublication",
                body={"document": DOCUMENT},
                auth=AUTH,
                pre_script=[
                    f"pm.environment.unset('{STATE_TOKEN}');",
                    f"pm.environment.unset('{MODEL_DIGEST}');",
                    f"const registered = pm.environment.get('{REGISTERED}') === 'true';",
                    f"pm.environment.unset('{REGISTERED}');",
                    "if (!registered) {",
                    *precondition_not_met(
                        "Child registration succeeded in this iteration",
                        "Publication Plan requires the successful Child response from this iteration.",
                        indent="  ",
                    ),
                    "}",
                ],
                test_script=[
                    STATUS_OK, READ_JSON,
                    "const isDigest = value => typeof value === 'string' && /^sha256:[0-9a-f]{64}$/.test(value);",
                    "const validPlan = body?.modelRevision === '2' && isDigest(body.modelDigest) && isDigest(body.stateToken);",
                    "pm.test('Plan returns revision 2, its digest, and a state token', () => pm.expect(validPlan).to.eql(true));",
                    "if (pm.response.code === 200 && validPlan) {",
                    f"  pm.environment.set('{STATE_TOKEN}', body.stateToken);",
                    f"  pm.environment.set('{MODEL_DIGEST}', body.modelDigest);",
                    "}",
                ],
            ),
            Step(
                name="apply-publication",
                method="POST",
                path=MODULE_PATH + "applyPublication",
                body={"document": DOCUMENT, "stateToken": "{{" + APPLY_STATE_TOKEN + "}}"},
                auth=AUTH,
                # A Plan token describes the catalog state, so Apply has no
                # resource visibility window to wait for.
                pre_script=[
                    f"const stateToken = pm.environment.get('{STATE_TOKEN}');",
                    f"pm.environment.unset('{STATE_TOKEN}');",
                    "if (stateToken) {",
                    f"  pm.variables.set('{APPLY_STATE_TOKEN}', stateToken);",
                    "} else {",
                    *precondition_not_met(
                        "Publication Plan succeeded in this iteration",
                        "Publication Apply requires the state token returned by the current Plan.",
                        indent="  ",
                    ),
                    "}",
                ],
                test_script=[
                    f"const digest = pm.environment.get('{MODEL_DIGEST}');",
                    f"pm.environment.unset('{MODEL_DIGEST}');",
                    STATUS_OK, READ_JSON,
                    "const completed = body?.done === true && body.error === undefined && typeof body.id === 'string' && body.id.length > 0;",
                    "pm.test('Apply returns a completed successful Operation', () => pm.expect(completed).to.eql(true));",
                    # The parent verifies this operation against the actual Plan on PRIMARY.
                    "pm.test('Apply returns only the public receipt for this Plan', () => {",
                    "  pm.expect(digest).to.match(/^sha256:[0-9a-f]{64}$/);",
                    "  pm.expect(body.id).to.match(/^iop[0-9a-z]{17}$/);",
                    "  pm.expect(body).to.eql({id:body.id,description:'',createdAt:null,createdBy:'',modifiedAt:null,",
                    "    done:true,metadata:null,principalType:'',principalId:'',principalDisplayName:'',",
                    "    response:{'@type':'type.googleapis.com/google.protobuf.Empty',value:{}}});",
                    "});",
                ],
            ),
        ],
    ),
]

CASES = address_own_front(CASES, "Published FULL uses the owned Kaname public origin")
