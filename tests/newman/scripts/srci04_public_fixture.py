# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Render existing IAM role cases for the restored human operator.

The owned runner supplies the signed human bearer as jwtRIDOperator and the
ungranted human recipient as userNOBId. This helper emits collection JSON.
"""

import argparse
from dataclasses import replace
import json
import sys

import gen


REFUSAL_CASE = "IAM-ROL-GET-SRCI04-OLD-ID-REFUSED"
POSITIVE_CASE = "IAM-ROL-AB-SRCI08-SUPERUSER-NEW-ID"
OPERATOR_AUTH = "jwtRIDOperator"
SELECTIONS = ("refusal", "followup")

_REFUSAL_STEPS = (
    ("srci04-get-old-admin", "GET", "/iam/v1/roles/{{systemAdminRolePrevId}}"),
    ("srci04-get-old-viewer", "GET", "/iam/v1/roles/{{systemViewerRolePrevId}}"),
    ("srci04-grant-old-admin", "POST", "/iam/v1/accessBindings"),
    ("poll-op", "GET", "/operations/{{srci04LeakOpId}}"),
    ("srci04-cleanup-leak", "DELETE", "/iam/v1/accessBindings/{{srci04LeakAcbId}}"),
    ("poll-op", "GET", "/operations/{{srci04LeakDelOpId}}"),
)
_REFUSAL_BODY = {
    "subjectType": "user",
    "subjectId": "{{userNOBId}}",
    "roleId": "{{systemAdminRolePrevId}}",
    "scopeType": "iam.cluster",
    "scopeId": "cluster_root",
    "target": {"allInScope": {}},
}
_NO_FIELD_VIOLATIONS = (
    "pm.test('SRCI-04: refusal has no field violations', () => {",
    "  const { details = [] } = pm.response.json();",
    "  pm.expect(details).to.be.an('array');",
    "  const valid = details.every(detail => detail.fieldViolations === undefined ||",
    "    (Array.isArray(detail.fieldViolations) && detail.fieldViolations.length === 0));",
    "  pm.expect(valid, 'details[].fieldViolations are absent or empty').to.eql(true);",
    "});",
)


def _operator_cases():
    run = gen._RUN
    cases = run.load(run.cases_dir / "iam-role.py").CASES
    ids = (REFUSAL_CASE, POSITIVE_CASE)
    selected = [(index, case) for index, case in enumerate(cases) if case.id in ids]
    if tuple(case.id for _, case in selected) != ids or selected[1][0] != selected[0][0] + 1:
        raise ValueError("expected adjacent SRCI-04 and SRCI-08 role cases in source order")

    refusal_steps = selected[0][1].steps
    signature = tuple((step.name, step.method, step.path) for step in refusal_steps)
    if signature != _REFUSAL_STEPS or refusal_steps[2].body != _REFUSAL_BODY:
        raise ValueError("SRCI-04 source changed; re-audit the refusal witness projections")

    operator_cases = []
    for _, case in selected:
        steps = []
        for index, step in enumerate(case.steps):
            if step.auth not in ("jwtBootstrap", "jwtAccountAdminA"):
                raise ValueError(f"{case.id} / {step.name}: unexpected source auth alias")
            script = step.test_script
            if case.id == REFUSAL_CASE and index < 3:
                script = [*script, *_NO_FIELD_VIOLATIONS]
            steps.append(replace(step, auth=OPERATOR_AUTH, test_script=script))
        operator_cases.append(replace(case, steps=steps))
    return operator_cases


def _followup_operation_polls(positive):
    """Check that each pending response belongs to the polled public Operation."""
    op_vars = ("srci08OpId", "srci08DelOpId")
    pending = f"if (!j.done && pc < {gen.POLL_CAP}) {{"
    steps = []
    checked = []
    for step in positive.steps:
        if step.name != "assert-op-success":
            steps.append(step)
            continue
        op_var = step.op_var
        expected_path = "/operations/{{" + str(op_var) + "}}"
        if (op_var not in op_vars or step.method != "GET" or step.path != expected_path
                or step.test_script.count(pending) != 1):
            raise ValueError(f"SRCI-08 poll changed: re-audit {op_var}")
        script = list(step.test_script)
        start = script.index(pending) + 1
        script[start:start] = [
            f"  const expectedId = pm.environment.get({gen.js_str(op_var)});",
            "  const sameOperation = typeof expectedId === 'string' && expectedId.length > 0 && j.id === expectedId;",
            "  pm.test('pending Operation is HTTP 200 and has the captured id', () => {",
            "    pm.expect(pm.response.code).to.eql(200);",
            "    pm.expect(sameOperation, 'response identifies the captured Operation').to.eql(true);",
            "  });",
            "  if (pm.response.code !== 200 || !sameOperation) return;",
        ]
        steps.append(replace(step, test_script=script))
        checked.append(op_var)
    if tuple(checked) != op_vars:
        raise ValueError("SRCI-08 should contain both public operation polls")
    return replace(positive, steps=steps)


def build_collection(selection):
    """Render either the single request measured by the host or its controls."""
    if selection not in SELECTIONS:
        raise ValueError(f"unknown SRCI-04 selection {selection!r}")
    refusal, positive = _operator_cases()
    if selection == "refusal":
        cases = [replace(refusal, steps=[refusal.steps[2]])]
    else:
        cases = [replace(refusal, steps=refusal.steps[:2]), _followup_operation_polls(positive)]
    return gen._RUN.collection(f"iam-role-srci04-{selection}", cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("selection", choices=SELECTIONS)
    args = parser.parse_args()
    rendered = json.dumps(build_collection(args.selection), indent=2, ensure_ascii=False)
    sys.stdout.buffer.write((rendered + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()
