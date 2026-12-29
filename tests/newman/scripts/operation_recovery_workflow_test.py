# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

from copy import deepcopy
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
RECOVERY_STEP = "operation-recovery-pg"
RECOVERY_SCRIPT = ".github/scripts/stand-operation-recovery-postgres.sh"
RECOVERY_FALLBACK = (
    "${{ env.KANAME_P12_EXPERIMENT == '' && "
    "!inputs.operator_only && needs.changes.outputs.full != 'true' && "
    "!contains(fromJSON(needs.changes.outputs.jobs || '[]'), 'operator-kind') }}"
)
RECOVERY_RECEIVER = "${{ !cancelled() && steps.own-postgres-images.outcome == 'success' }}"
RECOVERY_HALVES = "${{ matrix.profile == 'external' && 'entry' || 'keys' }}"
CREDENTIAL_CASE = "TestOperationTarget_CredentialDelivery"
CREDENTIAL_VERIFIER = (
    'python3 -B .github/scripts/operation-recovery-cases.py --credential-log '
    '"$RUNNER_TEMP/kaname-delivery-review.log"'
)
RECOVERY_COMMANDS = [
    "set -euo pipefail",
    'test "$(git rev-parse HEAD)" = "${GITHUB_SHA:?}"',
    "python3 -B -m unittest discover -s tests/newman/scripts -p operation_recovery_cases_test.py",
    "verifier=.github/scripts/operation-recovery-cases.py",
    'selection=$(python3 -B "$verifier" --select "$KANAME_OPERATION_RECOVERY_HALF")',
    'mapfile -t selected <<< "$selection"',
    'go test -tags=integration,operator_managed_up_pg -count=1 -p 2 -timeout=10m -json -run "${selected[0]}" "${selected[@]:1}" |',
    '  python3 -B "$verifier" --verify "$KANAME_OPERATION_RECOVERY_HALF"',
]


@pytest.fixture(scope="module")
def recovery_workflows():
    workflows = ROOT / ".github/workflows"
    newman = yaml.safe_load((workflows / "e2e-newman.yml").read_text(encoding="utf-8"))
    operator = yaml.safe_load((workflows / "kaname-operator-e2e.yml").read_text(encoding="utf-8"))
    return newman["jobs"]["chart-own"], operator["jobs"]["kubernetes"]


def require_recovery_step(job, guard, half):
    matches = [step for step in job["steps"] if step.get("id") == RECOVERY_STEP
               or RECOVERY_SCRIPT in step.get("run", "")]
    assert len(matches) == 1
    [recovery] = matches
    assert recovery["id"] == RECOVERY_STEP
    assert recovery["if"] == guard and not recovery.get("continue-on-error")
    assert recovery["timeout-minutes"] == 12
    assert recovery.get("env", {}).get("KANAME_REQUIRE_INTEGRATION") == "1"
    assert recovery["env"]["KANAME_OPERATION_RECOVERY_HALF"] == half
    assert recovery["run"] == f"bash {RECOVERY_SCRIPT}"
    return recovery


def require_recovery_workflow(job, operator):
    rows = job["strategy"]["matrix"]["include"]
    assert sorted(row["half"] for row in rows) == ["entry", "keys"]
    assert {row["half"]: row["job-minutes"] for row in rows} == {"entry": 100, "keys": 145}
    assert job["env"]["KANAME_P12_EXPERIMENT"] == "${{ matrix.half == 'keys' && inputs.aa11_experiment || '' }}"
    assert operator["strategy"]["matrix"] == {"profile": ["cnpg", "cnpg-ha", "external", "external-csi"]}
    fallback = require_recovery_step(job, RECOVERY_FALLBACK, "${{ matrix.half }}")
    receiver = require_recovery_step(operator, RECOVERY_RECEIVER, RECOVERY_HALVES)
    assert fallback["name"] == receiver["name"]
    steps = operator["steps"]
    [images] = [step for step in steps if step.get("id") == "own-postgres-images"]
    assert steps.index(images) < steps.index(receiver)

    steps = job["steps"]
    [delivery] = [step for step in steps if CREDENTIAL_CASE in step.get("run", "")]
    assert delivery.get("id") == "unblock-and-tokens"
    assert delivery["if"] == "matrix.half == 'entry'"
    assert not delivery.get("continue-on-error")
    assert delivery["env"]["KANAME_REQUIRE_INTEGRATION"] == "1"
    assert delivery["run"].count(CREDENTIAL_CASE) == 1
    assert delivery["run"].count(CREDENTIAL_VERIFIER) == 1
    assert delivery["run"].index(CREDENTIAL_CASE) < delivery["run"].index(CREDENTIAL_VERIFIER)


def require_recovery_program(program):
    header, body = program.split("\n\n", 1)
    assert header.splitlines() == [
        "#!/usr/bin/env bash", "# Copyright (c) PRO-Robotech", "# SPDX-License-Identifier: AGPL-3.0-or-later",
    ]
    assert body.splitlines() == RECOVERY_COMMANDS


def test_recovery_and_credential_delivery_use_existing_matrix(recovery_workflows):
    require_recovery_workflow(*recovery_workflows)
    require_recovery_program((ROOT / RECOVERY_SCRIPT).read_text())


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("if", None),
        ("if", "env.KANAME_P12_EXPERIMENT == '' && false"),
        ("if", "matrix.half == 'entry'"),
        ("continue-on-error", True),
        ("timeout-minutes", 13),
        ("env", {"KANAME_OPERATION_RECOVERY_HALF": "${{ matrix.half }}"}),
        ("run", "\n".join(RECOVERY_COMMANDS)),
    ],
)
@pytest.mark.parametrize("lane", [0, 1], ids=["chart-own", "operator-kind"])
def test_recovery_workflow_rejects_changed_requirements(recovery_workflows, lane, field, value):
    workflows = deepcopy(recovery_workflows)
    [recovery] = [step for step in workflows[lane]["steps"] if step.get("id") == RECOVERY_STEP]
    recovery[field] = value
    with pytest.raises(AssertionError):
        require_recovery_workflow(*workflows)


@pytest.mark.parametrize("old,new", [
    ('  python3 -B "$verifier" --verify "$KANAME_OPERATION_RECOVERY_HALF"', "  cat"),
    ("-tags=integration", ""),
    ("-count=1", "-count=2"),
    ("set -euo pipefail", "set -eu"),
    ('= "${GITHUB_SHA:?}"', '= "$(git rev-parse HEAD)"'),
])
def test_recovery_program_rejects_changed_requirements(old, new):
    program = (ROOT / RECOVERY_SCRIPT).read_text()
    assert old in program
    with pytest.raises(AssertionError):
        require_recovery_program(program.replace(old, new))


@pytest.mark.parametrize("change", ["removed", "extra-matrix-row", "credential-verifier-removed", "credential-repeated"])
def test_recovery_workflow_rejects_missing_or_repeated_scenarios(recovery_workflows, change):
    job, operator = deepcopy(recovery_workflows)
    if change == "removed":
        job["steps"] = [step for step in job["steps"] if step.get("id") != RECOVERY_STEP]
    elif change == "extra-matrix-row":
        job["strategy"]["matrix"]["include"].append({"half": "recovery"})
    elif change == "credential-verifier-removed":
        [delivery] = [step for step in job["steps"] if step.get("id") == "unblock-and-tokens"]
        delivery["run"] = delivery["run"].replace(CREDENTIAL_VERIFIER, "true")
    else:
        job["steps"].append({"run": CREDENTIAL_CASE})
    with pytest.raises((AssertionError, ValueError)):
        require_recovery_workflow(job, operator)


@pytest.mark.parametrize("change", ["skip-entry", "swap-halves", "skip-keys", "run-on-p12", "move-before-preload"])
def test_recovery_workflow_rejects_wrong_profile_or_experiment_route(recovery_workflows, change):
    job, operator = deepcopy(recovery_workflows)
    steps = operator["steps"]
    [receiver] = [step for step in steps if step.get("id") == RECOVERY_STEP]
    if change == "skip-entry":
        receiver["if"] = RECOVERY_RECEIVER.replace(" }}", " && matrix.profile == 'cnpg-ha' }}")
    elif change == "swap-halves":
        receiver["env"]["KANAME_OPERATION_RECOVERY_HALF"] = RECOVERY_HALVES.replace("'external'", "'cnpg-ha'")
    elif change == "skip-keys":
        receiver["env"]["KANAME_OPERATION_RECOVERY_HALF"] = "entry"
    elif change == "run-on-p12":
        [fallback] = [step for step in job["steps"] if step.get("id") == RECOVERY_STEP]
        fallback["if"] = RECOVERY_FALLBACK.replace("env.KANAME_P12_EXPERIMENT == '' && ", "")
    else:
        steps.remove(receiver)
        steps.insert(0, receiver)
    with pytest.raises(AssertionError):
        require_recovery_workflow(job, operator)
