# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

from copy import deepcopy
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
RECOVERY_STEP = "operation-recovery-pg"
CREDENTIAL_CASE = "TestOperationTarget_CredentialDelivery"
CREDENTIAL_VERIFIER = (
    'python3 -B .github/scripts/operation-recovery-cases.py --credential-log '
    '"$RUNNER_TEMP/kaname-delivery-review.log"'
)
RECOVERY_COMMANDS = [
    "set -euo pipefail",
    'test "$(git rev-parse HEAD)" = "$GITHUB_SHA"',
    "python3 -B -m unittest discover -s tests/newman/scripts -p operation_recovery_cases_test.py",
    "verifier=.github/scripts/operation-recovery-cases.py",
    'selection=$(python3 -B "$verifier" --select "$KANAME_OPERATION_RECOVERY_HALF")',
    'mapfile -t selected <<< "$selection"',
    'go test -tags=integration,operator_managed_up_pg -count=1 -p 2 -timeout=10m -json -run "${selected[0]}" "${selected[@]:1}" |',
    '  python3 -B "$verifier" --verify "$KANAME_OPERATION_RECOVERY_HALF"',
]


@pytest.fixture
def chart_own():
    workflows = ROOT / ".github/workflows"
    return yaml.safe_load((workflows / "e2e-newman.yml").read_text(encoding="utf-8"))["jobs"]["chart-own"]


def require_recovery_workflow(job):
    rows = job["strategy"]["matrix"]["include"]
    assert sorted(row["half"] for row in rows) == ["entry", "keys"]
    assert {row["half"]: row["job-minutes"] for row in rows} == {"entry": 100, "keys": 145}
    steps = job["steps"]
    [recovery] = [step for step in steps if step.get("id") == RECOVERY_STEP]
    assert recovery.get("if") == "env.KANAME_P12_EXPERIMENT == ''" and not recovery.get("continue-on-error")
    assert recovery["timeout-minutes"] == 12
    assert recovery.get("env", {}).get("KANAME_REQUIRE_INTEGRATION") == "1"
    assert recovery["env"]["KANAME_OPERATION_RECOVERY_HALF"] == "${{ matrix.half }}"
    assert recovery["run"].splitlines() == RECOVERY_COMMANDS

    [delivery] = [step for step in steps if CREDENTIAL_CASE in step.get("run", "")]
    assert delivery.get("id") == "unblock-and-tokens"
    assert delivery["if"] == "matrix.half == 'entry'"
    assert not delivery.get("continue-on-error")
    assert delivery["env"]["KANAME_REQUIRE_INTEGRATION"] == "1"
    assert delivery["run"].count(CREDENTIAL_CASE) == 1
    assert delivery["run"].count(CREDENTIAL_VERIFIER) == 1
    assert delivery["run"].index(CREDENTIAL_CASE) < delivery["run"].index(CREDENTIAL_VERIFIER)


def test_recovery_and_credential_delivery_use_existing_matrix(chart_own):
    require_recovery_workflow(chart_own)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("if", None),
        ("if", "env.KANAME_P12_EXPERIMENT == '' && false"),
        ("if", "matrix.half == 'entry'"),
        ("continue-on-error", True),
        ("timeout-minutes", 13),
        ("env", {"KANAME_OPERATION_RECOVERY_HALF": "${{ matrix.half }}"}),
        ("run", "\n".join(RECOVERY_COMMANDS[:-1])),
        ("run", "\n".join(RECOVERY_COMMANDS).replace("-tags=integration", "")),
        ("run", "\n".join(RECOVERY_COMMANDS).replace("-count=1", "-count=2")),
        ("run", "\n".join(RECOVERY_COMMANDS).replace("set -euo pipefail", "set -eu")),
        ("run", "\n".join(RECOVERY_COMMANDS).replace('= "$GITHUB_SHA"', '= "$(git rev-parse HEAD)"')),
    ],
)
def test_recovery_workflow_rejects_changed_requirements(chart_own, field, value):
    job = deepcopy(chart_own)
    [recovery] = [step for step in job["steps"] if step.get("id") == RECOVERY_STEP]
    recovery[field] = value
    with pytest.raises(AssertionError):
        require_recovery_workflow(job)


@pytest.mark.parametrize("change", ["removed", "extra-matrix-row", "credential-verifier-removed", "credential-repeated"])
def test_recovery_workflow_rejects_missing_or_repeated_scenarios(chart_own, change):
    job = deepcopy(chart_own)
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
        require_recovery_workflow(job)
