# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Самопроверки посевов, включённых в seed-stored-value стенда own."""

import os
import pathlib
import re
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]
SEEDS = ("seed_mail_pace.py", "seed_key_person.py", "seed_wayless_person.py")


@pytest.mark.parametrize("name", SEEDS)
def test_companion_seed_self_test_is_green(name):
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tests" / "authz-fixtures" / name), "--self-test"],
        capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-2000:]
    assert "ДОКАЗАНО" in proc.stdout


def shell_function(script, name):
    function = re.search(rf"(?ms)^{re.escape(name)}\(\) \{{.*?^\}}", script)
    assert function is not None, f"нет тела {name}"
    return function[0]


def test_local_chart_still_calls_all_companions():
    script = (ROOT / ".github/scripts/stand-chart.sh").read_text()
    calls = [line for line in script.splitlines() if line.lstrip().startswith("python3 ")]
    for name in SEEDS:
        assert sum(name in line for line in calls) == 1, f"stand-chart.sh зовёт {name} не ровно один раз"


@pytest.mark.parametrize("failed", ("", "seed_stored_value.py", *SEEDS))
def test_operator_stand_executes_all_companions_and_propagates_failure(tmp_path, failed):
    script = (ROOT / ".github/scripts/stand-operator.sh").read_text()
    assert re.search(r"(?m)^\s*seed-stored-value\)\s+seed_stored_value\s+;;", script)
    plan = tmp_path / "passwordless-fixtures.json"
    plan.write_text("{}")
    stub = """
require_edge_leaf() { :; }
lane_and_mailbox() { :; }
ceremony_urls() { :; }
select_api_pod() { :; }
select_pg_primary() { PG_POD=postgres; }
read_process_config() { :; }
metrics_forward() { :; }
access_keys_settings() { :; }
python3() {
    local name="${1##*/}"
    printf '%s\n' "$name"
    [[ "$name" != "$FAILED" ]] || return 75
}
"""
    body = "\n".join((stub, shell_function(script, "seed_key_person_with"),
                       shell_function(script, "seed_stored_value"), "seed_stored_value"))
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", body],
        cwd=tmp_path, capture_output=True, text=True, timeout=20,
        env=dict(os.environ, WORK=str(tmp_path), FAILED=failed, FIXTURES=str(ROOT / "tests/authz-fixtures")),
    )
    seeds = ("seed_stored_value.py", *SEEDS)
    expected = seeds[:seeds.index(failed) + 1] if failed else seeds
    assert result.returncode == (75 if failed else 0), result.stdout + result.stderr
    assert result.stdout.splitlines() == list(expected)


@pytest.mark.parametrize(("profile", "stand", "seed_rc", "expected_rc"), [
    ("own", "stand-operator.sh", 0, 0),
    ("own", "stand-operator.sh", 75, 1),
    ("", "stand-chart.sh", 0, 0),
    ("", "stand-chart.sh", 75, 1),
    ("own", None, 0, 1),
])
def test_access_keys_reseeds_on_the_selected_stand(tmp_path, profile, stand, seed_rc, expected_rc):
    run = (ROOT / "tests/newman/scripts/run.sh").read_text()
    reseed = shell_function(run, "_one_shot_reseed")
    assert 'if ! _one_shot_reseed "$res"; then' in run

    scripts = tmp_path / ".github/scripts"
    scripts.mkdir(parents=True)
    candidates = ("stand-operator.sh", "stand-chart.sh") if stand else ("stand-chart.sh",)
    for script in candidates:
        executable = scripts / script
        executable.write_text(
            '#!/usr/bin/env bash\nprintf "%s %s\\n" "${0##*/}" "$*" >> "$SEED_TRACE"\nexit "$SEED_RC"\n'
        )
        executable.chmod(0o700)
    edge = tmp_path / "edge"
    edge.mkdir()
    (edge / "edge.crt").write_text("fixture\n")
    trace = tmp_path / "calls"
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c",
         reseed + "\n_one_shot_reseed kaname-access-keys"],
        cwd=tmp_path, capture_output=True, text=True, timeout=20,
        env=dict(os.environ, _CEREMONY_ROOT=str(tmp_path), KANAME_STAND_WORKDIR=str(tmp_path),
                 KANAME_KIND_PROFILE=profile, SEED_TRACE=str(trace), SEED_RC=str(seed_rc)),
    )
    assert result.returncode == expected_rc, result.stdout + result.stderr
    if stand:
        assert trace.read_text().splitlines() == [f"{stand} seed-key-person"]
    else:
        assert not trace.exists()
