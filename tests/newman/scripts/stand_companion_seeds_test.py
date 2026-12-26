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


@pytest.mark.parametrize(("load", "failed"), [
    *((False, name) for name in ("", "seed_stored_value.py", *SEEDS)),
    *((True, name) for name in ("", "binding-baseline.py", "binding-throughput")),
])
def test_operator_stand_executes_all_companions_and_propagates_failure(tmp_path, load, failed):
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
forward_current_port() { echo 32000; }
service_forward() { :; }
product() {
    printf '%s\n' "$1"
    [[ "$FAILED" != binding-throughput ]] || return 75
}
python3() {
    if [[ "$1" == -B ]]; then shift; fi
    local name="${1##*/}"
    printf '%s\n' "$name"
    [[ "$name" != "$FAILED" ]] || return 75
}
"""
    body = "\n".join((stub, shell_function(script, "seed_key_person_with"),
                       shell_function(script, "measure_binding_throughput"),
                       shell_function(script, "seed_stored_value"), "seed_stored_value"))
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", body],
        cwd=tmp_path, capture_output=True, text=True, timeout=20,
        env=dict(os.environ, ROOT=str(ROOT), WORK=str(tmp_path), FAILED=failed,
                 KANAME_BINDING_LOAD=str(load).lower(), FIXTURES=str(ROOT / "tests/authz-fixtures")),
    )
    measurement = ("binding-baseline.py", "binding-throughput") if load else ()
    seeds = ("seed_stored_value.py", *measurement, *SEEDS)
    expected = seeds[:seeds.index(failed) + 1] if failed else seeds
    expected_code = 76 if failed in measurement else 75 if failed else 0
    assert result.returncode == expected_code, result.stdout + result.stderr
    assert result.stdout.splitlines() == list(expected)


def test_operator_restores_all_api_forwards_at_the_original_ports(tmp_path):
    script = (ROOT / ".github/scripts/stand-operator.sh").read_text()
    names = ("forward_alive", "forward_port", "forward_current_port", "stop_forward", "forward",
             "service_forward", "metrics_forward", "measure_binding_throughput", "down")
    stubs = """
unmet() { echo "$*" >&2; exit 75; }
fail() { echo "$*" >&2; exit 1; }
product() {
    [[ "$*" == binding-throughput ]]
    echo "$*" >> "$TRACE"
    # One old forward has already exited; four still need to be stopped.
    kill "${original[login-lane]}"
    wait "${original[login-lane]}" || true
}
select_api_pod() {
    API_POD=current-pod
    API_JSON='{"spec":{"containers":[{"name":"kaname","ports":[{"name":"metrics","containerPort":9443}]}]}}'
    echo "select $API_POD" >> "$TRACE"
}
read_process_config() { echo "config $API_POD" >> "$TRACE"; }
kn() {
    case "$2" in
        service/kaname-api)
            echo '{"spec":{"ports":[{"name":"registry-token","port":9096},{"name":"http-rest","port":9098}]}}' ;;
        service/kaname-internal)
            echo '{"spec":{"ports":[{"name":"http-login-lane","port":9100},{"name":"grpc-internal","port":9097}]}}' ;;
        *) return 1 ;;
    esac
}
nohup() {
    [[ "$1" == kubectl && "$8" == port-forward && "${10}" == localhost ]] || return 1
    local mapping="${12}"
    printf '%s %s\n' "${11}" "$mapping" >> "$TRACE"
    printf 'Forwarding from 127.0.0.1:%s -> %s\n' "${mapping%:*}" "${mapping#*:}"
    exec sleep 45
}
"""
    exercise = """
trap down EXIT
tags=(login-lane registry-token http-rest grpc-internal metrics mailbox)
declare -A original=() ports=()
for i in "${!tags[@]}"; do
    tag="${tags[$i]}"
    ports[$tag]=$((32000 + i))
    bash -c 'printf "Forwarding from 127.0.0.1:%s -> 9999\\n" "$1"; exec sleep 45' _ "${ports[$tag]}" \\
        > "$FORWARDS/$tag.log" &
    original[$tag]=$!
    printf '%s\n' "${original[$tag]}" > "$FORWARDS/$tag.pid"
    for ((attempt=0; attempt<20; attempt++)); do
        [[ -s "$FORWARDS/$tag.log" ]] && break
        sleep 0.1
    done
done
measure_binding_throughput
for tag in "${tags[@]}"; do
    [[ "$(forward_current_port "$tag")" == "${ports[$tag]}" ]]
    pid=$(cat "$FORWARDS/$tag.pid")
    if [[ "$tag" == mailbox ]]; then
        [[ "$pid" == "${original[$tag]}" ]]
    else
        [[ "$pid" != "${original[$tag]}" ]]
    fi
done
[[ "$METRICS_URL" == https://localhost:32004 ]]
"""
    trace = tmp_path / "trace"
    functions = (shell_function(script, name) for name in names)
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-euo", "pipefail", "-c", "\n".join((*functions, stubs, exercise))],
        cwd=tmp_path, capture_output=True, text=True, timeout=20,
        env=dict(os.environ, FORWARDS=str(tmp_path), KUBECONFIG=str(tmp_path / "config"),
                 CLUSTER="kaname-test", TRACE=str(trace)),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert trace.read_text().splitlines() == [
        "binding-throughput", "select current-pod", "config current-pod",
        "service/kaname-internal 32000:9100", "service/kaname-api 32001:9096",
        "service/kaname-api 32002:9098", "service/kaname-internal 32003:9097", "pod/current-pod 32004:9443",
    ]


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
