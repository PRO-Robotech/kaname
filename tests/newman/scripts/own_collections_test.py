# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""В каждой половине own запускается один полный прогон своего списка коллекций."""

from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
COLLECTIONS = {
    "entry": (
        "kaname-login-lane",
        "kaname-recovery-lane",
        "kaname-authorization-code",
        "kaname-second-factor",
        "kaname-registration",
        "kaname-address-verification",
    ),
    "keys": ("kaname-access-keys", "kaname-email-change"),
}


@pytest.fixture(scope="module")
def own_job():
    workflow = yaml.safe_load((ROOT / ".github/workflows/e2e-newman.yml").read_text())
    return workflow["jobs"]["chart-own"]


def test_factor_reset_checks_the_same_user_after_access_key_reset():
    collection = ROOT / "tests/newman/collections/kaname-access-keys.postman_collection.json"
    folder, = (f for f in json.loads(collection.read_text())["item"]
               if f["name"].startswith("IAM-ACCESSKEY-AUTHZ-LMR-03-F12-30-ADMIN-RESET-RIGHTS "))
    steps = [step["name"].rsplit(" :: ", 1)[-1] for step in folder["item"]]
    ordered = [
        "lmr03-admin-resets", "lmr03-u-no-keys", "f1230-u-after-key-reset-login",
        "f1230-u-after-key-reset-exchange", "f1230-u-factor-before", "f1230-self",
    ]
    assert [step for step in steps if step in ordered] == ordered

    def assertions(step):
        events = folder["item"][steps.index(step)]["event"]
        event, = (entry for entry in events if entry["listen"] == "test")
        return "\n".join(event["script"]["exec"])

    assert "set('akMuBeforeResetLogin', pm.environment.get('akMuUserId'))" in assertions("lmr03-u-no-keys")
    checks = assertions("f1230-self")
    assert "get('akMuUserId')).to.eql(pm.environment.get('akMuBeforeResetLogin'))" in checks
    assert "expect(pm.response.code).to.eql(403)" in checks
    assert ".to.eql([7, 'AUTHZ_DENIED'])" in checks


def required_active_active_report_upload(job, report="kaname-active-active"):
    name = report + "-${{ github.sha }}"
    condition = "env.KANAME_P12_EXPERIMENT == '' && matrix.half == 'keys'"
    if report == "kaname-active-active":
        name = ("${{ steps.active_active.outputs.report == 'performance-failed' && "
                "'kaname-active-active-performance-failed' || steps.binding_verdict.outputs.report == 'unverified' && "
                "'kaname-active-active-unverified' || 'kaname-active-active' }}-${{ github.sha }}")
        condition += (" && ((success() && steps.active_active.outputs.report == 'passed' && "
                      "steps.binding_verdict.outcome == 'success') || "
                      "(failure() && steps.active_active.outcome == 'failure' && "
                      "steps.active_active.outputs.report == 'performance-failed') || "
                      "(failure() && steps.binding_verdict.outcome == 'failure' && "
                      "steps.binding_verdict.outputs.report == 'unverified'))")
    uploads = [step for step in job["steps"] if step.get("with", {}).get("name") == name]
    assert len(uploads) == 1
    upload = uploads[0]
    assert " ".join(str(upload["if"]).split()) == condition and not upload.get("continue-on-error")
    assert upload["uses"].startswith("actions/upload-artifact@")
    assert upload["with"]["path"] == "${{ runner.temp }}/" + report + ".json"
    assert upload["with"]["if-no-files-found"] == "error"
    return upload


@pytest.mark.parametrize("gate", [False, "matrix.half == 'keys' && false", "matrix.half == 'keys' && always()",
                                  "unsafe-path", "optional", "ignore-error"])
@pytest.mark.parametrize("report", ["kaname-active-active", "kaname-binding-throughput"])
def test_active_active_rejects_disabled_report_publication(own_job, gate, report):
    mutated = deepcopy(own_job)
    upload = required_active_active_report_upload(mutated, report)
    if gate == "unsafe-path":
        upload["with"]["path"] = "${{ env.KANAME_KIND_WORKDIR }}/**"
    elif gate == "optional":
        upload["with"]["if-no-files-found"] = "warn"
    elif gate == "ignore-error":
        upload["continue-on-error"] = True
    else:
        upload["if"] = gate
    with pytest.raises(AssertionError):
        required_active_active_report_upload(mutated, report)


@pytest.mark.parametrize("distribution, publisher, status, published", [
    (0, 0, 0, "report=passed\n"),
    (0, 3, 3, "report=performance-failed\n"),
    (0, 1, 1, ""),
    (3, 0, 3, ""),
])
def test_window_publication_step_marks_only_a_verified_report(own_job, tmp_path, distribution, publisher,
                                                       status, published):
    [step] = [s for s in own_job["steps"] if s.get("id") == "active_active"]
    assert step["if"] == "env.KANAME_P12_EXPERIMENT == '' && matrix.half == 'keys'" and not step.get("continue-on-error")
    output = tmp_path / "step-output"
    program = r'''
function operator/test/kind/product.sh() {
  [[ $KANAME_BINDING_COLLECT_PERFORMANCE_DIAGNOSTICS == true && $* == binding-distribution ]] || return 7
  return "$DISTRIBUTION_EXIT"
}
function python3() {
  [[ $# == 5 && $1 == -B && $2 == .github/scripts/active-active-report.py && $3 == --performance-diagnostics &&
     $4 == "$KANAME_KIND_WORKDIR/binding-results.json" && $5 == "$RUNNER_TEMP/kaname-active-active.json" ]] || return 8
  echo publisher-called
  return "$PUBLISHER_EXIT"
}
'''
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", program + step["run"]], capture_output=True, text=True, timeout=5,
        env=os.environ | {"GITHUB_OUTPUT": str(output), "DISTRIBUTION_EXIT": str(distribution),
                          "PUBLISHER_EXIT": str(publisher), "KANAME_KIND_WORKDIR": str(tmp_path / "work"),
                          "RUNNER_TEMP": str(tmp_path)},
    )
    assert result.returncode == status, result.stderr
    assert result.stdout == ("" if distribution else "publisher-called\n")
    assert (output.read_text() if output.exists() else "") == published


PAIRED_PG = {
    "registration-and-locks": ("REGISTRATION", 12, "LOCKS"),
    "unblock-and-tokens": ("UNBLOCK", 10, "TOKENS"),
}


def paired_postgres_step(step):
    first, minutes, second = PAIRED_PG[step["id"]]
    assert step["if"] == "matrix.half == 'entry'" and not step.get("continue-on-error")
    assert step["env"]["KANAME_REQUIRE_INTEGRATION"] == "1" and step["timeout-minutes"] == 12
    program = step["run"]
    prefix = "set -euo pipefail\n"
    preload = ""
    if first == "REGISTRATION":
        preload = "bash .github/scripts/preload-test-images.sh postgres:16-alpine testcontainers/ryuk:0.14.0\n"
    prefix += preload + f"timeout --kill-after=10s {minutes}m bash -eo pipefail <<'{first}' &\n"
    middle = f"\n{first}\nleft_pid=$!\ntimeout --kill-after=10s 12m bash -eo pipefail <<'{second}' &\n"
    suffix = f"\n{second}\n" + r"""right_pid=$!
left=0
right=0
wait "$left_pid" || left=$?
wait "$right_pid" || right=$?
printf 'PostgreSQL checks completed with exit codes %s and %s\n' "$left" "$right"
test "$left" -eq 0
test "$right" -eq 0
"""
    assert program.startswith(prefix) and program.endswith(suffix)
    assert program.count(middle) == 1
    left, right = program[len(prefix):-len(suffix)].split(middle)
    for end, part in ((first, left), (second, right)):
        assert end not in part.splitlines() and "go test " in part
    return preload, left, right


@pytest.mark.parametrize("pair", PAIRED_PG)
def test_entry_waits_for_each_postgres_result(own_job, pair):
    [step] = [s for s in own_job["steps"] if s.get("id") == pair]
    preload, left, right = paired_postgres_step(step)
    test = step["run"]
    if preload:
        test = test.replace(preload, "")
    for failed in ("left", "right", "neither"):
        def participant(name):
            command = "false | cat" if failed == name else "true"
            return f"echo {name}; {command}; echo {name}-done"

        script = test.replace(left, participant("left")).replace(right, participant("right"))
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=5)
        assert (result.returncode == 0) == (failed == "neither")
        for name in ("left", "right"):
            assert name in result.stdout.splitlines()
            assert (name + "-done" in result.stdout.splitlines()) == (failed != name)
    for token in ('wait "$left_pid"', 'wait "$right_pid"', 'test "$left" -eq 0', 'test "$right" -eq 0',
                  "bash -eo pipefail", "left_pid=$!", "right_pid=$!"):
        with pytest.raises(AssertionError):
            paired_postgres_step(dict(step, run=step["run"].replace(token, "true")))


@pytest.mark.parametrize("fault_group, fault, rollback_rc, runtime_rc", [
    ("", "", 0, 0),
    ("rollback", "failure", 7, 0),
    ("ownership", "failure", 0, 7),
    ("rollback", "skip", 1, 0),
    ("ownership", "skip", 0, 1),
    ("rollback", "missing", 1, 0),
])
def test_delivery_keeps_both_go_results(own_job, tmp_path, fault_group, fault, rollback_rc, runtime_rc):
    [step] = [s for s in own_job["steps"] if "verify_delivery ./cmd/migrator rollback" in s.get("run", "")]
    program = step["run"]
    env = {"PATH": os.defpath, "RUNNER_TEMP": str(tmp_path), "FAULT_GROUP": fault_group, "FAULT": fault}

    def run(go_stub):
        # A stub psql keeps the client-install fallback offline.
        return subprocess.run(["bash", "-eo", "pipefail", "-c", "psql() { :; }\n" + go_stub + program],
                              env=env, capture_output=True, text=True, timeout=5)

    # Expand the workflow's PASS patterns once to construct its synthetic Go output.
    # The actual run below uses real grep and the unmodified workflow.
    fixture = run(r'''
go() { :; }
tee() { cat; }
grep() {
  case "$3" in
    '--- PASS: '*)
      printf '%s0.00s)\n' "$3" >> "$4.fixture"
      if [[ $1 == -Fc ]]; then echo 1; fi
      ;;
    '--- SKIP:') return 1 ;;
    *) return 2 ;;
  esac
}
''')
    assert fixture.returncode == 0, fixture.stderr
    result = run(r'''
go() {
  local group=${log##*/kaname-delivery-} peer=
  group=${group%.log}
  # Neither group can pass its first package without its peer starting.
  case "$group" in
    rollback) peer=ownership ;;
    ownership) peer=rollback ;;
  esac
  if [[ $peer ]]; then
    touch "$RUNNER_TEMP/$group.started"
    for attempt in {1..100}; do
      if [[ -e $RUNNER_TEMP/$peer.started ]]; then break; fi
      sleep 0.01
    done
    test -e "$RUNNER_TEMP/$peer.started"
    if [[ $FAULT_GROUP == "$peer" ]]; then sleep 0.15; fi
  fi
  case "$FAULT:$group" in
    failure:"$FAULT_GROUP") cat "$log.fixture"; return 7 ;;
    skip:"$FAULT_GROUP") cat "$log.fixture"; echo '--- SKIP: injectedSubtest (0.00s)' ;;
    missing:"$FAULT_GROUP") grep -Fv -- '/unblock-authority-barrier-skips-unrelated-step (' "$log.fixture" ;;
    *) cat "$log.fixture" ;;
  esac
}
''')
    assert result.returncode == int(bool(rollback_rc or runtime_rc)), (result.stdout, result.stderr)
    assert result.stdout.splitlines()[-1] == (
        f"Delivery checks completed with exit codes rollback={rollback_rc} runtime={runtime_rc}")
    assert (tmp_path / "kaname-delivery-ordering.log").exists() == (runtime_rc == 0)


@pytest.mark.parametrize("failed", ["neither", "readiness", "presentation", "both"])
def test_registration_joins_readiness_and_presentation(own_job, tmp_path, failed):
    [step] = [s for s in own_job["steps"] if s.get("id") == "registration-and-locks"]
    _, registration, _ = paired_postgres_step(step)
    script = registration[registration.index("bash -eo pipefail <<'READINESS' &"):]
    for phase, other, first in (
        ("readiness", "presentation", "kaname-dropguard.log"),
        ("presentation", "readiness", "kaname-entry-login-boundary.log"),
    ):
        end = phase.upper()
        body = script.split(f"<<'{end}' &\n", 1)[1].split(f"\n{end}\n", 1)[0]
        assert first in body and "go test " in body and "'--- SKIP:'" in body
        # Each participant must see the other before either can finish.
        outcome = "false" if failed in (phase, "both") else "true"
        script = script.replace(body, f"""touch {phase}.started
for attempt in {{1..100}}; do
  if test -f {other}.started; then break; fi
  sleep 0.01
done
test -f {other}.started
touch {phase}.observed
{outcome} | cat
touch {phase}.done""")
    result = subprocess.run(["bash", "-eo", "pipefail", "-c", script],
                            cwd=tmp_path, capture_output=True, text=True, timeout=5)
    assert (result.returncode == 0) == (failed == "neither"), result.stderr
    for phase in ("readiness", "presentation"):
        assert (tmp_path / f"{phase}.observed").exists()
        assert (tmp_path / f"{phase}.done").exists() == (failed not in (phase, "both"))
    codes = tuple(int(failed in (phase, "both")) for phase in ("readiness", "presentation"))
    assert f"exit codes {codes[0]} and {codes[1]}\n" in result.stdout


def test_active_active_keeps_one_build_and_six_kind_scenarios(own_job):
    def jobs(name):
        return yaml.safe_load((ROOT / ".github/workflows" / name).read_text())["jobs"]

    parent = jobs("e2e-newman.yml")
    image_job = parent["operator-images"]
    assert image_job["uses"] == "./.github/workflows/kaname-operator-images.yml"
    assert image_job["needs"] == ["changes"]
    assert image_job["if"] == (
        "${{ !cancelled() && (inputs.operator_only || (needs.changes.result == 'success' && "
        "(needs.changes.outputs.full == 'true' || contains(fromJSON(needs.changes.outputs.jobs || '[]'), "
        "'operator-images')))) }}"
    )
    assert parent["operator-kind"]["with"]["images_ready"] is True
    build_jobs = jobs("kaname-operator-images.yml")
    assert set(build_jobs) == {"build"}
    build = build_jobs["build"]
    assert "if" not in build and "strategy" not in build
    checks = [step for step in build["steps"] if step.get("id") == "active-active-workflow-tests"]
    assert len(checks) == 1
    check = checks[0]
    assert "if" not in check and not check.get("continue-on-error")
    for script in ("operator/test/kind/presentation-revocation-test.py", ".github/scripts/stand-presentation-check_test.py"):
        assert f"python3 -B {script}" in check["run"].splitlines()
    assert check["run"].splitlines()[-2:] == [
        '"$RUNNER_TEMP/own-workflow-tests/bin/python" -B -m pytest -q -p no:cacheprovider \\',
        "  tests/newman/scripts/own_collections_test.py tests/newman/scripts/binding_session_test.py tests/newman/scripts/binding_probe*test.py tests/newman/scripts/pg_mixed_target_api_test.py tests/newman/scripts/binding_direct_test.py tests/newman/scripts/binding_cohort_test.py tests/newman/scripts/binding_commit_observer_test.py",
    ]
    kind = jobs("kaname-operator-e2e.yml")
    assert set(kind) == {"build", "kubernetes"}
    assert kind["build"]["if"] == "${{ !inputs.images_ready }}"
    assert kind["kubernetes"]["strategy"]["matrix"] == {
        "profile": ["cnpg", "cnpg-ha", "external", "external-csi"]
    }
    for command in ("test", "mixed-version", "legacy-upgrade", "invitation-upgrade", "role-output-upgrade", "target-project-upgrade"):
        call = f"operator/test/kind/product.sh {command} | python3 -u operator/test/kind/check-phases.py {command}"
        [step] = [s for s in kind["kubernetes"]["steps"] if call in s.get("run", "")]
        assert step["run"].strip().splitlines()[-2:] == ["set -o pipefail", call]
        assert step.get("if") == (None if command == "test" else "matrix.profile == 'cnpg'")
        assert not step.get("continue-on-error")
    matrix = own_job["strategy"]["matrix"]
    assert set(matrix) == {"include"}
    assert [row["half"] for row in matrix["include"]] == ["entry", "keys"]
    assert own_job["env"]["KANAME_BINDING_LOAD"] == "${{ matrix.half == 'keys' && 'true' || 'false' }}"
    steps = own_job["steps"]

    def required(needle, half="keys"):
        [step] = [s for s in steps if needle in s.get("run", "")]
        guard = "env.KANAME_P12_EXPERIMENT == '' && " if half == "keys" else ""
        assert step["if"] == guard + f"matrix.half == '{half}'"
        assert not step.get("continue-on-error")
        if step.get("id") in PAIRED_PG:
            preload, left, right = paired_postgres_step(step)
            [part] = [body for body in (preload + left, right) if needle in body]
            return dict(step, run=part)
        return step

    registration = required("TestBindingRejectionLocksetBudgetBoundary", "entry")
    names = registration["run"].split("cases=(", 1)[1].split(")", 1)[0].split()
    for name in ("TestCaptureGrantChildrenPages", "TestBindingChildStagePages",
                 "TestBindingExpiryChildPreflightLastPageCancellation"):
        assert name in names
    assert "for page in empty 255_across_tables 256_exact 256_across_tables 257_with_continuation 257_across_tables 512_exact 512_across_tables; do" in registration["run"]
    assert "--- PASS: TestBindingChildStagePages/$page (" in registration["run"]
    assert "for child in access_binding_emitted_tuples access_binding_target_members; do" in registration["run"]
    assert "--- PASS: TestBindingExpiryChildPreflightLastPageCancellation/$child (" in registration["run"]
    assert registration["env"]["KANAME_REQUIRE_INTEGRATION"] == "1"
    assert "preload-test-images.sh postgres:16-alpine" in registration["run"]
    assert 'go test -count=1 -timeout=10m -v ./internal/repo/kaname/pg -run "^($pattern)$"' in registration["run"]
    assert "'--- SKIP:'" in registration["run"] and '--- PASS: $name (' in registration["run"]
    assert "for profile in gen1-enrolled full" in registration["run"]
    assert "TestRegistrationOwnerBindingWorkFollowsCommitAcrossWorkers/$profile (" in registration["run"]
    assert "for scenario in retry revoke" in registration["run"]
    assert "TestBindingRejectionLocksetCancelAcrossAudit/$scenario (" in registration["run"]
    assert "TestRegistrationOwnerBindingRightsBeforeWorker/$profile (" in registration["run"]
    assert "for scenario in expires-during-target-wait revoked-before-signed-entry" in registration["run"]
    assert "TestGen1ServiceAccountDeleteRechecksAuthorityAfterWait/$scenario (" in registration["run"]
    assert "for scenario in writer-commits statement-timeout" in registration["run"]
    assert "TestGen1ServiceAccountCreateRestagesChangedPopulation/$scenario (" in registration["run"]
    assert "go test -count=1 -timeout=5m -v ./internal/migrations -run '^TestIntegration_IamDropsAreMeasured$'" in registration["run"]
    assert "--- PASS: TestIntegration_IamDropsAreMeasured (" in registration["run"]
    assert 'go test -count=1 -timeout=5m -v ./cmd/kaname -run "^($pattern)$"' in registration["run"]
    assert '--- PASS: $probe (' in registration["run"]
    boundary = registration["run"].split("boundary=(", 1)[1]
    for name in ("TestForceLogoutRespectsLoginMomentAcrossTheSessionLock",
                 "TestSessionSweepSkipsForceLogoutEvidenceHeldByKeyShare",
                 "TestForceLogoutLoginBoundarySurvivesAuditRollbackAndRetry",
                 "TestLogoutVersusForceLogout_KN_SER_05_1_LogoutFirstKeepsItsReasonAndMoment",
                 "TestLogoutVersusForceLogout_KN_SER_05_2_ForceLogoutFirstLeavesLogoutNothingToWrite",
                 "TestLogoutVersusForceLogout_KN_SER_05_3_ContestedRoundsAgreeWithTheRecord",
                 "TestLogoutVersusForceLogout_KN_SER_05_4_ForceLogoutBetweenResolveAndWriteWins",
                 "TestLogout_KN_SER_03_OwnLogoutStillWritesLogout",
                 "TestHumanSessionRepo_F3_21_EndOtherSessionsKeepsTheCurrent",
                 "TestIntegration_ForceLogoutRevokesTheMintedTokenAtPresentation",
                 "TestIntegration_ConcurrentForceLogoutsEndEachSessionOnce",
                 "TestForceLogout_GatewayRequiresLevelTwoBeforeWriting",
                 "TestIntegration_ForceLogoutWhoseTeardownOutlivesTheRequestStillRecordsThePartialOutcome",
                 "TestIntegration_ForceLogoutWhoseRequestEndsOnTheCutoffAfterTheTeardownStillRecordsThePartialOutcome",
                 "TestIntegration_ForceLogoutWhoseTeardownFailsKeepsTheCutoffAndRecordsTheFailure",
                 "TestIntegration_ForceLogoutWhoseRequestExpiresWhileTheOperationIsMarkedDoneStillCompletesIt",
                 "TestSessionEndingWritersRevokeWhatTheSessionHolds",
                 "TestEveryMomentComparedWithTheCutoffComesFromTheSharedClock",
                 "TestSigningSnapshotCensusInjection",
                 "TestTokenLane_PKCEConsumptionRefusalsKeepTheirHTTPContract",
                 "TestOAuthPairSurvivesDelayedForceLogoutAcrossReplicas",
                 "TestForceLogoutAdmittedReceiptAgreesWithTeardown",
                 "TestForceLogoutCanceledWriterOpenRequiresConfirmedRollback",
                 "TestIssue_LaterLoginSurvivesDelayedCutoff",
                 "TestOAuthCodeExchangeWaitRechecksCutoffAndPKCE",
                 "TestOAuthCodeExchangeExpiryIsNotReplay",
                 "TestOAuthCodeExchangeConcurrentLiveCodeStillSignalsReplay",
                 "TestIssue_LoginSecondWaitHonorsCancellation",
                 "TestIssue_TokenIssuedAfterTheCutoffInTheSameSecondIsNotRevoked",
                 "TestIssue_TokenIssuedAfterTheCutoffInAnEarlierSecondIsNotDelayed",
                 "TestClientSecrets_WaitForAPlaceIsBoundedByTheOperationNotThePort",
                 "TestSign_CutoffWaitGuardRefusesWithoutWaiting",
                 "TestSigningKey_AbortedAccessIssuanceHasNoCommittedRecord",
                 "TestOAuthCodeExchangeSurvivesDelayedSubjectCutoff",
                 "TestOAuthCodeExchangeWaitLeavesPoolAndRowsFree",
                 "TestOAuthCodeExchangeCanceledWaitPreservesTheCode",
                 "TestOAuthCodeExchangeWaitHonorsForceLogout",
                 "TestOAuthCodeExchangeWaitRefusesRevokedFamily",
                 "TestCeremonyVaults_ConcurrentConsumptionWaitsForTheWinnersIssuance",
                 "TestOAuthFamilyRevocationDoesNotDeadlockWithIssuance",
                 "TestOAuthExchangeTakesTheFamilyBeforeTheChild",
                 "TestOAuthRotationTakesTheFamilyBeforeTheChild",
                 "TestSigningSnapshotPreservesDatabaseIssueMoment"):
        assert name in boundary.split(")", 1)[0].split()
    assert 'echo "${boundary[*]}"' in boundary
    assert "go test -count=1 -timeout=4m -v ./internal/apps/kaname/api/internal_iam ./internal/check" in boundary
    assert './internal/revocationpolicy ./internal/repo/kaname/pg -run "^($pattern)$" | tee "$log"' in boundary
    assert 'for name in "${boundary[@]}"' in boundary and '--- PASS: $name (' in boundary
    for case in ("UserForceLogout", "ServiceAccountKeyRevoke", "OneSessionEnd"):
        assert "TestActiveActivePresentation_" + case in boundary.split(")", 1)[0].split()
    assert "for presentation in UserForceLogout ServiceAccountKeyRevoke OneSessionEnd" in boundary
    assert "for scenario in previously_serving new_replica database_disconnected same_reader_reconnected" in boundary
    assert '--- PASS: TestActiveActivePresentation_${presentation}/$scenario (' in boundary
    assert "for scenario in zero older-and-equal" in boundary
    assert "TestForceLogoutRespectsLoginMomentAcrossTheSessionLock/$scenario (" in boundary
    assert "./internal/tokensigner ./internal/ceremonyport ./internal/handler/ceremonyhttp" in boundary
    for check, scenarios in {
        "TestTokenLane_PKCEConsumptionRefusalsKeepTheirHTTPContract": "code-unavailable session-cutoff storage-failed port-deadline",
        "TestForceLogoutAdmittedReceiptAgreesWithTeardown": "completed canceled partial canceled-partial lost-ack lost-partial-ack cancel-at-commit cancel-at-partial-commit cancel-after-abort cancel-after-partial-abort",
        "TestForceLogoutCanceledWriterOpenRequiresConfirmedRollback": "confirmed-allows-partial-outcome unconfirmed-stops-before-fallback",
        "TestIssue_LaterLoginSurvivesDelayedCutoff": "one-microsecond-later last-microsecond exact-second next-second",
        "TestOAuthCodeExchangeWaitRechecksCutoffAndPKCE": "cutoff-published-during-wait invalid-pkce-still-consumes-code",
        "TestOAuthCodeExchangeExpiryIsNotReplay": "before-transaction while-waiting-on-code-row deleted-before-transaction",
        "TestOAuthCodeExchangeConcurrentLiveCodeStillSignalsReplay": "RC S",
    }.items():
        assert (f'for scenario in {scenarios}; do\n'
                f'  grep -Fq -- "--- PASS: {check}/$scenario (" "$log"\n'
                'done') in boundary
    assert "if grep -Fq -- '--- SKIP:'" in boundary
    for probe in ("TestReplicaReadinessRejectsUnknownMigration",
                  "TestPublishedOrphanScopeSweepRefreshesWriterGeneration",
                  "TestMaintenancePollChecksMarkersBeforeNextFullInterval",
                  "TestMaintenancePollStopsCleanlyDuringPass"):
        assert probe in registration["run"].split("probes=(", 1)[1].split(")", 1)[0].split()
    locks = required("grants=(TestGrantLockOrderCensusPairsDoNotDeadlock", "entry")
    assert locks["env"]["KANAME_REQUIRE_INTEGRATION"] == "1"
    assert 'go test -count=1 -timeout=12m -v ./internal/repo/kaname/pg -run "^($pattern)$"' in locks["run"]
    assert """grep -Fc -- '--- PASS: TestGrantLockOrderCensusPairsDoNotDeadlock/' "$log")" = 36""" in locks["run"]
    assert "'--- SKIP:'" in locks["run"] and '--- PASS: $name (' in locks["run"]
    for witness in ("for migration in _native_batch_registration_points.sql _binding_verification_delta.sql; do",
                    "for direction in older-routine-in-updated-schema newer-routine-in-previous-schema; do",
                    "'_authority_full_contract_storage_v3()'", "'_authority_metadata_user_exports_v1(oid,boolean)'",
                    "'authority_metadata_user_install_v1(regrole,regrole,boolean)'",
                    'grep -Fq -- "--- PASS: TestUserMetadataGen1RequiresCoherentManifestVersion/$migration/$direction/kaname.$routine (" "$log"'):
        assert witness in locks["run"]
    callbacks = locks["run"].split("callbacks=(", 1)[1]
    assert callbacks.split(")", 1)[0].split() == [
        "TestRegistrationRepeatableRead_CatalogGateHasNoSemanticEffects",
        "TestPermanentProjectCommand_InstalledTriggerGraphIsClosed",
        "TestPermanentProjectCommand_TriggerCallGraphLexicalCensus",
    ]
    assert 'go test -count=1 -timeout=3m -v ./internal/migrations ./internal/apps/kaname/api/access_binding -run "^($pattern)$"' in callbacks
    assert '${callbacks[*]}' in callbacks and 'for name in "${callbacks[@]}"' in callbacks
    assert "'--- SKIP:'" in callbacks and '--- PASS: $name (' in callbacks
    for name in ("TestGrantLockOrderCensusPairsDoNotDeadlock",
                 "TestUserMetadataGen1RequiresCoherentManifestVersion",
                 "TestUserMetadataGen1SignedOperations",
                 "TestUserAccessLabelsPendingRequiresCurrentPublication",
                 "TestUserMetadataSignedProtectedOperationCommit",
                 "TestNativeBatchRegistrationPointsFullMigrationRoundTrip",
                 "TestNativeDeleteBatchRejectsRegistrationPointDrift",
                 "TestNativeForwardWriteBatchPreservesRowwiseMetadataAndBoundsInsertWork",
                 "TestReconcileNativeDelete_PublicExpiry"):
        assert name in locks["run"].split("grants=(", 1)[1].split(")", 1)[0].split()
    required_postgres_step(own_job, "delivery-transition-pg", ENTRY_POSTGRES_FALLBACK, 10)
    program = postgres_program("delivery-transition-pg")
    assert program.splitlines()[:2] == ["set -euo pipefail", POSTGRES_SHA_CHECK]
    assert program.split("fence=(", 1)[1].split(")", 1)[0].split() == [
        "TestDeliveryFenceUpgradeWhileLeased", "TestDeliveryFenceLegacyTransportAndPause",
        "TestDeliveryFenceRestoresClaimsAndReceiptsAfterGuardLoss"]
    assert program.split("cases=(", 1)[1].split(")", 1)[0].split() == [
        '"${fence[@]}"', "TestDeliveryFenceMigrationContentionAndRollback",
        "TestDeliveryFenceMarkerDoesNotGrantAuthorityOrSurviveTheTransaction",
        "TestRecoveryDispatchEligibilityAfterWait", "TestRecoveryDispatchRequestTiming",
        "TestRecoveryDispatchBoundsPoolWait", "TestRecoveryDispatchExpiryAtDeferredRelease",
        "TestRecoveryDispatchAddressGeneration",
        "TestRecoveryCodes_F5_09_MailIntentIsAtomicWithTheCodeRow",
        "TestRecoveryDispatchCommitBoundaryAndSourceWindow", "TestRecoveryDispatchMigrationAndRuntime",
        "TestRecoveryDispatchSurvivesReplicaLoss", "TestRecoveryDispatchCancellationAndIsolation",
        "TestRecoveryDispatchPollCancellation", "TestRecoveryDispatchPollsWithoutWakeup"]
    assert program.count("go test -count=1 -timeout=9m -v ./internal/repo/kaname/pg -run ") == 2
    assert program.index('delivery_pid=$!') < program.index('wait "$upgrade_pid"')
    for part in ("-run '^TestActiveActiveUpgradeFromCommonAncestor$' >\"$upgrade\" 2>&1 &",
                 '-run "^($pattern)$" >"$log" 2>&1 &',
                 'wait "$upgrade_pid" || upgrade_rc=$?', 'wait "$delivery_pid" || delivery_rc=$?',
                 'test "$upgrade_rc" -eq 0', 'test "$delivery_rc" -eq 0',
                 "if grep -Fq -- '--- SKIP:' \"$upgrade\"; then exit 1; fi",
                 "if grep -Fq -- '--- SKIP:' \"$log\"; then exit 1; fi",
                 "--- PASS: TestActiveActiveUpgradeFromCommonAncestor (",
                 'for name in "${cases[@]}"', "'--- SKIP:'", "--- PASS: $name (",
                 'for name in "${fence[@]}"', "for mode in Gen1 FULL", "--- PASS: $name/$mode (",
                 "for creation in fresh upgrade", "TestRecoveryDispatchMigrationAndRuntime/$creation/$mode (",
                 "for variant in normal verified eligible unknown", "TestRecoveryDispatchRequestTiming/$variant (",
                 "for variant in driver-cancel server-cancel statement-timeout", "TestRecoveryDispatchPollCancellation/$variant (",
                 "TestRecoveryDispatchMigrationAndRuntime/$creation/FULL/address-generation (",
                 "--- PASS: TestActiveActiveUpgradeFromCommonAncestor/populated-and-fresh (",
                 'bash .github/scripts/verify-active-active-upgrade.sh "$upgrade"',
                 "for status in ACTIVE PENDING BLOCKED", "for password in true false",
                 "TestRecoveryDispatchEligibilityAfterWait/$status/password=$password ("):
        assert part in program
    delivery = required("verify_delivery ./internal/repo/kaname/pg ownership", "entry")
    assert delivery["env"]["KANAME_REQUIRE_INTEGRATION"] == "1"
    assert "'--- SKIP:'" in delivery["run"] and '--- PASS: $name (' in delivery["run"]
    assert 'go test -count=1 -timeout=8m -v "$package" -run "^($pattern)$"' in delivery["run"]
    assert delivery["run"].index("if ! command -v psql >/dev/null") < delivery["run"].index(
        "verify_delivery ./internal/repo/kaname/pg ownership")
    assert ('for lifecycle in fresh existing; do\n'
            '    test "$(grep -Fc -- "--- PASS: TestAuthorityRuntimeLifecycle/$lifecycle (" '
            '"$RUNNER_TEMP/kaname-delivery-ownership.log")" = 1\n'
            '  done') in delivery["run"]
    assert 'for phase in stale-success stale-failure expired generation token cancelled lost-reply' in delivery["run"]
    assert 'for phase in historic-mail-220000 historic-audit-230000 current-fence' in delivery["run"]
    assert '--- PASS: TestLeasedAuditRollbackProtectsOutstandingAttempts/$phase (' in delivery["run"]
    unblock = required("TestUserUnblockSignedGoExactPasswordContention", "entry")
    assert unblock["env"]["KANAME_REQUIRE_INTEGRATION"] == "1"
    assert 'go test -count=1 -timeout=8m -v ./internal/repo/kaname/pg -run "^($pattern)$"' in unblock["run"]
    assert 'go test -count=1 -timeout=90s -v ./internal/check -run "^($pattern)$"' in unblock["run"]
    assert unblock["run"].count("'--- SKIP:'") == unblock["run"].count('--- PASS: $name (') == 2
    assert '--- PASS: $prefix/$name (' in unblock["run"]
    assert unblock["run"].split("cases=(", 1)[1].split(")", 1)[0].split() == [
        "TestLoginVerifierStaysInsideTheSchema",
        "TestUserUnblockFullSignedEffectSQL",
        "TestUserUnblockGen1SignedEffectSQL",
        "TestUserUnblockOwnerApplySources",
        "TestUserUnblockOwnerPreparation",
        "TestUserUnblockGen1Preparation",
        "TestUserUnblockClosedEnrollment",
        "TestLoginVerifierCustodyApprovalInjection",
        "TestUserUnblockSignedGoExactPasswordContention",
        "TestUserUnblockReservationUpgrade",
        "TestUserUnblockReservationMigrationBarrier",
        "TestUnblockReservationFailureIsScopedToThePreparedAttempt",
        "TestPreparedAttemptsRejectUnknownCommitAndFailedCleanup",
        "TestPreparedAttemptsEntryCleanupAndCancellationAreTerminal",
        "TestPreparedAttemptsExhaustionPreservesLastCauseWithoutPublicLeak",
        "TestPreparedAttemptsRestageAfterKnownCommitAbort"]
    assert unblock["run"].split("checks=(", 1)[1].split(")", 1)[0].split() == [
        "TestTheRecoveryPathMarkHasTwoNamedWriters",
        "TestRecoveryPathMarkInjection_LawfulTwinIsSilent",
        "TestRecoveryPathMarkInjection_EveryDefectIsFound",
        "TestRecoveryPathMarkInjection_RegistryReadOnly",
        "TestRecoveryPathMarkInvitationReadOnly",
        "TestRecoveryPathMarkProjectProjectionReadOnly",
        "TestLoginVerifierStaysInside"]
    cases = {}
    for line in unblock["run"].replace("\\\n", " ").splitlines():
        if line.startswith("require_unblock_cases "):
            _, prefix, *names = line.split()
            assert prefix not in cases
            cases[prefix] = names
    expected = {}
    for prefix in ["TestUserUnblockGen1SignedEffectSQL/blocked",
                   "TestUserUnblockFullSignedEffectSQL/static-blocked-rollback-and-commit"]:
        expected[prefix] = ["claimed-operation",
                            "target-user",
                            "target-home-membership",
                            "target-password-delete",
                            "target-password-for-update",
                            "same-audit-identifier",
                            "independent-audit-claim",
                            "independent-operation-claim",
                            "independent-user",
                            "independent-membership",
                            "independent-password-write",
                            "independent-login-method-insert",
                            "independent-target-other-login-method", "all-seven-held-commit"]
    for prefix in ["TestUserUnblockSignedGoExactPasswordContention/Gen1",
                   "TestUserUnblockSignedGoExactPasswordContention/FULL"]:
        expected[prefix] = ["release-after-rollback",
                            "three-attempts-exhausted",
                            "cancel-after-rollback",
                            "missing-password", "recovery-marker-without-password", "expiry-after-reserve"]
    for prefix in ["TestUserUnblockReservationUpgrade"]:
        expected[prefix] = ["round-trip"]
    for prefix in ["TestUserUnblockReservationUpgrade/ddl-drift"]:
        expected[prefix] = ["up-rejects-reserve",
                            "up-rejects-enrollment",
                            "down-rejects-reserve",
                            "down-rejects-enrollment",
                            "up-rejects-reserve-volatility", "up-rejects-enrollment-volatility",
                            "down-rejects-reserve-volatility", "down-rejects-enrollment-volatility"]
    for prefix in ["TestUserUnblockReservationMigrationBarrier/gen1",
                   "TestUserUnblockReservationMigrationBarrier/full"]:
        expected[prefix] = ["up-waits-for-previous-reservation", "down-refuses-current-reservation"]
    assert 'for phase in skips-unrelated-step refuses-entire-request/one-step refuses-entire-request/grouped; do' in delivery["run"]
    assert '--- PASS: TestDeliveryRollbackCLIProtectsTheWholeRequestedRange/unblock-authority-barrier-$phase (' in delivery["run"]
    assert 'for phase in one-step grouped; do' in delivery["run"]
    assert '--- PASS: TestDeliveryRollbackCLIProtectsTheWholeRequestedRange/verification-authority-barrier-refuses-entire-request/$phase (' in delivery["run"]
    assert delivery["run"].split("seed_replay=(", 1)[1].split(")", 1)[0].split() == [
        "replay_while_a_reader_holds_a_protected_table",
        "reject_a_duplicate_authority_guard",
        "defer_to_the_changed_staging_function",
        "defer_to_a_new_check_on_inserts",
        "defer_to_a_changed_validated_check",
        "stage_current_key_beside_a_different_document_digest",
        "stage_current_key_beside_a_different_raw_digest",
        "reject_a_different_effect_digest",
        "reject_a_different_actions",
        "reject_a_different_role_witness",
    ]
    assert 'for phase in "${seed_replay[@]}"; do' in delivery["run"]
    assert '--- PASS: TestStageModuleSeedWithoutBusinessWritesThroughMigrator/$phase (' in delivery["run"]
    assert 'for phase in late-refusal-keeps-verification-and-lease stale-plan-detects-history-before-missing-table; do' in delivery["run"]
    assert '--- PASS: TestDeliveryRollbackCLIProtectsTheWholeRequestedRange/$phase (' in delivery["run"]
    start = delivery["run"].split("invitation_rollback=(", 1)[1]
    assert start.split(")", 1)[0].split() == [
        "invitation-authority-barrier-refuses-entire-request/one-step",
        "invitation-authority-barrier-refuses-entire-request/grouped",
        "invitation-plain-down-restores-predecessor",
        "carrier-authority-barrier-refuses-entire-request/one-step",
        "carrier-authority-barrier-refuses-entire-request/grouped",
        "carrier-plain-down-restores-predecessor",
        "role-output/authority/one-step",
        "role-output/authority/grouped",
        "role-output/live-delivery",
        "role-output/unapplied-predecessor",
        "role-output/plain-down-up",
        "late-refusal-keeps-verification-and-lease/role-output-late-refusal",
        "retention-blocks-downgrade-before-any-DDL",
        "invitation-plain-down-refuses-missing-predecessor",
        "invitation-plain-down-refuses-unapplied-predecessor",
        "invitation-targeted-down-refuses-missing-predecessor",
        "invitation-targeted-down-refuses-unapplied-predecessor",
        "invitation-grouped-down-refuses-missing-predecessor",
        "invitation-grouped-down-refuses-unapplied-predecessor",
        "invitation-between-versions-target-keeps-predecessor",
        "invitation-debt-audit-attempt",
        "invitation-debt-mail-stamp",
        "invitation-debt-mail-attempt",
        "invitation-debt-recovery-request",
        "invitation-debt-signing-retirement",
        "late-refusal-keeps-verification-and-lease/verification-journal",
        "late-refusal-keeps-verification-and-lease/audit-attempts",
        "another-migration-owner-connection-keeps-fence",
        "unrelated-autovacuum-allows-fence-removal",
        "registration-siem-queued-v2",
        "registration-siem-queued-v2/grouped-210-to-208-refuses-before-ddl",
        "registration-siem-queued-v2/provider-only-210-to-209-keeps-siem",
        "registration-siem-queued-v2/siem-only-209-to-208-refuses-before-ddl",
        "registration-siem-queued-v2/siem-only-209-to-208-after-release",
        "binding-suffix",
        "binding-suffix/publication-authority",
        "binding-suffix/publication-authority/one-step",
        "binding-suffix/publication-authority/grouped",
        "binding-suffix/owner-and-fresh-transaction-required",
        "binding-suffix/account-authority",
        "binding-suffix/account-authority/one-step",
        "binding-suffix/account-authority/grouped",
        "binding-suffix/account-runtime-readers",
        "binding-suffix/account-runtime-readers/epoch-then-bindings",
        "binding-suffix/account-runtime-readers/bindings-then-emitted",
        "binding-suffix/invite-confirmation-authority",
        "binding-suffix/invite-confirmation-authority/one-step",
        "binding-suffix/invite-confirmation-authority/grouped",
        "binding-suffix/invite-confirmation-runtime-readers",
        "binding-suffix/invite-confirmation-runtime-readers/epoch-then-bindings",
        "binding-suffix/invite-confirmation-runtime-readers/bindings-then-emitted",
        "binding-suffix/guard-pair-required",
        "binding-suffix/grouped-journal-readers",
        "binding-suffix/grouped-journal-readers/binding_invite_confirmation_delta",
        "binding-suffix/grouped-journal-readers/binding_account_create_delta",
        "binding-suffix/grouped-journal-readers/binding_verification_delta",
        "binding-suffix/invite-confirmation-unapplied-predecessor",
        "binding-suffix/invite-confirmation-group-rollback-is-atomic",
        "binding-suffix/account-certificate",
        "binding-suffix/account-certificate/authority",
        "binding-suffix/account-certificate/authority/one-step",
        "binding-suffix/account-certificate/authority/grouped",
        "binding-suffix/account-certificate/unapplied-predecessor",
        "binding-suffix/account-certificate/changed-predecessor",
        "binding-suffix/account-certificate/changed-dependency",
        "binding-suffix/account-certificate/group-rollback-is-atomic",
        "binding-suffix/account-certificate/plain-down-up",
        "binding-suffix/account-certificate/targeted-down-up",
        "binding-suffix/account-certificate/between-versions-target-keeps-predecessor",
        "binding-suffix/unapplied-predecessor",
        "binding-suffix/late-refusal-keeps-both-migrations",
        "sealed-source-blocks-every-down",
        "historical-rollback-ranges",
        "historical-rollback-ranges/r06-195-to-194",
        "historical-rollback-ranges/r06-195-to-188",
        "historical-rollback-ranges/k06-196-to-195",
        "historical-rollback-ranges/k06-196-to-188",
        "down-first",
        "down-first/grouped",
        "down-first/grouped/admission-first",
        "down-first/plain",
        "down-first/plain/admission-first",
        "sealed-source-blocks-every-down/binding-empty-account",
        "execution-debt-blocks-every-down/binding-empty-account",
        "down-first/grouped-211-to-208",
        "down-first/grouped-211-to-208/admission-first",
        "binding-empty-account-round-trips",
        "binding-empty-account-round-trips/plain-211-to-210",
        "binding-empty-account-round-trips/target-211-to-210",
        "binding-empty-account-round-trips/grouped-211-to-208",
        "binding-empty-account-round-trips/grouped-211-to-188",
        "sealed-source-blocks-every-down/binding-project-projection",
        "execution-debt-blocks-every-down/binding-project-projection",
        "down-first/plain-212-to-211",
        "down-first/plain-212-to-211/admission-first",
        "down-first/grouped-212-to-208",
        "down-first/grouped-212-to-208/admission-first",
        "binding-project-projection-round-trips",
        "binding-project-projection-round-trips/authority",
        "binding-project-projection-round-trips/authority/one-step",
        "binding-project-projection-round-trips/authority/grouped",
        "binding-project-projection-round-trips/plain-212-to-211",
        "binding-project-projection-round-trips/target-212-to-211",
        "binding-project-projection-round-trips/grouped-212-to-210",
        "binding-project-projection-round-trips/grouped-212-to-208",
        "binding-project-projection-round-trips/grouped-212-to-188",
        "binding-project-projection-round-trips/independent-binding-readers",
        "sealed-source-blocks-every-down/binding-target-project",
        "execution-debt-blocks-every-down/binding-target-project",
        "down-first/plain-213-to-212",
        "down-first/plain-213-to-212/admission-first",
        "down-first/grouped-213-to-208",
        "down-first/grouped-213-to-208/admission-first",
        "binding-target-project-round-trips",
        "binding-target-project-round-trips/authority",
        "binding-target-project-round-trips/authority/one-step",
        "binding-target-project-round-trips/authority/grouped",
        "binding-target-project-round-trips/plain-213-to-212",
        "binding-target-project-round-trips/target-213-to-212",
        "binding-target-project-round-trips/grouped-213-to-198",
        "binding-target-project-round-trips/grouped-213-to-188",
        "binding-target-project-round-trips/independent-binding-readers",
        "execution-debt-blocks-every-down/prior",
        "execution-debt-blocks-every-down/owned",
        "execution-debt-blocks-every-down/committed",
    ]
    assert 'for phase in "${invitation_rollback[@]}"; do' in start
    assert 'test "$(grep -Fc -- "--- PASS: TestDeliveryRollbackCLIProtectsTheWholeRequestedRange/$phase (" "$RUNNER_TEMP/kaname-delivery-rollback.log")" = 1' in start
    previous = required("TestParallelHumanRegistrationPreservesPreviousClient")
    assert "for version in 20261228044256 current; do" in previous["run"]
    assert '--- PASS: TestParallelHumanRegistrationPreservesPreviousClient/$version (' in previous["run"]
    for prefix in ["TestUserUnblockReservationUpgrade/gen1-pairs",
                   "TestUserUnblockReservationUpgrade/full-pairs"]:
        expected[prefix] = ["previous-pair",
                            "current-pair",
                            "rejects-previous-reserve",
                            "rejects-previous-enrollment"]
    for prefix in ["TestUnblockReservationFailureIsScopedToThePreparedAttempt"]:
        expected[prefix] = ["exact",
                            "unrelated",
                            "untagged",
                            "wrong-state",
                            "rollback-failed",
                            "cancelled"]
    assert cases == expected
    review = required("verify_delivery ./internal/repo/kaname/pg retirement", "entry")
    assert review["env"]["KANAME_REQUIRE_INTEGRATION"] == "1"
    assert 'bash .github/scripts/operator-response-review-postgres.sh | tee "$log"' in review["run"]
    assert '--- PASS: TestManagedResponseReviewPostgreSQL (' in review["run"]
    assert '--- PASS: TestSigningKey_UpgradeWaitsForLegacyIssuanceAfterActiveRead/legacy-lookup-paused-across-up (' in review["run"]
    assert "for surface in grpc rest grpc_drained rest_drained; do" in review["run"]
    assert '--- PASS: TestOperationTarget_OwnerBothPublicTransports/self_delete_$surface (' in review["run"]
    assert 'for phase in cancel-code-exchange deadline-refresh compromise-before-return; do' in review["run"]
    assert '--- PASS: TestSigningKey_AbortedAccessIssuanceHasNoCommittedRecord/$phase (' in review["run"]
    assert 'for window in key_read JWT_serialization; do' in review["run"]
    assert '--- PASS: TestSign_DoesNotReturnAResultAfterItsSnapshotWindow/$window (' in review["run"]
    assert "'--- SKIP:'" in review["run"] and '--- PASS: $name (' in review["run"]
    assert 'go test -count=1 -timeout=8m -v "$package" -run "^($pattern)$"' in review["run"]
    assert '--- PASS: TestOperationResponseReviewUpgrade/old-writer-after-ddl (' in review["run"]
    assert 'for decision in 1 2; do' in review["run"]
    assert 'for change in id type bytes time running unchanged; do' in review["run"]
    assert '--- PASS: TestOperationResponseReviewBindsStoredVersion/$decision-$change (' in review["run"]
    commands = (delivery["run"] + "\n" + review["run"]).replace("\\\n", " ").splitlines()
    commands = [line.lstrip() for line in commands]
    [subjects] = [line for line in commands if line.startswith("for subject in ")]
    assert subjects.split()[3:] == [
        "login_failures", "user_login_methods", "access_key_challenges", "access_key_login_challenges",
        "access_key_step_up_challenges", "email_verification_codes", "email_change_codes", "source_request_windows",
        "invite_mail_outbox", "provider_compensation_outbox;", "do"]
    assert '--- PASS: TestIndependentRetentionSweepSkipsLockedAndRecoversAfterRollback/$subject (' in delivery["run"]
    assert 'for transfer in передача_фиксируется передача_обрывается; do' in delivery["run"]
    assert 'for phase in accepted refused lease-expired generation-changed held-source held-lease rollback-failed; do' in delivery["run"]
    assert '--- PASS: TestLeasedAuditAckSourceContention/$phase (' in delivery["run"]
    assert '--- PASS: TestSigningKey_SweepersRacingAHandOverToTheSameKeyRetireOnlyWhatStaysPublished/$transfer (' in delivery["run"]
    for group, names in {
        "./cmd/migrator rollback": (
            "TestDeliveryRollbackCLIProtectsTheWholeRequestedRange", "TestRollbackAboveTheBaselineStillWorks",
            "TestRollbackBelowTheBaselineIsRefusedWhileACredentialIsInFlight", "TestIORIHistoryBootstrapResumesAsDatabaseOwner",
            "TestStageModuleSeedWithoutBusinessWritesThroughMigrator"),
        "./internal/repo/kaname/pg retirement": (
            "TestSigningKey_RetirementGuardOnFreshAndPopulatedDatabase",
            "TestSigningKey_RetirementPolicyMatchesGuard",
            "TestSigningKey_UpgradeWaitsForLegacyIssuanceAfterActiveRead",
            "TestSigningKey_RuntimeLegacyRemovalStopsAtObservationGrace",
            "TestSigningKey_ObservationDividesBatchesAndRecoversAfterBackendLoss",
            "TestSigningKey_ObservationRetryKeepsTimestampAfterUnacknowledgedCommit",
            "TestSigningKey_RemovalBoundariesUseDatabaseClockAndKeepLongerGrace",
            "TestSigningKey_IssuedAfterRefetchesAcrossRotation",
            "TestSigningKey_AbortedAccessIssuanceHasNoCommittedRecord"),
        "./internal/tokensigner signing": (
            "TestSign_UsesReplacementKeyFromTheSnapshotAfterCutoffWait",
            "TestSign_DoesNotReturnAResultAfterItsSnapshotWindow"),
        "./internal/apps/kaname/api/signingkeys round": (
            "TestRotateIfDueWithinDeadline_DefersRetirementAfterCancellation",
            "TestRotateIfDueWithinDeadline_ImmediateRetirementInheritsTheDeadline"),
        "./internal/repo/kaname/pg review": (
            "TestOperationResponseReviewUpgrade",
            "TestOperationResponseReviewBindsStoredVersion",
            "TestStagedResetSecondFactorCustody",
            "TestFullResetSecondFactorCustody",
            "TestSweepStrandedSecrets_ClearsWhatTheDetachedCleanupNeverGotTo",
            "TestSweepStrandedSecrets_LeavesTheGraceWindowAlone",
            "TestSweepStrandedSecrets_ReadsOnlyCredentialBearingResponses",
            "TestSweepStrandedSecrets_StrictDatabaseTimeBounds",
            "TestSweepStrandedSecrets_DurableBatchesAndMalformedResponse",
            "TestSweepStrandedSecrets_CompetingReplicasAndCommitFailures",
            "TestSweepStrandedSecrets_RejectsStalePayload",
            "TestSweepStrandedSecrets_RespectsReviewProtocolFence",
            "TestSweepStrandedSecrets_ReleasesConnectionBeforeDecoding",
            "TestSweepStrandedSecrets_ReconcilesLostCommitReply",
            "TestOpsResponseRedactor_ConcurrentFieldEditsPreserveBothRedactions",
            "TestOperationTarget_CredentialDelivery",
            "TestOperationTarget_OwnerBothPublicTransports",
            "TestIntegration_IC01_02_03_SecretIsShownOnceAndStoredAsItsVerifier"),
        "./cmd/kaname credentials": (
            "TestIntegration_IC12_BackstopSweepsAClientSecretStrandedInAnOperationRow",
            "TestBAT1_73_EverySecretBearingOperationResponseFieldIsInTheSweeperLedger",
            "TestBAT1_73_InjectionProvesTheGateCanFailAndCanStaySilent",
            "TestRID01ExactTypedKeyRedaction",
            "TestRID01ActualRedactionProfile",
            "TestRID06FailedStartupProof"),
        "./internal/repo/kaname/pg ownership": (
            "TestAuthorityRuntimeLifecycle",
            "TestDeliveryProtocolFreshRuntimeAccess", "TestDeliveryProtocolUpgradeOwnerTransitionAndRoundTrip",
            "TestLeasedAuditReleasesPoolAndDistributesEvents", "TestLeasedAuditClaimContinuesAfterStaleSnapshot",
            "TestLeasedInviteMailClaimContinuesAfterStaleSnapshot", "TestDeliveryTransferGateDrainsExistingClaims",
            "TestLeasedAuditAckSourceContention", "TestLeasedAuditRejectsStaleResultsAndReplaysByEventID",
            "TestLeasedAuditRetryIsolationAndAtomicRollback", "TestLeasedAuditRollbackProtectsOutstandingAttempts",
            "TestIndependentRetentionSweepSkipsLockedAndRecoversAfterRollback",
            "TestAccessKeyChallengeSweep_RegistryGraceKeepsTheStatesDistinguishable",
            "TestAccessKeyStepUpRepo_SweepRemovesOnlyUnservable",
            "TestUnservableVerificationCodesSweepKeepsWhatThePaceStillCounts",
            "TestExpiredBearerLettersAreSweptEvenUndelivered", "TestRecoveryLetterSweepPreservesLiveObligations",
            "TestBearerRetentionFollowsUnroundedCodeDeadline",
            "TestHumanSessionRepo_F3_49_SweepRemovesUnservableRowsOnly",
            "TestProviderCompensation_DeliveredRowsAreSweptAndTheRestAreNot",
            "TestProviderCompensation_SweepReportsAFullBatch", "TestProviderCompensation_SweepRejectsANonPositiveBatch",
            "TestSecondFactor_SweepTakesOnlyExpiredPending",
            "TestF2_39_F2_40_ClientCredentialsContourIssuesForBothClientKinds",
            "TestSigningKey_DatabaseClockPreservesLiveTokenAcrossReplicas",
            "TestSigningKey_DueHandoverRechecksDeadlineAfterRowWait",
            "TestSigningKey_SweepDividesBatchesAndRecoversAfterBackendLoss",
            "TestSigningKey_RotationEndedByItsPassLimitRetiresTheKeyItGenerated",
            "TestSigningKey_ConcurrentDueRotationsYieldOneSignerAndNoStrandedKey",
            "TestSigningKey_ReplaceActiveHandsOverOnlyFromTheExpectedSigner",
            "TestSigningKey_RetireOfAnUnknownKeyIsNotFound",
            "TestSigningKey_RetireWithoutASuccessorIsNotExpressibleForTheSigner",
            "TestSigningKey_F1_06_ExactlyOneSignerUnderConcurrency",
            "TestSigningKey_F1_07_SwapIsAtomic",
            "TestSigningKey_F1_29_KeySetFollowsStateAndActivationIsNotExpressible",
            "TestSigningKey_F1_31_CompromisedLeavesTheKeySetImmediately",
            "TestSigningKey_StateStampsAreEnforcedByTheSchema",
            "TestSigningKeyStore_F1_08_ReadBackPrivateHalfIsFitToSign",
            "TestSigningKey_SweepersRacingAHandOverToTheSameKeyRetireOnlyWhatStaysPublished",
            "TestSigningKeyContour_StandRaisedOverAnExistingDatabase",
            "TestTokenContour_MintedTokenVerifiesAgainstOurPublishedSet"),
        "./internal/apps/kaname/retention thresholds": (
            "TestRegistryThresholdsAreTheReadersPredicate", "TestRegistryThresholdsFollowPolicyRatherThanACopy"),
        "./internal/repo/kaname/pg/invite_mail_outbox fifo": (
            "TestInviteMailEmitOrdersAllKindsBeforeAllocatingID",
            "TestInviteMailEmitCancellationAndRollbackReleaseRecipient",
            "TestBearerRetentionPreservesDeliveryAndArchive",
            "TestOrphanInviteMailArchiveRequiresOwnerReview",
            "TestTerminalInviteMailArchiveAllowsGuardedRollback"),
        "./internal/clients mail": (
            "TestMailDeadlineRequiresTimestampWhenPresent",
            "TestLeasedRecoveryMailKeepsDeadlineAndMessageIDAcrossWorkers",
            "TestLeasedRecoveryMailSkipsExpiredRetryAndLetsSuccessorAdvance",
            "TestLeasedLegacyRecoveryMailUsesOnlyAConfirmedDeadline",
            "Test_InviteMailQueue_SurvivesTheDeathOfTheProcessThatEmitted",
            "Test_InviteMailQueue_MisconfiguredLaneIsPoisonedNotRetriedForever",
            "TestLeasedInviteMailHandoffAndClaimRecovery", "TestLeasedInviteMailSenderDoesNotHoldConnection",
            "TestLeasedInviteMailDeduplicatesAtSupportingRelayAfterLostReplies",
            "TestLeasedInviteMailPoisonBackoffLetsOtherRecipientsProgress",
            "TestLeasedInviteMailCancellationKeepsTheUnacknowledgedMessage",
            "TestLeasedInviteMailMigrationRollbackProtectsPendingStamp"),
        "./cmd/kaname wiring": (
            "TestAuditShipperRefusesToStartOnASilencedStream", "Test_InviteMailDrainerConfig_PollsWithoutNotifications",
            "TestRID11AuditTransport", "TestRID11AuditIdentitySet", "TestRID11AuditSanitizedBytes",
            "TestSigningKeyCommand_CompromiseTakesTheKeyOutOfTheServedSet",
            "TestSigningKeyCommand_ForeignWrappingKeyIsNotRunAndTouchesNothing",
            "TestSigningKeyCommand_OwnLimitEndsAHungStoreWithNoVerdict",
            "TestSigningKeyCommand_RefusalAfterPartialLeavesTheSignerAlone",
            "TestSigningKeyCommand_RefusalsLeaveTheServedSetAlone",
            "TestSigningKeyCommand_RepeatAfterPartialNamesTheReplacement",
            "TestSigningKeyCommand_RepeatUnderAConcurrentSignerNamesItAndDoesNotClaimAStoppedService",
            "TestSigningKeyCommand_RetireEndedByItsLimitRetiresTheKeyItGenerated",
            "TestSigningKeyCommand_RetireKeepsTheKeyInTheServedSet",
            "TestSigningKeyMaintenancePass_ObservesAndRemovesWhileRotationWaits",
            "TestSigningKeyMaintenancePass_RotatesBeforeTheDeclaredTerm",
            "TestSigningKeyMaintenancePass_TheNextPassRetiresAKeyStrandedBeforeItsHandOver",
            "TestStartSigningKeyMaintenance_DeadlineLeavesUnfinishedHandoverForSweep",
            "TestStartSigningKeyMaintenance_FirstPassRunsAtStart"),
        "./internal/check ordering": (
            "TestEveryDrainedQueueDeclaresItsOrdering", "TestEveryQueueOfTheSchemaIsAccountedFor",
            "TestInviteMailDrainRecognizesItsRecipientPartition", "TestCommutativeDrainExemptionsHaveSubject",
            "TestExemptDrainSiteNamesTheRosterOfThisTree", "TestDrainRecognizer_UsedSQLConstantAndPartitionHead"),
    }.items():
        [line] = [line for line in commands if line.startswith("verify_delivery " + group + " ")]
        assert list(names) == line.split()[3:]
    for name in ("TestBindingRejectionLocksetCancelAcrossAudit",
                 "TestGen1ServiceAccountDeleteRechecksAuthorityAfterWait",
                 "TestChargePolicyEpochLockSharedBudget",
                 "TestGen1ServiceAccountDeleteRestagesChangedPopulation",
                 "TestGroupAdditionRetriesWithReservedFullPolicyCensus",
                 "TestServiceAccountCreationRetriesWithReservedFullPolicyCensus",
                 "TestGen1ServiceAccountCreateRestagesChangedPopulation",
                 "TestServiceAccountCreateTraceExhaustedAttempts",
                 "TestServiceAccountCreateTraceDoesNotReportPartialAttempts",
                 "TestServiceAccountCreateAttemptClassification",
                 "TestRoleCreateAttemptClassification",
                 "TestRegistrationOwnerBindingRightsBeforeWorker",
                 "TestOrphanScope_01_RevokesDeadScope_LeavesLiveScopeIntact",
                 "TestOrphanScope_02_Idempotent",
                 "TestOrphanScope_03_CensusNamesTheDeadScopeAndNotTheLiveOne",
                 "TestInstallationOrphanSweepPreparedStrict",
                 "TestIntegration_CheckLedgerCoversTheLiveSchema",
                 "TestOrphanScopeDistributedRecovery",
                 "TestOrphanScopeBusyBindingYieldsAndResumesPages",
                 "TestStartupSweepUpgradeWithPendingWork",
                 "TestStartupMirrorCensusCancellationAndIndependentKeys",
                 "TestStartupMirrorCensusCountAndListShareSnapshot",
                 "TestStartupMirrorCensusOwnerRepairIgnoresReleaseMarker",
                 "TestDanglingProjectMirrorSweep_PNE_2_01",
                 "TestDanglingProjectMirrorSweep_PNE_2_02",
                 "TestDanglingProjectMirrorSweep_PNE_2_03V",
                 "TestOrphanMirrorSweep_01_NamesTheOrphanAndRepairsItFromTheChain",
                 "TestOrphanMirrorSweep_02_RowWithoutAChainIsLeftToTheOwner",
                 "TestOrphanMirrorSweep_03_RowWithProjectOnlyIsNotAnOrphan",
                 "TestOrphanMirrorSweep_04_RowWithAccountOnlyIsNotAnOrphan",
                 "TestOrphanMirrorSweep_05_RepairIsIdempotent",
                 "TestOrphanMirrorSweepProtectedStartupNeedsOwnerRepair",
                 "TestBindingRejectionLocksetRollsAcrossPublication",
                 "TestAttestationLocksetActualLoginAndFreshInvocation",
                 "TestAttestationSingleSnapshotPreservesFirstFailureOrder",
                 "TestAttestationLocksetLastKeyAndForeignLocks",
                 "TestAttestationCompatibilitySimpleExpressionGuards",
                 "TestAuditOrdinaryWriterNeverAcquiresLateAuthorityFence",
                 "TestLoginVerifierStaysInsideTheSchema",
                 "TestRegistrationOwnerBindingWorkFollowsCommitAcrossWorkers",
                 "TestRegistrationMaterialization_F4_20_22_SessionIsValidBeforeDelivery",
                 "TestGen1ServiceAccountDeletePublic",
                 "TestFullSevenCRUDServiceAccountDeletePublic",
                 "TestFullSevenCRUDServiceAccountDeleteOAuthRestrictPublic"):
        assert name in registration["run"].split("pattern=", 1)[0]
    verbs = required("TestSelectorVerbsQueue_$name")
    [registration_step] = [s for s in steps if s.get("id") == registration["id"]]
    assert steps.index(registration_step) < steps.index(verbs)
    assert verbs["env"]["KANAME_REQUIRE_INTEGRATION"] == "1"
    assert "./internal/apps/kaname/seed ./internal/repo/kaname/pg" in verbs["run"]
    assert "-run '^TestSelectorVerbs'" in verbs["run"] and "'--- SKIP:'" in verbs["run"]
    for name in ("ReplicasClaimDistinctRolesAndRecover", "ReenqueueFencesOldAttempt",
                 "RecoversCommittedAttemptWithLostReply", "RechecksRoleAfterProjection",
                 "BusyRoleDoesNotHoldAdmission", "LostBackendRollsBackProjectionAndReceipt",
                 "UpgradeKeepsPendingAndGrantsRuntime"):
        assert name in verbs["run"]
    parallel = required("TestParallelHumanRegistrationIndependentApply")
    assert parallel == verbs and parallel["timeout-minutes"] == 12
    assert "go test -count=1 -timeout=6m -v ./internal/repo/kaname/pg -run '^TestParallelHumanRegistration'" in parallel["run"]
    assert 'for name in "${registration_cases[@]}"' in parallel["run"]
    for name in ("TestParallelHumanRegistrationIndependentApply",
                 "TestParallelHumanRegistrationSameAddress", "TestParallelHumanRegistrationAcrossSchemaChange",
                 "TestParallelHumanRegistrationAcrossSchemaChange/missing-v1-entry (",
                 "TestParallelHumanRegistrationWaitsBeforeQueuedGlobal", "TestParallelHumanRegistrationOrderTransition",
                 "TestParallelHumanRegistrationAfterWinnerCommitAbort",
                 "TestParallelHumanRegistrationCarrierCommit",
                 "for phase in gen1-enrolled full full/cancel full/external-row-lock full/busy-root full/busy-coordinate full/short-key-share before-migration before-migration/carrier-catalog",
                 "TestParallelHumanRegistrationCarrierCommit/$phase (",
                 "for change in mixed-prior-carrier mixed-prior-epoch missing-epoch changed-registration-state missing-personal-state public-carrier public-personal-state invoker-epoch wrong-trigger-target disabled-trigger missing-v2-with-current-carrier",
                 "TestParallelHumanRegistrationCarrierCommit/before-migration/carrier-catalog/$change (",
                 "for check in early-immediate partial-pair missing-pair",
                 "TestParallelHumanRegistrationCarrierCommit/$profile/$check (",
                 "for phase in cancel-before-commit deferred-40001", "TestParallelHumanRegistrationAfterWinnerCommitAbort/$phase (",
                 "TestParallelHumanRegistrationWaitsBeforeQueuedGlobal/$profile (",
                 "for pair in old-new new-old old-old new-new queued-before-root live-participant-after-down",
                 "TestParallelHumanRegistrationOrderTransition/$pair (",
                 "TestParallelHumanRegistrationOverlapsIndependentAccountWriter",
                 "TestParallelHumanRegistrationAbsentSources", "TestParallelHumanRegistrationAbsentSources/$check (",
                 "for check in empty_capture_and_recheck 13_reads zero_rows partial_cache incomplete_witness lifetime_and_transaction cancelled catalog_and_model_sources",
                 "late_source_and_budgets/exact late_source_and_budgets/one_row_short late_source_and_budgets/one_byte_short",
                 "TestParallelHumanRegistrationRechecksConcurrentInviteRemoval",
                 "TestParallelHumanRegistrationMigrationRoundTrip", "TestParallelHumanRegistrationPreservesPreviousClient",
                 "TestParallelHumanRegistrationDoesNotGrantGlobalAdmission", "TestParallelHumanRegistrationRefusesMissingSourceGuard",
                 "for profile in gen1-enrolled full",
                 "TestParallelHumanRegistrationIndependentApply/$profile (",
                 "TestParallelHumanRegistrationPreservesPreviousClient/$version ("):
        assert name in parallel["run"]
    postgres = required("TestBindingWorkersActiveActive")
    assert "python3 -B tests/newman/scripts/stand_binding_convergence_test.py" in postgres["run"]
    assert postgres["timeout-minutes"] == 15 and "-timeout=14m" in postgres["run"]
    assert "TestParallelHumanRegistration" not in postgres["run"]
    assert postgres["env"]["KANAME_REQUIRE_INTEGRATION"] == "1"
    assert "TestBindingInventoryProjectWithPendingUsers" in postgres["run"]
    for name in ("TestBindingAccountCertificateMigration", "TestBindingMirrorLocalityFullCurrentRetainedAndDeleted",
                 "TestBindingAccountCertificateReadiness", "TestBindingAccountCertificateCensus",
                 "TestBindingAccountUserCoordinatePages",
                 "TestBindingStageActualEntryPointsCoverLastPageAndStrict"):
        assert name in postgres["run"].split("cases=(", 1)[1].split(")", 1)[0].split()
    assert "for phase in previous up down re-up; do" in postgres["run"]
    assert "TestBindingAccountCertificateMigration/$phase (" in postgres["run"]
    assert "TestBindingAccountCertificateCensus/$phase/$scenario (" in postgres["run"]
    assert "for phase in storage exports installer; do" in postgres["run"]
    assert "TestBindingAccountCertificateReadiness/$phase (" in postgres["run"]
    cadence = postgres["run"].split("cadence=(", 1)[1].split("cases=(", 1)[0]
    for expected in ("TestReconcileWorkerDistributedBindingConsumers", "TestSharedBindingCadenceSurvivesReplacement",
                     "TestSharedBindingCadenceUsesLastStartWhenFasterReplicaLeaves", "TestBindingPassReadChecksPublicationAfterLostReply",
                     "TestBindingSharedStartupObservation", "TestReconcileWorkerBindingClaimFailureDiagnostic",
                     "TestReconcileWorkerBindingClaimTerminalSnapshotObservation",
                     "TestSharedBindingCadenceDoesNotAccumulatePassesWhileObserversWait",
                     "TestSharedBindingCadenceRetriesInfrastructureFailures", "TestSharedBindingCadenceKeepsDeadlineAfterFailedReport",
                     "TestSharedBindingCadenceObservesAnOverduePass", "TestConvergeLoop_RepeatsThePassWithoutRestart"):
        assert expected in cadence.split(")", 1)[0].split()
    assert 'echo "${cadence[*]}"' in cadence
    assert './internal/apps/kaname/seed -run "^($seed_pattern)$"' in cadence
    assert 'for name in "${cadence[@]}"' in cadence and '--- PASS: $name (' in cadence
    assert '--- PASS: TestBindingSharedStartupObservation/$branch (' in cadence
    for case in ("failed-observer-bounded-counters", "failed-report-handoff/observer",
                 "failed-report-handoff/publisher", "failed-report-handoff/joins_periodic"):
        assert case in cadence
    for case in ("schedule_error", "read_error", "publish_error", "malformed_failed_report",
                 "cancelled_after_report", "current_failed_report", "periodic_observer",
                 "successor_schedule_error", "successor_publish_error", "origin_changed_again"):
        assert "failed-report-limits/" + case in cadence
    assert "if grep -Fq -- '--- SKIP:'" in cadence
    pg_cases = postgres["run"].split("cases=(", 1)[1].split(")", 1)[0].split()
    assert "TestBindingOriginalProjectPopulation" in pg_cases
    for expected in ("TestBindingStageSurvivesReplicaStartup", "TestBindingStageForeignSelectorAppendInvalidatesLocalScope",
                     "TestBindingStageRetryLimits", "TestBindingStageClaimRetryUsesOneSlot", "TestBindingStageRetryWaitsWithoutConnection",
                     "TestBindingWorkersIndependentSnapshots", "TestBindingGroupClaimOrder", "TestBindingGroupPublicationProgress",
                     "TestBindingPassPollingUsesIndexedPendingMember",
                     "TestBindingPassScheduleReusesPrimaryDeadlineAcrossReplicas", "TestBindingPassScheduleReadDoesNotWaitForPlanner",
                     "TestBindingWorkEventPreservesFailureCooldown", "TestBindingWorkPassPreservesFailureCooldown",
                     "TestBindingDependentProgressAfterRetryExhaustion",
                     "TestBindingPassDiagnosticsMatchPublishedAcknowledgement",
                     "TestBindingRegistrationCommitObserver",
                     "TestBindingEmptyAccountMigrationReceiptAndRealWrite",
                     "TestBindingEmptyAccountReceiptWaitAndTakeover",
                     "TestBindingEmptyAccountRegisteredOwner", "TestBindingEmptyAccountFullTakeover",
                     "TestBindingEmptyAccountSweepAfterPreparedWriteOnSameBackend",
                     "TestBindingEmptyAccountExpiresWhileWaitingForReceipt",
                     "TestBindingEmptyAccountFinalizeIsAtomicInSavepoint", "TestBindingEmptyAccountP8RepairsMissingTuple",
                     "TestBindingTimerRecordsOnlyAllowlistedErrorCategories", "TestBindingFailureObservationCategories",
                     "TestBindingTimerPartitionsStagedAttempt", "TestBindingTimerPartitionsApplyAttempt",
                     "TestBindingTimerDistinguishesLegacyAndZeroApply",
                     "TestBindingObservationEvidenceIntegrity",
                     "TestBindingStageSessionCleanup", "TestBindingStageOneSlotAndSaturatedPoolCompleteOrCancelWithoutLeaks",
                     "TestBindingStageIndependentAccountsDoNotUpgradeGlobalEpoch",
                     "TestBindingStageCommandSpoolOrdinals", "TestBindingStageCommandSpoolAdvanceOnlyOnSuccess",
                     "TestBindingStageSpoolVerifierColumnGrants",
                     "TestBindingStageCleanupWriter", "TestBindingStageCleanupSavepoint"):
        assert expected in pg_cases
    assert "for mode in reuse reset-error reset-timeout cancel-during-reset commit-error early-return queued-empty queued-missing; do" in postgres["run"]
    assert "--- PASS: TestBindingStageSessionCleanup/$mode (" in postgres["run"]
    assert "for mode in one-slot two-saturated-slots cancel-saturated-slots; do" in postgres["run"]
    assert "--- PASS: TestBindingStageOneSlotAndSaturatedPoolCompleteOrCancelWithoutLeaks/$mode (" in postgres["run"]
    assert "--- PASS: TestBindingStageIndependentAccountsDoNotUpgradeGlobalEpoch/cluster_split_$mode (" in postgres["run"]
    assert "for pass in sweep converge claimed_sweep claimed_sweep_with_account_create kind_project_ack; do" in postgres["run"]
    assert "python3 -B -m unittest discover -s tests/newman/scripts -p pg_recovery_account_create_test.py" in postgres["run"]
    assert "--- PASS: TestBindingOriginalProjectPopulation/$pass (" in postgres["run"]
    for name in ("TestActiveActiveInventoryCoversRuntimeWiring", "TestBindingCompletionCoversOnlyCommittedRange",
                 "TestBindingStartupSharesRecentCensus", "TestBindingFailedOriginHandoff",
                 "TestBindingLocalEpochAcceptsRegistrationAtFirstLock",
                 "TestBindingLocalEpochDowngradeRebaseBetweenSnapshotAndApply",
                 "TestBindingLocalEpochDowngradeBetweenSnapshotAndApply", "TestBindingLocalEpochRestagesOrdinaryPermissionChange",
                 "TestBindingLocalEpochAllowsIndependentRegistrationBeforeApply", "TestBindingLocalEpochProtectsAbsentRegistrationDependency",
                 "TestBindingLocalEpochPreservesLegacyApplyProtocol",
                 "TestActiveActiveFamilyRevocationAtWarmReader", "TestFamilyVerdictHasOneReaderAndEverySurfaceAsksTheRule",
                 "TestRoleGen1EnrolledWriterPublicCreateUpdate/verified-creation-history",
                 "TestOAuthQuotaCapacityBoundsSharedPoolWait", "TestOAuthQuotaCapacityPreservesIndependentKeysAndSettlements",
                 "TestBindingDeltaRestagesAfterMigrationRollback", "TestBindingDeltaPreservesUndefinedDependencyError",
                 "TestBindingPublicationDeltaKeepsIndependentProjectCensuses", "TestBindingPublicationDeltaCombinesRegistrationsAndPublications",
                 "TestBindingPublicationDeltaRefusesMissingEpochRecord", "TestBindingPublicationDeltaRefusesChangedSharedGroupFootprint",
                 "TestBindingObservationsUpgradeGrants", "TestBindingRegistrationDeltaKeepsAccountWorkIndependent",
                 "TestBindingRegistrationDeltaKeepsGlobalAccountWorkIndependent", "TestBindingRegistrationDeltaKeepsAccountMirrorIndependent",
                 "TestBindingRegistrationDeltaKeepsProjectMirrorIndependent", "TestBindingScopedRegistrationDeltaMigrationRoundTrip",
                 "TestBindingMirrorLocalityFullRegistrationInvalidatesPreparedFootprint", "TestBindingMirrorPolicyEpochWaitPrecedesFinalClock",
                 "TestReconcileAttemptsShareAndRecover", "TestReconcileAttemptsRecoverWithoutNotify",
                 "TestReconcileAttemptEmptyObjectReceipt",
                 "TestBindingRegistrationDeltaLeavesFreshCensusForNextGeneration", "TestBindingRegistrationDeltaMigrationRoundTrip",
                 "TestOAuthQuotaActiveActive", "TestOAuthQuotaMigrationAndRuntime", "TestOAuthQuotaRefundAndCleanup",
                 "TestOAuthQuotaCancellationAndRecovery", "for count in 1 3 5",
                 "TestExpiryAttemptsShareAndFenceWithdrawal", "TestReconcileAttemptsMigrationRoundTrip"):
        assert name in postgres["run"]
    assert "'--- SKIP:'" in postgres["run"]
    assert '--- PASS: $name (' in postgres["run"]
    load = required("operator/test/kind/product.sh binding-distribution")
    assert load["id"] == "active_active" and load["timeout-minutes"] == 60
    assert 'public_quotas(checkout, read("binding-quota.json"))' in (ROOT / ".github/scripts/active-active-report.py").read_text()
    distribution = (ROOT / "operator/test/kind/binding-distribution.sh").read_text()
    assert (distribution.index("binding_active start-census || exit 1")
            < distribution.index("binding_scale 3 || exit 1")
            < distribution.index('binding_start_rights "$environment" || exit 1')
            < distribution.index("binding_quota_wait before-replacement || exit 1")
            < distribution.index("binding_active start-commit-observer || exit 1")
            < distribution.index("binding_clients_start || exit 1"))
    quota_finished = distribution.index("binding_quota_wait restored && binding_quota_finish || exit 1")
    assert distribution.index("binding_clients_start || exit 1") < quota_finished
    for verification in ("binding_active verify || exit 1", "binding_active verify --collect-performance-diagnostics || exit 1"):
        assert quota_finished < distribution.index(verification)
    assert "binding_active stop-census || status=1" in distribution
    active = (ROOT / "operator/test/kind/binding-active.py").read_text()
    assert active.index('tooling("window-check").check(site)') < active.index('tooling("window").install(site)')
    assert 'stop_census(site)' in active and 'tooling("window").collect(' in active
    assert (active.index('tooling("window").install(site)')
            < active.index('request.action == "start-commit-observer"')
            < active.index('tooling("commit-observer").install(site)'))
    assert 'for observer in (tooling("commit-observer"), tooling("window")):' in active
    assert 'observer.cleanup(site)' in active
    assert 'with clock.monitor(site, request.start) as proof:' in active
    assert (distribution.index('wait "$binding_observer" || exit 1')
            < distribution.index('binding_active registration-commits || exit 1')
            < distribution.index('binding_clients_merge || exit 1')
            < distribution.index('binding_active stop-commit-observer || exit 1')
            < distribution.index('binding_quota_wait after-replacement || exit 1'))
    clients = (ROOT / "operator/test/kind/binding-clients.sh").read_text()
    assert '--clock "$work/binding-commit-clock.json" --receipts "$work/binding-registration-commits.json"' in clients
    publisher = (ROOT / ".github/scripts/active-active-report.py").read_text()
    publish = publisher.split("def main(", 1)[1]
    assert (publish.index("evidence, criterion = _checked_evidence(read, metrics, rates, database, checkout,")
            < publish.index("report.update(evidence)")
            < publish.index('if report["saturation"]["five_vs_three_plateau"]:')
            < publish.index("confirmed_saturation(workspace, checkout, criterion, report)")
            < publish.index('require(performance_diagnostics, "Performance criterion not met")')
            < publish.index("with destination.open("))
    assert 'cohort.check_baseline(baseline, read("binding-original-28.json")' in publisher
    assert 'cohort.link_baseline(baseline, measurements)' in publisher
    assert 'interrupt.run(' in active
    for command in ("binding_quota_start", "binding_quota_signal before-replacement",
                    "binding_quota_signal after-replacement", "binding_quota_finish"):
        assert command in distribution
    history = required(".github/scripts/stand-operator.sh verify-binding-history")
    upload = required_active_active_report_upload(own_job)
    [verdict] = [s for s in steps if s.get("id") == "binding_verdict"]
    assert verdict["if"] == "env.KANAME_P12_EXPERIMENT == '' && matrix.half == 'keys'" and not verdict.get("continue-on-error")
    assert verdict["env"]["THROUGHPUT_DIGEST"] == "${{ steps.binding_throughput.outputs.digest }}"
    assert verdict["env"]["VERDICT_DIGEST"] == "${{ steps.binding_acceptance.outputs.digest }}"
    assert steps.index(postgres) < steps.index(history) < steps.index(load) < steps.index(verdict) < steps.index(upload)
    fixture = (ROOT / ".github/scripts/stand-operator.sh").read_text()
    assert fixture.index("seed_stored_value.py") < fixture.index('python3 -B "$ROOT/operator/test/kind/binding-baseline.py"') < fixture.index(
        "measure_binding_throughput", fixture.index("seed_stored_value.py")) < fixture.index("seed_mail_pace.py")
    assert "product binding-throughput" in fixture
    assert 'history=(--early-history-workdir "$WORK")' in fixture
    measured, window = distribution.split("binding_distribution() (", 1)
    assert measured.index("binding_throughput() (") < measured.index("for count in 1 3 5; do") < measured.index(
        'binding_active benchmark "$count" || exit 1') < measured.index("binding_scale 1 || exit 1")
    assert measured.count('binding_history_follow "$census" || exit 1') == 2
    assert measured.index("binding_scale 1 || exit 1") < measured.index("binding_history_finish || exit 1")
    replacement_probe = '  binding_probe_pods --replacement "${replacement_pods[@]}" > "$work/binding-probe-replacement.json" || exit 1'
    assert window.splitlines().count(replacement_probe) == 1
    assert window.index('replacement=$(binding_active interrupt) || exit 1') < window.index(replacement_probe) < window.index(
        'binding_quota_signal after-replacement || exit 1') < window.index("binding_clients_wait")
    assert 'options+=(--revoked-binding-state "$binding_private/selector.json")' in measured
    assert '> "$work/binding-delete.json" || return 1' in measured
    assert window.index("binding_clients_wait") < window.index(
        'binding_start_rights "$environment" delete || exit 1') < window.index("binding_scale 1 || exit 1")
    assert "--deleted-binding-state" in distribution and "drain.before_scale(site, deleted_binding=" in active
    [seed] = [s for s in steps if ".github/scripts/stand-operator.sh seed-stored-value" in s.get("run", "")]
    early = required("active-active-report.py --throughput")
    assert early["id"] == "binding_throughput"
    assert early["run"].splitlines() == [
        "python3 -B .github/scripts/active-active-report.py --throughput \\",
        '  "$KANAME_KIND_WORKDIR" "$RUNNER_TEMP/kaname-binding-throughput.json"',
        'sha256sum < "$RUNNER_TEMP/kaname-binding-throughput.json" | cut -d" " -f1 | sed "s/^/digest=/" >> "$GITHUB_OUTPUT"',
    ]
    early_upload = required_active_active_report_upload(own_job, "kaname-binding-throughput")
    [newman] = [s for s in steps if s.get("env", {}).get("OWN_HALF") == "${{ matrix.half }}"]
    assert steps.index(seed) < steps.index(early) < steps.index(early_upload) < steps.index(newman) < steps.index(history)
    assert seed["if"] == "env.KANAME_P12_EXPERIMENT == ''" and not seed.get("continue-on-error")
    assert 'binding-baseline.py" || exit 76' in fixture and "product binding-throughput || exit 76" in fixture
    assert "76)" in seed["run"] and "Сверка и скорость пересчёта привязок" in seed["run"]
    entry = required("python3 -B operator/test/kind/binding-baseline.py --entry", "entry")
    assert entry["run"].splitlines() == [".github/scripts/stand-operator.sh verify-binding-convergence",
                                         "python3 -B operator/test/kind/binding-baseline.py --entry"]
    session = required("python3 -B operator/test/kind/session-active.py", "entry")
    assert session["run"].startswith("python3 -B operator/test/kind/session-active.py ")
    driver = (ROOT / "operator/test/kind/session-active.py").read_text()
    assert driver.index("installation.scale(1, 3)") < driver.index(
        "receipt.registration_evidence = registration.run(installation, pods)") < driver.index(
        "receipt.access_evidence = journey.run(")
    assert "registration.validate_evidence(self.registration_evidence)" in driver
    assert "recovery.validate_evidence(self.recovery_evidence)" in driver
    assert "receipt.recovery_evidence = scenario.after(pod, pods[1], pods[2])" in driver
    assert "scenario.before," in driver
    assert 'force_logout = load_sibling("session-force-logout")' in driver
    assert driver.index("evidence = access.run(") < driver.index('receipt.begin("force_logout")') < driver.index(
        "receipt.force_logout_evidence = force_logout.run(peers, env, mailbox, installation)")
    assert '"internal": 9091' in driver
    force_logout = (ROOT / "operator/test/kind/session-force-logout.py").read_text()
    assert 'METHOD = "kaname.cloud.iam.v1.InternalIAMService/ForceLogout"' in force_logout
    assert 'for lower_acr in ("", "1"):' in force_logout
    assert force_logout.index("force_logout(c, operator, operator_session, target, test_acr=lower_acr)") < force_logout.index(
        "pool.submit(force_logout, c, operator, operator_session, target)")
    assert 'overlap = load_sibling("session-overlap")' in driver
    assert force_logout.index("barrier.wait_for_writer(write)") < force_logout.index("during_cookie = password_login(")
    assert force_logout.index("barrier.assert_waiting(write)") < force_logout.index("identifier, writer = write.result()")
    assert '"overlap_reads_before": 3, "overlap_reads_after": 3, "overlap_live": 1' in driver
    assert "require_peer_receipt(receipt, identifier)" in force_logout
    assert 'operator_session = journey.current(' in force_logout
    assert '"step_up_denials": 2' in driver
    assert '"session-step-up.proto"' in force_logout and "require_step_up(process)" in force_logout
    assert (ROOT / "operator/test/kind/session-step-up.proto").is_file()
    [tools] = [step for step in steps if "for tool in kind helm kubectl docker openssl newman jq python3 grpcurl;" in step.get("run", "")]
    assert steps.index(tools) < steps.index(session) and not tools.get("if") and not tools.get("continue-on-error")
    journey = (ROOT / "operator/test/kind/session-journey.py").read_text()
    assert journey.index("prepare_recovery(a, b, c)") < journey.index("delete(a)") < journey.index("d = replace(a)")
    [logs] = [s for s in steps if s.get("with", {}).get("name") == "own-landing-logs-${{ matrix.half }}"]
    [evidence] = [s for s in steps if s.get("with", {}).get("name") == "kaname-active-active-session-${{ github.sha }}"]
    assert evidence["if"] == "matrix.half == 'entry'" and not evidence.get("continue-on-error")
    assert evidence["with"]["if-no-files-found"] == "error"
    assert evidence["with"]["path"] == "${{ runner.temp }}/kaname-active-active-session.json"
    assert session["run"].rstrip().endswith('> "$RUNNER_TEMP/kaname-active-active-session.json"')
    assert steps.index(seed) < steps.index(entry) < steps.index(logs) < steps.index(session) < steps.index(evidence)
    presentation = required("python3 -B operator/test/kind/presentation-revocation.py", "entry")
    assert presentation["run"].rstrip().endswith('> "$RUNNER_TEMP/kaname-active-active-presentation.json"')
    [report] = [s for s in steps if s.get("with", {}).get("name") == "kaname-active-active-presentation-${{ github.sha }}"]
    assert report["if"] == "matrix.half == 'entry'" and not report.get("continue-on-error")
    assert report["uses"] == evidence["uses"]
    assert report["with"]["if-no-files-found"] == "error"
    assert report["with"]["path"] == "${{ runner.temp }}/kaname-active-active-presentation.json"
    assert steps.index(evidence) < steps.index(presentation) < steps.index(report)


BINDING_PROJECTION_CASES = {
    "TestBindingWithdrawalRetryCapacity": (
        "first_attempt_and_cancelled_contender one_or_two_seats no_spare_seat last_seat_during_probe loss_of_scheduling_session_before_discovery loss_of_scheduling_session_after_commit"),
    "TestProjectReadConcurrentWithdrawal": " ".join(
        ["Gen1", "FULL"] + [
            f"{profile}/{arm}{suffix}"
            for profile in ("Gen1", "FULL")
            for arm in ("ArmAnchor", "ArmNames")
            for suffix in ("", *(f"/account-{i}" for i in range(1, 9)))
        ] + [
            f"{profile}/{name}{suffix}"
            for profile in ("Gen1", "FULL")
            for name in ("one-pool", "three-pools")
            for suffix in ("", *(f"/account-{i}" for i in range(1, 4)))
        ]
    ),
    "TestBindingProjectAdmissionProtocol": (
        "clean_seed Gen1 Gen1/ArmAnchor Gen1/ArmAnchor/sample-1 Gen1/ArmNames Gen1/ArmNames/sample-1 "
        "FULL FULL/ArmAnchor FULL/ArmAnchor/sample-1 FULL/ArmNames FULL/ArmNames/sample-1 "
        "Gen1/RoleChangesAfterDiscovery FULL/RoleChangesAfterDiscovery"),
    "TestBindingDecisionReusesRoleOnlyWithinDiscoverySnapshot": "account system project",
    "TestBindingProjectionCapability": "previous complete partial_projection missing_invite changed_invite missing_creation",
    "TestBindingProjectionCaptureAndReplay": "previous narrow_project attested_project account inconsistent_attestation",
    "TestBindingProjectionBudget": "exact one-row-short one-read-short projection-one-row-short projection-one-read-short",
    "TestBindingProjectionLease": "expired_at_commit takeover_before_rebase intersecting_project",
    "TestBindingProjectionRollback": "before-capture before-writer",
    "TestBindingProjectRejectedProjection": (
        "v4_conflicts v4_conflicts/first v4_conflicts/steady v5_continues v5_continues/first v5_continues/steady "
        "v5_continues/existing_foreign_verification v5_continues/binding_subject_verification"),
}


TARGET_PROJECT_CASES = {
    "TestBindingTargetProjectEligibility": (
        "scope anchor account status revocation delegation relation issuer wide no_target many_targets "
        "other_type empty wildcard bad_name no_subject subjects class empty_subject all_users subject_id "
        "role_id owner state empty_rules two_rules module resources verbs children creator labels "
        "access_labels names mismatch"),
    "TestBindingTargetProjectSelector": (
        "role_id live arm object_types verbs_by_type resource_names container_type created_by_subject "
        "match_labels match_access_labels"),
    "TestBindingTargetProjectInventory": "",
    "TestBindingTargetProjectCatalogStopsFullFallback": "before-capture before-writer extra-verb",
    "TestBindingTargetProjectBudgetFailureClasses": "",
    "TestBindingTargetProjectEmptyCensus": "",
    "TestBindingTargetProjectPayloadBudget": "exact one_byte_over",
    "TestBindingTargetProjectConvergesRetainedLedger": "",
    "TestBindingTargetProjectSharedBudget": " ".join(
        name for mode in "point previous_catalog retained_coordinate missing_dependency".split()
        for name in (mode, *(f"{mode}/{case}" for case in
                            "one_read_short one_row_short go_source_limit prepare_one_read_remaining exact".split()))),
    "TestBindingTargetProjectCatalog": (
        "current previous older partial precursor missing unrecorded no_projection duplicate wrong_ledger "
        "projection_missing projection_unrecorded one_row_short one_read_short historical confirm"),
    "TestBindingTargetProjectFailure": (
        "entry helper present partial missing_projection different_function routine code context cancel "
        "rollback_failed"),
    "TestBindingTargetProjectSQLCapture": (
        "anchor anchor/first anchor/steady names names/first names/steady anchor/first/rejected "
        "anchor/first/missing_object anchor/first/ledger_without_member anchor/retained"),
    "TestBindingTargetProjectSQLMigration": "down up gen1 gen1/down gen1/up",
    "TestBindingTargetProjectClaim": (
        "anchor anchor/first anchor/steady names names/first names/steady writer_post_commit writer_queue"),
    "TestBindingTargetProjectFallback": (
        "previous previous/rejected previous/missing_object previous/ledger_without_member "
        "previous/mismatch previous/labels previous/other_verb previous/capability "
        "current current/rejected current/missing_object current/ledger_without_member "
        "current/mismatch current/labels current/other_verb current/capability"),
    "TestBindingTargetProjectFullClaim": "first steady",
    "TestBindingTargetProjectRollback": "before-capture before-writer",
    "TestBindingTargetProjectChanges": (
        "project-appears new-historical-coordinate owner-moves project-deleted project-recreated "
        "target-changes role-changes subject-changes membership-changes membership-activates "
        "independent-project 212-independent-project 212-target-changes"),
    "TestBindingTargetProjectChangesClaimFence": (
        "expired-lease taken-over-uuid wrong-generation new-work-while-held cancel-before-commit"),
    "TestBindingTargetProjectChangesInactive": "suspended revoked binding-ttl",
    "TestBindingTargetProjectChangesCommitReply": "",
}


BINDING_VERIFICATION_CASES = {
    "TestHistoricalMigrationBaselineEligibility": "",
    "TestHistoricalMigrationBaselineIsolation": "isolated-clones",
    "TestOrdinaryInviteRetriesWithReservedFullPolicyCensus": "",
    "TestOrdinaryInviteSharedActiveRecipients": (
        "Gen1 Gen1/recipient-1 Gen1/recipient-2 FULL FULL/recipient-1 FULL/recipient-2"),
    **TARGET_PROJECT_CASES,
    **BINDING_PROJECTION_CASES,
    "TestBindingProjectInviteConfirmationV3": "fresh_registration_and_confirmation invite_activation",
    "TestBindingIndependentEmailVerificationDuringSweep": "previous local global project",
    "TestBindingVerificationRefusesIntersectingDependencies": (
        "account_only principal_ID_only additional_subject_ID_only coordinate_ID_only absent_source_ID_only"),
    "TestBindingVerificationRefusesChangedAuthority": (
        "incompatible_selector revoked_binding unknown_writer_after_confirmation"),
    "TestBindingVerificationWitnessUpdateShape": (
        "no_rows no_value_change positive_infinity negative_infinity changed_address reset repeated_confirmation "
        "extra_changed_field changed_account changed_status old_and_new_blocked invitation_activation blocked_to_active "
        "two_matching_rows only_one_of_two_rows_changes deleted_row future_column rollback_exact_confirmation "
        "insert_already_verified"),
    "TestBindingVerificationMixedProjectInterval": "",
    "TestBindingVerificationLateIntervalAtEpochLock": (
        "local_independent_confirmation_before_admission local_dependent_confirmation_before_admission "
        "local_independent_registration_after_signed_rebase local_unknown_change_after_signed_rebase "
        "global_unknown_change_after_signed_rebase"),
    "TestBindingVerificationLockedSuffix": "independent dependent lease_lost",
    "TestBindingVerificationRefusesUnprovenInterval": (
        "missing evicted_ring_slot repeated_event rewritten_row_version transaction_predates_snapshot wrong_generation "
        "same_transaction_gap"),
    "TestBindingVerificationSharedBudget": "local project",
    "TestBindingVerificationLostLease": "before_admission after_admission",
    "TestBindingVerificationMigrationRoundTrip": "",
    "TestBindingVerificationMigrationDrift": (
        " ".join(case for item in (
            "function-body", "function-security", "historical-grant-option", "legacy-stage-function",
            "follow-on-helper", "publication-producer", "registration-producer", "local-match", "registration-trigger",
            "ordinary-root-trigger", "trigger-disabled", "trigger-rebound")
                 for case in (item, f"{item}/up", f"{item}/down"))
        + " publication-v2/down local-v3/down extra-execute-grant/down strict-local-function/down"),
    "TestBindingVerificationMigrationLiveConsumer": " ".join(
        case for profile in ("gen1", "full") for case in (
            profile, f"{profile}/old-consumer", f"{profile}/down-between-snapshot-and-write",
            f"{profile}/migration-waits-for-signed-transaction")),
    "TestBindingVerificationMigrationErrors": "missing-internal-function execute-revoked",
    "TestBindingAccountCreateMigrationErrors": "missing-internal-function execute-revoked",
    "TestBindingInviteConfirmationMigrationErrors": "missing-internal-function execute-revoked",
    "TestBindingDeltaCapabilityBudget": ("project project/exact project/one_row_short account account/exact account/one_row_short "
                                         "empty-account empty-account/exact empty-account/one_row_short empty-account/one_read_short "
                                         "empty-account/retained_storage"),
    "TestBindingAccountCreateRequiresCompletedBody": "",
    "TestBindingAccountCreateJournalContention": "table-share advisory-slot advisory-slot/occupied advisory-slot/free",
    "TestBindingAccountCreateIndexDriftAtEntry": "journal pointer mirror collation opclass",
    "TestBindingAccountCreateConcurrentJournalRead": "",
    "TestBindingAccountCreateMigrationRoundTrip": " ".join(
        case for drift in (
            "missing-verifier missing-index missing-primary-key renamed-primary-key unique-instead-of-primary-key "
            "deferrable-primary-key wrong-primary-key-column disabled-trigger wrong-index-collation wrong-index-class "
            "wrong-index-key old-publisher").split()
        for case in (drift, f"{drift}/same_claim_v3")) + " complete_down_v2",
    "TestBindingAccountCreateMigrationWithoutJournalPrimaryKey": "",
    "TestBindingAccountCreateMigrationWithoutReverseIndex": "parent subject pointer mirror",
    "TestBindingProjectAccountCreateKeepsIndependentSweep": (
        "Gen1 Gen1/deferred_owner Gen1/inline_owner FULL FULL/deferred_owner FULL/inline_owner"),
    "TestBindingProjectKindAckOrigins": (
        "missing_p8_census missing_preceding_census different_transaction wrong_generation other_worker"),
    "TestBindingRestoredP8Obligations": "self-consistent_smaller_pass wrong_planned_generation missing_receipt",
    "TestBindingInviteConfirmationProducer": (
        "completed_activation rollback_and_retry busy_optional_history busy_advisory_slot pending_mark_without_activation down_and_up"),
    "TestBindingProjectBirthRequiresFreshSnapshot": (
        "missing_history journal_share ordinary_update creator_dependency home_account_dependency "
        "takeover_before_rebase expired_at_commit binding_metadata group_metadata group_membership creator_email_change "
        "group_membership/before_membership "
        "missing_history/unchanged journal_share/unchanged ordinary_update/unchanged creator_dependency/unchanged "
        "home_account_dependency/unchanged binding_metadata/unchanged group_metadata/unchanged creator_email_change/unchanged "
        "takeover_before_rebase/live_lease expired_at_commit/live_lease"),
    "TestBindingProjectBirthSharesRegistrationContinuationBudget": "registration registration_and_confirmation",
    "TestBindingProjectPublicationWitnessByWriterContract": "gen1 full",
    "TestBindingFullPublicationRefusesIntersectingDependencies": "same_binding shared_group",
    "TestBindingFullPublicationMixedInterval": "",
    "TestBindingPublicationFullMigrationRoundTrip": (
        "C01_account_create_conflicts C06_historical_gen1_v2 C06_historical_full_v2 "
        "C06_full_after_down_v2 C06_full_after_down_v2/body_only_rejects_down "
        "C06_full_after_reup_v2 C06_full_after_reup_v2/body_only_rejects_up"
    ),
}


POSTGRES_SCRIPTS = {
    "delivery-transition-pg": ".github/scripts/stand-delivery-transition-postgres.sh",
    "role-output-pg": ".github/scripts/stand-role-output-postgres.sh",
    "operation-recovery-pg": ".github/scripts/stand-operation-recovery-postgres.sh",
}
POSTGRES_SHA_CHECK = 'test "$(git rev-parse HEAD)" = "${GITHUB_SHA:?}"'
ENTRY_POSTGRES_FALLBACK = (
    "${{ matrix.half == 'entry' && "
    "!inputs.operator_only && needs.changes.outputs.full != 'true' && "
    "!contains(fromJSON(needs.changes.outputs.jobs || '[]'), 'operator-kind') }}"
)
EXTERNAL_POSTGRES_ROUTE = (
    "${{ !cancelled() && steps.own-postgres-images.outcome == 'success' && matrix.profile == 'external' }}"
)


def required_postgres_step(job, step_id, guard, minutes):
    script = POSTGRES_SCRIPTS[step_id]
    matches = [step for step in job["steps"] if step.get("id") == step_id or script in step.get("run", "")]
    assert len(matches) == 1
    [step] = matches
    assert step["id"] == step_id and step["if"] == guard
    assert not step.get("continue-on-error")
    assert step["timeout-minutes"] == minutes
    assert step["env"].get("KANAME_REQUIRE_INTEGRATION") == "1"
    assert step["run"] == f"bash {script}"
    return step


def postgres_program(step_id):
    header, program = (ROOT / POSTGRES_SCRIPTS[step_id]).read_text().split("\n\n", 1)
    assert header.splitlines() == [
        "#!/usr/bin/env bash", "# Copyright (c) PRO-Robotech", "# SPDX-License-Identifier: AGPL-3.0-or-later",
    ]
    return program


def require_role_output_program(program):
    assert program.strip().splitlines() == [
        "set -euo pipefail", "umask 077",
        POSTGRES_SHA_CHECK,
        "python3 -B -m unittest discover -s tests/newman/scripts -p role_output_cases_test.py",
        "pattern=$(python3 -B tests/newman/scripts/role_output_cases.py --pattern)",
        'test -n "$pattern"',
        'go test -count=1 -timeout=9m -json ./internal/repo/kaname/pg -run "$pattern" |',
        '  python3 -B tests/newman/scripts/role_output_cases.py --expected-sha "$GITHUB_SHA" '
        '--checkout-sha "$(git rev-parse HEAD)"',
    ]


def test_operation_upgrade_uses_the_actual_207_release():
    workflows = ROOT / ".github/workflows"
    images = yaml.safe_load((workflows / "kaname-operator-images.yml").read_text())
    kind = yaml.safe_load((workflows / "kaname-operator-e2e.yml").read_text())
    sha = "55dafcca1a18c479a860c0d2fa57b46316733ff0"
    assert images["env"]["KANAME_OPERATION_PRODUCT_SHA"] == sha
    assert images["env"]["KANAME_PREVIOUS_PRODUCT_SHA"] != sha
    steps = images["jobs"]["build"]["steps"]
    cnpg = kind["jobs"]["kubernetes"]["steps"]
    artifact = "kaname-operation-product-${{ github.sha }}"
    path = "${{ runner.temp }}/kaname-operation-product/"
    [checkout] = [s for s in steps if s.get("with", {}).get("path") == ".kind-operation-product"]
    [build] = [s for s in steps if s.get("run") == "bash operator/test/kind/previous-image.sh build operation"]
    [upload] = [s for s in steps if s.get("with", {}).get("name") == artifact]
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"]["ref"] == "${{ env.KANAME_OPERATION_PRODUCT_SHA }}"
    assert checkout["with"]["persist-credentials"] is False
    assert upload["uses"].startswith("actions/upload-artifact@")
    assert upload["with"]["path"] == path and upload["with"]["if-no-files-found"] == "error"
    assert all("if" not in s and not s.get("continue-on-error") for s in (checkout, build, upload))
    assert steps.index(checkout) < steps.index(build) < steps.index(upload)
    [download] = [s for s in cnpg if s.get("with", {}).get("name") == artifact]
    assert download["uses"].startswith("actions/download-artifact@") and download["with"]["path"] == path
    [load] = [s for s in cnpg if "previous-image.sh load operation" in s.get("run", "")]
    assert load["env"]["KANAME_OPERATION_PRODUCT_SHA"] == sha
    assert load["run"].splitlines() == [
        "bash operator/test/kind/previous-image.sh load operation",
        'kind load docker-image --name "$KANAME_KIND_CLUSTER" "kaname:$KANAME_OPERATION_PRODUCT_SHA"',
        'echo "KANAME_OPERATION_PRODUCT_SHA=$KANAME_OPERATION_PRODUCT_SHA" >> "$GITHUB_ENV"',
    ]
    assert all(s["if"] == "matrix.profile == 'cnpg'" and not s.get("continue-on-error") for s in (download, load))
    for phase in ("invitation-upgrade", "role-output-upgrade", "target-project-upgrade"):
        [transition] = [s for s in cnpg if f"operator/test/kind/product.sh {phase}" in s.get("run", "")]
        assert cnpg.index(download) < cnpg.index(load) < cnpg.index(transition)


def test_real_project_readers_and_prior_schema_are_distinct():
    root = ROOT / ".github/workflows"
    build = yaml.safe_load((root / "kaname-operator-images.yml").read_text())
    checks = yaml.safe_load((root / "kaname-operator-e2e.yml").read_text())["jobs"]["kubernetes"]["steps"]
    steps = build["jobs"]["build"]["steps"]
    earlier = "dd99a629f8881626591606336994cb9747c866d6"
    compatible = "87404e4295f98dea86ed25e43242dd2b1ee3abaf"
    assert build["env"]["KANAME_PREVIOUS_PRODUCT_SHA"] == compatible
    assert build["env"]["KANAME_TARGET_PROJECT_PREDECESSOR_SHA"] == earlier
    for mode, path, var in (
            ("", "previous-product", "KANAME_PREVIOUS_PRODUCT_SHA"),
            (" target-project", "target-project-predecessor", "KANAME_TARGET_PROJECT_PREDECESSOR_SHA")):
        marker = "kaname-" + path + "-${{ github.sha }}"
        directory = "${{ runner.temp }}/kaname-" + path + "/"
        [checkout] = [s for s in steps if s.get("with", {}).get("path") == ".kind-" + path]
        [image] = [s for s in steps if s.get("run") == "bash operator/test/kind/previous-image.sh build" + mode]
        [upload] = [s for s in steps if s.get("with", {}).get("name") == marker]
        [download] = [s for s in checks if s.get("with", {}).get("name") == marker]
        [verify] = [s for s in checks if "bash operator/test/kind/previous-image.sh load" + mode in s.get("run", "").splitlines()]
        assert checkout["with"]["ref"] == "${{ env." + var + " }}"
        assert checkout["with"]["persist-credentials"] is False
        assert steps.index(checkout) < steps.index(image) < steps.index(upload)
        assert checks.index(download) < checks.index(verify)
        assert upload["with"]["if-no-files-found"] == "error"
        assert upload["with"]["path"] == download["with"]["path"] == directory
        assert all(not s.get("continue-on-error") and "if" not in s for s in (checkout, image, upload))
        assert all(not s.get("continue-on-error") and s["if"] == "matrix.profile == 'cnpg'" for s in (download, verify))
        action = "target-project-upgrade" if mode else "mixed-version"
        if mode:
            assert verify["env"][var] == earlier
        assert verify["run"].splitlines() == [
            "bash operator/test/kind/previous-image.sh load" + mode, "set -o pipefail",
            f"operator/test/kind/product.sh {action} | python3 -u operator/test/kind/check-phases.py {action}",
        ]


def test_role_outputs_use_real_images_in_existing_jobs(own_job):
    required_postgres_step(own_job, "role-output-pg", ENTRY_POSTGRES_FALLBACK, 10)
    require_role_output_program(postgres_program("role-output-pg"))
    workflows = ROOT / ".github/workflows"
    images = yaml.safe_load((workflows / "kaname-operator-images.yml").read_text())
    steps = images["jobs"]["build"]["steps"]
    sha = "2d7ae94300e030918dad1be8dc3efdc233b9d366"
    assert images["env"]["KANAME_ROLE_OUTPUT_PRODUCT_SHA"] == sha
    [build] = [s for s in steps if s.get("run") == "bash operator/test/kind/previous-image.sh build role-output"]
    assert not build.get("if") and not build.get("continue-on-error")
    kind = yaml.safe_load((workflows / "kaname-operator-e2e.yml").read_text())
    jobs = kind["jobs"]["kubernetes"]["steps"]
    marker = "kaname-role-output-product-${{ github.sha }}"
    [upload] = [s for s in steps if s.get("with", {}).get("name") == marker]
    [download] = [s for s in jobs if s.get("with", {}).get("name") == marker]
    assert upload["uses"].startswith("actions/upload-artifact@")
    assert upload["with"]["if-no-files-found"] == "error"
    assert "if" not in upload and not upload.get("continue-on-error")
    assert download["uses"].startswith("actions/download-artifact@")
    assert download["if"] == "matrix.profile == 'cnpg'" and not download.get("continue-on-error")
    [transition] = [s for s in jobs if "operator/test/kind/product.sh role-output-upgrade" in s.get("run", "")]
    assert steps.index(build) < steps.index(upload) and jobs.index(download) < jobs.index(transition)
    assert transition["env"]["KANAME_ROLE_OUTPUT_PRODUCT_SHA"] == sha
    assert transition["run"].splitlines()[:3] == [
        "bash operator/test/kind/previous-image.sh load role-output",
        'export KANAME_ROLE_OUTPUT_PRODUCT_IMAGE="kaname:$KANAME_ROLE_OUTPUT_PRODUCT_SHA"',
        'kind load docker-image --name "$KANAME_KIND_CLUSTER" "$KANAME_ROLE_OUTPUT_PRODUCT_IMAGE"',
    ]


@pytest.mark.parametrize("change", ["missing", "disabled", "continued", "wrong-half", "short", "inline"])
def test_role_outputs_reject_partial_ci(own_job, change):
    job = deepcopy(own_job)
    step = required_postgres_step(job, "role-output-pg", ENTRY_POSTGRES_FALLBACK, 10)
    if change == "missing":
        job["steps"].remove(step)
    elif change == "disabled":
        step["if"] += " && false"
    elif change == "continued":
        step["continue-on-error"] = True
    elif change == "wrong-half":
        step["if"] = "matrix.half == 'keys'"
    elif change == "short":
        step["env"].pop("KANAME_REQUIRE_INTEGRATION")
    else:
        step["run"] = postgres_program("role-output-pg")
    with pytest.raises(AssertionError):
        required_postgres_step(job, "role-output-pg", ENTRY_POSTGRES_FALLBACK, 10)


@pytest.mark.parametrize("old,new", [
    ("${GITHUB_SHA:?}", "a" * 40),
    ("go test", "echo go test"),
    ('-run "$pattern"', "-run '^TestAbsent$'"),
    ("  python3 -B tests/newman/scripts/role_output_cases.py", "  cat"),
    ("set -euo pipefail", "true"),
])
def test_role_output_program_rejects_removed_checks(old, new):
    program = postgres_program("role-output-pg")
    assert old in program
    with pytest.raises(AssertionError):
        require_role_output_program(program.replace(old, new))


INVITATION_SCRIPT = ".github/scripts/stand-invitation-postgres.sh"
INVITATION_STEP = "invitation-delivery-pg"


@pytest.fixture(scope="module")
def invitation_workflows():
    workflows = ROOT / ".github/workflows"
    return tuple(yaml.safe_load((workflows / name).read_text())
                 for name in ("e2e-newman.yml", "kaname-operator-e2e.yml"))


def required_invitation_routes(newman, operator):
    jobs = newman["jobs"]
    own = jobs["chart-own"]
    caller = jobs["operator-kind"]
    selected = "contains(fromJSON(needs.changes.outputs.jobs || '[]'), '{}')"
    full = "needs.changes.outputs.full == 'true'"
    dispatch = "inputs.operator_only"
    for job, name in ((own, "chart-own"), (caller, "operator-kind")):
        assert job["needs"] == ["changes", "operator-images"]
        assert job["if"] == (
            "${{ !cancelled() && needs.operator-images.result == 'success' && ("
            f"{dispatch} || (needs.changes.result == 'success' && ({full} || {selected.format(name)}))) }}}}"
        )
    assert caller["uses"] == "./.github/workflows/kaname-operator-e2e.yml"
    assert caller["with"]["own_invitation_postgres"] == (
        f"${{{{ {dispatch} || {full} || {selected.format('chart-own')} }}}}"
    )
    events = operator.get("on", operator.get(True))
    assert caller["with"]["supplemental_p12"] == "${{ inputs.operator_only == true && inputs.aa11_experiment != '' }}"
    experiment = events["workflow_call"]["inputs"]["supplemental_p12"]
    assert experiment["type"] == "boolean" and experiment["default"] is False
    assert operator["concurrency"] == {
        "group": "kaname-operator-e2e-${{ github.ref }}${{ inputs.supplemental_p12 && format('-p12-{0}', github.run_id) || '' }}",
        "cancel-in-progress": True,
    }
    call_input = events["workflow_call"]["inputs"]["own_invitation_postgres"]
    assert call_input["type"] == "boolean" and call_input["default"] is False
    assert not events["workflow_dispatch"]

    kind = operator["jobs"]["kubernetes"]
    assert kind["if"] == "${{ !cancelled() && (inputs.images_ready || needs.build.result == 'success') }}"
    assert kind["timeout-minutes"] == 80
    steps = kind["steps"]
    invitation_steps = []
    for job in (own, kind):
        matches = [step for step in job["steps"] if step.get("id") == INVITATION_STEP
                   or INVITATION_SCRIPT in step.get("run", "")]
        assert len(matches) == 1
        [step] = matches
        assert step["id"] == INVITATION_STEP
        assert step["run"] == f"bash {INVITATION_SCRIPT}"
        assert step["env"]["KANAME_REQUIRE_INTEGRATION"] == "1"
        assert step["timeout-minutes"] == 20 and not step.get("continue-on-error")
        reports = [s for s in job["steps"] if s.get("id") == "invitation-evidence"
                   or "kaname-invitation-pg-" in s.get("with", {}).get("name", "")]
        assert len(reports) == 1
        [report] = reports
        assert job["steps"].index(report) == job["steps"].index(step) + 1
        assert report["id"] == "invitation-evidence" and not report.get("continue-on-error")
        assert report["if"] == "${{ !cancelled() && steps.invitation-delivery-pg.outcome == 'success' }}"
        assert report["uses"].startswith("actions/upload-artifact@")
        assert report["with"] == {
            "name": "kaname-invitation-pg-${{ github.sha }}",
            "path": "${{ runner.temp }}/kaname-invitation-pg.json",
            "if-no-files-found": "error",
            "retention-days": 7,
        }
        invitation_steps.append(step)

    fallback, receiver = invitation_steps
    assert fallback["if"] == (
        "${{ matrix.half == 'entry' && !inputs.operator_only && needs.changes.outputs.full != 'true' && "
        "!contains(fromJSON(needs.changes.outputs.jobs || '[]'), 'operator-kind') }}"
    )
    [registration] = [step for step in own["steps"] if step.get("id") == "registration-and-locks"]
    assert own["steps"].index(registration) < own["steps"].index(fallback)

    [checkout] = [step for step in steps if step.get("id") == "checkout-source"]
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"]["ref"] == "${{ github.sha }}" and not checkout.get("if")
    [go] = [step for step in steps if step.get("id") == "invitation-go"]
    assert go["if"] == (
        "${{ !cancelled() && inputs.own_invitation_postgres && matrix.profile == 'external-csi' && "
        "steps.checkout-source.outcome == 'success' }}"
    )
    assert go["uses"].startswith("actions/setup-go@")
    assert go["with"] == {"go-version-file": "go.mod", "cache": False}
    [images] = [step for step in steps if step.get("id") == "invitation-images"]
    assert images["if"] == "${{ !cancelled() && steps.invitation-go.outcome == 'success' }}"
    assert images["run"].splitlines()[0] == (
        "bash .github/scripts/preload-test-images.sh postgres:16-alpine testcontainers/ryuk:0.14.0"
    )
    [cleanup] = [step for step in steps if "operator/test/kind/platform.sh delete" in step.get("run", "")]
    assert receiver["if"] == "${{ !cancelled() && steps.invitation-images.outcome == 'success' }}"
    assert all(not step.get("continue-on-error") for step in (checkout, go, images))
    assert steps.index(cleanup) < steps.index(go) < steps.index(images) < steps.index(receiver)
    return fallback, receiver, go, images


def required_redistributed_postgres_routes(newman, operator):
    own = newman["jobs"]["chart-own"]
    kind = operator["jobs"]["kubernetes"]
    steps = kind["steps"]
    assert kind["strategy"]["matrix"] == {"profile": ["cnpg", "cnpg-ha", "external", "external-csi"]}
    assert [row["half"] for row in own["strategy"]["matrix"]["include"]] == ["entry", "keys"]

    [cleanup] = [step for step in steps if step.get("id") == "delete-kind"]
    assert cleanup["if"] == "${{ always() && env.KUBECONFIG != '' }}"
    assert cleanup["run"] == 'operator/test/kind/platform.sh delete "$KANAME_KIND_CLUSTER" "$KUBECONFIG"'
    required_invitation_routes(newman, operator)
    [go] = [step for step in steps if step.get("id") == "own-postgres-go"]
    assert go["if"] == (
        "${{ !cancelled() && inputs.own_invitation_postgres && "
        "(matrix.profile == 'external' || (matrix.profile == 'cnpg-ha' && !inputs.supplemental_p12)) && "
        "steps.checkout-source.outcome == 'success' && steps.delete-kind.outcome == 'success' }}"
    )
    assert go["uses"].startswith("actions/setup-go@")
    assert go["with"] == {"go-version-file": "go.mod", "cache": False}
    [images] = [step for step in steps if step.get("id") == "own-postgres-images"]
    assert images["if"] == "${{ !cancelled() && steps.own-postgres-go.outcome == 'success' }}"
    assert images["run"].splitlines() == [
        "bash .github/scripts/preload-test-images.sh postgres:16-alpine testcontainers/ryuk:0.14.0",
        'df -h "$RUNNER_TEMP"',
    ]
    assert steps.index(cleanup) < steps.index(go) < steps.index(images)
    assert all(not step.get("continue-on-error") for step in (cleanup, go, images))

    routes = {"delete-kind": cleanup, "own-postgres-go": go, "own-postgres-images": images}
    for step_id in ("delivery-transition-pg", "role-output-pg"):
        fallback = required_postgres_step(own, step_id, ENTRY_POSTGRES_FALLBACK, 10)
        receiver = required_postgres_step(kind, step_id, EXTERNAL_POSTGRES_ROUTE, 10)
        assert fallback["name"] == receiver["name"]
        assert steps.index(images) < steps.index(receiver)
        routes[f"{step_id}-fallback"] = fallback
        routes[f"{step_id}-receiver"] = receiver
    return routes


def test_redistributed_postgres_use_existing_jobs_and_cleanup(invitation_workflows):
    required_redistributed_postgres_routes(*invitation_workflows)


@pytest.mark.parametrize("target,field,value", [
    ("delivery-transition-pg-fallback", "if", "matrix.half == 'entry'"),
    ("delivery-transition-pg-receiver", "if", EXTERNAL_POSTGRES_ROUTE.replace("'external'", "'cnpg-ha'")),
    ("role-output-pg-fallback", "if", ENTRY_POSTGRES_FALLBACK.replace(
        "!inputs.operator_only && ", "",
    )),
    ("role-output-pg-receiver", "continue-on-error", True),
    ("own-postgres-go", "if", "${{ !cancelled() }}"),
    ("own-postgres-go", "if", "${{ !cancelled() && !inputs.supplemental_p12 }}"),
    ("own-postgres-go", "with", {"go-version-file": "operator/go.mod", "cache": False}),
    ("own-postgres-images", "run", "docker pull postgres:16-alpine"),
    ("own-postgres-images", "if", None),
    ("delete-kind", "run", "true"),
])
def test_redistributed_postgres_reject_partial_routes(invitation_workflows, target, field, value):
    newman, operator = deepcopy(invitation_workflows)
    routes = required_redistributed_postgres_routes(newman, operator)
    routes[target][field] = value
    with pytest.raises(AssertionError):
        required_redistributed_postgres_routes(newman, operator)


@pytest.mark.parametrize("step_id", POSTGRES_SCRIPTS)
@pytest.mark.parametrize("sha", [None, "", "1" * 40])
def test_redistributed_postgres_reject_wrong_revision_before_running(tmp_path, step_id, sha):
    git = tmp_path / "git"
    git.write_text("#!/bin/sh\nprintf '%s\\n' " + "2" * 40 + "\n")
    git.chmod(0o700)
    for name in ("go", "python3"):
        sentinel = tmp_path / name
        sentinel.write_text('#!/bin/sh\ntouch "$RUNNER_TEMP/ran"\nexit 1\n')
        sentinel.chmod(0o700)
    env = dict(os.environ, RUNNER_TEMP=str(tmp_path),
               PATH=f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    env.pop("GITHUB_SHA", None)
    if sha is not None:
        env["GITHUB_SHA"] = sha
    result = subprocess.run(["bash", POSTGRES_SCRIPTS[step_id]], cwd=ROOT, env=env, capture_output=True, timeout=10)
    assert result.returncode == 1 and not (tmp_path / "ran").exists()


def required_invitation_program(program):
    body = program.split("\n\n", 1)[1].strip().splitlines()
    assert body[:11] == [
        "set -euo pipefail", "umask 077",
        "checkout=$(git rev-parse --verify HEAD)",
        "[[ $checkout =~ ^[0-9a-f]{40}$ ]]",
        "if [[ ${GITHUB_ACTIONS:-} == true || -n ${GITHUB_SHA:-} ]]; then",
        '  test "$checkout" = "${GITHUB_SHA:?}"',
        "fi",
        'export GITHUB_SHA="$checkout"',
        'report="${RUNNER_TEMP:?}/kaname-invitation-pg.json"',
        "[[ ! -e $report && ! -L $report ]]",
        "python3 -B -m unittest discover -s tests/newman/scripts -p invitation_cases_test.py",
    ]
    assert body[-5:] == [
        "pattern=$(python3 tests/newman/scripts/invitation_cases.py --pattern)",
        'test -n "$pattern"',
        'go test -count=1 -timeout=17m -json ./internal/repo/kaname/pg -run "$pattern" |',
        '  python3 tests/newman/scripts/invitation_cases.py |',
        '  tee "$report"',
    ]
    assert 'go test -count=1 -timeout=3m -v "$pkg" -run "^($pattern)$" >"$log" 2>&1' in program
    assert 'grep -Fq -- "--- PASS: $name (" "$log"' in program and "'--- SKIP:'" in program
    assert any("TestHumanAdmissionCeremonyChainRejectsBypasses TestPersonalBootstrapDeadlineRequiresClockAndRollback" in line
               for line in body if line.startswith("check_unit ./internal/repo/kaname/pg "))
    assert any("TestAdmissionUseCasesPreserveTerminalOutcome TestRecovery_A458_InvalidInvitationRollsTheClaimBackAndKeepsTheCode TestConfirmVerificationQueuesInvitedOwnerBeforeCommit" in line
               for line in body if line.startswith("check_unit ./internal/apps/kaname/api/humansession "))
    assert "check_unit ./cmd/kaname TestHookLaneLeavesReconciliationToTheQueue" in program
    assert "TestAsyncHookLaneGateRejectsReintroducedReconciliation TestQueuedBindingSizeWiringRejectsAMuteWorker" in program


def test_invitation_delivery_uses_original_jobs(invitation_workflows):
    required_invitation_routes(*invitation_workflows)
    required_invitation_program((ROOT / INVITATION_SCRIPT).read_text())
    workflows = ROOT / ".github/workflows"
    build = yaml.safe_load((workflows / "kaname-operator-images.yml").read_text())
    steps = build["jobs"]["build"]["steps"]
    sha = "a9a4d54432392167bc4f2625f182bfb67928bbe0"
    assert build["env"]["KANAME_INVITATION_PRODUCT_SHA"] == sha
    for name in ("port-forward-test.sh", "pg-invitation-test.sh", "invitation-image-test.sh", "previous-image.sh build invitation"):
        [step] = [s for s in steps if f"bash operator/test/kind/{name}" in s.get("run", "").splitlines()]
        assert not step.get("if") and not step.get("continue-on-error")
    _, kind = invitation_workflows
    [transition] = [s for s in kind["jobs"]["kubernetes"]["steps"]
                    if "operator/test/kind/product.sh invitation-upgrade" in s.get("run", "")]
    assert transition["env"]["KANAME_INVITATION_PRODUCT_SHA"] == sha
    assert transition["run"].splitlines()[:3] == [
        "bash operator/test/kind/previous-image.sh load invitation",
        'export KANAME_INVITATION_PRODUCT_IMAGE="kaname:$KANAME_INVITATION_PRODUCT_SHA"',
        'kind load docker-image --name "$KANAME_KIND_CLUSTER" "$KANAME_INVITATION_PRODUCT_IMAGE"',
    ]


@pytest.mark.parametrize("target, key, value", [
    ("fallback", "if", "${{ false }}"),
    ("fallback", "if", "matrix.half == 'entry'"),
    ("fallback", "run", "true"),
    ("receiver", "if", "${{ false }}"),
    ("receiver", "continue-on-error", True),
    ("receiver", "env", {"KANAME_REQUIRE_INTEGRATION": "0"}),
    ("go", "if", "${{ inputs.own_invitation_postgres }}"),
    ("go", "with", {"go-version-file": "operator/go.mod", "cache": False}),
    ("images", "run", "true"),
    ("caller", "own_invitation_postgres", False),
])
def test_invitation_wiring_rejects_incomplete_runs(invitation_workflows, target, key, value):
    newman, operator = deepcopy(invitation_workflows)
    fallback, receiver, go, images = required_invitation_routes(newman, operator)
    targets = dict(fallback=fallback, receiver=receiver, go=go, images=images,
                   caller=newman["jobs"]["operator-kind"]["with"])
    targets[target][key] = value
    with pytest.raises(AssertionError):
        required_invitation_routes(newman, operator)


@pytest.mark.parametrize("old, new", [
    ("set -euo pipefail", "true"),
    ('test "$checkout" = "${GITHUB_SHA:?}"', "true"),
    ('export GITHUB_SHA="$checkout"', "true"),
    ('[[ ! -e $report && ! -L $report ]]', "true"),
    ('tee "$report"', "cat"),
    ("python3 -B -m unittest discover -s tests/newman/scripts -p invitation_cases_test.py", "true"),
    (' -run "$pattern"', " -run '^TestNonexistent$'"),
    ("  python3 tests/newman/scripts/invitation_cases.py", "  cat"),
])
def test_invitation_program_rejects_incomplete_runs(old, new):
    program = (ROOT / INVITATION_SCRIPT).read_text()
    with pytest.raises(AssertionError):
        required_invitation_program(program.replace(old, new))


@pytest.mark.parametrize("route", ["fallback", "receiver"])
@pytest.mark.parametrize("change", ["missing", "duplicate", "disabled", "wrong-path", "wrong-sha", "optional"])
def test_invitation_evidence_is_required_for_both_routes(invitation_workflows, route, change):
    newman, operator = deepcopy(invitation_workflows)
    job = newman["jobs"]["chart-own"] if route == "fallback" else operator["jobs"]["kubernetes"]
    steps = job["steps"]
    [report] = [step for step in steps if step.get("id") == "invitation-evidence"]
    if change == "missing":
        steps.remove(report)
    elif change == "duplicate":
        steps.append(deepcopy(report))
    elif change == "disabled":
        report["if"] = "${{ false }}"
    elif change == "wrong-path":
        report["with"]["path"] = "${{ runner.temp }}/*.json"
    elif change == "wrong-sha":
        report["with"]["name"] = "kaname-invitation-pg-latest"
    else:
        report["with"]["if-no-files-found"] = "warn"
    with pytest.raises(AssertionError):
        required_invitation_routes(newman, operator)


@pytest.mark.parametrize("condition", ["mismatch", "missing-sha", "existing", "dangling-link"])
def test_invitation_rejects_wrong_revision_or_stale_file_before_running(tmp_path, condition):
    checkout = subprocess.check_output(["git", "rev-parse", "--verify", "HEAD"], cwd=ROOT, text=True).strip()
    report = tmp_path / "kaname-invitation-pg.json"
    sha = checkout
    if condition == "mismatch":
        sha = ("1" if checkout[0] == "0" else "0") + checkout[1:]
    elif condition == "missing-sha":
        sha = ""
    elif condition == "existing":
        report.write_bytes(b"stale")
    else:
        report.symlink_to(tmp_path / "missing")
    sentinel = tmp_path / "python3"
    sentinel.write_text('#!/bin/sh\ntouch "$RUNNER_TEMP/ran"\nexit 1\n')
    sentinel.chmod(0o700)
    env = dict(os.environ, GITHUB_SHA=sha, GITHUB_ACTIONS="true", RUNNER_TEMP=str(tmp_path),
               PATH=f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    result = subprocess.run(["bash", INVITATION_SCRIPT], cwd=ROOT, env=env, capture_output=True, timeout=10)
    assert result.returncode != 0 and not (tmp_path / "ran").exists()
    if condition == "existing":
        assert report.read_bytes() == b"stale"
    else:
        assert not report.exists()
        assert report.is_symlink() == (condition == "dangling-link")


def test_restored_project_generations_straddle_invitation_activation():
    source = (ROOT / "operator/test/kind/pg-restore.sh").read_text()
    lines = source.replace("\\\n", " ").splitlines()
    steps = [line.split() for line in lines if line.strip().startswith((
        "pg_recovery_account_create_restore ", "pg_invitation_restored_account ", "pg_project_readers "))]
    assert [step[0] for step in steps] == ["pg_recovery_account_create_restore", "pg_project_readers",
                                            "pg_invitation_restored_account", "pg_project_readers"]
    assert [step[-1] for step in steps if step[0] == "pg_project_readers"] == ["restore_c07", "restore_i06"]


PROJECT_PG_CASES = {
    name: BINDING_VERIFICATION_CASES[name]
    for name in ("TestProjectReadConcurrentWithdrawal", "TestBindingProjectBirthRequiresFreshSnapshot")
}


def project_checks_in_registration(job):
    step, = [s for s in job["steps"] if s.get("id") == "binding-registration-pg"]
    assert step["if"] == "env.KANAME_P12_EXPERIMENT == '' && matrix.half == 'keys'"
    assert step["timeout-minutes"] == 12
    assert step["env"]["KANAME_REQUIRE_INTEGRATION"] == "1"
    assert not step.get("continue-on-error")
    command = "bash .github/scripts/binding-project-checks.sh &"
    lines = step["run"].strip().splitlines()
    assert lines[0] == "set -euo pipefail"
    assert lines.count(command) == 1
    assert lines[lines.index(command) + 1] == "project_pid=$!"
    assert lines[-1] == 'wait "$project_pid"'
    assert lines.index(command) < next(i for i, line in enumerate(lines) if "TestBindingStage" in line)
    return {**step, "run": (ROOT / ".github/scripts/binding-project-checks.sh").read_text()}


@pytest.mark.parametrize("before", [
    "bash .github/scripts/binding-project-checks.sh &", "project_pid=$!", 'wait "$project_pid"',
])
def test_binding_verification_requires_project_checks(own_job, before):
    mutated = deepcopy(own_job)
    step, = [s for s in mutated["steps"] if s.get("id") == "binding-registration-pg"]
    step["run"] = step["run"].replace(before, "true")
    with pytest.raises(AssertionError):
        project_checks_in_registration(mutated)


def required_binding_verification_step(job):
    steps = job["steps"]
    candidates = [step for step in steps if step.get("id") == "binding-verification-pg"]
    assert len(candidates) == 1, "chart-own must execute V01–V06 in one dedicated step"
    step = candidates[0]
    assert step.get("if") == "env.KANAME_P12_EXPERIMENT == '' && matrix.half == 'keys'"
    assert not step.get("continue-on-error")
    assert step.get("timeout-minutes") == 13
    assert step["env"]["KANAME_REQUIRE_INTEGRATION"] == "1"
    [postgres] = [item for item in steps if "TestBindingWorkersActiveActive" in item.get("run", "")]
    [history] = [item for item in steps if "stand-operator.sh verify-binding-history" in item.get("run", "")]
    assert steps.index(postgres) < steps.index(step) < steps.index(history)
    return step


def test_binding_verification_job_requires_the_keys_step(own_job):
    required_binding_verification_step(own_job)


@pytest.mark.parametrize("mutation", ["deleted", "never-runs", "supplemental-runs", "continues-on-error"])
def test_binding_verification_wiring_rejects_disabled_checks(own_job, mutation):
    mutated = deepcopy(own_job)
    step = required_binding_verification_step(mutated)
    if mutation == "deleted":
        mutated["steps"].remove(step)
    elif mutation == "never-runs":
        step["if"] += " && false"
    elif mutation == "supplemental-runs":
        step["if"] = "matrix.half == 'keys'"
    else:
        step["continue-on-error"] = True
    with pytest.raises(AssertionError):
        required_binding_verification_step(mutated)


@pytest.mark.parametrize("verdict, test_name", [
    ("complete", None),
    ("nested-skip", "TestBindingVerificationSharedBudget/local/extra"),
    ("missing", "TestBindingProjectInviteConfirmationV3/invite_activation"),
    ("missing", "TestOrdinaryInviteRetriesWithReservedFullPolicyCensus"),
    ("missing", "TestOrdinaryInviteSharedActiveRecipients/Gen1/recipient-1"),
    ("wrong-log", "TestOrdinaryInviteSharedActiveRecipients/FULL/recipient-2"),
    ("nested-skip", "TestOrdinaryInviteSharedActiveRecipients/FULL/extra"),
    ("nested-skip", "TestOrdinaryInviteRetriesWithReservedFullPolicyCensus/extra"),
    ("nested-skip", "TestBindingProjectAccountCreateKeepsIndependentSweep/FULL/extra"),
    ("go-failed", "TestBindingVerificationSharedBudget"),
    ("go-failed", "TestBindingTargetProjectSharedBudget"),
    ("go-failed", "TestBindingVerificationWitnessUpdateShape"),
    ("wrong-log", "TestBindingVerificationSharedBudget/local"),
    ("wrong-log", "TestBindingVerificationWitnessUpdateShape/no_rows"),
    ("missing", "TestBindingVerificationSharedBudget"),
    ("missing", "TestBindingVerificationMigrationDrift/historical-grant-option/down"),
    ("missing", "TestBindingAccountCreateMigrationWithoutReverseIndex"),
    ("missing", "TestBindingAccountCreateMigrationWithoutReverseIndex/mirror"),
    ("missing", "TestBindingAccountCreateIndexDriftAtEntry/collation"),
    ("missing", "TestBindingAccountCreateIndexDriftAtEntry/opclass"),
    ("missing", "TestBindingDeltaCapabilityBudget/project/one_row_short"),
    ("missing", "TestBindingDeltaCapabilityBudget/empty-account/one_read_short"),
    ("missing", "TestBindingDeltaCapabilityBudget/empty-account/retained_storage"),
    ("missing", "TestBindingProjectAccountCreateKeepsIndependentSweep/FULL/inline_owner"),
    ("missing", "TestBindingProjectKindAckOrigins/different_transaction"),
    ("missing", "TestBindingRestoredP8Obligations/self-consistent_smaller_pass"),
    ("nested-skip", "TestBindingRestoredP8Obligations/missing_receipt"),
    ("missing", "TestBindingInviteConfirmationProducer/completed_activation"),
    ("missing", "TestBindingInviteConfirmationMigrationErrors/missing-internal-function"),
    ("missing", "TestBindingInviteConfirmationMigrationErrors/execute-revoked"),
    ("missing", "TestBindingProjectBirthSharesRegistrationContinuationBudget/registration_and_confirmation"),
    ("missing", "TestBindingProjectBirthRequiresFreshSnapshot/creator_dependency/unchanged"),
    ("missing", "TestBindingProjectBirthRequiresFreshSnapshot/expired_at_commit/live_lease"),
    ("missing", "TestBindingAccountCreateMigrationRoundTrip/missing-verifier/same_claim_v3"),
    ("missing", "TestBindingAccountCreateMigrationRoundTrip/wrong-index-class/same_claim_v3"),
    ("missing", "TestBindingAccountCreateMigrationRoundTrip/old-publisher/same_claim_v3"),
    ("missing", "TestBindingAccountCreateMigrationRoundTrip/complete_down_v2"),
    ("missing", "TestBindingAccountCreateJournalContention/advisory-slot/occupied"),
    ("missing", "TestBindingAccountCreateJournalContention/advisory-slot/free"),
    ("wrong-binary", "TestBindingAccountCreateMigrationRoundTrip"),
    ("wrong-target", "TestBindingPublicationFullMigrationRoundTrip"),
    ("missing-target", "TestBindingAccountCreateMigrationRoundTrip"),
    ("missing", "TestBindingProjectPublicationWitnessByWriterContract/full"),
    ("missing", "TestBindingFullPublicationRefusesIntersectingDependencies/shared_group"),
    *(("missing", name) for parent, children in BINDING_PROJECTION_CASES.items()
      for name in (parent, *(f"{parent}/{child}" for child in children.split()))),
    *(("missing", name) for parent, children in TARGET_PROJECT_CASES.items()
      for name in (parent, *(f"{parent}/{child}" for child in children.split()))),
    ("missing", "TestHistoricalMigrationBaselineEligibility"),
    ("missing", "TestHistoricalMigrationBaselineIsolation/isolated-clones"),
    ("go-failed", "TestProjectReadConcurrentWithdrawal"),
    ("go-failed", "TestBindingProjectBirthRequiresFreshSnapshot"),
    ("nested-skip", "TestProjectReadConcurrentWithdrawal/FULL/ArmNames/account-8"),
    ("wrong-log", "TestProjectReadConcurrentWithdrawal/Gen1/ArmAnchor/account-1"),
    ("wrong-log", "TestBindingWithdrawalRetryCapacity/one_or_two_seats"),
    ("nested-skip", "TestBindingProjectAdmissionProtocol/FULL/RoleChangesAfterDiscovery"),
    ("nested-skip", "TestBindingProjectAdmissionProtocol/FULL/ArmNames/sample-1"),
    ("wrong-log", "TestBindingProjectAdmissionProtocol/Gen1/ArmAnchor/sample-1"),
    ("nested-skip", "TestBindingTargetProjectChanges/owner-moves"),
    ("wrong-log", "TestBindingTargetProjectClaim/names/steady"),
    ("missing", "TestBindingTargetProjectClaim/writer_post_commit"),
    ("missing", "TestBindingTargetProjectClaim/writer_queue"),
    ("wrong-log", "TestBindingTargetProjectClaim/writer_queue"),
    ("nested-skip", "TestBindingTargetProjectClaim/writer_post_commit/extra"),
    ("nested-skip", "TestBindingTargetProjectSQLMigration/gen1/down"),
    ("wrong-log", "TestBindingTargetProjectSQLMigration/gen1/up"),
    ("nested-skip", "TestBindingProjectRejectedProjection/v5_continues/steady"),
    ("nested-skip", "TestBindingProjectionBudget/projection-one-read-short"),
    ("wrong-log", "TestBindingProjectRejectedProjection/v4_conflicts/first"),
    ("wrong-log", "TestBindingProjectionRollback/before-writer"),
])
def test_binding_verification_step_requires_real_pass_lines(own_job, tmp_path, verdict, test_name):
    step = required_binding_verification_step(own_job)
    if verdict == "complete" or (test_name or "").split("/")[0] in PROJECT_PG_CASES:
        path = tmp_path / "project"
        path.mkdir()
        exercise_pg_groups(project_checks_in_registration(own_job), path, PROJECT_PG_CASES,
                           verdict, test_name, "12m", 1)
        if verdict != "complete":
            return
    remaining = {name: cases for name, cases in BINDING_VERIFICATION_CASES.items() if name not in PROJECT_PG_CASES}
    result, groups = exercise_pg_groups(step, tmp_path, remaining, verdict, test_name, "12m", 3)
    if verdict in ("wrong-binary", "wrong-target", "missing-target"):
        assert "C06" in result.stderr
    target, = [group for group in groups if "TestBindingTargetProjectClaim" in group]
    assert set(target) == TARGET_PROJECT_CASES.keys() | {
        "TestBindingVerificationMigrationLiveConsumer",
        "TestBindingVerificationMigrationRoundTrip",
        "TestBindingVerificationLateIntervalAtEpochLock",
    }
    left, right = sorted((group for group in groups if group is not target),
                         key=lambda cases: "TestBindingVerificationSharedBudget" in cases)
    assert "TestBindingProjectAdmissionProtocol" in right
    assert set(PROJECT_PG_CASES).isdisjoint(left + right + target)
    assert "TestBindingWithdrawalRetryCapacity" in right
    assert "TestOrdinaryInviteSharedActiveRecipients" in right
    assert "TestOrdinaryInviteRetriesWithReservedFullPolicyCensus" in left
    assert "TestBindingVerificationWitnessUpdateShape" in left
    assert "TestBindingProjectAccountCreateKeepsIndependentSweep" in left
    assert set(left) & BINDING_PROJECTION_CASES.keys() == {
        "TestBindingProjectRejectedProjection", "TestBindingProjectionCapability",
    }
    if verdict == "go-failed":
        statuses = "7, 0 and 0" if test_name in left else "0, 7 and 0" if test_name in right else "0, 0 and 7"
        assert f"exit codes {statuses}" in result.stdout
    if verdict in ("missing", "wrong-log"):
        assert f"Нет PASS для {test_name}" in result.stderr
    if verdict == "nested-skip":
        assert "содержат пропуск" in result.stderr


@pytest.mark.parametrize("verdict, test_name", [
    ("complete", None),
    ("go-failed", "TestBindingClaimMigrationRoundTrip"),
    ("go-failed", "TestBindingStageSessionCleanup"),
    ("missing", "TestBindingStageCommandSpoolOrdinals"),
    ("missing", "TestBindingStageCommandSpoolAdvanceOnlyOnSuccess"),
    ("missing", "TestBindingStageSpoolVerifierColumnGrants"),
    ("missing", "TestBindingStageSpoolVerifierColumnGrants/command_batches_and_rollback"),
    ("wrong-log", "TestBindingStageSpoolVerifierColumnGrants/split_roles"),
    ("missing", "TestBindingStageSpoolVerifierColumnGrants/split_roles/empty"),
    ("wrong-log", "TestBindingStageSpoolVerifierColumnGrants/same_owner/commands"),
    ("missing", "TestBindingStageSpoolVerifierColumnGrants/broad_default_grants/empty"),
    ("nested-skip", "TestBindingObservationsUpgradeGrants/extra"),
    ("nested-skip", "TestBindingWorkActiveActive/extra"),
    ("wrong-log", "TestBindingAccountCertificateMigration/down"),
    ("wrong-log", "TestBindingAccountCertificateCensus/previous/multi"),
    ("missing", "TestBindingAccountCertificateCensus/up/retired"),
    ("missing", "TestBindingAccountCertificateCensus/previous/empty"),
    ("wrong-log", "TestBindingAccountCertificateCensus/up/retained_group"),
    ("wrong-log", "TestBindingAccountCertificateReadiness/exports"),
    ("missing", "TestBindingAccountCertificateReadiness/installer"),
    ("wrong-log", "TestBindingStageSessionCleanup/reuse"),
    ("missing", "TestBindingStageSessionCleanup/cancel-during-reset"),
    ("missing", "TestBindingStageSessionCleanup/queued-empty"),
    ("wrong-log", "TestBindingStageSessionCleanup/queued-missing"),
    ("go-failed", "TestBindingAccountSessionScale"),
    ("missing", "TestBindingAccountSessionScale/up-3"),
    ("missing", "TestBindingAccountSessionScale/up-5/reuse-2"),
    ("wrong-log", "TestBindingAccountSessionScale/down-1/replace"),
    ("missing", "TestRoleCreateRestagesAfterForeignBindingEpoch/gen1"),
    ("wrong-log", "TestRoleCreateRestagesAfterForeignBindingEpoch/full"),
    ("missing", "TestRoleCreateRestagesAfterForeignBindingEpoch/full-local"),
    ("missing", "TestBindingFailedOriginHandoff"),
    ("wrong-log", "TestBindingFailedOriginHandoff"),
    ("missing", "TestBindingPassDiagnosticsMatchPublishedAcknowledgement"),
    ("missing", "TestBindingRegistrationCommitObserver/session-subtransaction"),
    ("missing", "TestBindingRegistrationCommitObserver/selector-role"),
    ("wrong-log", "TestBindingRegistrationCommitObserver/selector-role"),
    ("missing", "TestBindingRegistrationCommitObserver/root-waits"),
    ("missing", "TestBindingEmptyAccountMigrationReceiptAndRealWrite/damaged"),
    ("wrong-log", "TestBindingEmptyAccountMigrationReceiptAndRealWrite/down"),
    ("missing", "TestBindingEmptyAccountMigrationReceiptAndRealWrite/up-between-rr-reads"),
    ("missing", "TestBindingEmptyAccountMigrationReceiptAndRealWrite/down-between-rr-reads"),
    ("missing", "TestBindingEmptyAccountReceiptWaitAndTakeover"),
    ("missing", "TestBindingEmptyAccountFullTakeover"),
    ("missing", "TestBindingEmptyAccountSweepAfterPreparedWriteOnSameBackend"),
    ("missing", "TestBindingEmptyAccountFinalizeIsAtomicInSavepoint"),
    ("missing", "TestBindingEmptyAccountP8RepairsMissingTuple"),
    ("missing", "TestBindingEmptyAccountP8RepairsMissingTuple/missing-tuple"),
    ("missing", "TestBindingEmptyAccountP8RepairsMissingTuple/logical-restore-acl"),
    ("missing", "TestBindingEmptyAccountP8RepairsMissingTuple/logical-restore-acl/source"),
    ("missing", "TestBindingEmptyAccountP8RepairsMissingTuple/logical-restore-acl/restored"),
    ("missing", "TestReconcileAttemptsMigrationRoundTrip"),
    ("missing", "TestBindingWorkersActiveActive"),
])
def test_active_active_pg_waits_for_both_databases(own_job, tmp_path, verdict, test_name):
    step, = (s for s in own_job["steps"] if "TestBindingWorkActiveActive" in s.get("run", ""))
    # Exercise the entire PostgreSQL part with the actual shell checks.
    script = "cases=(" + step["run"].split("cases=(", 1)[1]
    names = script.split("cases=(", 1)[1].split(")", 1)[0].split()
    cases = dict.fromkeys(names, "")
    assert len(cases) == len(names)
    cases.update({
        "TestRoleGen1EnrolledWriterPublicCreateUpdate": "verified-creation-history",
        "TestBindingAccountSessionScale": " ".join(
            f"{size}{trial}" for size in ("start-1", "up-3", "up-5", "down-3", "down-1")
            for trial in ("", "/first", "/reuse-1", "/reuse-2", "/reuse-3", "/replace")
        ),
        "TestRoleCreateRestagesAfterForeignBindingEpoch": "gen1 full full-local",
        "TestBindingStageSpoolVerifierColumnGrants": (
            "split_roles command_batches_and_rollback same_owner broad_default_grants "
            "split_roles/commands split_roles/empty same_owner/commands same_owner/empty "
            "broad_default_grants/commands broad_default_grants/empty"
        ),
        "TestBindingStageSessionCleanup": "reuse reset-error reset-timeout cancel-during-reset commit-error early-return queued-empty queued-missing",
        "TestBindingEmptyAccountMigrationReceiptAndRealWrite": "up-between-rr-reads down-between-rr-reads real-write empty down re-up damaged",
        "TestBindingEmptyAccountP8RepairsMissingTuple": (
            "missing-tuple logical-restore-acl logical-restore-acl/source logical-restore-acl/restored"),
        "TestBindingRegistrationCommitObserver": "rollback delivery other-transaction session-subtransaction audit-subtransaction duplicate async selector-role root-waits",
        "TestBindingStageOneSlotAndSaturatedPoolCompleteOrCancelWithoutLeaks":
            "one-slot two-saturated-slots cancel-saturated-slots",
        "TestBindingStageIndependentAccountsDoNotUpgradeGlobalEpoch": "cluster_split_signed cluster_split_compatibility",
        "TestBindingAccountCertificateMigration": "previous up down re-up",
        "TestBindingAccountCertificateCensus": " ".join(
            f"{phase}{case}" for phase in ("previous", "up")
            for case in ("", "/multi", "/retired", "/empty", "/retained_group")
        ),
        "TestBindingAccountCertificateReadiness": "storage exports installer",
        "TestBindingOriginalProjectPopulation": "sweep converge claimed_sweep claimed_sweep_with_account_create kind_project_ack",
        "TestBindingClaimFencesApplication": "staged legacy",
        "TestExpiryAttemptsShareAndFenceWithdrawal": "staged legacy",
        "TestOAuthQuotaActiveActive": "replicas=1 replicas=3 replicas=5",
    })
    result, groups = exercise_pg_groups(dict(step, run=script), tmp_path, cases, verdict, test_name, "14m", 2)
    schema, runtime = sorted(groups, key=lambda cases: "TestBindingStageSessionCleanup" in cases)
    assert "TestBindingEmptyAccountMigrationReceiptAndRealWrite" in schema
    assert "TestBindingEmptyAccountReceiptWaitAndTakeover" in runtime
    assert "TestBindingEmptyAccountSweepAfterPreparedWriteOnSameBackend" in runtime
    assert "TestBindingAccountCertificateMigration" in schema
    assert "TestBindingAccountCertificateReadiness" in schema
    assert "TestBindingAccountCertificateCensus" in schema
    assert "TestBindingFailedOriginHandoff" in runtime
    assert "TestBindingWorkersActiveActive" in runtime
    assert "TestBindingAccountSessionScale" in runtime
    if verdict == "go-failed":
        statuses = "7 and 0" if test_name in schema else "0 and 7"
        assert f"exit codes {statuses}" in result.stdout


def exercise_pg_groups(step, tmp_path, cases, verdict, test_name, timeout, processes):
    go = tmp_path / "go"
    go.write_text(f"#!{sys.executable} -B\n" + """\
import json
import os
from pathlib import Path
import re
import sys
import time

temp = Path(os.environ["RUNNER_TEMP"])
fixture = json.loads((temp / "fixture.json").read_text())
pattern = re.compile(sys.argv[-1])
(temp / f"go-args-{os.getpid()}").write_text(json.dumps(sys.argv[1:]))

# Every group must start before any group can report a result.
deadline = time.monotonic() + 5
while len(list(temp.glob("go-args-*"))) < fixture["processes"]:
    if time.monotonic() >= deadline:
        sys.exit("Expected concurrent go test processes")
    time.sleep(0.01)

verdict, target = fixture["verdict"], fixture["target"]
for test, scope, series in (
    ("TestBindingAccountCreateMigrationRoundTrip", "create", (
        ("initial", 20261228044314), ("up", 20261228044317), ("down", 20261228044314), ("re-up", 20261228044317),
        ("complete-down", 20261228044314), ("publication-down", 20261228044311),
        ("publication-re-up", 20261228044314), ("complete-re-up", 20261228044317))),
    ("TestBindingPublicationFullMigrationRoundTrip", "publication", (
        ("initial", 20261228044311), ("up", 20261228044314), ("down", 20261228044311), ("re-up", 20261228044314))),
):
    if not pattern.fullmatch(test):
        continue
    for phase, version in series:
        if test == target and phase == "down":
            if verdict == "missing-target":
                continue
            if verdict == "wrong-target":
                version = 20261228044317
        digest = ("b" if test == target and verdict == "wrong-binary" else "a") * 64
        print(f"    history.go:42: C06 scope={scope} phase={phase} goose={version} binary_sha256={digest}")
for name in fixture["names"]:
    selected = pattern.fullmatch(name.split("/")[0]) is not None
    if verdict == "wrong-log" and name == target:
        selected = not selected
    if selected:
        if verdict == "missing" and name == target:
            name += "_similar"
        indent = "    " * name.count("/")
        print(f"{indent}--- PASS: {name} (0.00s)")
if target is not None and pattern.fullmatch(target.split("/")[0]):
    if verdict == "nested-skip":
        print(f"        --- SKIP: {target} (0.00s)")
    if verdict == "go-failed":
        sys.exit(7)
""")
    go.chmod(0o755)
    names = [
        name for parent, children in cases.items()
        for name in (parent, *(f"{parent}/{child}" for child in children.split()))
    ]
    (tmp_path / "fixture.json").write_text(json.dumps({
        "names": names, "verdict": verdict, "target": test_name, "processes": processes,
    }))

    result = subprocess.run(
        ["bash"], input=step["run"], text=True, capture_output=True, cwd=ROOT, timeout=20,
        env={**os.environ, **step["env"], "RUNNER_TEMP": str(tmp_path),
             "PATH": f"{tmp_path}:{os.environ['PATH']}"},
    )
    expected = {"complete": 0, "go-failed": 7}.get(verdict, 1)
    assert result.returncode == expected, (result.stdout, result.stderr)
    invocations = list(tmp_path.glob("go-args-*"))
    assert len(invocations) == processes
    case_lists = []
    for invocation in invocations:
        *options, pattern = json.loads(invocation.read_text())
        assert options == ["test", "-count=1", f"-timeout={timeout}", "-v", "./internal/repo/kaname/pg", "-run"]
        assert pattern.startswith("^(") and pattern.endswith(")$")
        case_lists.append(pattern[2:-2].split("|"))
    assert all(group and all(group) for group in case_lists)
    selected = [name for group in case_lists for name in group]
    assert len(selected) == len(set(selected)) == len(cases)
    assert set(selected) == cases.keys()
    return result, case_lists


@pytest.mark.parametrize("profile,action,required", [
    ("cnpg", "legacy-upgrade", ("K07 Kind cnpg signing legacy", "R01 Kind legacy response review")),
    ("cnpg", "mixed-version", ("K07 Kind cnpg signing compatible", "R07 Kind compatible response review")),
    ("cnpg-ha", "test", ("K07 Kind cnpg-ha signing pod-stop", "K07 Kind cnpg-ha signing primary-failover",
                         "R07 Kind cnpg-ha response review")),
    ("external", "test", ("K07 Kind external signing restore", "R07 Kind external response review")),
])
def test_kind_requires_each_checked_transition_once(profile, action, required, tmp_path):
    sha = "a" * 40
    # The verifier reads the schema from the requested revision. Use a fixed
    # tree for this synthetic revision rather than the checkout's HEAD.
    manifest = tmp_path / "manifest"
    prefix = [(f"{index:014}_fixture.sql", "0" * 40) for index in range(1, 198)]
    suffix = [
        ("20261228044256_binding_verification_delta.sql", "0" * 40),
        ("20261228044259_invitation_delivery.sql", "c1070c95147c1ab0d45eb74001fb4b09d2396191"),
        ("20261228044302_registration_order.sql", "f5746e49d5a39cbef763f3d280a929c998ace6dd"),
        ("20261228044305_registration_carrier.sql", "41bd46ba2734348e6823e0f33e4c5f2f62c1863e"),
        ("20261228044308_bearer_letter_retention.sql", "2732906497332dcc49a7d488ae2a2a191ebec52c"),
        ("20261228044311_role_output_reservation.sql", "faa2873a0056bfd3ae8712f563dfc6daa837609f"),
        ("20261228044314_binding_publication_full.sql", "3" * 40),
        ("20261228044317_binding_account_create_delta.sql", "4" * 40),
        ("20261228044320_binding_invite_confirmation_delta.sql", "5" * 40),
        ("20261228044323_binding_account_certificate.sql", "6" * 40),
    ]
    manifest.write_text("".join(f"100644 blob {blob}\t{name}\n" for name, blob in prefix + suffix))
    git = tmp_path / "git"
    git.write_text(
        '#!/usr/bin/env bash\n'
        '[[ $# == 4 && $1 == -C && $3 == ls-tree && $4 == "$GITHUB_SHA:internal/migrations" ]] || exit 1\n'
        'cat -- "$TEST_KIND_MANIFEST"\n'
    )
    git.chmod(0o755)
    records = []
    methods = ("physical", "logical", "fresh-cluster-logical") if profile == "external" else (None,)
    for method in methods:
        for name in required:
            detail = "checked=1"
            if action == "legacy-upgrade":
                previous = "previous=ee5ff5e20d58bc59f865fbad6b7edfc0ec01cf4c"
                if name.startswith("K07"):
                    detail = (f"{previous} issuance_http=200 peer_verification_http=200 "
                              "transitions=1 observed=1 early_removal_rows=0 duration_s=13")
                else:
                    detail = (f"{previous} pre_ddl_update=1 post_ddl_update=1 held_until_retired=true "
                              "manual_pause=true resumed=true checked=3 unchanged_on_repeat=3")
            if action == "mixed-version":
                detail = f"previous={'b' * 40} {detail}"
            if method:
                detail = f"method={method}"
                if name.startswith("K07"):
                    detail += " new_role_oids=" + ("true" if method == "fresh-cluster-logical" else "false")
            records.append(f"2026-12-26T09:20:00Z [{profile} {sha}] {name} revision={sha} {detail}\n")
    if profile == "external":
        records.append(f"2026-12-26T09:20:00Z [{profile} {sha}] I05 Kind external invitation restore revision={sha} "
                       "method=fresh-cluster-logical new_role_oids=true activation=true project_create=true source_unchanged=true role_output_acl=true\n")
        records.append(f"2026-12-26T09:20:00Z [{profile} {sha}] I06 Kind restored account invitation revision={sha} "
                       "method=fresh-cluster-logical imported_home=true active_membership=true private_project_denied=true "
                       "confirmation_keys=7 root_steps=2 home_steps=1 birth_revision=10 local_xid=true post_activation_reader=v4\n")
        census = dict(controls=6, converged=12, deferred=0, expected=12, failed=0, planned=12, witnessed=12)
        p8 = json.dumps(census, sort_keys=True, separators=(",", ":"))
        records.append(f"2026-12-26T09:20:00Z [{profile} {sha}] I06 Kind restored P8 revision={sha} "
                       f"method=fresh-cluster-logical {p8}\n")
        records.append(f"2026-12-26T09:20:00Z [{profile} {sha}] C07 Kind external account create restore revision={sha} "
                       "method=fresh-cluster-logical migration=20261228044317 schema_version=20261228044323 "
                       "new_role_oids=true imported=1 native=1 source_unchanged=true v4_ack=true\n")
    if action == "mixed-version":
        records.append(f"2026-12-26T09:20:00Z [{profile} {sha}] C08 Kind cnpg mixed Account.Create revision={sha} "
                       f"previous={'b' * 40} migration=20261228044317 schema_version=20261228044323 "
                       "ready=2 committed=2 upgrade=2 rollback=2 restored=2 previous_only_v3_ack=true "
                       "v3_ack=true v4_ack=true upgrade_v4_ack=true rollback_v3_ack=true restored_v4_ack=true\n")

    def check(content):
        completed = subprocess.run(
            [sys.executable, str(ROOT / "operator/test/kind/check-phases.py"), action],
            input=content, capture_output=True, text=True,
            env={**os.environ, "KANAME_KIND_PROFILE": profile, "GITHUB_SHA": sha,
                 "PATH": f"{tmp_path}:{os.environ['PATH']}", "TEST_KIND_MANIFEST": str(manifest)})
        assert completed.stdout == content
        return completed.returncode == 0

    assert check("unrelated\n" + "".join(records))
    assert not check("")
    for record in records:
        assert not check("".join(line for line in records if line != record))
        assert not check("".join(records) + record)
    assert not check("".join(records).replace(f"revision={sha}", "revision=" + "b" * 40))
    if action == "legacy-upgrade":
        complete = "".join(records)
        assert not check("".join(reversed(records)))
        for field, bad in (("previous=ee5", "previous=be5"), ("issuance_http=200", "issuance_http=503"),
                           ("duration_s=13", "duration_s=013"), ("post_ddl_update=1", "post_ddl_update=0"),
                           ("held_until_retired=true", "held_until_retired=false"),
                           ("unchanged_on_repeat=3", "unchanged_on_repeat=2")):
            assert field in complete
            assert not check(complete.replace(field, bad))
    if profile == "external":
        complete = "".join(records)
        for mutation in ("", "method=unknown", "method=physical", "method=logical method=physical"):
            assert not check(complete.replace("method=logical", mutation, 1))
        assert not check(complete.replace("method=fresh-cluster-logical", "method=logical"))
        assert not check(complete.replace("new_role_oids=true", "new_role_oids=false"))
        assert not check(complete.replace("new_role_oids=false", "new_role_oids=true", 1))
        assert not check(complete.replace(" role_output_acl=true", ""))
        assert not check(complete.replace("role_output_acl=true", "role_output_acl=false"))
        for evidence in ("local_xid=true", "private_project_denied=true", "imported_home=true", "active_membership=true",
                         "root_steps=2", "home_steps=1", "confirmation_keys=7", "birth_revision=10", "post_activation_reader=v4"):
            assert not check(complete.replace(evidence, ""))
            assert not check(complete.replace(evidence, evidence + " " + evidence))
            assert not check(complete.replace(evidence, evidence.partition("=")[0] + "=false"))
        assert not check(complete.replace("post_activation_reader=v4", "post_activation_reader=v3"))
        for name, n in census.items():
            for changed in (n+1, False, float(n)):
                bad = json.dumps(census | {name: changed}, sort_keys=True, separators=(",", ":"))
                assert not check(complete.replace(p8, bad))
        for bad in ("", "{", "[]", p8.replace(":12", ":0"), p8.replace('"controls":6,', ''),
                    '{"failed":1,' + p8[1:], '{"extra":1,' + p8[1:]):
            assert not check(complete.replace(p8, bad))
        assert not check(complete.replace(f"method=fresh-cluster-logical {p8}", f"method=physical {p8}"))
        assert not check(complete.replace("new_role_oids=true", ""))
        assert not check(complete.replace("new_role_oids=true", "new_role_oids=true new_role_oids=false"))


    if profile == "external" or action == "mixed-version":
        complete = "".join(records)
        assert not check(complete.replace("schema_version=20261228044323", "schema_version=20261228044320"))
        future = complete.replace("schema_version=20261228044323", "schema_version=20261228044326")
        assert not check(future)
        with manifest.open("a") as tree:
            tree.write(f"100644 blob {'7' * 40}\t20261228044326_operation_execution.sql\n")
        if profile == "external":
            assert not check(future)
            proofs = "".join(
                f"2026-12-26T09:20:00Z [{profile} {sha}] L06 Kind writer restored revision={sha} "
                f"method={method} new_role_oids={'true' if method == 'fresh-cluster-logical' else 'false'} "
                "source_fenced=true evidence_verified=true previous_epoch_closed=true active=true\n"
                for method in methods)
            future = proofs + future
            assert not check(future.replace("previous_epoch_closed=true", "previous_epoch_closed=false", 1))
        assert check(future)
        assert not check(complete)

        for version, migration_file, blob in (
            ("20261228044329", "registration_siem", "8" * 40),
            ("20261228044332", "provider_replacement_order", "9" * 40),
        ):
            next_report = future.replace("schema_version=20261228044326", f"schema_version={version}")
            assert not check(next_report)
            with manifest.open("a") as tree:
                tree.write(f"100644 blob {blob}\t{version}_{migration_file}.sql\n")
            assert check(next_report)
            assert not check(future)
            if profile == "external":
                assert not check(next_report.replace("evidence_verified=true", "evidence_verified=false", 1))
            else:
                assert not check(next_report.replace("rollback_v3_ack=true", "rollback_v4_ack=true"))

        latest_report = next_report.replace("schema_version=20261228044332", "schema_version=20261228044335")
        lines = latest_report.splitlines(keepends=True)
        assert lines[-1].split()[3] in ("C07", "C08")
        required_acl = "binding_empty_account_acl=true"
        mixed = (
            "empty_account_previous_only_v3_ack=true", "empty_account_upgrade_v4_ack=true",
            "empty_account_rollback_v3_ack=true", "empty_account_restored_v4_ack=true",
            "empty_account_receipts_preserved=true",
        ) if lines[-1].split()[3] == "C08" else ()
        fields = " ".join((required_acl, *mixed))
        full_report = "".join(lines[:-1]) + lines[-1].rstrip("\n") + f" {fields}\n"
        assert not check(full_report)
        with manifest.open("a") as tree:
            tree.write(f"100644 blob {'a' * 40}\t20261228044335_binding_empty_account.sql\n")
        assert check(full_report)
        assert not check(next_report)
        assert not check(latest_report)
        for field in mixed:
            assert not check(full_report.replace(" " + field, ""))
            assert not check(full_report.replace(field, field.replace("=true", "=false")))
            assert not check(full_report.replace(field, f"{field} {field}"))
        for replacement in ("binding_empty_account_acl=false", f"{required_acl} {required_acl}"):
            assert not check(full_report.replace(required_acl, replacement))

        projection_acl = "binding_projection_acl=true"
        projection_report = full_report.replace("schema_version=20261228044335", "schema_version=20261228044338")
        projection_report = projection_report.replace("v4_ack=true", "v5_ack=true")
        projection_report = projection_report.replace("post_activation_reader=v4", "post_activation_reader=v5")
        projection_report = projection_report.rstrip("\n") + f" {projection_acl}\n"
        assert not check(projection_report)
        with manifest.open("a") as tree:
            tree.write(f"100644 blob {'b' * 40}\t20261228044338_binding_project_projection.sql\n")
        assert check(projection_report)
        assert not check(full_report)
        reader_proofs = ("post_activation_reader=v5",) if profile == "external" else (
            "v3_ack=true", "previous_only_v3_ack=true", "upgrade_v5_ack=true",
            "rollback_v3_ack=true", "restored_v5_ack=true",
        )
        empty_proofs = tuple(field.replace("v4_ack=true", "v5_ack=true") for field in mixed)
        for field in (required_acl, projection_acl, "v5_ack=true", *reader_proofs, *empty_proofs):
            token = f" {field}"
            assert token in projection_report
            for replacement in ("", f"{token}{token}", f" {field.partition('=')[0]}=false"):
                assert not check(projection_report.replace(token, replacement, 1))
            if "v5" in field:
                old_token = token.replace("v5", "v4")
                assert not check(projection_report.replace(token, old_token, 1))
                assert not check(projection_report.replace(token, token + old_token, 1))


def test_every_kind_job_compares_image_ids_with_the_same_docker_store(own_job):
    # Docker can report a config digest on one runner and a manifest list on another.
    workflows = ROOT / ".github/workflows"
    builder = yaml.safe_load((workflows / "kaname-operator-images.yml").read_text())["jobs"]["build"]
    matrix = yaml.safe_load((workflows / "kaname-operator-e2e.yml").read_text())["jobs"]["kubernetes"]
    assert builder["runs-on"] == matrix["runs-on"] == own_job["runs-on"]
    for lane in (matrix, own_job):
        imports = [step for step in lane["steps"] if step.get("run") == "operator/test/kind/load-images.sh"]
        assert len(imports) == 1
        assert not imports[0].get("if") and not imports[0].get("continue-on-error")


@pytest.fixture
def own_runner(own_job, tmp_path):
    job = own_job
    assert job["env"]["KANAME_KIND_PROFILE"] == "own"
    assert job["env"]["KANAME_KIND_CLUSTER"]
    assert job["strategy"]["fail-fast"] is False
    halves = [row["half"] for row in job["strategy"]["matrix"]["include"]]
    assert sorted(halves) == sorted(COLLECTIONS)
    steps = [step for step in job["steps"] if step.get("env", {}).get("OWN_HALF") == "${{ matrix.half }}"]
    assert len(steps) == 1
    step = steps[0]
    assert step["if"] == "env.KANAME_P12_EXPERIMENT == ''" and not step.get("continue-on-error")
    assert job["env"]["KANAME_P12_EXPERIMENT"] == "${{ matrix.half == 'keys' && inputs.aa11_experiment || '' }}"

    runner = tmp_path / "tests/newman/scripts/run.sh"
    runner.parent.mkdir(parents=True)
    runner.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "with open(os.environ['RUNNER_TRACE'], 'a') as trace:\n"
        "    print(json.dumps(sys.argv[1:]), file=trace)\n"
        "sys.exit(int(os.environ['NEWMAN_RC']))\n"
    )
    runner.chmod(0o700)
    trace = tmp_path / "trace"
    work = tmp_path / "work"
    return step["run"], trace, work


def test_own_shares_a_private_workdir_and_kubeconfig(own_job, tmp_path):
    coordinates = [
        step["run"] for step in own_job["steps"]
        if all(name in step.get("run", "") for name in ("KANAME_STAND_WORKDIR=", "KUBECONFIG=", "GITHUB_ENV"))
    ]
    assert len(coordinates) == 1
    github_env = tmp_path / "env"
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", coordinates[0]],
        cwd=tmp_path, capture_output=True, text=True, timeout=20,
        env=dict(os.environ, RUNNER_TEMP=str(tmp_path), GITHUB_ENV=str(github_env),
                 KANAME_KIND_CLUSTER="kaname-own-probe"),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    exported = dict(line.split("=", 1) for line in github_env.read_text().splitlines())
    work = Path(exported["KANAME_STAND_WORKDIR"])
    assert work.is_dir() and work.parent == tmp_path
    assert work == Path(exported["KANAME_KIND_WORKDIR"])
    assert work == Path(exported["KUBECONFIG"]).parent
    assert work.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("half", COLLECTIONS)
@pytest.mark.parametrize("runner_rc, step_rc", [(0, 0), (3, 3), (75, 1)])
def test_own_runs_full_collections_in_order(own_runner, tmp_path, half, runner_rc, step_rc):
    body, trace, work = own_runner
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", body],
        cwd=tmp_path, capture_output=True, text=True, timeout=20,
        env=dict(os.environ, OWN_HALF=half, OWN_TITLE=half, KANAME_STAND_WORKDIR=str(work),
                 RUNNER_TRACE=str(trace), NEWMAN_RC=str(runner_rc)),
    )
    assert result.returncode == step_rc, result.stdout + result.stderr
    if runner_rc == 75:
        assert "УСЛОВИЕ НЕ СОЗДАНО" in result.stdout + result.stderr
    expect = [part for collection in COLLECTIONS[half] for part in ("--service", collection)]
    expect += [
        "--ssl-client-cert", str(work / "edge/edge.crt"),
        "--ssl-client-key", str(work / "edge/edge.key"),
        "--ssl-extra-ca-certs", str(work / "edge/ca.crt"),
    ]
    calls = [json.loads(line) for line in trace.read_text().splitlines()]
    assert calls == [expect]


def test_own_rejects_unknown_half_without_running_newman(own_runner, tmp_path):
    body, trace, work = own_runner
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", body],
        cwd=tmp_path, capture_output=True, text=True, timeout=20,
        env=dict(os.environ, OWN_HALF="unexpected", OWN_TITLE="unexpected", KANAME_STAND_WORKDIR=str(work),
                 RUNNER_TRACE=str(trace), NEWMAN_RC="0"),
    )
    assert result.returncode != 0
    assert "УСЛОВИЕ НЕ СОЗДАНО" in result.stdout + result.stderr
    assert not trace.exists()


def test_own_public_report_keeps_the_full_response_without_per_byte_indent(own_job, tmp_path):
    steps = [step["run"] for step in own_job["steps"] if "tests/newman/out-public" in step.get("run", "")]
    assert len(steps) == 1
    scripts = tmp_path / ".github/scripts"
    scripts.mkdir(parents=True)
    cleaner = scripts / "redact-newman-report.py"
    cleaner.symlink_to(ROOT / ".github/scripts/redact-newman-report.py")
    raw = tmp_path / "tests/newman/out"
    raw.mkdir(parents=True)
    report = raw / "kaname-recovery-lane.json"
    body = list(b"mail" * 1024)
    response = {"stream": {"type": "Buffer", "data": body}, "code": 200}
    report.write_text(json.dumps({"run": {"executions": [{"response": response}]},
                                  "password": "must-be-removed"}))
    report.with_suffix(".rc").write_text("0\n")
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", steps[0]],
        cwd=tmp_path, capture_output=True, text=True, timeout=20,
        env=dict(os.environ, RUNNER_TEMP=str(tmp_path)),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    public = raw.parent / "out-public" / report.name
    text = public.read_text()
    assert "must-be-removed" not in text
    assert "\n" not in text.rstrip()
    assert json.loads(text)["run"]["executions"] == [{"response": response}]
    assert public.with_suffix(".rc").read_text().strip() == "0"
