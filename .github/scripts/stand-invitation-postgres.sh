#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
umask 077
checkout=$(git rev-parse --verify HEAD)
[[ $checkout =~ ^[0-9a-f]{40}$ ]]
if [[ ${GITHUB_ACTIONS:-} == true || -n ${GITHUB_SHA:-} ]]; then
  test "$checkout" = "${GITHUB_SHA:?}"
fi
export GITHUB_SHA="$checkout"
report="${RUNNER_TEMP:?}/kaname-invitation-pg.json"
[[ ! -e $report && ! -L $report ]]
python3 -B -m unittest discover -s tests/newman/scripts -p invitation_cases_test.py
check_unit() {
  local pkg=$1 name pattern log
  shift
  log=$(mktemp "$RUNNER_TEMP/kaname-invitation.XXXXXXXX")
  pattern=$(IFS='|'; echo "$*")
  go test -count=1 -timeout=3m -v "$pkg" -run "^($pattern)$" >"$log" 2>&1
  for name in "$@"; do
    grep -Fq -- "--- PASS: $name (" "$log"
  done
  if grep -Fq -- '--- SKIP:' "$log"; then exit 1; fi
}
check_unit ./internal/apps/kaname/api/humansession TestAdmissionUseCasesPreserveTerminalOutcome TestRecovery_A458_InvalidInvitationRollsTheClaimBackAndKeepsTheCode TestConfirmVerificationQueuesInvitedOwnerBeforeCommit
check_unit ./cmd/kaname TestHookLaneLeavesReconciliationToTheQueue TestQueuedBindingReconciliationMeasuresMaterialization \
  TestHookLaneGateRedsOnItsOwnBuild TestHookLaneGateRedsUnderARenamedAlias \
  TestHookLaneGateStaysSilentOnLegalTwins TestHookLaneGateNoticesAMissingParameter \
  TestAsyncHookLaneGateRejectsReintroducedReconciliation TestQueuedBindingSizeWiringRejectsAMuteWorker
check_unit ./internal/repo/kaname/pg TestHumanAdmissionCeremonyChainRejectsBypasses TestPersonalBootstrapDeadlineRequiresClockAndRollback
pattern=$(python3 tests/newman/scripts/invitation_cases.py --pattern)
test -n "$pattern"
go test -count=1 -timeout=17m -json ./internal/repo/kaname/pg -run "$pattern" |
  python3 tests/newman/scripts/invitation_cases.py |
  tee "$report"
