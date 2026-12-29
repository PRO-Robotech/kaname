#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
test "$(git rev-parse HEAD)" = "${GITHUB_SHA:?}"
fence=(TestDeliveryFenceUpgradeWhileLeased TestDeliveryFenceLegacyTransportAndPause
       TestDeliveryFenceRestoresClaimsAndReceiptsAfterGuardLoss)
cases=("${fence[@]}" TestDeliveryFenceMigrationContentionAndRollback
       TestDeliveryFenceMarkerDoesNotGrantAuthorityOrSurviveTheTransaction
       TestRecoveryDispatchEligibilityAfterWait TestRecoveryDispatchRequestTiming
       TestRecoveryDispatchBoundsPoolWait TestRecoveryDispatchExpiryAtDeferredRelease
       TestRecoveryDispatchAddressGeneration
       TestRecoveryCodes_F5_09_MailIntentIsAtomicWithTheCodeRow
       TestRecoveryDispatchCommitBoundaryAndSourceWindow TestRecoveryDispatchMigrationAndRuntime
       TestRecoveryDispatchSurvivesReplicaLoss TestRecoveryDispatchCancellationAndIsolation
       TestRecoveryDispatchPollCancellation TestRecoveryDispatchPollsWithoutWakeup)
pattern=$(IFS='|'; echo "${cases[*]}")
# Separate pgtest processes each own a PostgreSQL 16 instance.
# Run both at once within the same step and preserve both outcomes.
log="$RUNNER_TEMP/kaname-delivery-transition.log"
upgrade="$RUNNER_TEMP/kaname-upgrade.log"
go test -count=1 -timeout=9m -v ./internal/repo/kaname/pg -run '^TestActiveActiveUpgradeFromCommonAncestor$' >"$upgrade" 2>&1 &
upgrade_pid=$!
go test -count=1 -timeout=9m -v ./internal/repo/kaname/pg -run "^($pattern)$" >"$log" 2>&1 &
delivery_pid=$!
upgrade_rc=0
delivery_rc=0
wait "$upgrade_pid" || upgrade_rc=$?
wait "$delivery_pid" || delivery_rc=$?
cat "$upgrade" "$log"
printf 'Upgrade exit=%d delivery exit=%d\n' "$upgrade_rc" "$delivery_rc"
test "$upgrade_rc" -eq 0
test "$delivery_rc" -eq 0
if grep -Fq -- '--- SKIP:' "$upgrade"; then exit 1; fi
grep -Fq -- '--- PASS: TestActiveActiveUpgradeFromCommonAncestor (' "$upgrade"
for name in "${cases[@]}"; do
  grep -Fq -- "--- PASS: $name (" "$log"
done
for mode in Gen1 FULL; do
  for name in "${fence[@]}"; do
    grep -Fq -- "--- PASS: $name/$mode (" "$log"
  done
  for creation in fresh upgrade; do
    grep -Fq -- "--- PASS: TestRecoveryDispatchMigrationAndRuntime/$creation/$mode (" "$log"
  done
done
for variant in normal verified eligible unknown; do
  grep -Fq -- "--- PASS: TestRecoveryDispatchRequestTiming/$variant (" "$log"
done
for variant in driver-cancel server-cancel statement-timeout; do
  grep -Fq -- "--- PASS: TestRecoveryDispatchPollCancellation/$variant (" "$log"
done
for creation in fresh upgrade; do
  grep -Fq -- "--- PASS: TestRecoveryDispatchMigrationAndRuntime/$creation/FULL/address-generation (" "$log"
done
grep -Fq -- '--- PASS: TestActiveActiveUpgradeFromCommonAncestor/populated-and-fresh (' "$upgrade"
bash .github/scripts/verify-active-active-upgrade.sh "$upgrade"
for status in ACTIVE PENDING BLOCKED; do
  for password in true false; do
    grep -Fq -- "--- PASS: TestRecoveryDispatchEligibilityAfterWait/$status/password=$password (" "$log"
  done
done
if grep -Fq -- '--- SKIP:' "$log"; then exit 1; fi
