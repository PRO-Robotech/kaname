#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=.github/scripts/verify-active-active-upgrade.sh
source "$fixtures/../../../.github/scripts/verify-active-active-upgrade.sh"
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
mode=invitation
# The second checkout is only available during image construction.
if [[ $# == 1 ]]; then
  cat -- "$1" > "$temp/current"
else
  migration_manifest . HEAD > "$temp/current"
fi
head -n 190 "$temp/current" > "$temp/old"
compare_migrations "$temp/old" "$temp/current"
head -n 192 "$temp/current" > "$temp/registration"
head -n 193 "$temp/current" > "$temp/carrier"
compare_migrations "$temp/old" "$temp/carrier"
cp "$temp/carrier" "$temp/retention"
printf '100644 blob 2732906497332dcc49a7d488ae2a2a191ebec52c\t20261227065500_bearer_letter_retention.sql\n' >> "$temp/retention"
compare_migrations "$temp/old" "$temp/retention"
cp "$temp/retention" "$temp/role-output"
printf '100644 blob be74b76aada6064492571eced73635d394cf3b2f\t20261227065600_role_output_reservation.sql\n' >> "$temp/role-output"
compare_migrations "$temp/old" "$temp/role-output"
cp "$temp/role-output" "$temp/binding-full"
printf '100644 blob %040d\t20261227065630_binding_publication_full.sql\n' 3 >> "$temp/binding-full"
cp "$temp/binding-full" "$temp/binding-account"
printf '100644 blob %040d\t20261227065800_binding_account_create_delta.sql\n' 4 >> "$temp/binding-account"
cp "$temp/binding-account" "$temp/binding-confirmation"
printf '100644 blob %040d\t20261227065900_binding_invite_confirmation_delta.sql\n' 5 >> "$temp/binding-confirmation"
cp "$temp/binding-confirmation" "$temp/binding-certificate"
printf '100644 blob %040d\t20261227065930_binding_account_certificate.sql\n' 6 >> "$temp/binding-certificate"
cp "$temp/binding-certificate" "$temp/operation"
printf '100644 blob %040d\t20261227070000_operation_execution.sql\n' 7 >> "$temp/operation"
compare_migrations "$temp/old" "$temp/binding-full"
compare_migrations "$temp/old" "$temp/binding-account"
compare_migrations "$temp/old" "$temp/binding-confirmation"
compare_migrations "$temp/old" "$temp/binding-certificate"
compare_migrations "$temp/old" "$temp/operation"
mode=role-output
for head in role-output binding-full binding-account binding-confirmation binding-certificate operation; do
  compare_migrations "$temp/retention" "$temp/$head"
done
mode=invitation

reject_pair() {
  if compare_migrations "$1" "$2" >/dev/null 2>&1; then
    printf 'Invalid invitation image pair accepted (%s)\n' "$3" >&2
    exit 1
  fi
}

sed '1d' "$temp/old" > "$temp/missing"
sed '1s/100644/100755/' "$temp/old" > "$temp/mode"
sed '100s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' "$temp/old" > "$temp/content"
sed '190s/20261227060000/20261227060001/' "$temp/current" > "$temp/wrong-boundary"
sed '191s/20261227063000/20261227063001/' "$temp/current" > "$temp/wrong-transition"
sed '191s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' "$temp/current" > "$temp/changed-transition"
sed '192s/registration_order/other/' "$temp/current" > "$temp/wrong-registration"
sed '192s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' "$temp/current" > "$temp/changed-registration"
sed '193s/registration_carrier/other/' "$temp/current" > "$temp/wrong-carrier"
sed '193s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' "$temp/carrier" > "$temp/changed-carrier"
sed '193d' "$temp/operation" > "$temp/skipped-carrier"
sed '194d' "$temp/operation" > "$temp/skipped-retention"
sed '195d' "$temp/operation" > "$temp/skipped-role-output"
sed '194s/bearer_letter_retention/other/' "$temp/operation" > "$temp/wrong-retention"
sed '194s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' "$temp/operation" > "$temp/changed-retention"
sed '194s/100644 blob/120000 blob/' "$temp/operation" > "$temp/non-regular-retention"
sed '195s/role_output_reservation/other/' "$temp/operation" > "$temp/wrong-role-output"
sed '195s/100644 blob/120000 blob/' "$temp/operation" > "$temp/non-regular-role-output"
sed '200s/operation_execution/other/' "$temp/operation" > "$temp/wrong-later"
sed '195s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' "$temp/operation" > "$temp/changed-role-output"
sed '196d' "$temp/binding-account" > "$temp/skipped-binding-full"
sed '197d' "$temp/operation" > "$temp/skipped-binding-account"
sed '196s/binding_publication_full/other/' "$temp/operation" > "$temp/wrong-binding-full"
sed '197s/binding_account_create_delta/other/' "$temp/operation" > "$temp/wrong-binding-account"
sed '196s/100644 blob/120000 blob/' "$temp/operation" > "$temp/non-regular-binding-full"
sed '197s/100644 blob/120000 blob/' "$temp/operation" > "$temp/non-regular-binding-account"
sed '198d' "$temp/operation" > "$temp/skipped-binding-confirmation"
sed '198s/binding_invite_confirmation_delta/other/' "$temp/operation" > "$temp/wrong-binding-confirmation"
sed '198s/100644 blob/120000 blob/' "$temp/operation" > "$temp/non-regular-binding-confirmation"
sed '198s/blob [0-9a-f]*/blob 123/' "$temp/operation" > "$temp/malformed-binding-confirmation"
sed '199d' "$temp/operation" > "$temp/skipped-binding-certificate"
sed '199s/binding_account_certificate/other/' "$temp/operation" > "$temp/wrong-binding-certificate"
sed '199s/065930/065931/' "$temp/operation" > "$temp/wrong-certificate-version"
sed '199s/100644 blob/120000 blob/' "$temp/operation" > "$temp/non-regular-binding-certificate"
sed '199s/blob [0-9a-f]*/blob 123/' "$temp/operation" > "$temp/malformed-binding-certificate"
cp "$temp/operation" "$temp/unexpected-later"
printf '100644 blob %040d\t20261227080000_other.sql\n' 1 >> "$temp/unexpected-later"
head -n 191 "$temp/current" > "$temp/extra"
mode=operation
compare_migrations "$temp/binding-certificate" "$temp/operation"
sed '196s/blob [0-9a-f]*/blob 1111111111111111111111111111111111111111/' "$temp/binding-certificate" > "$temp/drifted-prefix"
reject_pair "$temp/drifted-prefix" "$temp/operation" operation-prefix-drift
reject_pair "$temp/binding-confirmation" "$temp/operation" skipped-199
reject_pair "$temp/operation" "$temp/operation" operation-identical
for bad in binding-certificate wrong-later unexpected-later skipped-binding-certificate; do
  reject_pair "$temp/binding-certificate" "$temp/$bad" "operation-$bad"
done
mode=invitation
head -n 190 "$temp/wrong-boundary" > "$temp/wrong-prefix"
for change in missing mode content extra; do
  reject_pair "$temp/$change" "$temp/current" "$change"
done
reject_pair "$temp/old" "$temp/old" no-transition
reject_pair "$temp/old" "$temp/extra" no-registration-transition
reject_pair "$temp/old" "$temp/wrong-transition" wrong-transition
reject_pair "$temp/old" "$temp/changed-transition" changed-transition
reject_pair "$temp/old" "$temp/wrong-registration" wrong-registration
reject_pair "$temp/old" "$temp/changed-registration" changed-registration
reject_pair "$temp/old" "$temp/registration" no-carrier-transition
reject_pair "$temp/old" "$temp/wrong-carrier" wrong-carrier
reject_pair "$temp/old" "$temp/changed-carrier" changed-carrier
reject_pair "$temp/old" "$temp/skipped-carrier" skipped-carrier
reject_pair "$temp/old" "$temp/skipped-retention" skipped-retention
reject_pair "$temp/old" "$temp/skipped-role-output" skipped-role-output
reject_pair "$temp/old" "$temp/wrong-retention" wrong-retention
reject_pair "$temp/old" "$temp/changed-retention" changed-retention
reject_pair "$temp/old" "$temp/non-regular-retention" non-regular-retention
reject_pair "$temp/old" "$temp/wrong-role-output" wrong-role-output
reject_pair "$temp/old" "$temp/non-regular-role-output" non-regular-role-output
reject_pair "$temp/old" "$temp/wrong-later" wrong-later
reject_pair "$temp/old" "$temp/unexpected-later" unexpected-later
reject_pair "$temp/wrong-prefix" "$temp/wrong-boundary" wrong-boundary
for mode in invitation role-output; do
  predecessor="$temp/old"
  if [[ $mode == role-output ]]; then predecessor="$temp/retention"; fi
  for change in changed-role-output skipped-binding-full skipped-binding-account wrong-binding-full wrong-binding-account \
    non-regular-binding-full non-regular-binding-account skipped-binding-confirmation wrong-binding-confirmation \
    non-regular-binding-confirmation malformed-binding-confirmation skipped-binding-certificate wrong-binding-certificate \
    wrong-certificate-version non-regular-binding-certificate malformed-binding-certificate; do
    reject_pair "$predecessor" "$temp/$change" "$mode $change"
  done
done

write_log() {
  printf '    active_active_upgrade_integration_test.go:114: PostgreSQL 16.14: %s migrations from 20261224020000 through %s, %s final schema entries\n' "$@" > "$temp/log"
}

reject_upgrade() {
  if verify_active_active_upgrade "$temp/log" "$1" >/dev/null 2>&1; then
    printf 'Invalid PostgreSQL upgrade evidence accepted (%s)\n' "$2" >&2
    exit 1
  fi
}

carrier=$(cat "$temp/carrier")
retention=$(cat "$temp/retention")
role_output=$(cat "$temp/role-output")
binding_full=$(cat "$temp/binding-full")
binding_account=$(cat "$temp/binding-account")
binding_confirmation=$(cat "$temp/binding-confirmation")
binding_certificate=$(cat "$temp/binding-certificate")
operation=$(cat "$temp/operation")
write_log 35 20261227065000 751
verify_active_active_upgrade "$temp/log" "$carrier"
reject_upgrade "$retention" missing-retention-observation
reject_upgrade "$operation" missing-later-observation
reject_upgrade "${carrier/logical_restore_function_privileges/other}" missing-anchor
write_log 36 20261227065500 753
verify_active_active_upgrade "$temp/log" "$retention"
reject_upgrade "$carrier" unexpected-retention-observation
reject_upgrade "$role_output" missing-role-output-observation
reject_upgrade "$operation" missing-operation-observation
write_log 37 20261227065600 754
verify_active_active_upgrade "$temp/log" "$role_output"
reject_upgrade "$retention" unexpected-role-output-observation
reject_upgrade "$operation" missing-operation-observation
write_log 38 20261227065630 754
verify_active_active_upgrade "$temp/log" "$binding_full"
reject_upgrade "$binding_account" missing-binding-account-observation
write_log 39 20261227065800 758
verify_active_active_upgrade "$temp/log" "$binding_account"
reject_upgrade "$binding_full" unexpected-binding-account-observation
reject_upgrade "$operation" missing-operation-observation
reject_upgrade "$(cat "$temp/skipped-binding-full")" account-without-binding-full
reject_upgrade "$binding_confirmation" missing-binding-confirmation-observation
write_log 40 20261227065900 769
verify_active_active_upgrade "$temp/log" "$binding_confirmation"
reject_upgrade "$binding_account" unexpected-binding-confirmation-observation
reject_upgrade "$binding_certificate" missing-binding-certificate-observation
reject_upgrade "$operation" missing-operation-observation
cp "$temp/log" "$temp/stale.log"
write_log 41 20261227065930 769
verify_active_active_upgrade "$temp/log" "$binding_certificate"
reject_upgrade "$binding_confirmation" unexpected-binding-certificate-observation
reject_upgrade "$operation" missing-operation-observation
cat "$temp/stale.log" >> "$temp/log"
reject_upgrade "$binding_certificate" stale-and-current-observations
write_log 42 20261227070000 791
verify_active_active_upgrade "$temp/log" "$operation"
reject_upgrade "$retention" unexpected-operation-observation
reject_upgrade "$carrier" unexpected-later-observation
reject_upgrade "$(cat "$temp/skipped-retention")" operation-without-retention
reject_upgrade "$(cat "$temp/skipped-role-output")" operation-without-role-output
reject_upgrade "$(cat "$temp/skipped-binding-account")" operation-without-binding-account
reject_upgrade "$(cat "$temp/skipped-binding-confirmation")" operation-without-binding-confirmation
reject_upgrade "$(cat "$temp/skipped-binding-certificate")" operation-without-binding-certificate
reject_upgrade "$(cat "$temp/wrong-certificate-version")" operation-with-wrong-certificate-version
write_log 34 20261227064500 751
reject_upgrade "$carrier" obsolete-evidence
write_log 35 20261227065500 753
reject_upgrade "$retention" skipped-carrier-observation
write_log 36 20261227065600 754
reject_upgrade "$role_output" skipped-retention-observation
write_log 41 20261227070000 791
reject_upgrade "$operation" skipped-binding-certificate-observation
write_log 40 20261227065930 769
reject_upgrade "$binding_certificate" wrong-binding-certificate-span
write_log 41 20261227065930 0
reject_upgrade "$binding_certificate" empty-binding-certificate-catalog
write_log 39 20261227065900 769
reject_upgrade "$binding_confirmation" skipped-binding-account-observation
write_log 38 20261227065800 758
reject_upgrade "$binding_account" skipped-binding-full-observation
write_log 35 20261227065000 0
reject_upgrade "$carrier" empty-catalog
write_log 35 20261227065000 751
cp "$temp/log" "$temp/duplicate.log"
cat "$temp/duplicate.log" >> "$temp/log"
reject_upgrade "$carrier" duplicate-observations

printf 'Invitation image lineage and exact PostgreSQL upgrade evidence passed\n'
