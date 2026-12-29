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
head -n 198 "$temp/current" > "$temp/old"
compare_migrations "$temp/old" "$temp/current"
head -n 200 "$temp/current" > "$temp/registration"
head -n 201 "$temp/current" > "$temp/carrier"
head -n 202 "$temp/current" > "$temp/retention"
head -n 203 "$temp/current" > "$temp/role-output"
head -n 204 "$temp/current" > "$temp/binding-full"
head -n 205 "$temp/current" > "$temp/binding-account"
head -n 206 "$temp/current" > "$temp/binding-confirmation"
head -n 207 "$temp/current" > "$temp/binding-certificate"
head -n 208 "$temp/current" > "$temp/operation"
head -n 210 "$temp/current" > "$temp/provider"
for head in carrier retention role-output binding-full binding-account binding-confirmation binding-certificate operation; do
  compare_migrations "$temp/old" "$temp/$head"
done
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
sed '159s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' "$temp/old" > "$temp/content"
sed '198s/[0-9]\{14\}_/20261229000001_/' "$temp/current" > "$temp/wrong-boundary"
sed '199s/[0-9]\{14\}_/20261229000001_/' "$temp/current" > "$temp/wrong-transition"
sed '199s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' "$temp/current" > "$temp/changed-transition"
sed '200s/registration_order/other/' "$temp/current" > "$temp/wrong-registration"
sed '200s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' "$temp/current" > "$temp/changed-registration"
sed '201s/registration_carrier/other/' "$temp/current" > "$temp/wrong-carrier"
sed '201s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' "$temp/carrier" > "$temp/changed-carrier"
sed '201d' "$temp/operation" > "$temp/skipped-carrier"
sed '202d' "$temp/operation" > "$temp/skipped-retention"
sed '203d' "$temp/operation" > "$temp/skipped-role-output"
sed '202s/bearer_letter_retention/other/' "$temp/operation" > "$temp/wrong-retention"
sed '202s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' "$temp/operation" > "$temp/changed-retention"
sed '202s/100644 blob/120000 blob/' "$temp/operation" > "$temp/non-regular-retention"
sed '203s/role_output_reservation/other/' "$temp/operation" > "$temp/wrong-role-output"
sed '203s/100644 blob/120000 blob/' "$temp/operation" > "$temp/non-regular-role-output"
sed '208s/operation_execution/other/' "$temp/operation" > "$temp/wrong-later"
sed '203s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' "$temp/operation" > "$temp/changed-role-output"
sed '204d' "$temp/binding-account" > "$temp/skipped-binding-full"
sed '205d' "$temp/operation" > "$temp/skipped-binding-account"
sed '204s/binding_publication_full/other/' "$temp/operation" > "$temp/wrong-binding-full"
sed '205s/binding_account_create_delta/other/' "$temp/operation" > "$temp/wrong-binding-account"
sed '204s/100644 blob/120000 blob/' "$temp/operation" > "$temp/non-regular-binding-full"
sed '205s/100644 blob/120000 blob/' "$temp/operation" > "$temp/non-regular-binding-account"
sed '206d' "$temp/operation" > "$temp/skipped-binding-confirmation"
sed '206s/binding_invite_confirmation_delta/other/' "$temp/operation" > "$temp/wrong-binding-confirmation"
sed '206s/100644 blob/120000 blob/' "$temp/operation" > "$temp/non-regular-binding-confirmation"
sed '206s/blob [0-9a-f]*/blob 123/' "$temp/operation" > "$temp/malformed-binding-confirmation"
sed '207d' "$temp/operation" > "$temp/skipped-binding-certificate"
sed '207s/binding_account_certificate/other/' "$temp/operation" > "$temp/wrong-binding-certificate"
sed '207s/[0-9]\{14\}_/20261229000001_/' "$temp/operation" > "$temp/wrong-certificate-version"
sed '207s/100644 blob/120000 blob/' "$temp/operation" > "$temp/non-regular-binding-certificate"
sed '207s/blob [0-9a-f]*/blob 123/' "$temp/operation" > "$temp/malformed-binding-certificate"
cp "$temp/operation" "$temp/unexpected-later"
printf '100644 blob %040d\t20261229000000_other.sql\n' 1 >> "$temp/unexpected-later"
head -n 199 "$temp/current" > "$temp/extra"
mode=operation
compare_migrations "$temp/binding-certificate" "$temp/operation"
sed '204s/blob [0-9a-f]*/blob 1111111111111111111111111111111111111111/' "$temp/binding-certificate" > "$temp/drifted-prefix"
reject_pair "$temp/drifted-prefix" "$temp/operation" operation-prefix-drift
reject_pair "$temp/binding-confirmation" "$temp/operation" skipped-207
reject_pair "$temp/operation" "$temp/operation" operation-identical
for bad in binding-certificate wrong-later unexpected-later skipped-binding-certificate; do
  reject_pair "$temp/binding-certificate" "$temp/$bad" "operation-$bad"
done
mode=invitation
head -n 198 "$temp/wrong-boundary" > "$temp/wrong-prefix"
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

cp "$temp/operation" "$temp/new-suffix"
printf '100644 blob %040d\t20261228044329_registration_siem.sql\n' 8 >> "$temp/new-suffix"
printf '100644 blob %040d\t20261228044332_provider_replacement_order.sql\n' 9 >> "$temp/new-suffix"
printf '100644 blob %040d\t20261228044335_binding_empty_account.sql\n' 10 >> "$temp/new-suffix"
cp "$temp/new-suffix" "$temp/empty-account"
printf '100644 blob %040d\t20261228044338_binding_project_projection.sql\n' 11 >> "$temp/new-suffix"
sed '211d' "$temp/new-suffix" > "$temp/skipped-empty-account"
sed '212s/binding_project_projection/other/' "$temp/new-suffix" > "$temp/renamed-projection"
sed '212s/blob [0-9a-f]*/blob 123/' "$temp/new-suffix" > "$temp/malformed-projection"
sed '212s/100644 blob/120000 blob/' "$temp/new-suffix" > "$temp/non-regular-projection"
sed '209d' "$temp/new-suffix" > "$temp/skipped-siem"
sed '210d' "$temp/new-suffix" > "$temp/skipped-provider"
sed '211s/binding_empty_account/other/' "$temp/new-suffix" > "$temp/renamed-empty-account"
sed '211s/blob [0-9a-f]*/blob 123/' "$temp/new-suffix" > "$temp/malformed-empty-account"
sed '211s/100644 blob/120000 blob/' "$temp/new-suffix" > "$temp/non-regular-empty-account"
sed '209s/registration_siem/other/' "$temp/new-suffix" > "$temp/renamed-siem"
sed '210s/provider_replacement_order/other/' "$temp/new-suffix" > "$temp/renamed-provider"
sed '210s/blob [0-9a-f]*/blob 123/' "$temp/new-suffix" > "$temp/malformed-provider"
for mode in invitation role-output operation; do
  case "$mode" in
    invitation) predecessor="$temp/old" ;;
    role-output) predecessor="$temp/retention" ;;
    operation) predecessor="$temp/binding-certificate" ;;
  esac
  compare_migrations "$predecessor" "$temp/provider"
  compare_migrations "$predecessor" "$temp/empty-account"
  compare_migrations "$predecessor" "$temp/new-suffix"
  for bad in skipped-siem renamed-siem skipped-provider renamed-provider malformed-provider \
    renamed-empty-account malformed-empty-account non-regular-empty-account skipped-empty-account \
    renamed-projection malformed-projection non-regular-projection; do
    reject_pair "$predecessor" "$temp/$bad" "$mode-$bad"
  done
done

mode=compatible
compare_migrations "$temp/new-suffix" "$temp/new-suffix"
reject_pair "$temp/operation" "$temp/new-suffix" mixed-old-schema
reject_pair "$temp/provider" "$temp/new-suffix" mixed-provider-only-schema
reject_pair "$temp/empty-account" "$temp/new-suffix" mixed-empty-account-only-schema
sed '210s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' "$temp/new-suffix" > "$temp/mixed-provider-drift"
reject_pair "$temp/mixed-provider-drift" "$temp/new-suffix" mixed-provider-content-drift

write_s26_report() {
  printf '    active_active_upgrade_integration_test.go:117: PostgreSQL 16.14: S26 from %s (%s installed), %s migrations from %s through %s, %s final schema entries\n' "$@"
}

reject_upgrade() {
  if verify_active_active_upgrade "$temp/log" "$1" >/dev/null 2>&1; then
    printf 'Invalid PostgreSQL upgrade evidence accepted (%s)\n' "$2" >&2
    exit 1
  fi
}

head -n 212 "$temp/current" > "$temp/projection"
release=$(cat "$temp/projection")
write_s26_report 65c18ba 158 54 20261223170000 20261228044338 932 > "$temp/report-158"
write_s26_report a8482f5 166 46 20261228044050 20261228044338 932 > "$temp/report-166"
cat "$temp/report-158" "$temp/report-166" > "$temp/paired.log"
cp "$temp/paired.log" "$temp/log"
verify_active_active_upgrade "$temp/log" "$release"

for invalid in operation provider carrier retention role-output binding-full binding-account binding-confirmation binding-certificate \
  skipped-carrier skipped-retention skipped-role-output skipped-binding-account skipped-binding-confirmation \
  skipped-binding-certificate wrong-certificate-version unexpected-later; do
  reject_upgrade "$(cat "$temp/$invalid")" "manifest-$invalid"
done
# Keep the total size fixed while changing each baseline boundary in isolation.
for boundary in 158 159 166 167 199 208 209 210 211 212; do
  manifest=$(sed "${boundary}s/_[a-z_]*\.sql/_wrong.sql/" "$temp/projection")
  reject_upgrade "$manifest" "manifest-boundary-$boundary"
done
# Preserve the version sequence and all boundary entries while changing an
# interior entry before baseline 158 or between the two baselines.
for interior in 80 162; do
  manifest=$(sed "${interior}s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/" "$temp/projection")
  reject_upgrade "$manifest" "manifest-content-$interior"
  manifest=$(sed "${interior}s/_.*\.sql$/_wrong.sql/" "$temp/projection")
  reject_upgrade "$manifest" "manifest-filename-$interior"
done

cp "$temp/report-158" "$temp/log"
reject_upgrade "$release" missing-report-166
cp "$temp/report-166" "$temp/log"
reject_upgrade "$release" missing-report-158
cat "$temp/report-166" "$temp/report-158" > "$temp/log"
reject_upgrade "$release" reversed-reports
for baseline in 158 166; do
  cat "$temp/paired.log" "$temp/report-$baseline" > "$temp/log"
  reject_upgrade "$release" "duplicate-report-$baseline"
done
printf '    active_active_upgrade_integration_test.go:114: PostgreSQL 16.14: 42 migrations from 20261228044050 through 20261228044326, 931 final schema entries\n' > "$temp/stale.log"
cp "$temp/stale.log" "$temp/log"
reject_upgrade "$release" obsolete-evidence
cat "$temp/paired.log" "$temp/stale.log" > "$temp/log"
reject_upgrade "$release" stale-and-current-observations

for change in \
  '1s/65c18ba/a8482f5/' '2s/a8482f5/65c18ba/' \
  '1s/(158 installed)/(166 installed)/' '2s/(166 installed)/(158 installed)/' \
  '1s/54 migrations/53 migrations/' '2s/46 migrations/45 migrations/' \
  '1s/from 20261223170000/from 20261228044050/' '2s/from 20261228044050/from 20261223170000/' \
  '1s/through 20261228044338/through 20261228044335/' '2s/through 20261228044338/through 20261228044335/' \
  '1s/932 final/0 final/' '2s/932 final/0 final/' '2s/932 final/933 final/' \
  '1s/PostgreSQL 16.14/PostgreSQL 15.14/' '2s/PostgreSQL 16.14/PostgreSQL 16.15/'; do
  sed "$change" "$temp/paired.log" > "$temp/log"
  reject_upgrade "$release" "$change"
done

if [[ $(wc -l < "$temp/current") == 213 ]]; then
  mode="target-project"
  compare_migrations "$temp/projection" "$temp/current"
  reject_pair "$temp/current" "$temp/current" already-upgraded
  reject_pair "$temp/empty-account" "$temp/current" missing-predecessor
  reject_pair "$temp/mixed-provider-drift" "$temp/current" drifted-prefix
  current=$(cat "$temp/current")
  cat "$temp/paired.log" > "$temp/full.log"
  cat >> "$temp/full.log" <<'S26'
    active_active_upgrade_integration_test.go:133: PostgreSQL 16.14: S26 clean 213, 213 migrations through 20261229001342, 934 final schema entries
    active_active_upgrade_integration_test.go:197: PostgreSQL 16.14: S26 staged 213 from 65c18ba (158 installed), 55 migrations from 20261223170000 through 20261229001342, 934 final schema entries
    active_active_upgrade_integration_test.go:197: PostgreSQL 16.14: S26 staged 213 from a8482f5 (166 installed), 47 migrations from 20261228044050 through 20261229001342, 934 final schema entries
    active_active_upgrade_integration_test.go:197: PostgreSQL 16.14: S26 direct 213 from 65c18ba (158 installed), 55 migrations from 20261223170000 through 20261229001342, 934 final schema entries
    active_active_upgrade_integration_test.go:197: PostgreSQL 16.14: S26 direct 213 from a8482f5 (166 installed), 47 migrations from 20261228044050 through 20261229001342, 934 final schema entries
S26
  cp "$temp/full.log" "$temp/log"
  verify_active_active_upgrade "$temp/log" "$current"
  reject_upgrade "$release" unexpected-target-reports
  for change in '213s/binding_target_project/other/' '213s/100644/120000/' \
    '213s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' \
    '212s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/'; do
    sed "$change" "$temp/current" > "$temp/bad-target"
    reject_pair "$temp/projection" "$temp/bad-target" "$change"
    reject_upgrade "$(cat "$temp/bad-target")" "$change"
  done
  for change in 1d 2d 3d 4d 5d 6d 7d 3p 4p 7p '3s/213 migrations/212 migrations/' \
    '4s/staged/direct/' '5s/47 migrations/46 migrations/' '6s/direct/staged/' \
    '7s/16.14/16.15/' '3,7s/934 final/935 final/' '7s/934 final/933 final/'; do
    sed "$change" "$temp/full.log" > "$temp/log"
    reject_upgrade "$current" "$change"
  done
  cp "$temp/paired.log" "$temp/log"
  reject_upgrade "$current" missing-target-reports
else
  [[ $(wc -l < "$temp/current") == 212 ]]
fi

printf 'Invitation image lineage and paired PostgreSQL upgrade evidence passed\n'
