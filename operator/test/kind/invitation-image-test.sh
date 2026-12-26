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
cp "$temp/carrier" "$temp/operation"
printf '100644 blob %040d\t20261227070000_operation_execution.sql\n' 1 >> "$temp/operation"
compare_migrations "$temp/old" "$temp/operation"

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
sed '193d' "$temp/operation" > "$temp/skipped-carrier"
sed '194s/operation_execution/other/' "$temp/operation" > "$temp/wrong-later"
cp "$temp/operation" "$temp/unexpected-later"
printf '100644 blob %040d\t20261227080000_other.sql\n' 1 >> "$temp/unexpected-later"
head -n 191 "$temp/current" > "$temp/extra"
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
reject_pair "$temp/old" "$temp/skipped-carrier" skipped-carrier
reject_pair "$temp/old" "$temp/wrong-later" wrong-later
reject_pair "$temp/old" "$temp/unexpected-later" unexpected-later
reject_pair "$temp/wrong-prefix" "$temp/wrong-boundary" wrong-boundary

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
operation=$(cat "$temp/operation")
write_log 35 20261227065000 751
verify_active_active_upgrade "$temp/log" "$carrier"
reject_upgrade "$operation" missing-later-observation
reject_upgrade "${carrier/logical_restore_function_privileges/other}" missing-anchor
write_log 36 20261227070000 752
verify_active_active_upgrade "$temp/log" "$operation"
reject_upgrade "$carrier" unexpected-later-observation
write_log 34 20261227064500 751
reject_upgrade "$carrier" obsolete-evidence
write_log 35 20261227070000 752
reject_upgrade "$operation" skipped-carrier-observation
write_log 35 20261227065000 0
reject_upgrade "$carrier" empty-catalog
write_log 35 20261227065000 751
cp "$temp/log" "$temp/duplicate.log"
cat "$temp/duplicate.log" >> "$temp/log"
reject_upgrade "$carrier" duplicate-observations

printf 'Invitation image lineage and exact PostgreSQL upgrade evidence passed\n'
