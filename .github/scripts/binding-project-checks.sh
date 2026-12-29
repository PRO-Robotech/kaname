#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
umask 077
test "$KANAME_REQUIRE_INTEGRATION" = 1
log=$(mktemp "$RUNNER_TEMP/kaname-binding-project.XXXXXXXX")
cases=(TestProjectReadConcurrentWithdrawal TestBindingProjectBirthRequiresFreshSnapshot)
pattern=$(IFS='|'; echo "${cases[*]}")
rc=0
go test -count=1 -timeout=12m -v ./internal/repo/kaname/pg -run "^($pattern)$" > "$log" 2>&1 || rc=$?
cat "$log"
if (( rc != 0 )); then exit "$rc"; fi
if grep -Eq '^[[:space:]]*--- SKIP:' "$log"; then
  echo "Проверки проекта содержат пропуск" >&2
  exit 1
fi

require_pass() {
  local name
  for name in "$@"; do
    if ! grep -Eq -- "^[[:space:]]*--- PASS: $name \(" "$log"; then
      echo "Нет PASS для $name" >&2
      return 1
    fi
  done
}
require_subtests() {
  local parent=$1 name
  shift
  for name in "$@"; do
    require_pass "$parent/$name"
  done
}
require_pass "${cases[@]}"
require_subtests TestProjectReadConcurrentWithdrawal Gen1 Gen1/ArmAnchor Gen1/ArmNames FULL FULL/ArmAnchor FULL/ArmNames
for wave in Gen1/ArmAnchor Gen1/ArmNames FULL/ArmAnchor FULL/ArmNames; do
  require_subtests "TestProjectReadConcurrentWithdrawal/$wave" account-{1..8}
done
for wave in Gen1/one-pool Gen1/three-pools FULL/one-pool FULL/three-pools; do
  require_subtests TestProjectReadConcurrentWithdrawal "$wave" "$wave"/account-{1..3}
done
require_subtests TestBindingProjectBirthRequiresFreshSnapshot missing_history journal_share ordinary_update \
  creator_dependency home_account_dependency takeover_before_rebase expired_at_commit \
  binding_metadata group_metadata group_membership creator_email_change \
  group_membership/before_membership \
  missing_history/unchanged journal_share/unchanged ordinary_update/unchanged \
  creator_dependency/unchanged home_account_dependency/unchanged binding_metadata/unchanged \
  group_metadata/unchanged creator_email_change/unchanged takeover_before_rebase/live_lease \
  expired_at_commit/live_lease
