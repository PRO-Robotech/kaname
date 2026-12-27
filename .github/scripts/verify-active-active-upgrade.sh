#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
# shellcheck source=operator/test/kind/previous-image.sh
source "$repo/operator/test/kind/previous-image.sh"

verify_active_active_upgrade() {
  local log=$1 manifest=$2 span last observation
  verify_invitation_suffix /dev/stdin <<< "$manifest" || return
  span=$(awk -F '\t' '
    $2=="20261224020000_logical_restore_function_privileges.sql" {start=NR}
    $2=="20261227063000_invitation_delivery.sql" {invitation=NR}
    END {
      if (!start || invitation-start+1!=33) exit 1
      print NR-start+1
    }' <<< "$manifest") || return
  last=${manifest##*$'\n'}
  last=${last#*$'\t'}
  last=${last%%_*}
  # A stale report mixed into this log cannot coexist with the current
  # report, even when one of the two matches the manifest exactly.
  observation=$(grep -E '^[[:space:]]*active_active_upgrade_integration_test[.]go:[0-9]+: PostgreSQL .* final schema entries$' "$log") || return
  [[ $observation =~ ^[[:space:]]*active_active_upgrade_integration_test[.]go:[0-9]+:\ PostgreSQL\ 16[.][0-9]+:\ $span\ migrations\ from\ 20261224020000\ through\ $last,\ [1-9][0-9]*\ final\ schema\ entries$ ]]
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  manifest=$(migration_manifest "$repo" "${GITHUB_SHA:?}")
  if ! verify_active_active_upgrade "${1:?test log required}" "$manifest"; then
    printf 'Missing exact PostgreSQL upgrade evidence for the checked-out migration lineage.\n' >&2
    exit 1
  fi
fi
