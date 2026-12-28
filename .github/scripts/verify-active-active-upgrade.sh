#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
# shellcheck source=operator/test/kind/previous-image.sh
source "$repo/operator/test/kind/previous-image.sh"

verify_active_active_upgrade() {
  local log=$1 manifest=$2 observations report_prefix ancestor_report main_report ancestor_prefix main_prefix
  local -a reports
  verify_invitation_suffix /dev/stdin <<< "$manifest" || return
  awk -F '\t' '
    NF!=2 || $1 !~ /^100(644|755) blob [0-9a-f]+$/ || length($1)!=52 ||
      $2 !~ /^[0-9]+_.+[.]sql$/ {exit 1}
    {version=$2+0; if (version<=previous) exit 1; previous=version}
    NR==158 && $2!="20261221161000_subscription_event_ownership.sql" {exit 1}
    NR==159 && $2!="20261223170000_account_page_visibility.sql" {exit 1}
    NR==166 && $2!="20261228010000_workload_audit_reserve.sql" {exit 1}
    NR==167 && $2!="20261228044050_logical_restore_function_privileges.sql" {exit 1}
    NR==199 && $2!="20261228044259_invitation_delivery.sql" {exit 1}
    NR==208 && $2!="20261228044326_operation_execution.sql" {exit 1}
    NR==209 && $2!="20261228044329_registration_siem.sql" {exit 1}
    NR==210 && $2!="20261228044332_provider_replacement_order.sql" {exit 1}
    NR==211 && $2!="20261228044335_binding_empty_account.sql" {exit 1}
    NR==212 && $2!="20261228044338_binding_project_projection.sql" {exit 1}
    END {if (NR!=212) exit 1}
  ' <<< "$manifest" || return

  # Generated with migration_manifest . <baseline-revision> | sha256sum.
  # Each ordered line binds the mode, content-addressed blob ID and filename.
  # The verifier needs only the candidate tree, including in a shallow checkout.
  ancestor_prefix=$(head -n 158 <<< "$manifest" | sha256sum) || return
  [[ ${ancestor_prefix%% *} == b3c523e3b9e21b2aa3c2322a87054fd789e0dd61040e528d04b4742a426626f3 ]] || return # 65c18ba
  main_prefix=$(head -n 166 <<< "$manifest" | sha256sum) || return
  [[ ${main_prefix%% *} == 4047027525046e51bc97ae5be5f33989d4680b704d09cc28eb853bbad6a6c1e9 ]] || return # a8482f5

  # The reports come from one test run against the same fresh installation.
  # Include every report from this source so stale and duplicate lines fail.
  report_prefix='^[[:space:]]*active_active_upgrade_integration_test[.]go:[0-9]+: PostgreSQL '
  observations=$(grep -E -- "$report_prefix" "$log") || return
  mapfile -t reports <<< "$observations"
  ((${#reports[@]} == 2)) || return
  ancestor_report="${report_prefix}16[.]([0-9]+): S26 from 65c18ba [(]158 installed[)], 54 migrations from 20261223170000 through 20261228044338, ([1-9][0-9]*) final schema entries$"
  [[ ${reports[0]} =~ $ancestor_report ]] || return
  main_report="${report_prefix}16[.]${BASH_REMATCH[1]}: S26 from a8482f5 [(]166 installed[)], 46 migrations from 20261228044050 through 20261228044338, ${BASH_REMATCH[2]} final schema entries$"
  [[ ${reports[1]} =~ $main_report ]]
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  manifest=$(migration_manifest "$repo" "${GITHUB_SHA:?}")
  if ! verify_active_active_upgrade "${1:?test log required}" "$manifest"; then
    printf 'Missing exact PostgreSQL upgrade evidence for the checked-out migration lineage.\n' >&2
    exit 1
  fi
fi
