#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# Sourced by the own keys scaling workload.
# shellcheck disable=SC2154

binding_quota_start() {
  binding_quota_control=$(mktemp -d "$work/binding-quota.XXXXXXXX") || return 1
  rm -f -- "$work/binding-quota.json" || return 1
  python3 -B "$fixtures/quota-active.py" --environment "$environment" --pki "$pki" \
    --control "$binding_quota_control" --revision "$revision" > "$binding_quota_control/report.json" &
  binding_quota_pid=$!
}

binding_quota_signal() {
  local phase=$1
  [[ -n $binding_quota_pid && -d $binding_quota_control ]] &&
    (set -o noclobber; : > "$binding_quota_control/request-$phase")
}

binding_quota_wait() {
  local phase=$1 deadline=$((SECONDS + 240))
  while [[ ! -f $binding_quota_control/done-$phase ]]; do
    if ! ((SECONDS < deadline)) || ! kill -0 "$binding_quota_pid" 2>/dev/null; then
      printf 'OAuth quota phase %s did not finish on the expected pod cohort.\n' "$phase" >&2
      return 1
    fi
    sleep 0.2
  done
}

binding_quota_finish() {
  local status=0
  wait "$binding_quota_pid" || status=$?
  binding_quota_pid=''
  ((status == 0)) && [[ -s $binding_quota_control/report.json ]] &&
    mv -- "$binding_quota_control/report.json" "$work/binding-quota.json"
}

binding_quota_stop() {
  if [[ -n $binding_quota_pid ]]; then
    kill "$binding_quota_pid" 2>/dev/null || true
    wait "$binding_quota_pid" 2>/dev/null || true
  fi
}
