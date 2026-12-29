#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # product.sh supplies work, fixtures and forward_port.

pg_mixed_target_project_cleanup() {
  local run=$1 directory
  [[ $run =~ ^[0-9a-f]{12}$ ]] || return 1
  directory="$work/pg-mixed-target-$run"
  [[ ! -L $directory ]] || return 1
  if [[ -d $directory ]]; then
    rm -f -- "$directory/state.json" && rmdir -- "$directory"
  fi
}

pg_mixed_target_project_fixture() (
  local pod=$1 run=$2 directory client_run lane issuance rest mailbox result keep=false
  # shellcheck disable=SC2034 # forward and cleanup_forwards use this array.
  local -a forwards=()
  [[ $run =~ ^[0-9a-f]{12}$ && $pod =~ ^[a-z0-9]+(-[a-z0-9]+)*$ ]] || return 1
  directory="$work/pg-mixed-target-$run"
  mkdir -m 700 -- "$directory" || return
  trap 'cleanup_forwards; if [[ $keep == false ]]; then pg_mixed_target_project_cleanup "$run"; fi' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  pg_mixed_endpoint "$pod" || return
  client_run=$(openssl rand -hex 6) || return
  pg_signing_seed_client pg_admin "$client_run" || return
  forward "pod/$pod" 9100 || return
  lane=$forward_port
  forward "pod/$pod" 9096 || return
  issuance=$forward_port
  forward "pod/$pod" 9098 || return
  rest=$forward_port
  forward kaname-ci-mail 8025 || return
  mailbox=$forward_port
  result=$(NO_PROXY=localhost,127.0.0.1 no_proxy=localhost,127.0.0.1 timeout --kill-after=5s 150s \
    python3 -B "$fixtures/pg-mixed-target-api.py" fixture "$run" "$directory" "$work/pki" "$rest" \
    --lane "$lane" --issuance "$issuance" --mailbox "$mailbox" --client-run "$client_run") || return
  pg_mixed_endpoint "$pod" || return
  keep=true
  printf '%s\n' "$result"
)

pg_mixed_target_project_command() (
  local action=$1 pod=$2 run=$3 handoff=$4
  shift 4
  # shellcheck disable=SC2034 # forward and cleanup_forwards use this array.
  local -a forwards=()
  [[ $run =~ ^[0-9a-f]{12}$ && $pod =~ ^[a-z0-9]+(-[a-z0-9]+)*$ ]] || return 1
  trap cleanup_forwards EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  pg_mixed_endpoint "$pod" || return
  forward "pod/$pod" 9098 || return
  timeout --kill-after=5s 45s python3 -B "$fixtures/pg-mixed-target-api.py" \
    "$action" "$run" "$work/pg-mixed-target-$run" "$work/pki" "$forward_port" "$@" <<< "$handoff" || return
  pg_mixed_endpoint "$pod"
)

pg_mixed_target_project_access() {
  [[ $4 == allowed || $4 == denied ]] || return 1
  pg_mixed_target_project_command access "$1" "$2" "$3" --expect "$4"
}

pg_mixed_target_project_revoke() {
  pg_mixed_target_project_command revoke "$1" "$2" "$3"
}
