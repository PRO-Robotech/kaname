#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# Sourced by product.sh for the own keys registration workload.
# shellcheck source-path=SCRIPTDIR
# shellcheck disable=SC2154

# shellcheck source=quota-distribution.sh
source "$fixtures/quota-distribution.sh"

binding_active() {
  python3 -B "$fixtures/binding-active.py" "$@"
}

binding_distribution_forward() {
  local target=$1 remote=$2 check pid log
  log=$(mktemp "$work/binding-forward.XXXXXXXX") || return 1
  kn port-forward --address 127.0.0.1 "$target" ":$remote" > "$log" 2>&1 &
  pid=$!
  binding_forwards+=("$pid")
  for ((check=0; check<60; check++)); do
    binding_port=$(awk '/^Forwarding from 127\.0\.0\.1:[0-9]+ -> [0-9]+$/ {sub(/^.*:/, ""); print $1; exit}' "$log")
    if [[ $binding_port =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then return 0; fi
    sleep 0.2
  done
  printf 'Could not establish the dedicated Kind port forward.\n' >&2
  return 1
}

binding_close_forwards() {
  local pid
  for pid in "${binding_forwards[@]}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${binding_forwards[@]}"; do wait "$pid" 2>/dev/null || true; done
  binding_forwards=()
}

binding_probe_pods() {
  local pod lane token
  local -a rests=()
  for pod in "$@"; do
    [[ $pod =~ ^kaname-api-[a-z0-9]+-[a-z0-9]+$ ]] || return 1
    binding_distribution_forward "pod/$pod" 9098 || return 1
    rests+=("$binding_port")
  done
  binding_distribution_forward "pod/$1" 9100 || return 1
  lane=$binding_port
  # Use another replica for OAuth whenever the topology permits it.
  binding_distribution_forward "pod/${2:-$1}" 9096 || return 1
  token=$binding_port
  python3 -B "$fixtures/binding-rights.py" --environment "$environment" --pki "$pki" \
    --probe-pods "$lane" "$token" "${rests[@]}" || return 1
  binding_close_forwards
}

binding_scale() {
  local count=$1 current_pods
  current_pods=$(binding_active scale "$binding_replicas" "$count") || return 1
  binding_replicas=$count
  mapfile -t binding_pods <<< "$current_pods"
  [[ ${#binding_pods[@]} = "$count" ]] || return 1
  binding_probe_pods "${binding_pods[@]}" || return 1
  binding_stages+=("$count")
  stamp "Confirmed $count ready API replicas and their HTTPS endpoints"
}

binding_distribution_cleanup() {
  local status=$1 pid
  trap - EXIT INT TERM
  for pid in "$binding_observer" "$binding_rights"; do
    if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; fi
  done
  binding_close_forwards
  binding_quota_stop
  binding_clients_stop || status=1
  if ((binding_needs_restore)); then
    binding_active restore > /dev/null || status=1
  fi
  for pid in "$binding_observer" "$binding_rights"; do
    if [[ -n $pid ]]; then wait "$pid" 2>/dev/null || true; fi
  done
  exit "$status"
}

binding_start_rights() {
  local environment=$1 pod mailbox port
  local -a routes=()
  [[ ${#binding_pods[@]} = 3 ]] || return 1
  binding_distribution_forward service/kaname-ci-mail 8025 || return 1; mailbox=$binding_port
  for pod in "${binding_pods[@]}"; do
    for port in 9100 9096 9098; do
      binding_distribution_forward "pod/$pod" "$port" || return 1
      routes+=("$binding_port")
    done
  done
  python3 -B "$fixtures/binding-rights.py" --environment "$environment" --pki "$pki" \
    --replicas "$mailbox" "${routes[@]}" --ready-file "$work/binding-rights-ready" \
    --load-start-file "$work/binding-start" > "$work/binding-rights.json" &
  binding_rights=$!
  local deadline=$((SECONDS + 180))
  while [[ ! -f $work/binding-rights-ready ]]; do
    ((SECONDS < deadline)) && kill -0 "$binding_rights" 2>/dev/null || return 1
    sleep 0.5
  done
}

binding_distribution() (
  local environment=$1 pki="$work/binding-pki"
  local binding_replicas=1 binding_needs_restore=0 binding_port binding_observer='' binding_rights=''
  local binding_quota_pid='' binding_quota_control='' replacement count phase client_status=0
  local -a binding_forwards=() binding_pods=() binding_stages=() replacement_pods=()
  [[ $scenario = own && ${KANAME_BINDING_LOAD:-} = true && -f $environment ]] || exit 1
  assert_kind_context || exit 1
  [[ -s $work/binding-run-id ]] || exit 1
  mkdir -p -- "$pki" || exit 1
  public_bundle > "$pki/ca.crt" || exit 1
  kn get secret/kaname-ci-edge-client -o 'jsonpath={.data.tls\.crt}' | base64 -d > "$pki/edge.crt" || exit 1
  kn get secret/kaname-ci-edge-client -o 'jsonpath={.data.tls\.key}' | base64 -d > "$pki/edge.key" || exit 1
  [[ -s $pki/ca.crt && -s $pki/edge.crt && -s $pki/edge.key ]] || exit 1
  if ! openssl x509 -noout -checkend 0 -in "$pki/edge.crt" > /dev/null; then
    printf 'The isolated Kind edge client certificate has expired.\n' >&2
    exit 1
  fi
  rm -f -- "$work/binding-start" "$work/binding-rights-ready" "$work/binding-results.json" \
    "$work/binding-load.json" "$work/binding-queue.json" "$work/binding-diagnostics.json" || exit 1
  trap 'binding_distribution_cleanup "$?"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  binding_quota_start || exit 1
  for count in 1 3 5; do
    if ((count > 1)); then binding_needs_restore=1; fi
    binding_scale "$count" || exit 1
    case "$count" in
      1) phase=one ;;
      3) phase=three ;;
      5) phase=five ;;
    esac
    binding_quota_signal "$phase" && binding_quota_wait "$phase" || exit 1
    binding_active benchmark "$count" || exit 1
  done
  binding_scale 3 || exit 1
  binding_quota_signal before-replacement || exit 1
  binding_clients_prepare || exit 1
  binding_start_rights "$environment" || exit 1
  binding_quota_wait before-replacement || exit 1
  binding_clients_start || exit 1
  printf '%s\n' "$binding_start" > "$work/binding-start.tmp" || exit 1
  mv -- "$work/binding-start.tmp" "$work/binding-start" || exit 1
  binding_active observe "$binding_start" &
  binding_observer=$!
  wait "$binding_rights" || exit 1
  binding_rights=
  binding_close_forwards
  replacement=$(binding_active interrupt) || exit 1
  mapfile -t replacement_pods <<< "$replacement"
  [[ ${#replacement_pods[@]} = 3 ]] || exit 1
  binding_probe_pods "${replacement_pods[@]}" || exit 1
  binding_quota_signal after-replacement || exit 1
  # A gap is a failed run. Still collect the last queue sample before the
  # cleanup trap stops observers, so that the failed window is diagnosable.
  binding_clients_wait || client_status=$?
  wait "$binding_observer" || exit 1
  binding_observer=
  ((client_status == 0)) || exit "$client_status"
  binding_quota_wait after-replacement || exit 1
  binding_scale 1 || exit 1
  binding_needs_restore=0
  binding_quota_signal restored && binding_quota_wait restored && binding_quota_finish || exit 1
  printf '%s\n' "${binding_stages[@]}" | jq -s . > "$work/binding-scale.json" || exit 1
  binding_active verify || exit 1
)
