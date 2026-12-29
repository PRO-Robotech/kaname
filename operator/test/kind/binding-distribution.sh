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

binding_process_live() {
  local pid=$1 log=$2
  [[ "$log" -ef "/proc/$pid/fd/1" ]] && kill -0 "$pid" 2>/dev/null
}

binding_distribution_forward() {
  local target=$1 remote=$2 check pid log
  log=$(mktemp "$work/binding-forward.XXXXXXXX") || return 1
  kubectl --context "kind-$cluster" --kubeconfig "$config" -n kaname \
    port-forward --address 127.0.0.1 "$target" ":$remote" > "$log" 2>&1 &
  pid=$!
  binding_forwards[$pid]=$log
  for ((check=0; check<60; check++)); do
    binding_port=$(awk '/^Forwarding from 127\.0\.0\.1:[0-9]+ -> [0-9]+$/ {sub(/^.*:/, ""); print $1; exit}' "$log")
    if [[ $binding_port =~ ^[0-9]+$ ]] && binding_process_live "$pid" "$log"; then return 0; fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.2
  done
  printf 'Could not establish the dedicated Kind port forward.\n' >&2
  return 1
}

binding_close_forwards() {
  local pid
  local -a reap=()
  for pid in "${!binding_forwards[@]}"; do
    if binding_process_live "$pid" "${binding_forwards[$pid]}"; then
      kill "$pid" 2>/dev/null || true
      reap+=("$pid")
    elif ! kill -0 "$pid" 2>/dev/null; then
      reap+=("$pid")
    fi
  done
  for pid in "${reap[@]}"; do wait "$pid" 2>/dev/null || true; done
  binding_forwards=()
}

binding_probe_pods() {
  local pod lane token
  local -a rests=() options=()
  if [[ $1 = --replacement ]]; then
    shift
    [[ $# = 3 ]] || return 1
    options+=(--revoked-binding-state "$binding_private/selector.json")
  fi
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
    --probe-pods "$lane" "$token" "${rests[@]}" "${options[@]}" || return 1
  binding_close_forwards
}

binding_scale() {
  local count=$1 current_pods previous=$binding_replicas
  local -a options=()
  if [[ $previous = 3 && $count = 1 ]]; then
    options+=(--deleted-binding-state "$binding_private/selector.json")
  fi
  current_pods=$(binding_active scale "$binding_replicas" "$count" "${options[@]}") || return 1
  binding_replicas=$count
  mapfile -t binding_pods <<< "$current_pods"
  [[ ${#binding_pods[@]} = "$count" ]] || return 1
  local prefix=binding
  if [[ ${KANAME_BINDING_MEASUREMENT:-} = throughput ]]; then prefix=binding-early; fi
  binding_probe_pods "${binding_pods[@]}" > "$work/$prefix-probe-$previous-$count.json" || return 1
  binding_active confirm-pods "$previous" "$count" "${binding_pods[@]}" || return 1
  binding_stages+=("$count")
  stamp "Confirmed $count ready API replicas and their HTTPS endpoints"
}

binding_registration_timing_follow() {
  [[ ${KANAME_BINDING_COLLECT_PERFORMANCE_DIAGNOSTICS:-} = true ]] || return 0
  local pod slot
  for pod in "$@"; do
    [[ $pod =~ ^kaname-api-[a-z0-9]+-[a-z0-9]+$ && -z ${binding_timing_seen[$pod]:-} ]] || continue
    slot=$((${#binding_timing_pids[@]} + 1))
    ((slot <= 4)) || break
    binding_timing_seen[$pod]=1
    # Consume pod logs through a pipe. Only the bounded numeric summary goes
    # into the private fixture directory and then the existing CI step log.
    python3 -B "$fixtures/binding_registration_timing.py" "$binding_start" "$binding_duration" "$slot" \
      "$binding_private/timing-stop" kubectl --context "kind-$cluster" --kubeconfig "$config" -n kaname \
      logs "$pod" -c kaname > "$binding_private/timing-$slot.json" 2>/dev/null &
    binding_timing_pids[slot]=$!
  done
}

binding_registration_timing_finish() {
  [[ ${KANAME_BINDING_COLLECT_PERFORMANCE_DIAGNOSTICS:-} = true && $binding_timing_reported = 0 ]] || return 0
  local slot pid running
  local -a completed=()
  if ((${#binding_timing_pids[@]} == 0)); then
    binding_timing_reported=1
    printf '%s\n' '{"registration_timing":{"coverage":"best_effort","state":"not_started"}}'
    return 0
  fi
  if ! { : > "$binding_private/timing-stop"; } 2>/dev/null; then
    running=$(jobs -pr)
    for slot in "${!binding_timing_pids[@]}"; do
      pid=${binding_timing_pids[$slot]}
      # The job table also covers a newly forked collector before stdout is
      # redirected. A collector that closed already only needs the wait below.
      if binding_process_live "$pid" "$binding_private/timing-$slot.json" ||
        [[ $'\n'$running$'\n' == *$'\n'"$pid"$'\n'* ]]; then
        kill -TERM "$pid" 2>/dev/null || true
      fi
    done
  fi
  for slot in "${!binding_timing_pids[@]}"; do
    if wait "${binding_timing_pids[$slot]}" 2>/dev/null; then completed[slot]=1; fi
  done
  # If TERM interrupted a wait, the EXIT trap can still stop and reap peers.
  binding_timing_reported=1
  for slot in "${!binding_timing_pids[@]}"; do
    if [[ ${completed[$slot]:-0} = 1 && -s $binding_private/timing-$slot.json ]]; then
      cat -- "$binding_private/timing-$slot.json" 2>/dev/null && continue
    fi
    printf '{"registration_timing":{"coverage":"best_effort","replica":%d,"state":"unavailable"}}\n' "$slot"
  done
}

binding_distribution_cleanup() {
  local status=$1 pid
  trap - EXIT INT TERM
  # TERM can reach a newly forked helper before Bash resets its traps.
  # Only the shell owning the window may stop its peers or restore replicas.
  [[ $BASHPID == "$binding_distribution_owner" ]] || exit "$status"
  binding_registration_timing_finish || true
  for pid in "$binding_observer" "$binding_rights" "$binding_direct"; do
    if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; fi
  done
  binding_close_forwards
  binding_quota_stop
  binding_clients_stop || status=1
  if ((binding_census)); then
    binding_active stop-census || status=1
  fi
  if ((binding_needs_restore)); then
    binding_active restore > /dev/null || status=1
  fi
  for pid in "$binding_observer" "$binding_rights" "$binding_direct"; do
    if [[ -n $pid ]]; then wait "$pid" 2>/dev/null || true; fi
  done
  if [[ -n $binding_private ]]; then
    rm -f -- "$binding_private"/timing-*.json "$binding_private/timing-stop" || true
    rm -f -- "$binding_private/selector.json" || status=1
    rmdir -- "$binding_private" || status=1
  fi
  exit "$status"
}

binding_start_rights() {
  local environment=$1 mode=${2:-observe} pod mailbox port
  local -a routes=()
  [[ ${#binding_pods[@]} = 3 ]] || return 1
  binding_distribution_forward service/kaname-ci-mail 8025 || return 1; mailbox=$binding_port
  for pod in "${binding_pods[@]}"; do
    for port in 9100 9096 9098; do
      binding_distribution_forward "pod/$pod" "$port" || return 1
      routes+=("$binding_port")
    done
  done
  if [[ $mode = delete ]]; then
    python3 -B "$fixtures/binding-rights.py" --environment "$environment" --pki "$pki" \
      --replicas "$mailbox" "${routes[@]}" --delete-binding-state "$binding_private/selector.json" \
      > "$work/binding-delete.json" || return 1
    jq -es 'length == 1 and .[0].deleted_bindings == 1 and .[0].revoked_replicas == 3' \
      "$work/binding-delete.json" > /dev/null || return 1
    binding_close_forwards
    return 0
  fi
  python3 -B "$fixtures/binding-rights.py" --environment "$environment" --pki "$pki" \
    --replicas "$mailbox" "${routes[@]}" --ready-file "$work/binding-rights-ready" \
    --binding-state "$binding_private/selector.json" \
    --load-start-file "$work/binding-start" > "$work/binding-rights.json" &
  binding_rights=$!
  local deadline=$((SECONDS + 180))
  while [[ ! -f $work/binding-rights-ready ]]; do
    ((SECONDS < deadline)) && kill -0 "$binding_rights" 2>/dev/null || return 1
    sleep 0.5
  done
}

binding_direct_wait() {
  local file=$1 deadline=$((SECONDS + $2))
  while [[ ! -s $file ]]; do
    ((SECONDS < deadline)) && kill -0 "$binding_direct" 2>/dev/null || return 1
    sleep 0.2
  done
  [[ $(< "$file") == true ]]
}

binding_direct_start() {
  # Prepare the role before the registration observer is attached. Bearers
  # remain in this process through the independent worker replacement.
  python3 -B "$fixtures/binding-direct.py" "$1" &
  binding_direct=$!
  binding_direct_wait "$work/binding-direct-ready.json" 220
}

binding_direct_release() {
  printf 'true\n' > "$work/binding-direct-go.tmp" &&
    mv -- "$work/binding-direct-go.tmp" "$work/binding-direct-go.json" &&
    binding_direct_wait "$work/binding-direct-granted.json" 280
}

binding_setup() {
  [[ $scenario = own && ${KANAME_BINDING_LOAD:-} = true && -f $environment ]] || return 1
  assert_kind_context || return 1
  [[ -s $work/binding-run-id ]] || return 1
  mkdir -p -- "$pki" || return 1
  public_bundle > "$pki/ca.crt" || return 1
  kn get secret/kaname-ci-edge-client -o 'jsonpath={.data.tls\.crt}' | base64 -d > "$pki/edge.crt" || return 1
  kn get secret/kaname-ci-edge-client -o 'jsonpath={.data.tls\.key}' | base64 -d > "$pki/edge.key" || return 1
  [[ -s $pki/ca.crt && -s $pki/edge.crt && -s $pki/edge.key ]] || return 1
  if ! openssl x509 -noout -checkend 0 -in "$pki/edge.crt" > /dev/null; then
    printf 'The isolated Kind edge client certificate has expired.\n' >&2
    return 1
  fi
}

binding_history_live() {
  binding_process_live "${binding_history_pids[$1]}" "$binding_history/$1.log"
}

binding_history_current() {
  local census=$1
  # The observer owns the entire process history, so a previous container
  # under the same Pod UID is also a missing interval.
  if ! kn --request-timeout=15s get pods -l install.kaname.cloud/workload=api -o json |
    jq -e --slurpfile ready "$census" '
      [.items[] | .metadata as $pod | select($ready[0][$pod.name] != null)
        | select($pod.uid == $ready[0][$pod.name] and $pod.deletionTimestamp == null
          and any(.status.containerStatuses[]?; .name == "kaname" and .ready and .restartCount == 0))]
      | length == ($ready[0] | length)' >/dev/null; then
    printf 'An early API replica changed before its full history was confirmed.\n' >&2
    return 1
  fi
}

binding_history_follow() {
  local census=$1 pod deadline
  binding_history_current "$census" || return 1
  deadline=$((SECONDS + 20))
  for pod in "${binding_pods[@]}"; do
    if [[ -z ${binding_history_pids[$pod]:-} ]]; then
      # Keep reading through rollout. The Pod log API cannot read removed pods.
      kubectl --context "kind-$cluster" --kubeconfig "$config" -n kaname \
        logs "$pod" -c kaname --follow --tail=-1 > "$binding_history/$pod.log" 2> "$binding_history/$pod.stderr" &
      binding_history_pids[$pod]=$!
    fi
  done
  for pod in "${binding_pods[@]}"; do
    while [[ ! -s $binding_history/$pod.log ]] && kill -0 "${binding_history_pids[$pod]}" 2>/dev/null &&
      ((SECONDS < deadline)); do
      sleep 0.2
    done
    if [[ ! -s $binding_history/$pod.log ]] || ! binding_history_live "$pod"; then
      printf 'Could not follow the full early API history.\n' >&2
      return 1
    fi
  done
}

binding_history_snapshot() {
  local pod=$1 pid=$2 rc=0 size
  local census="$work/binding-early-ready-5-1.json" stream="$binding_history/$1.log"
  # Only this still-running, locally terminated follower can return 1 on TERM.
  # Its exit status alone cannot establish that we have a complete log.
  binding_history_live "$pod" && kill "$pid" 2>/dev/null || return 1
  wait "$pid" || rc=$?
  case $rc in
    0|143) ;;
    1) [[ ! -s $binding_history/$pod.stderr ]] || return 1 ;;
    *) return 1 ;;
  esac
  binding_history_current "$census" || return 1
  jq -e --arg pod "$pod" 'keys == [$pod]' "$census" >/dev/null || return 1
  kn --request-timeout=15s logs "$pod" -c kaname --tail=-1 > "$stream.snapshot" || return 1
  binding_history_current "$census" || return 1
  # Reject rotation, truncation or a different process even if the new read succeeded.
  size=$(wc -c < "$stream") || return 1
  ((size > 0)) && cmp -s -n "$size" -- "$stream" "$stream.snapshot" || return 1
  mv -- "$stream.snapshot" "$stream"
}

binding_history_finish() {
  local survivor=${binding_pods[0]} pod pid deadline=$((SECONDS + 20))
  for pod in "${!binding_history_pids[@]}"; do
    pid=${binding_history_pids[$pod]}
    if [[ $pod = "$survivor" ]]; then
      if ! binding_history_snapshot "$pod" "$pid"; then
        printf 'Could not verify the final log snapshot of the retained API replica.\n' >&2
        return 1
      fi
    else
      while binding_history_live "$pod" && ((SECONDS < deadline)); do sleep 0.2; done
      if kill -0 "$pid" 2>/dev/null || ! wait "$pid"; then
        printf 'The log stream of an early API replica did not close cleanly.\n' >&2
        return 1
      fi
    fi
  done
  printf '%s\n' "${!binding_history_pids[@]}" > "$binding_history/complete" || return 1
  binding_history_pids=()
}

binding_history_stop() {
  local pod pid
  for pod in "${!binding_history_pids[@]}"; do
    pid=${binding_history_pids[$pod]}
    if binding_history_live "$pod"; then
      kill "$pid" 2>/dev/null || true
    elif kill -0 "$pid" 2>/dev/null; then
      continue
    fi
    wait "$pid" 2>/dev/null || true
  done
}

# Measure a fixed population immediately after both original P8 passes.
# The later quota and continuous registration phase scales independently.
binding_throughput() (
  local environment=$1 pki="$work/binding-pki" count previous census binding_port
  local binding_history="$work/binding-early-history"
  local binding_replicas=1 binding_needs_restore=0
  local -a binding_pods=() binding_stages=()
  local -A binding_forwards=() binding_history_pids=()
  export KANAME_BINDING_MEASUREMENT=throughput
  binding_setup || exit 1
  mkdir -m 700 -- "$binding_history" || exit 1
  trap 'status=$?; trap - EXIT INT TERM; binding_close_forwards;
    binding_history_stop;
    if ((binding_needs_restore)); then binding_active restore >/dev/null || status=1; fi
    exit "$status"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  for count in 1 3 5; do
    if ((count > 1)); then binding_needs_restore=1; fi
    previous=$binding_replicas
    binding_scale "$count" || exit 1
    census="$work/binding-early-ready-$previous-$count.json"
    binding_history_follow "$census" || exit 1
    binding_active benchmark "$count" || exit 1
    binding_history_follow "$census" || exit 1
  done
  binding_scale 1 || exit 1
  binding_needs_restore=0
  binding_history_finish || exit 1
)

binding_distribution() (
  unset KANAME_BINDING_MEASUREMENT
  local binding_private=''
  local environment=$1 pki="$work/binding-pki"
  local binding_replicas=1 binding_needs_restore=0 binding_census=0 binding_port binding_observer='' binding_rights='' binding_direct=''
  local binding_quota_pid='' binding_quota_control='' replacement count phase client_status=0
  local binding_timing_reported=0
  local -a binding_pods=() binding_stages=() replacement_pods=() binding_timing_pids=()
  local -A binding_forwards=() binding_timing_seen=()
  binding_setup || exit 1
  for count in 1 3 5; do
    [[ -s $work/binding-trials-$count.json && -s $work/binding-rate-$count.json ]] || exit 1
  done
  rm -f -- "$work/binding-direct-ready.json" "$work/binding-direct-go.json" "$work/binding-direct-granted.json" \
    "$work/binding-recovery.json" "$work/binding-start" "$work/binding-rights-ready" "$work/binding-results.json" \
    "$work/binding-load.json" "$work/binding-queue.json" "$work/binding-diagnostics.json" \
    "$work/binding-probe-replacement.json" "$work/binding-delete.json" || exit 1
  local -r binding_distribution_owner=$BASHPID
  trap 'binding_distribution_cleanup "$?"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  binding_private=$(mktemp -d /tmp/kaname-binding-fixture.XXXXXXXX) || exit 1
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
  done
  binding_census=1
  binding_active start-census || exit 1
  binding_scale 3 || exit 1
  binding_quota_signal before-replacement || exit 1
  binding_clients_prepare || exit 1
  binding_direct_start "$environment" || exit 1
  binding_start_rights "$environment" || exit 1
  binding_quota_wait before-replacement || exit 1
  # Role.Create checks the audit outbox INSERT triggers during rights setup.
  binding_active start-commit-observer || exit 1
  binding_clients_start || exit 1
  binding_registration_timing_follow "${binding_pods[@]}" || true
  printf '%s\n' "$binding_start" > "$work/binding-start.tmp" || exit 1
  mv -- "$work/binding-start.tmp" "$work/binding-start" || exit 1
  binding_active observe "$binding_start" &
  binding_observer=$!
  wait "$binding_rights" || exit 1
  binding_rights=
  binding_close_forwards
  binding_direct_release || exit 1
  replacement=$(binding_active interrupt) || exit 1
  mapfile -t replacement_pods <<< "$replacement"
  [[ ${#replacement_pods[@]} = 3 ]] || exit 1
  binding_registration_timing_follow "${replacement_pods[@]}" || true
  binding_probe_pods --replacement "${replacement_pods[@]}" > "$work/binding-probe-replacement.json" || exit 1
  binding_quota_signal after-replacement || exit 1
  wait "$binding_direct" || exit 1
  binding_direct=
  # A gap is a failed run. Still collect the last queue sample before the
  # cleanup trap stops observers, so that the failed window is diagnosable.
  binding_clients_wait || client_status=$?
  wait "$binding_observer" || exit 1
  binding_observer=
  binding_active registration-commits || exit 1
  binding_clients_merge || exit 1
  binding_active stop-commit-observer || exit 1
  binding_registration_timing_finish || true
  ((client_status == 0)) || exit "$client_status"
  binding_quota_wait after-replacement || exit 1
  binding_pods=("${replacement_pods[@]}")
  binding_start_rights "$environment" delete || exit 1
  binding_scale 1 || exit 1
  binding_needs_restore=0
  binding_quota_signal restored && binding_quota_wait restored && binding_quota_finish || exit 1
  printf '%s\n' "${binding_stages[@]}" | jq -s . > "$work/binding-scale.json" || exit 1
  if [[ ${KANAME_BINDING_COLLECT_PERFORMANCE_DIAGNOSTICS:-} = true ]]; then
    binding_active verify --collect-performance-diagnostics || exit 1
  else
    binding_active verify || exit 1
  fi
)
