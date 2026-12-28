#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -Eeuo pipefail
fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=operator/test/kind/pg-operation-ha.sh
source "$fixtures/pg-operation-ha.sh"
# shellcheck source=operator/test/kind/pg-ha.sh
source "$fixtures/pg-ha.sh"

temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
fixture_installation=fixture-installation
fixture_cluster=fixture-cluster
fixture_binding=$(printf 'a%.0s' {1..64})
fixture_receipt_hash=$(printf 'b%.0s' {1..64})
fixture_boundary=0/EF
fixture_active_boundary=0/1F0
fixture_epoch=00000000-0000-4000-8000-000000000001
fixture_source_review="101.$fixture_receipt_hash"
fixture_target_review="102.$fixture_receipt_hash"
fixture_source_proof="$fixture_boundary.$fixture_receipt_hash"
fixture_since='2026-12-22T00:00:01Z'
fixture_opened='2026-12-22 00:00:01.100 UTC'
fixture_deleting='2026-12-22 00:00:01.900 UTC'
fixture_writer_seen='2026-12-22 00:00:03.200 UTC'
fixture_stop='2026-12-22 00:00:02.000 UTC'
fixture_promote='2026-12-22 00:00:03.000 UTC'
fixture_primary=kaname-pg-1
fixture_owner=kaname-live-fixture
fixture_secret='synthetic-secret-probe'

trace() { printf '%s\n' "$*" >> "$work/trace"; }
assert_no_trace() { ! grep -Fxq -- "$1" "$work/trace"; }
stamp() {
  [[ $1 = *'replayed=2 prior_stopped=true rejoined=true endpoints=1 epoch_preserved=true active=true api_ready=2' ]] || return 1
  trace published
}
pg_wait() {
  local seconds=$1
  shift 2
  if [[ $1 = pg_live_seal && $seconds != 40 ]]; then return 1; fi
  if [[ $1 = pg_live_witness_open ]]; then
    local attempt
    for ((attempt=0; attempt<50; attempt++)); do
      if "$@"; then return; fi
      sleep 0.01
    done
    return 1
  fi
  "$@"
}
date() {
  if [[ $* = '-u +%Y-%m-%dT%H:%M:%SZ' ]]; then
    printf '%s\n' "$fixture_since"
  else
    command date "$@"
  fi
}
pg_signing_clean_up() { :; }
cleanup_forwards() { :; }
pg_ha_diagnostics() { trace diagnostics; }

expect_failure() {
  if "$@" >/dev/null 2>&1; then
    printf 'Expected failure in %s from %s\n' "$case_name" "$1" >&2
    return 1
  fi
}

not_activated() {
  [[ $(<"$work/state") = sealed ]] &&
    assert_no_trace activate &&
    [[ ! -e $work/pg-ha-recovered ]] &&
    assert_no_trace published
}

fixture_event() {
  jq -cn --arg message "$1" --arg time "$2" '{logger:"postgres",record:{message:$message,log_time:$time}}'
}

fixture_stop_log() {
  printf '%s\n' 'non-JSON fixture' '{"logger":"controller","record":{"message":"database system is shut down"}}'
  fixture_event 'database system is shut down' "$1"
}

fixture_pods() {
  jq -cn --arg uid "$fixture_cluster" '
    {items:[range(1;4) | tostring as $i |
     {metadata:{name:("kaname-pg-"+$i),uid:("pod-"+$i),
       labels:{"cnpg.io/instanceRole":(if $i=="1" then "primary" else "replica" end)},
       ownerReferences:[{kind:"Cluster",uid:$uid,controller:true}]},
      spec:{nodeName:("worker-"+$i),
        volumes:[{name:"pgdata",persistentVolumeClaim:{claimName:("kaname-pg-"+$i)}}]},
      status:{podIP:("192.0.2.1"+$i),conditions:[{type:"Ready",status:"True"}],
        containerStatuses:[{name:"postgres",containerID:("containerd://process-"+$i)}]}}]}'
}

fixture_pvc() {
  jq -cn --arg uid "$fixture_cluster" '
    {items:[range(1;4) | tostring as $i |
      {metadata:{name:("kaname-pg-"+$i),uid:("pvc-"+$i),
        ownerReferences:[{kind:"Cluster",uid:$uid,controller:true}]},
       spec:{volumeName:("volume-"+$i),resources:{requests:{storage:"2Gi"}}},
       status:{phase:"Bound",capacity:{storage:"2Gi"}}}]}'
}

fixture_endpoint() {
  jq -cn --arg primary "$1" --arg uid "$2" --arg addr "$3" '
    {items:[{endpoints:[{conditions:{ready:true},targetRef:{kind:"Pod",name:$primary,uid:$uid},
      addresses:[$addr]}]}]}'
}

pg_live_follow() {
  trace 'follow source'
  exec python3 -B -u -c '
import pathlib
import sys
import time

work = pathlib.Path(sys.argv[1])
deadline = time.monotonic() + 10
while not (work / "open-log").exists():
    if time.monotonic() >= deadline:
        sys.exit(2)
    time.sleep(0.01)
sys.stdout.write((work / "open-log").read_text())
while not (work / "deletion").exists():
    if time.monotonic() >= deadline:
        sys.exit(2)
    time.sleep(0.01)
sys.stdout.write((work / "stop-log").read_text())
sys.exit(sys.argv[2] != "ok")
' "$work" "$fixture_stop_transport"
}

kn() {
  case "$*" in
    '--request-timeout=10s get cluster.postgresql.cnpg.io/kaname-pg -o json')
      jq -cn --arg uid "$fixture_cluster" --arg leader "$(<"$work/leader")" '
        {metadata:{uid:$uid},status:{readyInstances:3,currentPrimary:$leader,targetPrimary:$leader}}' ;;
    '--request-timeout=10s get pods -l cnpg.io/cluster=kaname-pg -o json')
      cat "$work/pods" || return
      if ((fixture_topology_rc != 0)); then
        printf '%s\n' "$fixture_secret" >&2
        return "$fixture_topology_rc"
      fi ;;
    '--request-timeout=10s get endpointslices.discovery.k8s.io -l kubernetes.io/service-name=kaname-pg-rw -o json')
      cat "$work/endpoint" ;;
    '--request-timeout=10s get endpointslices.discovery.k8s.io -l kubernetes.io/service-name=kaname-internal -o json')
      trace 'API endpoints snapshot'
      jq -c --arg omit "$fixture_excluded_api" --arg wrong_uid "$fixture_wrong_endpoint_uid" '
        {items:[.items[] | .metadata | select(.name!=$omit) |
          {endpoints:[{conditions:{ready:true}, targetRef:{kind:"Pod",name,
            uid:(if .name==$wrong_uid then "wrong-uid" else .uid end)}}]}]}' "$work/api" ;;
    '--request-timeout=10s get pvc -l cnpg.io/cluster=kaname-pg -o json') cat "$work/pvc" ;;
    '--request-timeout=10s get pod/'*' -o json')
      jq -ce --arg name "${3#pod/}" '.items[] | select(.metadata.name==$name)' "$work/pods" ;;
    *)
      if [[ $1 = --request-timeout=15s && $2 = logs && $3 = "$(<"$work/leader")" &&
        $4 = -c && $5 = postgres && $6 = "--since-time=$fixture_since" && $# = 6 ]]; then
        trace 'read promotion'
        cat "$work/promotion-log" || return
        if [[ $fixture_replace_on_log = true ]]; then
          jq -c --arg name "$3" '
            (.items[] | select(.metadata.name==$name) | .status.containerStatuses[0].containerID)="changed"' \
            "$work/pods" > "$work/new-pods" &&
            mv -- "$work/new-pods" "$work/pods"
        fi
      else
        return 1
      fi ;;
  esac
}

api_pods_for_current_revision() {
  [[ $1 = "$fixture_installation" ]] || return 1
  cat "$work/api"
}

pg_restore_binding() {
  [[ $1 = kaname && $2 = "$fixture_installation" ]] || return 1
  printf '%s\n' "$fixture_binding"
  if ((fixture_binding_rc != 0)); then
    printf '%s\n' "$fixture_secret" >&2
    return "$fixture_binding_rc"
  fi
}

fixture_replicas() {
  jq -er --arg writer "$1" '[.items[].metadata.name | select(.!=$writer)] | sort[]' "$work/pods"
}

pg_admin() {
  local sql=$1 pod=$2
  case "$sql" in
    *'SELECT NOT pg_is_in_recovery() AND'*)
      [[ $pod = "$(<"$work/leader")" && $sql = *"sync_state = 'quorum' AND ssl"* ]] || return 1
      printf '%s\n' t
      fixture_replicas "$pod" ;;
    *'SELECT operation_epoch::text'*)
      [[ $pod = "$fixture_primary" && $sql = *"operation_attachment='$fixture_binding'"* ]] || return 1
      printf '%s\n' "$fixture_epoch" ;;
    *'SELECT application_name FROM pg_stat_replication'*)
      [[ $pod = "$fixture_primary" && $sql = *"replay_lsn>='$fixture_boundary'::pg_lsn"* &&
        $sql = *"sync_state='quorum' AND ssl"* ]] || return 1
      if [[ $fixture_quorum = both ]]; then fixture_replicas "$pod"; else printf '%s\n' kaname-pg-2; fi ;;
    *'SELECT pg_is_in_recovery() AND'*)
      [[ $pod != "$(<"$work/leader")" &&
        $sql = *"current_setting('transaction_read_only')='on'"* &&
        $sql = *"pg_last_wal_replay_lsn() >= '$fixture_boundary'::pg_lsn"* ]] || return 1
      trace "recovery $pod"
      if [[ $pod = "$fixture_not_in_recovery" ]]; then printf '%s\n' f; else printf '%s\n' t; fi ;;
    *"RAISE LOG 'kind-live-transfer-$live_seal'"*)
      [[ $pod = "$fixture_primary" && $sql = *'source_started_at=pg_postmaster_start_time()'* &&
        $(<"$work/state") = sealed && $fixture_marker != wrong-postmaster ]] || return 1
      if [[ $fixture_marker = valid ]]; then
        fixture_event "kind-live-transfer-$live_seal" "$fixture_opened" > "$work/open-log.tmp"
      else
        fixture_event 'different-marker' "$fixture_opened" > "$work/open-log.tmp"
      fi
      mv -- "$work/open-log.tmp" "$work/open-log" ;;
    *'FROM ONLY kaname.delivery_protocol p CROSS JOIN ONLY kaname_reconcile.operation_transfer_receipt r'*)
      [[ $sql = *"r.seal='$live_seal'"* && $sql = *"r.attachment='$fixture_binding'"* &&
        $sql = *"r.flush_lsn < '$fixture_boundary'::pg_lsn"* &&
        $sql = *'r.boundary_started_at=r.source_started_at'* &&
        $sql = *"r.instance_id=i.instance_id AND r.operation_epoch='$fixture_epoch'"* ]] || return 1
      local state receipt
      case "$sql" in
        *'p.operation_seal=r.seal AND NOT p.leased AND p.response_review_pending'*'r.target_timeline IS NULL'*)
          state=sealed ;;
        *'r.target_started_at=pg_postmaster_start_time()'*"pg_current_wal_flush_lsn()>'$fixture_boundary'::pg_lsn"*)
          state=activated ;;
        *"pg_last_wal_replay_lsn()>='$fixture_active_boundary'::pg_lsn"*'to_hex(received_tli)'*)
          [[ $pod != "$(<"$work/leader")" && $sql = *'p.operation_approved_epoch=p.operation_epoch'* ]] || return 1
          trace "active replay $pod"
          [[ $pod != "$fixture_missing_active_replay" && $(<"$work/state") = activated ]] || return 1
          fixture_receipt activated "$pod"
          return ;;
        *) return 1 ;;
      esac
      [[ $pod = "$(<"$work/leader")" ]] || return 1
      trace "receipt $state"
      [[ $(<"$work/state") = "$state" && $fixture_bad_receipt != "$state" ]] || return 1
      receipt=$(fixture_receipt "$state" "$pod") || return
      if [[ $state = activated ]]; then
        jq -cn --argjson receipt "$receipt" --arg boundary "$fixture_active_boundary" \
          '{receipt:$receipt,boundary:$boundary}'
      else
        printf '%s\n' "$receipt"
      fi ;;

    *) return 1 ;;
  esac
}

fixture_receipt() {
  local state=$1 pod=$2 generation=original
  if [[ $state = activated && $pod = "$fixture_wrong_active_receipt" ]]; then
    generation=wrong
  fi
  jq -cn --arg seal "$live_seal" --arg epoch "$fixture_epoch" --arg binding "$fixture_binding" \
    --arg state "$state" --arg generation "$generation" '
    {seal:$seal,operation_epoch:$epoch,attachment:$binding,generation:$generation,source_timeline:"00000001",
      target_timeline:(if $state=="activated" then "00000002" else null end),
      target_started_at:(if $state=="activated" then "2026-12-22T00:00:00+00:00" else null end)}'
}

pg_operation_owner_start() {
  [[ $1 = kaname && $2 = "$fixture_owner" ]] || return 1
  trace 'start owner'
  touch "$work/owner"
}

pg_operation_owner_stop() {
  [[ $1 = "$fixture_owner" && -f $work/owner ]] || return 1
  trace 'stop owner'
  [[ $fixture_cleanup = ok ]] || return 1
  rm -- "$work/owner"
}

fixture_standby_proof() { printf 'standby-%s.%s' "${1##*-}" "$fixture_receipt_hash"; }

pg_operation_owner_run() {
  [[ $# -ge 10 && $2 = transfer && $3 = live ]] || return 1
  local owner=$1 step=$4 address=${10}
  shift 4
  [[ $owner = "$fixture_owner" && -f $work/owner && $1 = --binding && $2 = "$fixture_binding" &&
    $3 = --seal && $4 = "$live_seal" && $5 = --endpoint-address ]] || return 1
  shift 6
  local selected other
  case $step in
    inspect-source|seal)
      trace "$step"
      [[ $address = 192.0.2.11 ]] || return 1 ;;
    verify-standby) [[ $address = 192.0.2.12 || $address = 192.0.2.13 ]] || return 1 ;;
    inspect-target|activate)
      trace "$step"
      [[ $address = "$fixture_target_address" ]] || return 1 ;;
    status) [[ $address = 192.0.2.11 || $address = "$fixture_target_address" ]] || return 1 ;;
    *) return 1 ;;
  esac
  case $step in
    inspect-source)
      [[ $# = 0 && $(<"$work/state") != activated ]] || return 1
      if [[ $fixture_inspect_reply = malformed ]]; then
        printf '%s\n' "$fixture_secret"
      else
        printf '%s\n' "$fixture_source_review"
        if [[ $fixture_inspect_reply = lost ]]; then return 41; fi
      fi ;;
    seal)
      [[ $* = "--review $fixture_source_review --confirm-planned-switchover" ]] || return 1
      [[ $fixture_seal_reply != before ]] || return 1
      if [[ $fixture_seal_reply = partial ]]; then
        printf '%s\n' sealed-awaiting-boundary > "$work/state"
        return 1
      fi
      printf '%s\n' sealed > "$work/state"
      [[ $fixture_seal_reply = ok ]] || return 1
      printf 'sealed %s\n' "$fixture_source_proof" ;;
    verify-standby)
      selected="kaname-pg-${address: -1}"
      [[ $* = "--source-proof $fixture_source_proof" && $(<"$work/state") = sealed ]] || return 1
      trace "verify $selected"
      [[ $selected != "$fixture_missing_replay" ]] || return 1
      if [[ $selected = "$fixture_bad_replay" ]]; then
        printf '%s\n' 'synthetic malformed replay proof'
      else
        if [[ $fixture_bad_replay = duplicate ]]; then selected=kaname-pg-2; fi
        printf 'replayed %s %s\n' "$fixture_boundary" "$(fixture_standby_proof "$selected")"
      fi ;;
    inspect-target|activate)
      other=kaname-pg-2
      if [[ $fixture_target = "$other" ]]; then other=kaname-pg-3; fi
      [[ $# -ge 6 && $1 = --source-proof && $2 = "$fixture_source_proof" &&
        $3 = --selected-standby-proof && $4 = "$(fixture_standby_proof "$fixture_target")" &&
        $5 = --other-standby-proof && $6 = "$(fixture_standby_proof "$other")" ]] || return 1
      shift 6
      if [[ $step = inspect-target ]]; then
        [[ $# = 0 ]] || return 1
        printf '%s\n' "$fixture_target_review"
      else
        [[ $* = "--review $fixture_target_review --confirm-source-fenced-and-rejoined --confirm-sole-successor" ]] || return 1
        [[ $fixture_activate_reply != before ]] || return 1
        printf '%s\n' activated > "$work/state"
        if [[ $fixture_replace_on_activate = true ]]; then
          jq -c '.items[0].metadata.uid="changed-again"' "$work/pods" > "$work/new-pods" &&
            mv -- "$work/new-pods" "$work/pods" || return
        fi
        [[ $fixture_activate_reply = ok ]] || return 1
        printf '%s\n' activated
      fi ;;
    status)
      [[ $# = 0 ]] || return 1
      if [[ $address = 192.0.2.11 ]]; then
        trace 'status source'
        case $fixture_source_status_reply in
          lost) printf 'sealed %s\n' "$fixture_source_proof"; return 38 ;;
          malformed) printf '%s\n' "$fixture_secret"; return 0 ;;
        esac
        case "$(<"$work/state")" in
          sealed) printf 'sealed %s\n' "$fixture_source_proof" ;;
          sealed-awaiting-boundary) printf '%s\n' 'sealed awaiting-wal-boundary' ;;
          *) return 1 ;;
        esac
      else
        trace 'status target'
        if [[ $fixture_bad_status = true ]]; then printf '%s\n' sealed; else cat "$work/state"; fi
      fi ;;
  esac
}

fixture_promote() {
  fixture_target=$1
  fixture_target_address="192.0.2.1${fixture_target##*-}"
  pg_live_start_witness
  pg_live_witness_open
  new_primary=$fixture_target
  new_endpoint=$fixture_target_address
  printf '%s\n' "$fixture_target" > "$work/leader"
  fixture_pods | jq -c --arg selected "$fixture_target" '
    .items |= map(.metadata.labels["cnpg.io/instanceRole"] =
      (if .metadata.name==$selected then "primary" else "replica" end) |
      if .metadata.name=="kaname-pg-1" then
        .metadata.uid="pod-1-rejoined" | .status.podIP="192.0.2.21" |
        .status.containerStatuses[0].containerID="containerd://process-1-rejoined"
      else . end)' > "$work/pods"
  fixture_endpoint "$fixture_target" "pod-${fixture_target##*-}" "$fixture_target_address" > "$work/endpoint"
  touch "$work/deletion"
}

run_case() {
  local case_name=$1 work
  # These values mirror the locals supplied by pg_verify_ha.
  # shellcheck disable=SC2034
  local uid cluster_uid primary run revision workers pods volumes api
  # shellcheck disable=SC2034
  local live_follow_pid='' live_parse_pid='' live_owner='' new_primary='' new_endpoint=''
  # shellcheck disable=SC2034
  local live_members live_source live_epoch live_binding live_seal live_boundary live_since live_dir
  # shellcheck disable=SC2034
  local live_stopped live_sealed_receipt live_active_receipt live_active_boundary live_successor_members='' deleting_at promoted_at
  # shellcheck disable=SC2034
  local -A live_replays=()
  # shellcheck disable=SC2034
  local -a api_pods=(kaname-api-a kaname-api-b) load_pids=()
  # shellcheck disable=SC2034
  local response_hold_pid=''
  local fixture_seal_reply=ok fixture_activate_reply=ok fixture_stop_transport=ok fixture_cleanup=ok
  local fixture_topology_rc=0 fixture_binding_rc=0 fixture_inspect_reply=ok fixture_source_status_reply=ok
  local fixture_not_in_recovery='' fixture_missing_replay='' fixture_bad_replay='' fixture_quorum=both
  local fixture_bad_status=false fixture_bad_receipt='' fixture_excluded_api='' fixture_wrong_endpoint_uid=''
  local fixture_marker=valid fixture_replace_on_log=false fixture_missing_active_replay='' fixture_wrong_active_receipt=''
  local fixture_replace_on_activate=false
  local fixture_target='' fixture_target_address=''
  shift
  trap 'printf "HA transfer fixture failed in %s at line %d\n" "$case_name" "$LINENO" >&2' ERR
  work=$(mktemp -d "$temp/case.XXXXXXXX")
  : > "$work/trace"
  printf '%s\n' open > "$work/state"
  printf '%s\n' "$fixture_primary" > "$work/leader"
  fixture_pods > "$work/pods"
  fixture_pvc > "$work/pvc"
  fixture_endpoint "$fixture_primary" pod-1 192.0.2.11 > "$work/endpoint"
  fixture_stop_log "$fixture_stop" > "$work/stop-log"
  fixture_event 'received promote request' "$fixture_promote" > "$work/promotion-log"
  jq -cn '{items:["a","b"] | map({metadata:{uid:("api-"+.),name:("kaname-api-"+.)},
    status:{conditions:[{type:"Ready",status:"True"}],containerStatuses:[{name:"kaname",ready:true}]}})}' > "$work/api"

  read -r uid cluster_uid primary run revision <<< "$fixture_installation $fixture_cluster $fixture_primary fixture fixture-revision"
  deleting_at=$(date -u -d "$fixture_deleting" +%s%N)
  promoted_at=$(date -u -d "$fixture_writer_seen" +%s%N)
  workers='["worker-1","worker-2","worker-3"]'
  pods=$(pg_ha_cluster_ready "$cluster_uid" "$workers" '')
  volumes=$(pg_ha_storage "$cluster_uid")
  api=$(api_pods_for_current_revision "$uid")
  "$@"
  trap - ERR
}

completed_transfer() {
  local candidate=$1 reply=$2 target_status_reads=1 other=3
  if [[ $candidate = kaname-pg-3 ]]; then other=2; fi
  if [[ $reply != ok ]]; then target_status_reads=2; fi
  fixture_seal_reply=$reply
  fixture_activate_reply=$reply
  pg_live_start
  pg_live_prepare
  fixture_promote "$candidate"
  pg_live_resume
  pg_live_cleanup
  [[ ! -e $work/owner && $(<"$work/state") = activated && -s $work/pg-ha-recovered ]]
  [[ $(grep -c '^seal$' "$work/trace") = 1 && $(grep -c '^activate$' "$work/trace") = 1 ]]
  [[ $(grep -c '^status target$' "$work/trace") = "$target_status_reads" ]]
  if [[ $reply = ok ]]; then
    assert_no_trace 'status source'
  else
    [[ $(grep -c '^status source$' "$work/trace") = 1 ]]
  fi
  [[ $(grep '^verify ' "$work/trace") = $'verify kaname-pg-2\nverify kaname-pg-3' ]]
  [[ $(grep -c '^API endpoints snapshot$' "$work/trace") = 1 ]]
  [[ $(grep '^active replay ' "$work/trace") = $'active replay kaname-pg-1\nactive replay kaname-pg-'"$other" ]]
  [[ $(tail -n 2 "$work/trace") = $'stop owner\npublished' ]]
  [[ $live_stopped = "$(date -u -d "$fixture_stop" +%s%N)" ]]
}

incomplete_prepare() {
  case "$1" in
    no-seal) fixture_seal_reply=before ;;
    no-boundary) fixture_seal_reply=partial ;;
    partial-quorum) fixture_quorum=one ;;
    no-first-proof) fixture_missing_replay=kaname-pg-2 ;;
    no-other-proof) fixture_missing_replay=kaname-pg-3 ;;
    malformed-proof) fixture_bad_replay=kaname-pg-3 ;;
    duplicate-proof) fixture_bad_replay=duplicate ;;
    wrong-source-receipt) fixture_bad_receipt=sealed ;;
    changed-uid) jq -c '.items[1].metadata.uid="pod-replaced"' <<< "$pods" > "$work/pods" ;;
    changed-ip) jq -c '.items[1].status.podIP="192.0.2.22"' <<< "$pods" > "$work/pods" ;;
  esac
  pg_live_start
  expect_failure pg_live_prepare
  case "$1" in
    no-seal) [[ $(<"$work/state") = open ]] ;;
    no-boundary) [[ $(<"$work/state") = sealed-awaiting-boundary ]] ;;
    changed-uid|changed-ip) assert_no_trace seal ;;
  esac
  [[ -z $live_follow_pid && -z $live_parse_pid ]]
  assert_no_trace 'follow source'
  assert_no_trace activate
  pg_live_cleanup
  [[ ! -e $work/owner ]]
}

failed_seal_stage() {
  local report rc=0 expected expected_rc=1
  pg_live_start
  case "$1" in
    topology)
      fixture_topology_rc=27
      expected='CNPG live transfer stage=original/topology rc=27' expected_rc=27 ;;
    process)
      jq -c '.items[1].status.containerStatuses[0].containerID="changed"' <<< "$pods" > "$work/pods"
      expected='CNPG live transfer stage=members/process rc=1' ;;
    binding)
      fixture_binding_rc=23
      expected='CNPG live transfer stage=binding rc=23' expected_rc=23 ;;
    pvc)
      fixture_pvc | jq -c '.items[0].spec.volumeName="changed"' > "$work/pvc"
      expected='CNPG live transfer stage=pvc rc=1' ;;
    inspect)
      fixture_inspect_reply=lost
      expected='CNPG live transfer stage=inspect rc=41' expected_rc=41 ;;
    inspect-reply)
      fixture_inspect_reply=malformed
      expected='CNPG live transfer stage=inspect rc=1' ;;
    status)
      fixture_seal_reply=before fixture_source_status_reply=lost
      expected=$'CNPG live transfer stage=seal rc=1\nCNPG live transfer stage=status rc=38' expected_rc=38 ;;
    boundary)
      fixture_seal_reply=partial
      expected=$'CNPG live transfer stage=seal rc=1\nCNPG live transfer stage=awaiting-wal-boundary rc=1' ;;
    reply)
      fixture_seal_reply=before fixture_source_status_reply=malformed
      expected=$'CNPG live transfer stage=seal rc=1\nCNPG live transfer stage=reply rc=1' ;;
  esac
  report=$(pg_live_prepare 2>&1) || rc=$?
  [[ $rc = "$expected_rc" && $report = "$expected" ]]
  case "$1" in topology|process|binding|pvc|inspect|inspect-reply) assert_no_trace seal ;; esac
  assert_no_trace 'verify kaname-pg-2'
  assert_no_trace 'verify kaname-pg-3'
  pg_live_cleanup
}

failed_name_listing() (
  # shellcheck disable=SC2329 # Called through pg_live_prepare.
  pg_live_replica_names() {
    printf '%s\n' kaname-pg-2 kaname-pg-3
    return 1
  }
  incomplete_prepare failed-name-listing
  assert_no_trace 'verify kaname-pg-2'
  assert_no_trace 'verify kaname-pg-3'
)

unopened_witness() {
  pg_live_start
  pg_live_prepare
  case "$1" in
    no-marker) fixture_marker=wrong ;;
    changed-postmaster) fixture_marker=wrong-postmaster ;;
    replaced-source)
      jq -c '.items[0].status.containerStatuses[0].containerID="changed"' "$work/pods" > "$work/new-pods"
      mv -- "$work/new-pods" "$work/pods" ;;
  esac
  expect_failure pg_live_start_witness
  [[ ! -e $work/deletion ]]
  not_activated
  pg_live_cleanup
}

bad_witness() {
  case "$1" in
    no-stop) : > "$work/stop-log" ;;
    duplicate-stop) fixture_stop_log "$fixture_stop" >> "$work/stop-log" ;;
    transport-error) fixture_stop_transport=failed ;;
    no-promotion) : > "$work/promotion-log" ;;
    duplicate-promotion) fixture_event 'received promote request' "$fixture_promote" >> "$work/promotion-log" ;;
    late-stop) fixture_stop_log '2026-12-22 00:00:04.000 UTC' > "$work/stop-log" ;;
    equal-times) fixture_stop_log "$fixture_promote" > "$work/stop-log" ;;
    before-deletion) fixture_stop_log '2026-12-22 00:00:01.500 UTC' > "$work/stop-log" ;;
    after-writer) fixture_event 'received promote request' '2026-12-22 00:00:03.300 UTC' > "$work/promotion-log" ;;
    replaced-log-process) fixture_replace_on_log=true ;;
  esac
  pg_live_start
  pg_live_prepare
  fixture_promote kaname-pg-2
  expect_failure pg_live_resume
  not_activated
  assert_no_trace inspect-target
  pg_live_cleanup
}

bad_successor() {
  pg_live_start
  pg_live_prepare
  fixture_promote kaname-pg-2
  local recovered
  recovered=$(<"$work/pods")
  case "$1" in
    selected-replaced) jq -c '.items[1].metadata.uid="pod-replaced"' <<< "$recovered" > "$work/pods" ;;
    selected-ip-changed) jq -c '.items[1].status.podIP="192.0.2.22"' <<< "$recovered" > "$work/pods" ;;
    other-restarted) jq -c '.items[2].status.containerStatuses[0].containerID="containerd://different"' <<< "$recovered" > "$work/pods" ;;
    source-not-replaced) jq -c '.items[0].metadata.uid="pod-1"' <<< "$recovered" > "$work/pods" ;;
    source-process-unchanged) jq -c '.items[0].status.containerStatuses[0].containerID="containerd://process-1"' <<< "$recovered" > "$work/pods" ;;
    source-not-read-only) fixture_not_in_recovery=$fixture_primary ;;
    other-not-read-only) fixture_not_in_recovery=kaname-pg-3 ;;
    swapped-roles) jq -c '
      .items[1].metadata.labels["cnpg.io/instanceRole"]="replica" |
      .items[2].metadata.labels["cnpg.io/instanceRole"]="primary"' <<< "$recovered" > "$work/pods" ;;
    wrong-endpoint-uid) fixture_endpoint "$new_primary" pod-replaced "$new_endpoint" > "$work/endpoint" ;;
    wrong-endpoint-ip) fixture_endpoint "$new_primary" pod-2 192.0.2.22 > "$work/endpoint" ;;
    wrong-promoted-ip) new_endpoint=192.0.2.22 ;;
    additional-endpoint) jq -c '.items[0].endpoints += .items[0].endpoints' "$work/endpoint" > "$work/new-endpoint"
      mv -- "$work/new-endpoint" "$work/endpoint" ;;
    wrong-mounted-pvc) jq -c '.items[0].spec.volumes[0].persistentVolumeClaim.claimName="different"' \
      <<< "$recovered" > "$work/pods" ;;
    swapped-pvcs) jq -c '.items[0].spec.volumeName="volume-2" | .items[1].spec.volumeName="volume-1"'       "$work/pvc" > "$work/new-pvc"
      mv -- "$work/new-pvc" "$work/pvc" ;;
  esac
  expect_failure pg_live_resume
  not_activated
  assert_no_trace inspect-target
  pg_live_cleanup
}

bad_activation() {
  pg_live_start
  pg_live_prepare
  fixture_promote kaname-pg-2
  local before
  case "$1" in
    before-commit) fixture_activate_reply=before ;;
    bad-status) fixture_bad_status=true ;;
    wrong-active-receipt) fixture_bad_receipt=activated ;;
    replaced-api|unready-api)
      before=$(<"$work/api")
      if [[ $1 = replaced-api ]]; then
        jq -c '.items[1].metadata.uid="api-new"' <<< "$before" > "$work/api"
      else
        jq -c '.items[1].status.containerStatuses[0].ready=false' <<< "$before" > "$work/api"
      fi ;;
    missing-api-endpoint) fixture_excluded_api=kaname-api-b ;;
    wrong-api-endpoint-uid) fixture_wrong_endpoint_uid=kaname-api-b ;;
    old-primary-missing-active-replay) fixture_missing_active_replay=kaname-pg-1 ;;
    other-missing-active-replay) fixture_missing_active_replay=kaname-pg-3 ;;
    standby-wrong-active-receipt) fixture_wrong_active_receipt=kaname-pg-3 ;;
    writer-wrong-authority) fixture_wrong_active_receipt=kaname-pg-2 ;;
    changed-rejoined-uid-after-activation) fixture_replace_on_activate=true ;;
  esac
  expect_failure pg_live_resume
  grep -Fxq activate "$work/trace"
  if [[ $1 = before-commit ]]; then
    [[ $(<"$work/state") = sealed ]]
  else
    [[ $(<"$work/state") = activated ]]
  fi
  [[ -e $work/owner && ! -e $work/pg-ha-recovered ]]
  assert_no_trace published
  pg_live_cleanup
  [[ ! -e $work/owner ]]
}

seal_snapshot() (
  local report rc=0 diagnostic='awaiting-wal|2|1|3|0|4|5'
  pg_live_start
  live_epoch=$fixture_epoch
  # shellcheck disable=SC2329 # Called by the failure-only observer.
  pg_admin() {
    [[ $2 = "$fixture_primary" && $1 = *'BEGIN READ ONLY;'* &&
      $1 = *"WHERE seal='$live_seal' AND live_switchover"* &&
      $1 = *'ONLY kaname.audit_delivery'* && $1 = *'ONLY kaname.invite_mail_delivery'* &&
      $1 = *"wait_event='SyncRep'"* && $1 = *"wait_event_type='Lock'"* ]] || return 1
    trace snapshot
    printf '%s\n' "$fixture_secret" >&2
    printf '%s\n' "$diagnostic"
  }
  report=$(pg_ha_cleanup 7 2>&1) || rc=$?
  [[ $rc = 7 && $report = 'CNPG live snapshot receipt=awaiting-wal audit=2 audit_expired=1 mail=3 mail_expired=0 sync_wait=4 lock_wait=5' ]]
  [[ $(tail -n 3 "$work/trace") = $'snapshot\nstop owner\ndiagnostics' ]]
  diagnostic+=$'\n'"$fixture_secret"
  rc=0
  report=$(pg_live_seal_diagnostics 2>&1) || rc=$?
  [[ $rc = 1 && -z $report ]]
)

cleanup_failure_path() {
  local incoming=$1 expected=$2 status=0
  (
    pg_live_start || exit 1
    pg_live_prepare || exit 1
    pg_live_start_witness || exit 1
    printf '%s\n' "$live_follow_pid" "$live_parse_pid" > "$work/watch-pids"
    trap 'pg_ha_cleanup "$?"' EXIT
    exit "$incoming"
  ) || status=$?
  [[ $status = "$expected" ]]
  local pid
  while read -r pid; do
    ! kill -0 "$pid" 2>/dev/null || return 1
  done < "$work/watch-pids"
  if [[ $fixture_cleanup = ok ]]; then
    [[ ! -e $work/owner ]]
  else
    [[ -e $work/owner ]]
  fi
  [[ $(tail -n 2 "$work/trace") = $'stop owner\ndiagnostics' ]]
}

cleanup_refused() {
  fixture_cleanup=refused
  cleanup_failure_path 0 1
}

run_case success completed_transfer kaname-pg-2 ok
run_case lost-commit-replies completed_transfer kaname-pg-3 lost

for scenario in topology process binding pvc inspect inspect-reply status boundary reply; do
  run_case "seal-$scenario" failed_seal_stage "$scenario"
done
for scenario in no-seal no-boundary partial-quorum no-first-proof no-other-proof malformed-proof duplicate-proof wrong-source-receipt changed-uid changed-ip; do
  run_case "$scenario" incomplete_prepare "$scenario"
done
run_case failed-name-listing failed_name_listing
run_case no-marker unopened_witness no-marker
run_case changed-postmaster unopened_witness changed-postmaster
run_case replaced-source unopened_witness replaced-source

for scenario in no-stop duplicate-stop transport-error no-promotion duplicate-promotion late-stop equal-times \
  before-deletion after-writer replaced-log-process; do
  run_case "$scenario" bad_witness "$scenario"
done
for scenario in selected-replaced selected-ip-changed other-restarted source-not-replaced source-process-unchanged \
  source-not-read-only other-not-read-only swapped-roles wrong-endpoint-uid wrong-endpoint-ip wrong-promoted-ip additional-endpoint swapped-pvcs wrong-mounted-pvc; do
  run_case "$scenario" bad_successor "$scenario"
done
for scenario in before-commit bad-status wrong-active-receipt replaced-api unready-api missing-api-endpoint \
  wrong-api-endpoint-uid old-primary-missing-active-replay other-missing-active-replay standby-wrong-active-receipt \
  writer-wrong-authority changed-rejoined-uid-after-activation; do
  run_case "$scenario" bad_activation "$scenario"
done
run_case seal-snapshot seal_snapshot
run_case cleanup-on-failure cleanup_failure_path 7 7
run_case cleanup-refused cleanup_refused
printf 'CNPG writer transfer fixtures verified replay, fencing, activation, API recovery, and cleanup\n'
