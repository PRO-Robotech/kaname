#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# shellcheck disable=SC2154 # The isolated product scenario supplies the Kind context.

# shellcheck source=operator/test/kind/pg-response-review.sh
source "$fixtures/pg-response-review.sh"
# shellcheck source=operator/test/kind/pg-signing-retirement.sh
source "$fixtures/pg-signing-retirement.sh"

pg_ha_cluster_ready() {
  local cluster_uid=$1 workers=$2 old_primary=$3 current primary pods primary_uid primary_ip replicas wal
  current=$(kn --request-timeout=10s get cluster.postgresql.cnpg.io/kaname-pg -o json) || return
  primary=$(jq -er --arg uid "$cluster_uid" --arg old "$old_primary" '
    select(.metadata.uid == $uid and .status.readyInstances == 3 and
      .status.currentPrimary == .status.targetPrimary) |
    .status.currentPrimary | select(test("^kaname-pg-[0-9]+$") and . != $old)
  ' <<< "$current") || return
  pods=$(kn --request-timeout=10s get pods -l cnpg.io/cluster=kaname-pg -o json) || return
  jq -e --arg uid "$cluster_uid" --arg primary "$primary" --argjson workers "$workers" '
    .items | length == 3 and ([.[].spec.nodeName] | unique | length) == 3 and
    any(.[]; .metadata.name == $primary) and all(.[];
      . as $pod |
      .metadata.deletionTimestamp == null and
      any(.metadata.ownerReferences[]?; .kind == "Cluster" and .uid == $uid and .controller) and
      any(.status.conditions[]?; .type == "Ready" and .status == "True") and
      ($workers | index($pod.spec.nodeName) != null) and
      .metadata.labels["cnpg.io/instanceRole"] ==
        (if .metadata.name == $primary then "primary" else "replica" end))
  ' <<< "$pods" >/dev/null || return
  primary_uid=$(jq -er --arg primary "$primary" '.items[] | select(.metadata.name == $primary) | .metadata.uid' <<< "$pods") || return
  primary_ip=$(jq -er --arg primary "$primary" '.items[] | select(.metadata.name == $primary) | .status.podIP' <<< "$pods") || return
  kn --request-timeout=10s get endpointslices.discovery.k8s.io -l kubernetes.io/service-name=kaname-pg-rw -o json |
    jq -e --arg primary "$primary" --arg uid "$primary_uid" --arg ip "$primary_ip" '
      [.items[].endpoints[]? | select(.conditions.ready == true)] | length == 1 and
      .[0].conditions.terminating != true and .[0].addresses == [$ip] and
      (.[0].targetRef | .kind == "Pod" and .name == $primary and .uid == $uid)
    ' >/dev/null || return

  replicas=$(jq -r --arg primary "$primary" '[.items[].metadata.name | select(. != $primary)] | sort[]' <<< "$pods") || return
  wal=$(pg_admin "
    SELECT NOT pg_is_in_recovery() AND
      current_setting('synchronous_commit') IN ('on', 'remote_apply') AND
      current_setting('synchronous_standby_names') ~ '^ANY 1 [(]';
    SELECT application_name FROM pg_stat_replication JOIN pg_stat_ssl USING (pid)
      WHERE usename = 'streaming_replica' AND state = 'streaming' AND sync_state = 'quorum' AND ssl
      ORDER BY application_name;
  " "$primary") || return
  [[ $wal = $'t\n'"$replicas" ]] || return 1
  printf '%s\n' "$pods"
}

pg_ha_budgets_ready() {
  local uid=$1 cluster_uid=$2
  kn --request-timeout=10s get pdb/kaname-api pdb/kaname-pg-primary pdb/kaname-pg -o json |
    jq -e --arg uid "$uid" --arg pg_uid "$cluster_uid" '
      def owned_by($uid): any(.metadata.ownerReferences[]?; .uid == $uid and .controller);
      def healthy_budget($current; $wanted; $allowed): .status |
        .expectedPods == $current and .currentHealthy == $current and
        .desiredHealthy == $wanted and (.disruptionsAllowed // 0) == $allowed;
      .items | length == 3 and all(.[];
        if .metadata.name == "kaname-api" then
          owned_by($uid) and .spec.maxUnavailable == 1 and
          .spec.unhealthyPodEvictionPolicy == "AlwaysAllow" and
          .spec.selector.matchLabels == {"install.kaname.cloud/instance": $uid, "install.kaname.cloud/workload": "api"} and
          healthy_budget(2; 1; 1)
        else
          (if .metadata.name == "kaname-pg-primary" then "primary" else "replica" end) as $role |
          owned_by($pg_uid) and .spec.minAvailable == 1 and
          .spec.selector.matchLabels == {"cnpg.io/cluster": "kaname-pg", "cnpg.io/instanceRole": $role} and
          (if $role == "primary" then healthy_budget(1; 1; 0) else healthy_budget(2; 1; 1) end)
        end)
    ' >/dev/null
}

pg_ha_storage() {
  kn --request-timeout=10s get pvc -l cnpg.io/cluster=kaname-pg -o json |
    jq -ce --arg uid "$1" '
      .items |
      select(length == 3 and all(.[];
        .metadata.deletionTimestamp == null and .status.phase == "Bound" and
        .spec.resources.requests.storage == "2Gi" and .status.capacity.storage == "2Gi" and
        any(.metadata.ownerReferences[]?; .kind == "Cluster" and .uid == $uid and .controller))) |
      map({name: .metadata.name, uid: .metadata.uid, volume: .spec.volumeName}) | sort_by(.name)
    '
}

pg_ha_write() {
  local output
  if ! output=$(pg_admin "$1" "$2" 2>&1) || [[ -n $output ]]; then
    # A cancelled synchronous commit wait can be reported as a warning by PostgreSQL.
    printf 'HA probe write failed or returned a warning: %s\n' "$output" >&2
    return 1
  fi
}

pg_ha_read_replicas() {
  local probe=$1 expected=$2 primary=$3 pods=$4
  local replicas pod result
  replicas=$(jq -r --arg primary "$primary" '.items[].metadata.name | select(. != $primary)' <<< "$pods") || return
  for pod in $replicas; do
    result=$(pg_admin "
      SELECT pg_is_in_recovery() AND EXISTS (
        SELECT FROM pg_stat_wal_receiver WHERE status = 'streaming'
      ) AND string_agg(marker, ',' ORDER BY marker) = '$expected' FROM $probe;
    " "$pod" 2>/dev/null) || return
    [[ $result = t ]] || return 1
  done
}

pg_ha_diagnostics() {
  kn --request-timeout=10s get cluster.postgresql.cnpg.io/kaname-pg -o json |
    jq -c '{spec: {instances: .spec.instances, synchronous: .spec.postgresql.synchronous}, status: {
      instances: .status.instances, readyInstances: .status.readyInstances, currentPrimary: .status.currentPrimary,
      targetPrimary: .status.targetPrimary, phase: .status.phase, phaseReason: .status.phaseReason,
      conditions: .status.conditions}}' || true
  kn --request-timeout=10s get pod,pvc -l cnpg.io/cluster=kaname-pg -o wide || true
  kn --request-timeout=10s get endpointslices.discovery.k8s.io -l kubernetes.io/service-name=kaname-pg-rw || true
  kn --request-timeout=10s get pdb/kaname-pg-primary pdb/kaname-pg pdb/kaname-api || true
  pg_admin "SHOW synchronous_commit; SHOW synchronous_standby_names;
    SELECT application_name, state, sync_state, flush_lsn, replay_lsn FROM pg_stat_replication ORDER BY application_name;
  " || true
}

pg_verify_reader_rejected() {
  local name=kaname-reader generation uid absent
  installation | jq --arg name "$name" '
    .metadata.name = $name | .spec.replicas = 1 |
    .spec.postgres = {provider:"External",database:"kaname",tls:{sslMode:"verify-full"},
      endpoint:{host:"kaname-pg-ro.kaname.svc",port:5432}, credentials:{
        runtime:{source:{secret:{name:"kaname-pg-runtime-password"}}},
        migrator:{source:{secret:{name:"kaname-pg-app"}}},
        roleWriter:{source:{secret:{name:"kaname-pg-role-writer-password"}}}}} |
    del(.spec.tls.certificates["postgres-server"], .spec.tls.certificates["postgres-replication"]) |
    .spec.tls.trustBundles.secretRefs += [{name:"kaname-workload-ca",key:"tls.crt"}]
  ' | kn create -f -
  generation=$(kn get "kanameinstallation/$name" -o 'jsonpath={.metadata.generation}')
  uid=$(kn get "kanameinstallation/$name" -o 'jsonpath={.metadata.uid}')
  pg_wait 120 'rejection of the CNPG read-only Service' pg_failed_init \
    "$name" "$generation" db-check DatabaseCheckFailed 'unavailable as a writable database'
  absent=$(kn get "secret/$name-authn" --ignore-not-found -o name)
  [[ -z $absent ]]
  assert_no_installation_jobs "$uid"
  kn delete "kanameinstallation/$name" --timeout=2m
  stamp 'Verified db-check rejected a real CNPG standby over TLS before migrations and key generation'
}

pg_ha_promoted() {
  local old_primary=$1 primary
  primary=$(kn --request-timeout=10s get cluster.postgresql.cnpg.io/kaname-pg -o json |
    jq -er --arg old "$old_primary" 'select(.status.currentPrimary == .status.targetPrimary) |
      .status.currentPrimary | select(test("^kaname-pg-[0-9]+$") and . != $old)') || return
  kn --request-timeout=10s get endpointslices.discovery.k8s.io -l kubernetes.io/service-name=kaname-pg-rw -o json |
    jq -e --arg primary "$primary" '[.items[].endpoints[]? | select(.conditions.ready == true) | .targetRef.name] == [$primary]' \
      >/dev/null || return
  test "$(pg_admin 'SELECT NOT pg_is_in_recovery() AND NOT current_setting('"'transaction_read_only'"')::boolean' "$primary")" = t || return
  printf '%s\n' "$primary"
}

pg_ha_fixture_sql() {
  pg_admin "$2" "$1"
}

pg_ha_review_blocked_worker() {
  local application
  application=$(pg_admin "SELECT a.application_name FROM pg_stat_activity a
    WHERE a.datname=current_database() AND a.usename='kaname_runtime' AND a.wait_event_type='Lock'
      AND a.query LIKE '%FOR NO KEY UPDATE SKIP LOCKED%' AND a.query LIKE '%response_review_pending%'
      AND EXISTS (SELECT FROM pg_stat_activity holder
        WHERE holder.pid=ANY(pg_blocking_pids(a.pid)) AND holder.application_name='$response_hold_app'
          AND holder.usename='postgres' AND holder.wait_event='PgSleep')
    ORDER BY a.pid LIMIT 1;" "$primary") || return
  [[ $application =~ ^kaname-review:[a-f0-9-]+$ ]] || return 1
  jq -er --arg uid "${application#kaname-review:}" '
    .items[] | select(.metadata.uid == $uid) | [.metadata.name,.metadata.uid] | @tsv
  ' <<< "$api"
}

pg_ha_review_worker_gone() {
  local uid=$1
  test "$(pg_admin "SELECT NOT EXISTS (SELECT FROM pg_stat_activity
    WHERE datname=current_database() AND usename='kaname_runtime' AND application_name='kaname-review:$uid')
    AND EXISTS (SELECT FROM pg_stat_activity WHERE application_name='$response_hold_app' AND wait_event='PgSleep');" "$primary")" = t
}

pg_ha_review_replacement() {
  local uid=$1 replaced=$2 current
  current=$(api_pods_for_current_revision "$uid") || return
  jq -e --arg uid "$replaced" '.items | length==2 and all(.[].metadata.uid; . != $uid)
    and all(.[]; any(.status.containerStatuses[]?; .name=="kaname" and .ready))' <<< "$current" >/dev/null || return
  printf '%s\n' "$current"
}

pg_ha_review_lose_pod() {
  local worker pod pod_uid
  response_hold_app="kaname-ci-review-$run-ha"
  pg_response_hold_start "$primary" "$response_hold_app" 'LOCK TABLE kaname.operations IN ACCESS EXCLUSIVE MODE'
  worker=$(pg_wait 68 'a product response scanner blocked on PostgreSQL' pg_ha_review_blocked_worker) || return
  IFS=$'\t' read -r pod pod_uid <<< "$worker"
  [[ $pod =~ ^kaname-api-[a-z0-9-]+$ && $pod_uid =~ ^[a-f0-9-]+$ ]] || return 1
  test "$(kn get "pod/$pod" -o 'jsonpath={.metadata.uid}')" = "$pod_uid" || return
  kn --request-timeout=10s delete "pod/$pod" --grace-period=1 --wait=false >/dev/null || return
  pg_wait 10 'the stopped scanner connection to disappear with its lock barrier held' pg_ha_review_worker_gone "$pod_uid" || return
  pg_response_hold_release pg_ha_fixture_sql "$response_hold_app" "$primary" || return
  wait "$response_hold_pid" 2>/dev/null || true
  response_hold_pid=''
  kn wait --for=delete "pod/$pod" --timeout=45s >/dev/null || return
  api=$(pg_wait 75 'two current API replicas after losing the active scanner' pg_ha_review_replacement "$uid" "$pod_uid") || return
}

pg_ha_registration_baseline() {
  local index
  for index in 0 1; do
    kill -0 "${load_pids[index]}" 2>/dev/null || return
    [[ -f $work/pg-ha-load-$index.jsonl ]] || return 1
    jq -se --argjson index "$index" '
      ([.[] | select(.outcome=="registered")] | length >= 2) and
      ($index != 0 or any(.[]; .outcome=="unknown_before"))' "$work/pg-ha-load-$index.jsonl" >/dev/null || return
  done
}

pg_ha_fault_requests_started() {
  [[ -f $work/pg-ha-sent-0 && -f $work/pg-ha-sent-1 ]]
}

pg_ha_cleanup() {
  local status=$1 pid
  trap - EXIT
  if ((status != 0)) && [[ -n ${live_epoch:-} && -z ${live_boundary:-} ]]; then
    pg_live_seal_diagnostics || printf 'CNPG live snapshot unavailable\n' >&2
  fi
  pg_signing_clean_up
  if [[ -n $response_hold_pid ]]; then
    pg_response_hold_release pg_ha_fixture_sql "$response_hold_app" "$primary" 2>/dev/null ||
      kill "$response_hold_pid" 2>/dev/null || true
  fi
  for pid in "${load_pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  cleanup_forwards
  for pid in "${load_pids[@]}"; do wait "$pid" 2>/dev/null || true; done
  pg_live_cleanup || status=1
  if ((status != 0)); then pg_ha_diagnostics >&2; fi
  exit "$status"
}

pg_ha_check_registrations() {
  local run=$1 primary=$2 evidence result
  evidence=$(python3 -B "$fixtures/pg-ha-load.py" evidence "$work" "$run") || return
  # Addresses, response IDs and timestamps stay private. The evidence program
  # and this gate restrict interpolation to validated synthetic ASCII JSON.
  [[ $evidence != *"'"* ]] || return 1
  result=$(pg_admin "
    SET kind_aa.requests='$evidence';
    $(cat "$fixtures/pg-active-load.sql")" "$primary") || return
  jq -e '.verified and .acknowledged >= 8' <<< "$result" >/dev/null || return
  stamp "Verified registration effects by unique address after CNPG failover: $result"
}

pg_verify_ha() (
  [[ ${profile:-} = cnpg-ha ]] || exit 2
  assert_kind_context
  # shellcheck disable=SC2034 # forward and cleanup_forwards use this local array.
  local -a forwards=() load_pids=() api_pods=()
  local response_hold_pid='' response_hold_app=''
  local signing_hold_pid='' signing_hold_app='' signing_command_pid=''
  # shellcheck disable=SC2034 # Shared by pg_live_* through this subshell.
  local -A live_replays=()
  # shellcheck disable=SC2034 # Shared by pg_live_* through this subshell.
  local live_follow_pid='' live_parse_pid='' live_owner='' live_members live_source live_epoch
  # shellcheck disable=SC2034 # Shared by pg_live_* through this subshell.
  local live_binding live_seal live_boundary live_since live_dir live_stopped
  # shellcheck disable=SC2034 # Shared by pg_live_* through this subshell.
  local live_sealed_receipt live_active_receipt live_active_boundary live_successor_members=''
  trap 'pg_ha_cleanup "$?"' EXIT

  local uid current cluster_uid workers pods api primary primary_uid volumes probe
  local recovered new_primary run index pending remaining deadline deleting_at promoted_at
  local response_before response_xmins response_modified new_primary_uid new_endpoint
  local signing_active signing_before signing_since signing_pending signing_seen signing_pod signing_pod_uid
  local signing_candidate signing_new signing_rotated signing_latest signing_verification_started
  local signing_pod_retired signing_pod_commit signing_candidate_before
  uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')
  current=$(kn get cluster.postgresql.cnpg.io/kaname-pg -o json)
  cluster_uid=$(jq -er --arg uid "$uid" '
    select(.metadata.deletionTimestamp == null and
      .metadata.labels["install.kaname.cloud/instance"] == $uid and
      .metadata.annotations["install.kaname.cloud/retained-by"] == $uid and
      (.metadata.ownerReferences | length) == 0 and
      .spec.instances == 3 and .spec.storage.size == "2Gi" and
      (.spec.postgresql.synchronous | .method == "any" and .number == 1 and .dataDurability == "required")) |
    .metadata.uid
  ' <<< "$current")
  workers=$(k get nodes -l '!node-role.kubernetes.io/control-plane' -o json |
    jq -ce '[.items[] | select(.spec.unschedulable != true and
      any(.status.conditions[]?; .type == "Ready" and .status == "True")) | .metadata.name] | select(length == 3)')
  pods=$(pg_wait 90 'three streaming CNPG instances and the writer endpoint' pg_ha_cluster_ready "$cluster_uid" "$workers" '')
  primary=$(jq -er '.items[] | select(.metadata.labels["cnpg.io/instanceRole"] == "primary") | .metadata.name' <<< "$pods")
  primary_uid=$(jq -er --arg primary "$primary" '.items[] | select(.metadata.name == $primary) | .metadata.uid' <<< "$pods")
  volumes=$(pg_ha_storage "$cluster_uid")
  api=$(api_pods_for_current_revision "$uid")
  jq -e --argjson workers "$workers" '
    .items | length == 2 and ([.[].spec.nodeName] | unique | length) == 2 and
    all(.[].spec.nodeName; . as $node | $workers | index($node) != null)
  ' <<< "$api" >/dev/null
  kn get deploy/kaname-api -o json | jq -e '
    .spec.strategy | .type == "RollingUpdate" and
    .rollingUpdate.maxUnavailable == 0 and .rollingUpdate.maxSurge == 1
  ' >/dev/null
  pg_wait 60 'the Kaname and CNPG disruption budgets' pg_ha_budgets_ready "$uid" "$cluster_uid"
  stamp 'Verified worker placement, bound PVCs, disruption budgets, writer endpoint and two streaming quorum replicas'
  pg_verify_reader_rejected

  probe=public.kaname_ci_ha_$(openssl rand -hex 8)
  pg_ha_write "CREATE TABLE $probe (marker text PRIMARY KEY); INSERT INTO $probe VALUES ('before');" "$primary"
  pg_wait 75 'the committed marker on both replicas' pg_ha_read_replicas "$probe" before "$primary" "$pods"

  run=$(openssl rand -hex 6)
  pg_response_triple_seed pg_ha_fixture_sql "$run" "$primary"
  pg_active_register_fixtures "$run"
  response_before=$(pg_wait 68 'three exact response review states on the original primary' \
    pg_response_triple_ready pg_ha_fixture_sql "$run" "$primary")
  pg_signing_protection pg_ha_fixture_sql "$primary"
  pg_signing_ha_stop_pod
  response_xmins=$(pg_response_triple_xmins pg_ha_fixture_sql "$run" "$primary")
  [[ $response_xmins =~ ^[0-9]+,[0-9]+$ ]]
  pg_ha_review_lose_pod
  test "$(pg_response_triple_snapshot pg_ha_fixture_sql "$run" "$primary")" = "$response_before"
  pg_live_start
  rm -f -- "$work/pg-ha-fault" "$work/pg-ha-recovered" "$work/pg-ha-deleting" "$work/pg-ha-sent-0" "$work/pg-ha-sent-1"
  mapfile -t api_pods < <(jq -er '.items[].metadata.name' <<< "$api")
  for index in 0 1; do
    forward "pod/${api_pods[index]}" 9100
    python3 -B "$fixtures/pg-ha-load.py" load "$work" "$run" --port "$forward_port" --worker "$index" &
    load_pids+=("$!")
  done
  pg_wait 75 'at least two successful HTTPS writes on each Kaname API pod' pg_ha_registration_baseline
  pg_wait 30 'abandoned work on the current PostgreSQL writer' pg_active_stage "$run" 360 "$primary"
  pending=$(pg_active_pending pg_ha_fixture_sql "$primary")
  stamp 'Verified concurrent product writes and three unacknowledged leases on the old primary'
  pg_live_prepare

  test "$(kn --request-timeout=10s get cluster.postgresql.cnpg.io/kaname-pg -o 'jsonpath={.status.currentPrimary}')" = "$primary"
  test "$(kn --request-timeout=10s get "pod/$primary" -o 'jsonpath={.metadata.uid}')" = "$primary_uid"
  signing_verification_started=$SECONDS
  signing_active=$(pg_signing_active pg_ha_fixture_sql "$primary")
  signing_pod_commit=$(pg_signing_snapshot pg_ha_fixture_sql "$signing_pod_retired" "$primary")
  jq -e --arg kid "$signing_pod_retired" 'keys == [$kid] and
    (.[$kid] | .state=="RETIRED" and .removed==null and (.seen | type)=="number" and .seen>=.retired)' \
    <<< "$signing_pod_commit" >/dev/null
  signing_seen="kind-k07-$run-seen"
  signing_pending="kind-k07-$run-writer"
  pg_signing_seed_retired pg_ha_fixture_sql "$signing_pending" "$primary"
  signing_before=$(pg_signing_snapshot pg_ha_fixture_sql "$signing_active,$signing_seen,$signing_pending" "$primary")
  pg_signing_staged "$signing_active" "$signing_seen" "$signing_pending" <<< "$signing_before"
  signing_since=$(pg_signing_now pg_ha_fixture_sql "$primary")
  IFS=$'\t' read -r signing_pod signing_pod_uid < <(jq -er '.items[0].metadata | [.name,.uid] | @tsv' <<< "$api")
  signing_hold_app="kaname-ci-signing-$run-writer"
  pg_signing_start_held "$primary" "$signing_pod" "$signing_pod_uid" "$signing_active" "$signing_hold_app"
  signing_candidate=$(pg_signing_candidate pg_ha_fixture_sql "$signing_since" "$primary")
  signing_candidate_before=$(pg_signing_snapshot pg_ha_fixture_sql "$signing_candidate" "$primary")
  pg_live_original
  pg_live_replicated
  pg_live_start_witness
  date +%s%N > "$work/pg-ha-fault.tmp"
  mv -- "$work/pg-ha-fault.tmp" "$work/pg-ha-fault"
  pg_wait 20 'registration requests through both API pods at failover' pg_ha_fault_requests_started
  pg_signing_held_rotation pg_ha_fixture_sql "$signing_hold_app" "$signing_pod_uid" "$primary"
  # Direct deletion simulates loss of the primary Pod. Its PDB blocks voluntary eviction.
  stamp "Deleting the current CNPG primary Pod $primary to trigger failover"
  local deletion
  deletion=$(jq -cn --arg uid "$primary_uid" '{apiVersion:"v1",kind:"DeleteOptions",gracePeriodSeconds:30,preconditions:{uid:$uid}}')
  pg_live_same_process "$primary"
  pg_live_witness_open
  deleting_at=$(date +%s%N)
  printf '%s\n' "$deleting_at" > "$work/pg-ha-deleting.tmp"
  mv -- "$work/pg-ha-deleting.tmp" "$work/pg-ha-deleting"
  k --request-timeout=15s delete --raw "/api/v1/namespaces/kaname/pods/$primary" -f - <<< "$deletion" >/dev/null
  deadline=$((SECONDS + 270))
  new_primary=$(pg_wait 270 'a different PostgreSQL primary serving the read-write endpoint' pg_ha_promoted "$primary")
  promoted_at=$(date +%s%N)
  new_primary_uid=$(kn --request-timeout=10s get "pod/$new_primary" -o 'jsonpath={.metadata.uid}')
  [[ -n $new_primary_uid && $new_primary_uid != "$primary_uid" ]]
  new_endpoint=$(kn --request-timeout=10s get endpointslices.discovery.k8s.io -l kubernetes.io/service-name=kaname-pg-rw -o json |
    jq -er --arg uid "$new_primary_uid" '[.items[].endpoints[]? | select(.conditions.ready == true and .targetRef.uid == $uid) |
      .addresses[]] | select(length==1) | .[0]')
  test "$(pg_response_triple_snapshot pg_ha_fixture_sql "$run" "$new_primary")" = "$response_before"
  response_modified=$(pg_response_triple_release pg_ha_fixture_sql "$run" "$new_primary")
  stamp "The new read-write endpoint accepted connections after $(((promoted_at - deleting_at) / 1000000))ms"
  remaining=$((deadline - SECONDS))
  ((remaining > 0))
  recovered=$(pg_wait "$remaining" 'the promoted writer with two streaming quorum replicas' pg_ha_cluster_ready "$cluster_uid" "$workers" "$primary")
  test "$(jq -er '.items[] | select(.metadata.labels["cnpg.io/instanceRole"] == "primary") | .metadata.name' <<< "$recovered")" = "$new_primary"
  jq -e --arg old "$primary" --arg old_uid "$primary_uid" --arg new "$new_primary" --argjson before "$pods" '
    any(.items[]; .metadata.name == $old and .metadata.uid != $old_uid) and
    any(.items[]; .metadata.name == $new and
      (.metadata.uid as $new_uid | any($before.items[]; .metadata.uid == $new_uid)))
  ' <<< "$recovered" >/dev/null
  test "$(pg_ha_storage "$cluster_uid")" = "$volumes"
  pg_live_resume
  if wait "$signing_command_pid"; then return 1; fi
  signing_command_pid=''
  wait "$signing_hold_pid" 2>/dev/null || true
  signing_hold_pid=''
  test "$(pg_signing_snapshot pg_ha_fixture_sql "$signing_active,$signing_seen,$signing_pending" "$new_primary")" = "$signing_before"
  pg_signing_unfinished pg_ha_fixture_sql "$signing_candidate" "$signing_candidate_before" "$new_primary"
  test "$(pg_signing_snapshot pg_ha_fixture_sql "$signing_pod_retired" "$new_primary")" = "$signing_pod_commit"
  test "$(pg_active_pending pg_ha_fixture_sql "$new_primary")" = "$pending"
  pg_active_resume pg_ha_fixture_sql "$new_primary"
  pg_wait 180 'new attempts, exact event ACK and expiry audit on the promoted writer' \
    pg_active_recovered pg_ha_fixture_sql "$new_primary"
  for index in 0 1; do wait "${load_pids[index]}"; done
  load_pids=()
  pg_ha_check_registrations "$run" "$new_primary"
  pg_signing_retire "$signing_pod" "$signing_active"
  signing_new=$(pg_signing_active pg_ha_fixture_sql "$new_primary")
  pg_signing_check_rotation pg_ha_fixture_sql "$signing_active" "$signing_new" "$new_primary"
  signing_rotated=$(pg_signing_snapshot pg_ha_fixture_sql "$signing_active,$signing_new" "$new_primary")
  pg_signing_retire "$signing_pod" "$signing_active"
  test "$(pg_signing_snapshot pg_ha_fixture_sql "$signing_active,$signing_new" "$new_primary")" = "$signing_rotated"
  signing_latest=$(pg_signing_snapshot pg_ha_fixture_sql "$signing_new,$signing_seen,$signing_pending" "$new_primary")
  pg_signing_staged "$signing_new" "$signing_seen" "$signing_pending" <<< "$signing_latest"
  # Run the product observer at startup rather than waiting for its 15-minute tick.
  signing_since=$(pg_signing_now pg_ha_fixture_sql "$new_primary")
  kn patch kanameinstallation/kaname --type=merge -p '{"spec":{"restartToken":"k07-promoted-writer"}}' >/dev/null
  pg_wait 75 'the product observer on API startup against the promoted writer' \
    pg_signing_observed "$signing_latest" "$signing_pending" "$signing_since" pg_ha_fixture_sql "$new_primary"
  pg_signing_probe remove pg_ha_fixture_sql "$signing_pending" '' "$new_primary"
  pg_signing_probe remove pg_ha_fixture_sql "$signing_active" '' "$new_primary"
  test "$(pg_signing_snapshot pg_ha_fixture_sql "$signing_pod_retired" "$new_primary")" = "$signing_pod_commit"
  stamp "K07 Kind cnpg-ha signing primary-failover revision=$revision primary_changed=true transitions=1 unfinished=1 observed=1 early_removal_rows=0 duration_s=$((SECONDS-signing_verification_started))"
  test "$(pg_admin "SELECT marker FROM $probe;" "$new_primary")" = before
  pg_ha_write "INSERT INTO $probe VALUES ('after');" "$new_primary"
  pg_wait 75 'the pre- and post-failover markers on both replicas' pg_ha_read_replicas "$probe" after,before "$new_primary" "$recovered"

  wait_current_installation "$uid"
  assert_provenance
  pg_wait 60 'the restored disruption budgets' pg_ha_budgets_ready "$uid" "$cluster_uid"
  product_tests edge-only
  pg_active_recovered pg_ha_fixture_sql "$new_primary"
  pg_wait 68 'the pending response to finish on the promoted writer' \
    pg_response_triple_recovered "$response_before" "$response_modified" pg_ha_fixture_sql "$run" "$new_primary"
  test "$(pg_response_triple_xmins pg_ha_fixture_sql "$run" "$new_primary")" = "$response_xmins"
  stamp "R07 Kind cnpg-ha response review revision=$revision old_primary_uid=$primary_uid new_primary_uid=$new_primary_uid new_endpoint=$new_endpoint stopped_scanning_pod=1 before=checked:1,review:1,pending:1 after=checked:2,review:1,pending:0 unchanged=2"
  pg_admin "DROP TABLE $probe;" "$new_primary"
  stamp "Verified CNPG failover $primary -> $new_primary, recovery on the original PVCs, queued work and expiry, confirmed and uncertain HTTPS registrations"
)
