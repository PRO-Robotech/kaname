#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# shellcheck disable=SC2154 # The isolated product scenario supplies the Kind context.

pg_ha_cluster_ready() {
  local cluster_uid=$1 workers=$2 old_primary=$3 current primary pods primary_uid replicas wal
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
  kn --request-timeout=10s get endpointslices.discovery.k8s.io -l kubernetes.io/service-name=kaname-pg-rw -o json |
    jq -e --arg primary "$primary" --arg uid "$primary_uid" '
      [.items[].endpoints[]? | select(.conditions.ready == true) | .targetRef] |
      length == 1 and .[0].kind == "Pod" and .[0].name == $primary and .[0].uid == $uid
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
  for pid in "${load_pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  cleanup_forwards
  for pid in "${load_pids[@]}"; do wait "$pid" 2>/dev/null || true; done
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
  trap 'pg_ha_cleanup "$?"' EXIT

  local uid current cluster_uid workers pods api primary primary_uid volumes probe
  local recovered new_primary run index pending remaining deadline deleting_at promoted_at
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
  pg_active_register_fixtures "$run"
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

  test "$(kn --request-timeout=10s get cluster.postgresql.cnpg.io/kaname-pg -o 'jsonpath={.status.currentPrimary}')" = "$primary"
  test "$(kn --request-timeout=10s get "pod/$primary" -o 'jsonpath={.metadata.uid}')" = "$primary_uid"
  date +%s%N > "$work/pg-ha-fault.tmp"
  mv -- "$work/pg-ha-fault.tmp" "$work/pg-ha-fault"
  pg_wait 20 'registration requests through both API pods at failover' pg_ha_fault_requests_started
  deleting_at=$(date +%s%N)
  printf '%s\n' "$deleting_at" > "$work/pg-ha-deleting.tmp"
  mv -- "$work/pg-ha-deleting.tmp" "$work/pg-ha-deleting"
  # Direct deletion simulates loss of the primary Pod. Its PDB blocks voluntary eviction.
  stamp "Deleting the current CNPG primary Pod $primary to trigger failover"
  kn --request-timeout=15s delete "pod/$primary" --grace-period=30 --wait=false
  deadline=$((SECONDS + 270))
  new_primary=$(pg_wait 270 'a different PostgreSQL primary serving the read-write endpoint' pg_ha_promoted "$primary")
  promoted_at=$(date +%s%N)
  stamp "The new read-write endpoint accepted connections after $(((promoted_at - deleting_at) / 1000000))ms"
  remaining=$((deadline - SECONDS))
  ((remaining > 0))
  recovered=$(pg_wait "$remaining" 'the promoted writer with two streaming quorum replicas' pg_ha_cluster_ready "$cluster_uid" "$workers" "$primary")
  test "$(jq -er '.items[] | select(.metadata.labels["cnpg.io/instanceRole"] == "primary") | .metadata.name' <<< "$recovered")" = "$new_primary"
  date +%s%N > "$work/pg-ha-recovered.tmp"
  mv -- "$work/pg-ha-recovered.tmp" "$work/pg-ha-recovered"
  jq -e --arg old "$primary" --arg old_uid "$primary_uid" --arg new "$new_primary" --argjson before "$pods" '
    any(.items[]; .metadata.name == $old and .metadata.uid != $old_uid) and
    any(.items[]; .metadata.name == $new and
      (.metadata.uid as $new_uid | any($before.items[]; .metadata.uid == $new_uid)))
  ' <<< "$recovered" >/dev/null
  test "$(pg_ha_storage "$cluster_uid")" = "$volumes"
  test "$(pg_active_pending pg_ha_fixture_sql "$new_primary")" = "$pending"
  pg_active_resume pg_ha_fixture_sql "$new_primary"
  pg_wait 180 'new attempts, exact event ACK and expiry audit on the promoted writer' \
    pg_active_recovered pg_ha_fixture_sql "$new_primary"
  for index in 0 1; do wait "${load_pids[index]}"; done
  load_pids=()
  pg_ha_check_registrations "$run" "$new_primary"
  test "$(pg_admin "SELECT marker FROM $probe;" "$new_primary")" = before
  pg_ha_write "INSERT INTO $probe VALUES ('after');" "$new_primary"
  pg_wait 75 'the pre- and post-failover markers on both replicas' pg_ha_read_replicas "$probe" after,before "$new_primary" "$recovered"

  wait_current_installation "$uid"
  assert_provenance
  pg_wait 60 'the restored disruption budgets' pg_ha_budgets_ready "$uid" "$cluster_uid"
  product_tests edge-only
  pg_active_recovered pg_ha_fixture_sql "$new_primary"
  pg_admin "DROP TABLE $probe;" "$new_primary"
  stamp "Verified CNPG failover $primary -> $new_primary, recovery on the original PVCs, queued work and expiry, confirmed and uncertain HTTPS registrations"
)
