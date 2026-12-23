#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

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

pg_verify_ha() (
  [[ ${profile:-} = cnpg-ha ]] || exit 2
  assert_kind_context
  trap 'if (($? != 0)); then pg_ha_diagnostics >&2; fi' EXIT

  local uid current cluster_uid workers pods api primary primary_uid volumes probe
  local recovered new_primary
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

  test "$(kn --request-timeout=10s get cluster.postgresql.cnpg.io/kaname-pg -o 'jsonpath={.status.currentPrimary}')" = "$primary"
  test "$(kn --request-timeout=10s get "pod/$primary" -o 'jsonpath={.metadata.uid}')" = "$primary_uid"
  # Direct deletion simulates loss of the primary Pod. Its PDB blocks voluntary eviction.
  stamp "Deleting the current CNPG primary Pod $primary to trigger failover"
  kn --request-timeout=15s delete "pod/$primary" --grace-period=30 --wait=false
  recovered=$(pg_wait 270 'a new writer with two streaming quorum replicas' pg_ha_cluster_ready "$cluster_uid" "$workers" "$primary")
  new_primary=$(jq -er '.items[] | select(.metadata.labels["cnpg.io/instanceRole"] == "primary") | .metadata.name' <<< "$recovered")
  jq -e --arg old "$primary" --arg old_uid "$primary_uid" --arg new "$new_primary" --argjson before "$pods" '
    any(.items[]; .metadata.name == $old and .metadata.uid != $old_uid) and
    any(.items[]; .metadata.name == $new and
      (.metadata.uid as $new_uid | any($before.items[]; .metadata.uid == $new_uid)))
  ' <<< "$recovered" >/dev/null
  test "$(pg_ha_storage "$cluster_uid")" = "$volumes"
  test "$(pg_admin "SELECT marker FROM $probe;" "$new_primary")" = before
  pg_ha_write "INSERT INTO $probe VALUES ('after');" "$new_primary"
  pg_wait 75 'the pre- and post-failover markers on both replicas' pg_ha_read_replicas "$probe" after,before "$new_primary" "$recovered"

  wait_current_installation "$uid"
  assert_provenance
  pg_wait 60 'the restored disruption budgets' pg_ha_budgets_ready "$uid" "$cluster_uid"
  product_tests edge-only
  pg_admin "DROP TABLE $probe;" "$new_primary"
  stamp "Verified CNPG failover $primary -> $new_primary, recovery on the original PVCs, both writes and product access over HTTPS"
)
