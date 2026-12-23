#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# shellcheck disable=SC2154 # Sourced by product.sh, which defines profile, product_image and revision.

pg_ref_installation() {
  local name=$1 db_cluster=$2 database=$3 runtime=$4 migrator=$5 role_writer=$6 ca=${7:-}
  installation | jq --arg name "$name" --arg cluster "$db_cluster" --arg database "$database" \
    --arg runtime "$runtime" --arg migrator "$migrator" --arg writer "$role_writer" --arg ca "$ca" '
    ($name + ".example.test") as $domain |
    .metadata.name = $name |
    .spec.replicas = 1 |
    .spec.access |= (.domain = $domain | .trustDomain = $domain |
      .serviceNameForm = ($name + "-{service}") |
      .trustedForwarderSANs = ["spiffe://" + $domain + "/ns/kaname/sa/" + $name + "-api-gateway"] |
      .registryToken = {issuer:("https://" + $domain + "/iam/token"),service:("registry." + $domain)}) |
    .spec.postgres |= (.database = $database |
      .roles = {runtime:$runtime,migrator:$migrator,roleWriter:$writer} |
      .cloudNativePG = {clusterRef:{name:$cluster,namespace:"kaname"}}) |
    del(.spec.tls.certificates["postgres-server"], .spec.tls.certificates["postgres-replication"]) |
    if $ca != "" then .spec.tls.trustBundles.secretRefs += [{name:$ca,key:"ca.crt"}] else . end'
}

pg_ref_verify_blocked() {
  local name=$1 db_cluster=$2 database=$3 runtime=$4 migrator=$5 role_writer=$6 reason=$7 current uid unexpected
  pg_ref_installation "$name" "$db_cluster" "$database" "$runtime" "$migrator" "$role_writer" | kn create -f -
  kn wait '--for=jsonpath={.status.conditions[?(@.type=="DatabaseReady")].reason}='"$reason" \
    "kanameinstallation/$name" --timeout=3m
  current=$(kn get "kanameinstallation/$name" -o json)
  uid=$(jq -er '.metadata.uid' <<< "$current")
  jq -e --arg reason "$reason" '
    .metadata.generation as $generation | .status as $status |
    $status.observedGeneration == $generation and
    all(("DatabaseReady", "Ready"); . as $type |
      any($status.conditions[]; .type == $type and .status == "False" and
        .reason == $reason and .observedGeneration == $generation and
        ($reason=="ClusterPending" or (.message | contains("bootstrap owner"))))) and
    ($status.migrationRevision // "") == "" and all($status.inventory[]?; .kind != "Job")
  ' <<< "$current" >/dev/null
  if [[ $reason == ClusterPending ]]; then
    unexpected=$(kn get --ignore-not-found -o name "clusters.postgresql.cnpg.io/$db_cluster")
    [[ -z $unexpected ]]
  fi
  unexpected=$(kn get --ignore-not-found -o name \
    "clusters.postgresql.cnpg.io/$name-pg" "databases.postgresql.cnpg.io/$name-pg" \
    "databaseroles.postgresql.cnpg.io/$name-pg-runtime" "databaseroles.postgresql.cnpg.io/$name-pg-migrator" \
    "databaseroles.postgresql.cnpg.io/$name-pg-role-writer" "deploy/$name-api" "secret/$name-authn")
  [[ -z $unexpected ]]
  assert_no_installation_jobs "$uid"
  kn delete "kanameinstallation/$name" --timeout=3m
  stamp "Verified clusterRef $reason blocked database preparation, key generation and Pod startup"
}

pg_ref_create_cluster() {
  local db_cluster=$1 database=$2 owner=$3 image=$4
  jq -n --arg name "$db_cluster" --arg database "$database" --arg owner "$owner" --arg image "$image" '
    {apiVersion:"postgresql.cnpg.io/v1",kind:"Cluster",metadata:{name:$name,namespace:"kaname"},
      spec:{instances:1,imageName:$image,enableSuperuserAccess:false,storage:{size:"2Gi",storageClass:"standard"},
        bootstrap:{initdb:{database:$database,owner:$owner}},
        postgresql:{parameters:{work_mem:"8MB"},pg_hba:["hostnossl all all all reject"]}}}
  ' | kn create -f -
  kn wait --for=condition=Ready "clusters.postgresql.cnpg.io/$db_cluster" --timeout=5m
}

pg_ref_cluster_state() {
  local db_cluster=$1
  kn get "clusters.postgresql.cnpg.io/$db_cluster" -o json | jq -ceS '
    select(.metadata.deletionTimestamp == null and .status.readyInstances == 1 and
      (.status.currentPrimary | type == "string" and length > 0) and
      .metadata.annotations["install.kaname.cloud/retained-by"] == null and
      .metadata.labels["install.kaname.cloud/instance"] == null and
      all(.metadata.ownerReferences[]?; .kind != "KanameInstallation")) |
    {uid:.metadata.uid,generation:.metadata.generation,owners:(.metadata.ownerReferences // []),spec,
      primary:.status.currentPrimary,ca:.status.certificates.serverCASecret}
  ' || return
  kn get pvc -l "cnpg.io/cluster=$db_cluster" -o json | jq -ceS '
    [.items[] | select(.metadata.deletionTimestamp == null and .status.phase == "Bound") |
      {name:.metadata.name,uid:.metadata.uid,owners:(.metadata.ownerReferences // []),spec}] |
    sort_by(.name) | select(length == 1)
  '
}

pg_ref_sql() {
  kn exec -i "pod/$1" -c postgres -- psql -XqAtw -v ON_ERROR_STOP=1 -U postgres -d "$2" "${@:3}"
}

pg_ref_insert_marker() {
  pg_ref_sql "$1" "$2" --set="owner=$3" --set="marker=$revision" <<'SQL'
BEGIN;
SET LOCAL ROLE :"owner";
CREATE SCHEMA kind_cluster_ref;
CREATE TABLE kind_cluster_ref.marker (value text PRIMARY KEY);
INSERT INTO kind_cluster_ref.marker VALUES (:'marker');
COMMIT;
SQL
}

pg_ref_read_marker() {
  pg_ref_sql "$1" "$2" <<'SQL'
SELECT jsonb_build_object(
  'databaseOID', d.oid,
  'databaseOwner', d.datdba::regrole,
  'tableOwner', c.relowner::regrole,
  'workMem', current_setting('work_mem'),
  'marker', m.value
)
FROM pg_database d, pg_class c, kind_cluster_ref.marker m
WHERE d.datname = current_database() AND c.oid = 'kind_cluster_ref.marker'::regclass;
SQL
}

pg_ref_migration_state() {
  pg_ref_sql "$1" "$2" <<'SQL'
SELECT jsonb_build_object(
  'schemaOwner', (SELECT nspowner::regrole FROM pg_namespace WHERE nspname = 'kaname'),
  'latestVersion', max(version_id),
  'appliedMigrations', count(*)
)
FROM public.goose_db_version WHERE is_applied AND version_id > 0;
SQL
}

pg_ref_assert_workload() {
  local name=$1 uid=$2 db_cluster=$3 database=$4 runtime=$5 pods pod_revision pod
  pod_revision=$(kn get "deploy/$name-api" -o json | jq -er --arg uid "$uid" '
    select(any(.metadata.ownerReferences[]?; .uid == $uid and .controller)) |
    .spec.template.metadata.annotations["install.kaname.cloud/revision"]') || return
  pods=$(kn get pod -l "install.kaname.cloud/instance=$uid,install.kaname.cloud/workload=api" -o json) || return
  pod=$(jq -cer --arg revision "$pod_revision" --arg name "$name" --arg image "$product_image" \
    --arg host "$db_cluster-rw.kaname.svc" --arg database "$database" --arg runtime "$runtime" '
    def mount_secret($volume; $secret): any(.spec.volumes[]?; .name == $volume and .secret.secretName == $secret);
    def completed($task; $image_id): first(.status.initContainerStatuses[] | select(.name == $task and
      .imageID == $image_id and .state.terminated.exitCode == 0) | .state.terminated);
    [.items[] | select(.metadata.deletionTimestamp == null and
      .metadata.annotations["install.kaname.cloud/revision"] == $revision)] |
    select(length == 1) | .[0] |
    first(.status.containerStatuses[] | select(.name == "kaname" and .ready and .imageID != "") | .imageID) as $image_id |
    select(.spec.serviceAccountName == ($name + "-api") and
      mount_secret("database"; $name + "-pg-runtime-password") and
      mount_secret("migration-database"; $name + "-pg-migrator-password") and
      mount_secret("role-writer"; $name + "-pg-role-writer-password") and
      ([.spec.initContainers[].name] == ["install-launcher","db-check","initialize-db"]) and
      any(.spec.containers[]; .name == "kaname" and .image == $image and
        any(.env[]; .name == "KANAME_PG_HOST" and .value == $host) and
        any(.env[]; .name == "KANAME_PG_DATABASE" and .value == $database)) and
      (completed("db-check"; $image_id).message | fromjson | .user == $runtime) and
      (completed("initialize-db"; $image_id) | .exitCode == 0)) |
    {name:.metadata.name,ip:(.status.podIP | strings | select(length > 0))}' <<< "$pods") || return
  [[ $(kn exec "$(jq -er '.name' <<< "$pod")" -c kaname -- cat /etc/kacho/image-revision) = "$revision" ]] || return
  printf '%s\n' "$pod"
}

pg_verify_cluster_ref() {
  [[ $profile = cnpg ]]
  assert_kind_context
  local suffix name db_cluster image primary ca cluster_before cluster_after original_before installed_before migration_before
  local uid pod connected unexpected
  local database=tenant_iam bootstrap_database=tenant_workspace bootstrap_owner=workspace_owner
  local runtime=iam_requester migrator=iam_schema_owner role_writer=iam_grant_executor

  suffix=$(openssl rand -hex 4)
  name="kaname-pgref-$suffix"
  db_cluster="kaname-ci-tenant-pg-$suffix"
  pg_ref_verify_blocked "$name-missing" "$db_cluster" "$database" "$runtime" "$migrator" "$role_writer" ClusterPending

  image=$(kn get clusters.postgresql.cnpg.io/kaname-pg -o json | jq -er '.spec.imageName')
  pg_ref_create_cluster "$db_cluster" "$bootstrap_database" "$bootstrap_owner" "$image"
  cluster_before=$(pg_ref_cluster_state "$db_cluster")
  primary=$(jq -er 'objects | .primary | strings | select(length > 0)' <<< "$cluster_before")
  ca=$(jq -er 'objects | .ca | strings | select(length > 0)' <<< "$cluster_before")
  pg_ref_insert_marker "$primary" "$bootstrap_database" "$bootstrap_owner"
  original_before=$(pg_ref_read_marker "$primary" "$bootstrap_database")
  jq -e --arg owner "$bootstrap_owner" --arg marker "$revision" '
    .databaseOwner == $owner and .tableOwner == $owner and .workMem == "8MB" and .marker == $marker
  ' <<< "$original_before" >/dev/null
  stamp "Independent CNPG Cluster $db_cluster is Ready with a native CA and preexisting data"
  pg_ref_verify_blocked "$name-conflict" "$db_cluster" "$database" "$runtime" "$bootstrap_owner" "$role_writer" PostgreSQLFailed

  pg_ref_installation "$name" "$db_cluster" "$database" "$runtime" "$migrator" "$role_writer" "$ca" | kn create -f -
  kn wait --for=condition=Ready "kanameinstallation/$name" --timeout=10m
  uid=$(kn get "kanameinstallation/$name" -o json | jq -er --arg endpoint "$db_cluster-rw.kaname.svc:5432" '
    .metadata.generation as $generation | .status as $status |
    select($status.observedGeneration == $generation and $status.readyReplicas == 1 and $status.databaseEndpoint == $endpoint and
      ($status.migrationRevision | type == "string" and length > 0) and
      all(("DatabaseReady", "MigrationsReady", "Ready"); . as $type | any($status.conditions[];
        .type == $type and .status == "True" and .observedGeneration == $generation)) and
      all($status.inventory[]?; .kind != "Cluster" and .kind != "Job")) | .metadata.uid')
  unexpected=$(kn get "clusters.postgresql.cnpg.io/$name-pg" --ignore-not-found -o name)
  [[ -z $unexpected ]]
  pod=$(pg_ref_assert_workload "$name" "$uid" "$db_cluster" "$database" "$runtime")
  connected=$(pg_ref_sql "$primary" "$database" --set="client=$(jq -er '.ip' <<< "$pod")" \
    --set="runtime=$runtime" --set="writer=$role_writer" <<'SQL'
SELECT count(DISTINCT a.usename) = 2 AND bool_and(s.ssl)
FROM pg_stat_activity a JOIN pg_stat_ssl s USING (pid)
WHERE a.datname = current_database() AND a.client_addr = :'client'::inet
  AND a.usename IN (:'runtime', :'writer');
SQL
  )
  [[ $connected = t ]]
  assert_no_installation_jobs "$uid"
  migration_before=$(pg_ref_migration_state "$primary" "$database")
  jq -e --arg migrator "$migrator" '
    .schemaOwner == $migrator and .latestVersion > 0 and .appliedMigrations > 0
  ' <<< "$migration_before" >/dev/null
  pg_ref_insert_marker "$primary" "$database" "$migrator"
  installed_before=$(pg_ref_read_marker "$primary" "$database")
  jq -e --arg owner "$migrator" --arg marker "$revision" '
    .databaseOwner == $owner and .tableOwner == $owner and .workMem == "8MB" and .marker == $marker
  ' <<< "$installed_before" >/dev/null
  stamp 'Referenced database migrated and the running Kaname Pod opened TLS sessions as runtime and role writer'

  kn delete "kanameinstallation/$name" --timeout=3m
  kn wait --for=delete "pod/$(jq -er '.name' <<< "$pod")" --timeout=3m
  kn wait --for=condition=Ready "clusters.postgresql.cnpg.io/$db_cluster" --timeout=2m
  cluster_after=$(pg_ref_cluster_state "$db_cluster")
  [[ $cluster_before = "$cluster_after" ]]
  [[ $(pg_ref_read_marker "$primary" "$bootstrap_database") = "$original_before" ]]
  [[ $(pg_ref_read_marker "$primary" "$database") = "$installed_before" ]]
  [[ $(pg_ref_migration_state "$primary" "$database") = "$migration_before" ]]
  assert_no_installation_jobs "$uid"
  stamp 'Referenced Cluster, bound PVC, PostgreSQL owners, parameters and data survived installation deletion'
}
