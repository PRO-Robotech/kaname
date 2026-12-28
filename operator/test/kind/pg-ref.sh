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

pg_ref_remaining() {
  local remaining=$((pg_ref_deadline - SECONDS))
  ((remaining > 0)) || return 124
  printf '%s\n' "$remaining"
}

# Limit the whole invocation, including exec streams, to the same rollout
# deadline when this helper is called from the operation handoff.
pg_ref_kn() {
  if [[ -z ${pg_ref_deadline:-} ]]; then
    kn "$@"
    return
  fi
  local remaining
  remaining=$(pg_ref_remaining) || return
  timeout "${remaining}s" kubectl --context "kind-$cluster" --kubeconfig "$config" -n kaname "$@"
}

pg_ref_cluster_state() {
  local db_cluster=$1
  pg_ref_kn get "clusters.postgresql.cnpg.io/$db_cluster" -o json | jq -ceS '
    select(.metadata.deletionTimestamp == null and .status.readyInstances == 1 and
      (.status.currentPrimary | type == "string" and length > 0) and
      .metadata.annotations["install.kaname.cloud/retained-by"] == null and
      .metadata.labels["install.kaname.cloud/instance"] == null and
      all(.metadata.ownerReferences[]?; .kind != "KanameInstallation")) |
    {uid:.metadata.uid,generation:.metadata.generation,owners:(.metadata.ownerReferences // []),spec,
      primary:.status.currentPrimary,ca:.status.certificates.serverCASecret}
  ' || return
  pg_ref_kn get pvc -l "cnpg.io/cluster=$db_cluster" -o json | jq -ceS '
    [.items[] | select(.metadata.deletionTimestamp == null and .status.phase == "Bound") |
      {name:.metadata.name,uid:.metadata.uid,owners:(.metadata.ownerReferences // []),spec}] |
    sort_by(.name) | select(length == 1)
  '
}

pg_ref_sql() {
  pg_ref_kn exec -i "pod/$1" -c postgres -- psql -XqAtw -v ON_ERROR_STOP=1 -U postgres -d "$2" "${@:3}"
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
  local name=$1 uid=$2 db_cluster=$3 database=$4 runtime=$5 review=${6:-none}
  local deployment pods pod_revision pod
  deployment=$(pg_ref_kn get "deploy/$name-api" -o json) || return
  pod_revision=$(jq -er --arg uid "$uid" '
    select(any(.metadata.ownerReferences[]?; .kind=="KanameInstallation" and .uid==$uid and .controller)) |
    .spec.template.metadata.annotations["install.kaname.cloud/revision"]' <<< "$deployment") || return
  if [[ $review != none ]]; then
    assert_api_deployment "$product_image" 1 "$deployment" || return
  fi
  pods=$(pg_ref_kn get pod -l "install.kaname.cloud/instance=$uid,install.kaname.cloud/workload=api" -o json) || return
  pod=$(jq -cer --arg revision "$pod_revision" --arg name "$name" --arg image "$product_image" \
    --arg host "$db_cluster-rw.kaname.svc" --arg database "$database" --arg runtime "$runtime" \
    --arg review "$review" --argjson deployment "$deployment" '
    def mount_secret($volume; $secret): any(.spec.volumes[]?; .name == $volume and .secret.secretName == $secret);
    def completed($task; $image_id): first(.status.initContainerStatuses[] | select(.name == $task and
      .imageID == $image_id and .state.terminated.exitCode == 0) | .state.terminated);
    select($review=="none" or (.items | length)==1) |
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
    {name:.metadata.name,ip:(.status.podIP | strings | select(length > 0))} as $pod |
    if $review=="none" then $pod else
      (completed("initialize-db"; $image_id).message | fromjson) as $evidence |
      (.spec.initContainers[] | select(.name=="initialize-db") | .env | map({key:.name,value:.value}) | from_entries) as $init |
      select(any(.status.conditions[]?; .type=="Ready" and .status=="True") and
        (.metadata.uid | strings | length>0) and ($pod.ip | test("^[0-9a-fA-F:.]+$")) and
        $evidence.deliveryState=="leased" and $evidence.responseReviewPending==($review=="pending") and
        ($evidence.deliveryGeneration | strings | test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")) and
        ($review!="pending" or ($evidence.deliveryDatabase | strings | test("^[0-9a-f]{64}$"))) and
        (completed("db-check"; $image_id).message | fromjson | (.hasSchema | type)=="boolean") and
        ($deployment.metadata.uid | strings | length>0) and
        ($deployment.metadata.generation | numbers | .>0) and
        $deployment.metadata.deletionTimestamp==null and
        ($init.KANAME_OPERATION_WRITER_BINDING | strings | test("^[0-9a-f]{64}$"))) |
      $pod + {uid:.metadata.uid,revision:$revision,deployment:$deployment.metadata.uid,
        generation:$deployment.metadata.generation,delivery:$evidence.deliveryGeneration,
        databaseProof:$evidence.deliveryDatabase,writer:$init.KANAME_OPERATION_WRITER_BINDING} |
      if $review=="active" then . + {approval:($init.KANAME_DELIVERY_BINDING | fromjson),
        approvedGeneration:$init.KANAME_DELIVERY_GENERATION,approvedDatabase:$init.KANAME_DELIVERY_DATABASE} else . end
    end' <<< "$pods") || return
  [[ $(pg_ref_kn exec "$(jq -er '.name' <<< "$pod")" -c kaname -- cat /etc/kacho/image-revision) = "$revision" ]] || return
  printf '%s\n' "$pod"
}

pg_verify_cluster_ref() {
  [[ $profile = cnpg ]]
  assert_kind_context
  local suffix name db_cluster image primary ca cluster_before cluster_after original_before installed_before migration_before
  local uid pod connected unexpected created started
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
  stamp 'Independent CNPG Cluster is Ready with a native CA and preexisting data'
  pg_ref_verify_blocked "$name-conflict" "$db_cluster" "$database" "$runtime" "$bootstrap_owner" "$role_writer" PostgreSQLFailed

  pg_ref_target_absent "$primary" "$bootstrap_database" "$database"
  stamp 'clusterRef confirmed the target database did not exist before installation'
  created=$(pg_ref_installation "$name" "$db_cluster" "$database" "$runtime" "$migrator" "$role_writer" "$ca" | kn create -f - -o json)
  uid=$(jq -er 'select(.metadata.generation==1) | .metadata.uid | strings | select(length>0)' <<< "$created")
  started=$SECONDS
  if [[ -f $repo/internal/migrations/20261228044326_operation_execution.sql ]]; then
    if ! pg_ref_operation_ready "$name" "$uid" "$db_cluster" "$primary" "$database" "$runtime" "$migrator" "$role_writer" "$cluster_before" 2>/dev/null; then
      pg_ref_ready_failure "$name" "$uid" "$db_cluster" "$started"
      return 1
    fi
  elif ! kn wait --for=condition=Ready "kanameinstallation/$name" --timeout=10m >/dev/null 2>&1; then
    pg_ref_ready_failure "$name" "$uid" "$db_cluster" "$started"
    return 1
  fi
  kn get "kanameinstallation/$name" -o json | jq -e --arg endpoint "$db_cluster-rw.kaname.svc:5432" --arg uid "$uid" '
    .metadata.generation as $generation | .status as $status |
    .metadata.uid==$uid and $status.observedGeneration == $generation and $status.readyReplicas == 1 and $status.databaseEndpoint == $endpoint and
      ($status.migrationRevision | type == "string" and length > 0) and
      all(("DatabaseReady", "MigrationsReady", "Ready"); . as $type | any($status.conditions[];
        .type == $type and .status == "True" and .observedGeneration == $generation)) and
      all($status.inventory[]?; .kind != "Cluster" and .kind != "Job")' >/dev/null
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

pg_ref_target_absent() {
  local primary=$1 bootstrap_database=$2 database=$3 absent
  absent=$(pg_ref_sql "$primary" "$bootstrap_database" --set="tenant=$database" <<'SQL'
SELECT NOT EXISTS (SELECT FROM pg_catalog.pg_database WHERE datname=:'tenant');
SQL
  ) || return
  [[ $absent == t ]]
}

# Keep the named roles, exact ledger, cohort and operation authority bound to
# the original, isolated writer. Return private coordinates for comparison.
pg_ref_operation_state() {
  local primary=$1 database=$2 runtime=$3 migrator=$4 role_writer=$5 pod=$6 pending=$7
  local ip pod_uid writer delivery versions ledger
  pod_uid=$(jq -er '.uid | strings | select(test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"))' <<< "$pod") || return
  ip=$(jq -er '.ip | strings | select(test("^[0-9a-fA-F:.]+$"))' <<< "$pod") || return
  writer=$(jq -er '.writer | strings | select(test("^[0-9a-f]{64}$"))' <<< "$pod") || return
  delivery=$(jq -er '.delivery | strings | select(test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"))' <<< "$pod") || return
  versions=$(pg_invitation_versions "$revision") || return
  pg_invitation_verify_versions "$versions" || return
  ledger=$(paste -sd, <<< "$versions") || return
  pg_ref_sql "$primary" "$database" --set="tenant=$database" --set="runtime=$runtime" --set="migrator=$migrator" \
    --set="writer_role=$role_writer" --set="ip=$ip" --set="application=kaname-review:$pod_uid" \
    --set="binding=$writer" --set="delivery=$delivery" \
    --set="pending=$pending" --set="ledger=$ledger" <<'SQL' |
SELECT jsonb_build_object('database',d.oid,'instance',p.operation_instance,'epoch',p.operation_epoch,
                          'generation',p.generation,'timeline',p.operation_timeline)
FROM pg_catalog.pg_database d CROSS JOIN ONLY kaname.delivery_protocol p
WHERE d.datname=current_database() AND d.datname=:'tenant' AND d.datdba=:'migrator'::regrole
  AND current_user='postgres' AND session_user=current_user AND NOT pg_catalog.pg_is_in_recovery()
  AND to_regnamespace('kaname_bootstrap') IS NULL
  AND (SELECT nspowner FROM pg_catalog.pg_namespace WHERE nspname='kaname')=d.datdba
  AND (SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.goose_db_version'::regclass)=d.datdba
  AND (SELECT count(*)=3 AND bool_and(rolcanlogin AND NOT
         (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit))
       FROM pg_catalog.pg_roles WHERE rolname IN (:'runtime', :'migrator', :'writer_role'))
  AND (SELECT array_agg(version_id ORDER BY id)=string_to_array(:'ledger',',')::bigint[] AND bool_and(is_applied)
       FROM ONLY public.goose_db_version WHERE version_id>0)
  AND p.singleton AND p.leased AND NOT p.pending AND p.response_review_pending=:'pending'::boolean
  AND p.operation_seal IS NULL AND p.operation_attachment=:'binding' AND p.generation=:'delivery'::uuid
  AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
  AND CASE WHEN :'pending'::boolean THEN p.operation_approved_epoch IS NULL ELSE p.operation_approved_epoch=p.operation_epoch END
  AND NOT EXISTS (SELECT FROM ONLY kaname.operations WHERE NOT done)
  AND NOT EXISTS (
    SELECT FROM pg_catalog.pg_stat_activity a LEFT JOIN pg_catalog.pg_stat_ssl s USING (pid)
    WHERE a.datname=d.datname AND a.pid<>pg_backend_pid() AND a.backend_type='client backend'
      AND NOT coalesce(a.usename IN (:'runtime', :'writer_role') AND s.ssl AND a.client_addr=:'ip'::inet
        AND a.application_name=:'application',false))
  AND (SELECT count(DISTINCT a.usename)=2 FROM pg_catalog.pg_stat_activity a
       JOIN pg_catalog.pg_stat_ssl s USING (pid)
       WHERE a.datname=d.datname AND a.client_addr=:'ip'::inet AND s.ssl
         AND a.application_name=:'application' AND a.usename IN (:'runtime', :'writer_role'));
SQL
    jq -ceS 'objects'
}

# Both waits share the original 10-minute window. Apply the operator's
# current challenge once after confirming the source cohort.
pg_ref_operation_ready() {
  local name=$1 uid=$2 db_cluster=$3 primary=$4 database=$5 runtime=$6 migrator=$7 role_writer=$8 cluster_before=$9
  local started=$SECONDS pg_ref_deadline remaining installation patch before after source active
  pg_ref_deadline=$((started + 600))
  pg_ref_kn wait '--for=jsonpath={.status.conditions[?(@.type=="Ready")].reason}=PreviousProcessesUnconfirmed' \
    "kanameinstallation/$name" --timeout=600s >/dev/null || return
  installation=$(pg_ref_kn get "kanameinstallation/$name" -o json) || return
  jq -e --arg endpoint "$db_cluster-rw.kaname.svc:5432" --arg cluster "$db_cluster" --arg database "$database" \
    --arg runtime "$runtime" --arg migrator "$migrator" --arg writer "$role_writer" '
    .metadata.generation==1 and .status.observedGeneration==1 and .status.phase=="Delivery" and .status.databaseEndpoint==$endpoint and
    .spec.replicas==1 and (.spec.postgres | .provider=="CloudNativePG" and .database==$database and
      .cloudNativePG.clusterRef=={name:$cluster,namespace:"kaname"} and .tls.sslMode=="verify-full" and
      .roles=={runtime:$runtime,migrator:$migrator,roleWriter:$writer}) and
    (.status.conditions as $conditions | all("DatabaseReady","MigrationsReady","DeliveryReady"; . as $type |
      any($conditions[]?; .type==$type and .status=="True" and .observedGeneration==1)))' <<< "$installation" >/dev/null || return
  patch=$(operation_owner_patch "$uid" 1 <<< "$installation") || return
  stamp "clusterRef owner review reached elapsed_seconds=$((SECONDS-started))"
  [[ $(pg_ref_cluster_state "$db_cluster") == "$cluster_before" ]] || return 1
  source=$(pg_ref_assert_workload "$name" "$uid" "$db_cluster" "$database" "$runtime" pending) || return
  remaining=$(pg_ref_remaining) || return
  before=$(pg_wait "$remaining" 'clusterRef isolated source database sessions' pg_ref_operation_state \
    "$primary" "$database" "$runtime" "$migrator" "$role_writer" "$source" true) || return
  printf '%s\n' "$patch" |
    pg_ref_kn patch "kanameinstallation/$name" --type=json --patch-file=/dev/stdin >/dev/null || return
  stamp "clusterRef owner confirmation submitted elapsed_seconds=$((SECONDS-started))"
  remaining=$(pg_ref_remaining) || return
  pg_ref_kn wait --for=condition=Ready "kanameinstallation/$name" --timeout="${remaining}s" >/dev/null || return
  stamp "clusterRef Ready observed elapsed_seconds=$((SECONDS-started))"

  installation=$(pg_ref_kn get "kanameinstallation/$name" -o json) || return
  jq -e --arg uid "$uid" --argjson patch "$patch" '
    .metadata.uid==$uid and .metadata.generation==1 and .status.observedGeneration==1 and
    .status.previousProcessesChallenge==null and (.status.deliveryReceipt | strings | length>0) and
    .metadata.annotations["install.kaname.cloud/previous-processes-isolated"]==$patch[3].value and
    any(.status.conditions[]?; .type=="Ready" and .status=="True" and .observedGeneration==1)
    ' <<< "$installation" >/dev/null || return
  remaining=$(pg_ref_remaining) || return
  pg_ref_kn wait --for=delete "pod/$(jq -er '.name' <<< "$source")" --timeout="${remaining}s" >/dev/null || return
  active=$(pg_ref_assert_workload "$name" "$uid" "$db_cluster" "$database" "$runtime" active) || return
  jq -e --argjson source "$source" --argjson patch "$patch" --arg uid "$uid" '
    .revision as $revision |
    .deployment==$source.deployment and .generation==($source.generation+1) and $revision!=$source.revision and
    .uid!=$source.uid and .writer==$source.writer and .delivery==$source.delivery and
    .approvedGeneration==$source.delivery and .approvedDatabase==$source.databaseProof and
    (.approval | .installationUID==$uid and .installationGeneration==1 and
      .deploymentUID==$source.deployment and .deploymentGeneration==$source.generation and
      .sourceRevision==$source.revision and .previousProcessesChallenge==$patch[3].value and .revision==$revision)
    ' <<< "$active" >/dev/null || return
  after=$(pg_ref_operation_state "$primary" "$database" "$runtime" "$migrator" "$role_writer" "$active" false) || return
  [[ $after == "$before" ]] || return
  pg_ref_remaining >/dev/null || return
  stamp 'clusterRef owner confirmation consumed by the replacement cohort'
}

# Use a bounded read-only snapshot. Do not emit object identities, condition
# messages, arbitrary reason strings, or container termination messages.
pg_ref_ready_failure() {
  local name=$1 uid=$2 db_cluster=$3 started=$4 objects pods summaries
  objects=$(kn --request-timeout=5s get --ignore-not-found -o json \
    "kanameinstallation/$name" "deploy/$name-api" "clusters.postgresql.cnpg.io/$db_cluster" \
    "databases.postgresql.cnpg.io/$name-pg" \
    "databaseroles.postgresql.cnpg.io/$name-pg-runtime" "databaseroles.postgresql.cnpg.io/$name-pg-migrator" \
    "databaseroles.postgresql.cnpg.io/$name-pg-role-writer" 2>/dev/null) || objects=null
  pods=$(kn --request-timeout=5s get pod -l "install.kaname.cloud/instance=$uid,install.kaname.cloud/workload=api" \
    -o json 2>/dev/null) || pods=null
  summaries=$(jq -cn --argjson resources "$objects" --argjson pods "$pods" '
    def count(items): [items] | length;
    def step($options): . as $value | if $options | index($value) then $value else "Other" end;
    def current: .metadata.generation as $g | .status.observedGeneration==$g and ($g|type)=="number";
    def conditions:
      .metadata.generation as $g | [.status.conditions[]? |
        select(.type | IN("Ready","DatabaseReady","MigrationsReady","DeliveryReady")) |
        {type,status:(.status | step(["True","False","Unknown"])),current:(.observedGeneration==$g),
         reason:(.reason | step(["Ready","CNPGReady","DatabaseObjectsPending","ClusterPending","PostgreSQLFailed",
           "MigrationsReady","MigrationPending","RolloutPending","DeploymentPending","ImagePending","DeliveryEvidencePending",
           "DeliveryDraining","DeliveryHandoff","PreviousProcessesUnconfirmed","LeasedDelivery","DeliveryPaused","Pruning"]))}];
    def items: if .kind=="List" then .items[]? else select(type=="object") end;
    [$resources | items] as $items | {
      resources_observed:($resources!=null), pods_observed:($pods!=null),
      installation: [$items[] | select(.kind=="KanameInstallation") | {current:current, conditions:conditions,
        phase:(.status.phase | step(["Database","Initialization","Migrations","Rollout","Delivery","Cleanup","Ready"])),
        owner_review:((.status.previousProcessesChallenge // "")!="")}],
      deployment: [$items[] | select(.kind=="Deployment") | {current:current,
        available:(.status.availableReplicas // 0 | numbers),ready:(.status.readyReplicas // 0 | numbers)}],
      cluster_ready:count($items[] | select(.kind=="Cluster") |
        select(.metadata.generation as $g | any(.status.conditions[]?; .type=="Ready" and .status=="True" and .observedGeneration==$g))),
      database_applied:count($items[] | select(.kind=="Database" and current and .status.applied==true)),
      roles_applied:count($items[] | select(.kind=="DatabaseRole" and current and .status.applied==true)),
      running_pods:count($pods.items[]? | select(.status.phase=="Running")),
      ready_pods:count($pods.items[]? | select(any(.status.conditions[]?; .type=="Ready" and .status=="True")))
    }' 2>/dev/null) || summaries='{"snapshot":"unavailable"}'
  stamp "clusterRef readiness failed elapsed_seconds=$((SECONDS-started)) $summaries"
}
