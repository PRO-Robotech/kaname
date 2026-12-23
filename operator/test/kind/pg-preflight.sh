#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154

# Hold a new CNPG cluster at provisioning. While its webhook is unavailable
# Kubernetes may either reject the create or admit an unreconciled Cluster.
pg_pause_controller() {
  k -n cnpg-system scale deployment/cnpg-controller-manager --replicas=0
  pg_wait 120 'the CNPG controller to stop' pg_controller_stopped
}

pg_controller_stopped() {
  k -n cnpg-system get pods -o json | jq -e 'all(.items[]; .metadata.name | startswith("cnpg-controller-manager-") | not)' >/dev/null
}

pg_resume_controller() {
  local cluster_uid absent
  pg_wait 120 'operator waiting on the stopped CloudNativePG controller' pg_controller_blocked
  absent=$(kn get deploy/kaname-api secret/kaname-authn --ignore-not-found -o name)
  [[ -z $absent ]]
  k -n cnpg-system scale deployment/cnpg-controller-manager --replicas=1
  k -n cnpg-system rollout status deployment/cnpg-controller-manager --timeout=3m
  kn wait --for=create clusters.postgresql.cnpg.io/kaname-pg --timeout=3m
  cluster_uid=$(kn get clusters.postgresql.cnpg.io/kaname-pg -o json |
    jq -er 'select((.status.readyInstances // 0)==0) | .metadata.uid')
  absent=$(kn get deploy/kaname-api --ignore-not-found -o name)
  [[ -z $absent ]]
  kn rollout restart deploy/kaname-installation-operator
  kn rollout status deploy/kaname-installation-operator --timeout=3m
  kn wait --for=condition=Ready clusters.postgresql.cnpg.io/kaname-pg --timeout=6m
  test "$(kn get clusters.postgresql.cnpg.io/kaname-pg -o 'jsonpath={.metadata.uid}')" = "$cluster_uid"
  stamp 'Recovered from stopped CNPG and restarted Kaname Operator during bootstrap without replacing the Cluster'
}

pg_controller_blocked() {
  kn get kanameinstallation/kaname -o json | jq -e '
    .metadata.generation as $g | .status.phase=="PostgreSQL" and
    any(.status.conditions[]?; .type=="Ready" and .status=="False" and .observedGeneration==$g and
      (.reason=="ClusterPending" or (.reason=="PostgreSQLFailed" and (.message|contains("webhook")))))' >/dev/null
}

pg_reject_change() {
  local path=$1 value=$2 expected=$3 message
  if message=$(kn patch kanameinstallation/kaname --dry-run=server --type=json -p \
    "$(jq -cn --arg p "/spec/postgres/$path" --argjson v "$value" '[{op:"add",path:$p,value:$v}]')" 2>&1); then
    echo "Invalid change to postgres/$path was accepted" >&2
    return 1
  fi
  if [[ $message != *"$expected"* ]]; then
    printf 'Unexpected rejection of %s: %s\n' "$path" "$message" >&2
    return 1
  fi
}

pg_verify_admission() {
  pg_reject_change database '"another_database"' 'explicit data transfer'
  pg_reject_change tls/sslMode '"disable"' 'Unsupported value'
  case "$profile" in
    cnpg)
      pg_reject_change cloudNativePG/clusterRef '{"name":"different"}' 'choose exactly one of cluster and clusterRef'
      pg_reject_change roles/runtime '"kaname_migrator"' 'logins must be distinct'
      pg_reject_change roles/roleWriter '"new_writer"' 'SQL roles are immutable'
      pg_reject_change cloudNativePG/cluster/postgresql '{"synchronous":{"method":"any","number":1}}' 'synchronous standbys'
      pg_reject_change cloudNativePG/cluster/storage/size '"0Gi"' 'positive Kubernetes storage quantity'
      ;;
    external)
      pg_reject_change endpoint/host '"other.example.test"' 'writer endpoint'
      pg_reject_change endpoint/port '65536' '65535'
      pg_reject_change credentials/runtime/source/secret/name '"kaname-migrator"' 'different sources'
      pg_reject_change credentials/migrator/source/secretsStoreCSI '{"name":"other"}' 'exactly one credential source'
      ;;
    external-csi)
      pg_reject_change credentials/roleWriter/source/secretsStoreCSI/name '"kaname-runtime"' 'different sources' ;;
  esac
  stamp 'Verified PostgreSQL admission constraints and immutable database identity on the API server'
}

# A temporary, single-replica installation exercises init failures against the
# empty external database. Only the application roles use these internal CAs.
pg_probe_manifest() {
  installation | jq --arg name "$1" '
    .metadata.name=$name | .spec.replicas=1 |
    .spec.tls.issuers={probe:{mode:"InternalCA",duration:"72h"}} |
    .spec.tls.certificates[].source={internalCA:{name:"probe"}} |
    .spec.tls.trustBundles.secretRefs=[{nameSuffix:"probe-ca",key:"tls.crt"},{name:"kaname-kind-ca",key:"ca.crt"}]'
}

pg_no_cnpg_api() {
  local absent
  pg_probe_manifest pg-noapi | jq '
    .spec.postgres={provider:"CloudNativePG",database:"kaname",roles:{
      runtime:"kaname_runtime",migrator:"kaname_migrator",roleWriter:"kaname_role_writer"},
      cloudNativePG:{clusterRef:{name:"missing-dependency"}}}' | kn create -f -
  kn wait '--for=jsonpath={.status.conditions[?(@.type=="Ready")].reason}=DependencyMissing' \
    kanameinstallation/pg-noapi --timeout=2m
  kn get kanameinstallation/pg-noapi -o json | jq -e '
    .metadata.generation as $g | .status.phase=="PostgreSQL" and
    any(.status.conditions[]; .type=="DatabaseReady" and .status=="False" and
      .reason=="DependencyMissing" and .observedGeneration==$g)' >/dev/null
  absent=$(kn get deploy/pg-noapi-api secret/pg-noapi-authn --ignore-not-found -o name)
  [[ -z $absent ]]
  kn delete kanameinstallation/pg-noapi --timeout=2m
  stamp 'Missing CNPG API blocked clusterRef and left the external PostgreSQL path available'
}

# Distinct disposable logins let us vary exactly one DB property at a time.
# Neither the generated values nor a DSN are passed in argv or CI output.
pg_fixture_login() (
  local name=$1 password
  password=$(openssl rand -hex 32)
  printf '%s' "$password" | kn create secret generic "pg-ci-$name" \
    --from-literal="username=ci_$name" --from-file=password=/dev/stdin
  {
    printf '%s\n' "$password"
    cat <<'SQL'
\getenv pwd PG_FIXTURE_PASSWORD
CREATE ROLE :"login" LOGIN NOINHERIT PASSWORD :'pwd';
GRANT CONNECT, TEMPORARY ON DATABASE kaname TO :"login";
SQL
  } | k -n kaname-external-db exec -i deploy/postgres -c postgres -- sh -ec '
    IFS= read -r PG_FIXTURE_PASSWORD
    export PG_FIXTURE_PASSWORD
    exec psql -XqAtw -v ON_ERROR_STOP=1 -U postgres -d kaname -v "login=$1"
  ' sh "ci_$name"
)

pg_failed_init() {
  local name=$1 generation=$2 container=$3 reason=$4 expected=$5 latest pod output
  latest=$(kn get "kanameinstallation/$name" -o json) || return
  jq -e --arg reason "$reason" --arg init "$container" --argjson g "$generation" '
    def condition($type; $state; $why): any(.status.conditions[]?;
      .type==$type and .status==$state and .reason==$why and .observedGeneration==$g);
    .metadata.generation==$g and .status.observedGeneration==$g and
    condition("Ready";"False";$reason) and
    (if $init=="db-check" then
       condition("DatabaseReady";"False";$reason) and condition("MigrationsReady";"False";"DatabaseCheckRequired")
     else
       condition("DatabaseReady";"True";"RuntimeVerified") and condition("MigrationsReady";"False";$reason)
     end) and
    (.status.migrationRevision // "")==""' <<< "$latest" >/dev/null || return
  local uid revision_id
  uid=$(jq -er '.metadata.uid' <<< "$latest") || return
  revision_id=$(kn get "deploy/$name-api" -o json | jq -er '.spec.template.metadata.annotations["install.kaname.cloud/revision"]') || return
  pod=$(kn get pod -l "install.kaname.cloud/instance=$uid,install.kaname.cloud/workload=api" -o json |
    jq -er --arg rev "$revision_id" --arg init "$container" '
      .items[] | select(.metadata.deletionTimestamp==null and .metadata.annotations["install.kaname.cloud/revision"]==$rev) |
      select(any(.status.initContainerStatuses[]?; .name==$init and
        ((.state.terminated.exitCode // 0)!=0 or (.lastState.terminated.exitCode // 0)!=0)) and
        all(.status.containerStatuses[]?; .state.running==null and .state.terminated==null and .restartCount==0) and
        (if $init=="db-check" then all(.status.initContainerStatuses[]?; .name!="initialize-db" or
          (.state.running==null and .state.terminated==null and .restartCount==0))
         else any(.status.initContainerStatuses[]?; .name=="db-check" and .state.terminated.exitCode==0) end)) |
      .metadata.name') || return
  output=$(kn logs "$pod" -c "$container" --tail=3 2>/dev/null) || return
  [[ $output == *"$expected"* ]]
}

pg_expect_failure() {
  local name=$1 defect=$2 stage=$3 expected=$4 generation reason=DatabaseCheckFailed
  if [[ $stage == initialize-db ]]; then reason=InitializationFailed; fi
  generation=$(jq --arg token "$defect" '.spec.restartToken=$token' |
    kn apply --server-side -f - -o 'jsonpath={.metadata.generation}')
  pg_wait 190 "$defect ($stage, $reason)" pg_failed_init "$name" "$generation" "$stage" "$reason" "$expected"
  test "$(pg_admin "SELECT to_regnamespace('kaname') IS NULL AND to_regclass('public.goose_db_version') IS NULL")" = t
  stamp "Rejected PostgreSQL $defect at $stage generation $generation, application and migrations stayed blocked"
}

pg_verify_preflight() {
  [[ $profile == external ]]
  assert_kind_context
  local role probe name=kaname defect source generation
  local connection='PostgreSQL connection or certificate verification failed'
  pg_no_cnpg_api
  for role in readonly notemp ddl member limited; do pg_fixture_login "$role"; done
  pg_admin "ALTER ROLE ci_readonly SET default_transaction_read_only=on;
    REVOKE TEMPORARY ON DATABASE kaname FROM ci_notemp;
    GRANT CREATE ON SCHEMA public TO ci_ddl;
    GRANT CREATE ON DATABASE kaname TO ci_limited;
    GRANT CREATE ON SCHEMA public TO ci_limited;
    GRANT kaname_migrator TO ci_member;"
  for role in runtime migrator role-writer; do
    openssl rand -hex 32 | tr -d '\n' | kn create secret generic "pg-ci-bad-$role" \
      --from-literal="username=kaname_${role//-/_}" --from-file=password=/dev/stdin
  done

  # Both DNS names lead to the same Service. Only the FQDN is in its SAN.
  pg_probe_manifest pg-host | jq '.spec.postgres.endpoint.host="postgres.kaname-external-db.svc"' |
    pg_expect_failure pg-host wrong-hostname db-check "$connection"
  kn delete kanameinstallation/pg-host --timeout=2m
  pg_probe_manifest pg-ca | jq '.spec.tls.trustBundles.secretRefs |= map(select(has("nameSuffix")))' |
    pg_expect_failure pg-ca unknown-ca db-check "$connection"
  kn delete kanameinstallation/pg-ca --timeout=2m
  # Keep the same installation all the way from the first missing Secret to
  # the two healthy replicas used by the product suite.
  probe=$(installation | jq '.spec.replicas=1')
  jq '.spec.postgres.credentials.runtime.source.secret.name="pg-ci-absent"' <<< "$probe" |
    kn apply --server-side -f -
  pg_expect_missing_mount "$name" pg-ci-absent
  pg_preflight_uid=$(kn get "kanameinstallation/$name" -o 'jsonpath={.metadata.uid}')
  for defect in bad-runtime readonly notemp ddl member; do
    case "$defect" in
      bad-runtime) source=$connection ;;
      readonly) source='unavailable as a writable database' ;;
      notemp) source='requires TEMPORARY' ;;
      ddl) source='permanent DDL privileges' ;;
      member) source='have no role memberships' ;;
    esac
    jq --arg secret "pg-ci-$defect" '.spec.postgres.credentials.runtime.source.secret.name=$secret' <<< "$probe" |
      pg_expect_failure "$name" "$defect" db-check "$source"
  done
  # Restore the writer port without touching the CR. A deliberately invalid
  # migrator makes the next successful db-check observable before any migration.
  k -n kaname-external-db patch service/postgres --type=json \
    -p '[{"op":"replace","path":"/spec/ports/0/targetPort","value":1}]'
  jq '.spec.postgres.credentials.migrator.source.secret.name="pg-ci-bad-migrator"' <<< "$probe" |
    pg_expect_failure "$name" unreachable db-check "$connection"
  generation=$(kn get "kanameinstallation/$name" -o 'jsonpath={.metadata.generation}')
  test -z "$(kn get "secret/$name-authn" --ignore-not-found -o name)"
  assert_no_installation_jobs "$pg_preflight_uid"
  k -n kaname-external-db patch service/postgres --type=json \
    -p '[{"op":"replace","path":"/spec/ports/0/targetPort","value":5432}]'
  pg_wait 190 'db-check recovery and rejected migration login' pg_failed_init \
    "$name" "$generation" initialize-db InitializationFailed "migration login: $connection"
  pg_lock_cold
  stamp "Recovered PostgreSQL connectivity and rejected bad-migrator at initialize-db in generation $generation"
  for defect in migrator-owner bad-role-writer writer-ddl writer-notemp duplicate-login; do
    local key=migrator secret="pg-ci-$defect"
    case "$defect" in
      migrator-owner) secret=pg-ci-limited; source='migration login must own the database' ;;
      bad-role-writer) key=roleWriter; source="role-writer login: $connection" ;;
      writer-ddl) key=roleWriter; secret=pg-ci-ddl; source='role-writer login: PostgreSQL application login has permanent DDL privileges' ;;
      writer-notemp) key=roleWriter; secret=pg-ci-notemp; source='role-writer login: PostgreSQL login requires TEMPORARY' ;;
      duplicate-login)
        key=roleWriter; secret=pg-ci-same-login; source='identities must be distinct'
        kn get secret/kaname-runtime -o json | jq --arg name "$secret" \
          '{apiVersion,kind,metadata:{name:$name},data,type}' | kn create -f - ;;
    esac
    jq --arg key "$key" --arg secret "$secret" '.spec.postgres.credentials[$key].source.secret.name=$secret' <<< "$probe" |
      pg_expect_failure "$name" "$defect" initialize-db "$source"
  done
  pg_admin "REVOKE kaname_migrator FROM ci_member;
    REVOKE ALL ON DATABASE kaname FROM ci_readonly, ci_notemp, ci_ddl, ci_member, ci_limited;
    REVOKE CREATE ON SCHEMA public FROM ci_ddl, ci_limited;
    DROP ROLE ci_readonly, ci_notemp, ci_ddl, ci_member, ci_limited;"
}
