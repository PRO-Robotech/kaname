#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# Sourced by product.sh. Only the disposable Kind fixtures allow local postgres.
# shellcheck disable=SC2154

# shellcheck source=operator/test/kind/pg-active.sh
source "$fixtures/pg-active.sh"

pg_wait() {
  local seconds=$1 description=$2 deadline
  shift 2
  deadline=$((SECONDS + seconds))
  until "$@"; do
    if ((SECONDS >= deadline)); then
      printf 'Timed out after %ss waiting for %s\n' "$seconds" "$description" >&2
      return 1
    fi
    sleep 2
  done
}

pg_admin() {
  local sql=$1 pod=${2:-} namespace=kaname
  # A caller sharing its deadline with an API process can bound both probes.
  local cutoff=${3:-} discovery=10 execution=25
  if [[ -n $cutoff ]]; then
    [[ $cutoff =~ ^[1-9][0-9]*$ ]] && (( SECONDS < cutoff )) || return 1
    if (( cutoff - SECONDS < discovery )); then discovery=$((cutoff - SECONDS)); fi
    (( discovery > 0 )) || return 1
  fi
  if [[ $profile = external* ]]; then
    namespace=kaname-external-db
    pod=deployment/postgres
  else
    if [[ -z $pod ]]; then
      pod=$(kn --request-timeout="${discovery}s" get clusters.postgresql.cnpg.io/kaname-pg -o 'jsonpath={.status.currentPrimary}') || return
    fi
    [[ $pod =~ ^kaname-pg-[0-9]+$ ]] || return 1
  fi
  if [[ -n $cutoff ]]; then
    if (( cutoff - SECONDS < execution )); then execution=$((cutoff - SECONDS)); fi
    (( execution > 0 )) || return 1
  fi
  timeout "${execution}s" kubectl --context "kind-$cluster" --kubeconfig "$config" -n "$namespace" exec "$pod" -c postgres -- \
    env PGOPTIONS='-c statement_timeout=15000' psql -XqAtw -v ON_ERROR_STOP=1 -U postgres -d kaname -c "$sql"
}

pg_binding_primary_process() {
  kn --request-timeout=10s get "pod/$1" -o json |
    jq -ce --arg owner "$2" '
      select(.metadata.deletionTimestamp==null and
        any(.metadata.ownerReferences[]?; .uid==$owner and .kind=="Cluster" and .controller==true)) |
      .metadata.uid as $uid |
      [.status.containerStatuses[] | select(.name=="postgres" and .ready)] |
      select(length==1) | .[0] | [$uid,.containerID,.state.running.startedAt,.restartCount] |
      select(all(.[:3][]; type=="string" and length>0) and (.[3]|type)=="number")'
}

pg_verify_binding_authority() {
  local uid=$1 writer=$2 cluster_info primary creation contract=1 full_check=TRUE result primary_before cluster_id primary_after
  [[ $uid =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ && $writer =~ ^[0-9a-f]{64}$ ]] || return 1
  cluster_info=$(kn --request-timeout=10s get clusters.postgresql.cnpg.io/kaname-pg -o json) || return
  primary=$(jq -er '.status.currentPrimary | strings | select(test("^kaname-pg-[0-9]+$"))' <<< "$cluster_info") || return
  cluster_id=$(jq -er '.metadata.uid | strings | select(length>0)' <<< "$cluster_info") || return
  primary_before=$(pg_binding_primary_process "$primary" "$cluster_id") || return
  creation=$(jq -er '
    .metadata.uid as $uid |
    .metadata.annotations["install.kaname.cloud/postgres-creation"] |
    select(startswith($uid+"/")) | split("/") | select(length==2) | .[1]' <<< "$cluster_info") || return
  [[ $creation =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] || return 1
  if [[ $binding_authority_mode = FULL ]]; then
    contract=2
    full_check="kaname.authority_full_contract_validate_v3(i.model_id,i.catalog_id,i.projector_version) IS TRUE"
  fi
  result=$(pg_admin "SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off'
    AND current_setting('server_version_num')::int / 10000 = 16
    AND current_setting('max_connections')::int=128
    AND current_setting('max_connections')::int-current_setting('superuser_reserved_connections')::int
      -current_setting('reserved_connections')::int>=114
    AND EXISTS (SELECT FROM ONLY kaname_bootstrap.creation c CROSS JOIN ONLY kaname.delivery_protocol d
      WHERE c.singleton AND d.singleton AND c.phase='consumed' AND c.installation_uid='$uid'
        AND c.provisioning_id='$creation' AND c.initializer IS NOT NULL
        AND c.database_oid=(SELECT oid FROM pg_database WHERE datname=current_database())
        AND c.owner_oid='kaname_migrator'::regrole AND d.operation_attachment='$writer'
        AND d.operation_seal IS NULL AND d.leased AND NOT d.pending AND NOT d.response_review_pending
        AND (c.operation_instance,c.operation_epoch)=(d.operation_instance,d.operation_epoch)
        AND (d.operation_instance,d.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
        AND d.operation_approved_epoch=d.operation_epoch)
    AND EXISTS (SELECT FROM ONLY kaname.authority_semantic_identity i
      CROSS JOIN ONLY kaname.authority_writer_protocol p CROSS JOIN ONLY kaname.authority_writer_contract c
      WHERE i.singleton AND p.singleton AND c.singleton
        AND i.phase='active' AND p.enforcement='strict' AND i.protocol_version=1 AND p.protocol_version=1
        AND c.required_contract=$contract AND c.staged_contract=$contract
        AND length(i.model_id)>0 AND length(i.catalog_id)>0 AND length(i.projector_version)>0
        AND ($full_check))
    AND NOT EXISTS (SELECT FROM ONLY kaname.publication_model_revision);" "$primary") || return
  [[ $result = t ]] || { echo 'provenance: clean authority database contract or origin' >&2; return 1; }
  primary_after=$(pg_binding_primary_process "$primary" "$cluster_id") || return
  [[ $primary_before = "$primary_after" ]] || return 1
  [[ $(kn --request-timeout=10s get clusters.postgresql.cnpg.io/kaname-pg -o 'jsonpath={.status.currentPrimary}') = "$primary" ]]
}

# The imported own oracle requires a nonempty pass. An empty clean base
# must still prove the report, the successful current startup and zero debt.
pg_binding_empty_startup() {
  local records result
  records=$(pg_binding_census "$1") || return
  jq -e 'any(.[]; .msg=="boot security posture") and
    all(.[]; .component!="rsab_reconciler" and
      (.component!="p8_backfill" or (.level=="INFO" and .err==null)))' <<< "$records" >/dev/null || return
  # The product persists the empty report without logging a published census.
  [[ $2 =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] || return 1
  result=$(pg_admin "SELECT NOT EXISTS(SELECT FROM kaname.access_bindings WHERE status='ACTIVE')
    AND NOT EXISTS(SELECT FROM kaname.binding_reconcile_work WHERE completed<requested)
    AND EXISTS(SELECT FROM kaname.binding_reconcile_report r WHERE trigger_name='startup' AND started_at>='$2'::timestamptz
      AND finished_at>=started_at AND expected=0 AND examined=0 AND converged=0 AND witnessed=0 AND failed=0 AND deferred=0
      AND fingerprint=encode(sha256(convert_to('[]','UTF8')),'hex')
      AND NOT EXISTS(SELECT FROM kaname.binding_reconcile_census c WHERE c.pass_id=r.pass_id));") || return
  [[ $result = t ]]
}

pg_verify_clean_binding_convergence() {
  local active started clean
  clean=$(pg_admin "$(<"$fixtures/pg-binding-p12-clean.sql")") || return
  [[ $clean = t ]] || { echo 'provenance: unexpected identity census before public seed' >&2; return 1; }
  active=$(pg_admin "SELECT count(*) FROM kaname.access_bindings WHERE status='ACTIVE';") || return
  case "$active" in
    0)
      started=$(api_pods_for_current_revision "$1" | jq -er '
        .items | select(length==1) | .[0].status.containerStatuses[] |
        select(.name=="kaname" and .ready) | .state.running.startedAt | strings') || return
      pg_wait 360 'a confirmed empty startup binding census' pg_binding_empty_startup "$1" "$started" || return
      stamp 'Verified PostgreSQL binding reconciliation for the empty startup population' ;;
    ''|*[!0-9]*) return 1 ;;
    *) pg_verify_binding_convergence "$1" ;;
  esac
}

pg_verify_migrations() {
  local expected applied mode=${binding_authority_mode:-Gen1}
  # Compare the whole embedded lineage, including duplicates. Historical SQL
  # lives in a separate directory and is intentionally excluded by go:embed.
  expected=$(printf '%s\n' "$repo"/internal/migrations/[0-9]*.sql | sed -E 's@.*/0*([0-9]+)_.*@\1@' | sort -n)
  applied=$(pg_admin "SET search_path = kaname, public;
    SELECT version_id FROM goose_db_version WHERE is_applied AND version_id > 0 ORDER BY version_id;")
  diff -u <(printf '%s\n' "$expected") <(printf '%s\n' "$applied")
  test "$(pg_admin "SELECT phase FROM kaname.authority_semantic_identity WHERE singleton")" = active
  stamp "Verified $(wc -l <<< "$applied") applied migrations through ${applied##*$'\n'} and active $mode authority"
}

pg_verify_database() {
  local endpoint uid pgpod
  uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')
  case "$profile" in
    external) endpoint="$pg_host:6432" ;;
    external-csi) endpoint="$pg_host:5432" ;;
    cnpg*)
      endpoint=kaname-pg-rw.kaname.svc:5432
      kn get clusters.postgresql.cnpg.io/kaname-pg databases.postgresql.cnpg.io/kaname-pg \
        databaseroles.postgresql.cnpg.io/kaname-pg-{migrator,runtime,role-writer} -o json |
        jq -e --arg uid "$uid" '
          .items | length == 5 and all(.[];
            .metadata.annotations["install.kaname.cloud/retained-by"] == $uid and
            (.metadata.ownerReferences // []) == [] and
            (if .kind == "Cluster" then .spec.storage.size == "2Gi" and .spec.storage.storageClass == "standard" and
              .spec.enableSuperuserAccess == false and .spec.bootstrap.initdb.owner == "kaname_migrator"
            else .spec.cluster.name == "kaname-pg" and .status.applied and
              .status.observedGeneration == .metadata.generation and
              (if .kind == "DatabaseRole" then .spec.databaseRoleReclaimPolicy == "retain" and .spec.login
               else .spec.name == "kaname" and .spec.owner == "kaname_migrator" and .spec.databaseReclaimPolicy == "retain" end)
            end))' >/dev/null
      pgpod=$(kn get clusters.postgresql.cnpg.io/kaname-pg -o 'jsonpath={.status.currentPrimary}')
      kn get endpointslices -l kubernetes.io/service-name=kaname-pg-rw -o json |
        jq -e --arg pod "$pgpod" '[.items[].endpoints[] | select(.conditions.ready) | .targetRef.name] == [$pod]' >/dev/null
      kn get pvc -l cnpg.io/cluster=kaname-pg -o json | jq -e '
        (.items|length) > 0 and all(.items[]; .status.phase == "Bound" and
          .spec.storageClassName == "standard" and .status.capacity.storage == "2Gi")' >/dev/null ;;
  esac
  test "$(kn get kanameinstallation/kaname -o 'jsonpath={.status.databaseEndpoint}')" = "$endpoint"
  test "$(pg_admin "SELECT current_setting('server_version_num')::int / 10000 = 16
    AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'
    AND (SELECT datdba::regrole::text FROM pg_database WHERE datname = current_database()) = 'kaname_migrator'
    AND (SELECT nspowner::regrole::text FROM pg_namespace WHERE nspname = 'kaname') = 'kaname_migrator'
    AND (SELECT count(*) = 3 AND bool_and(rolcanlogin AND NOT (rolsuper OR rolcreatedb OR
          rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit)) FROM pg_roles
          WHERE rolname IN ('kaname_migrator','kaname_runtime','kaname_role_writer'))
    AND (SELECT count(DISTINCT usename) = 2 AND bool_and(ssl) FROM pg_stat_activity JOIN pg_stat_ssl USING(pid)
          WHERE datname = current_database() AND usename IN ('kaname_runtime','kaname_role_writer'));")" = t
  stamp "Verified PostgreSQL 16 writer $endpoint, schema ownership, three limited logins and TLS sessions"
  pg_verify_migrations
  pg_verify_logins
  if [[ -n ${binding_authority_mode:-} ]]; then
    pg_verify_clean_binding_convergence "$uid"
  else
    pg_verify_binding_convergence "$uid"
  fi
}

# Ready does not cover background reconciliation. Inspect the census of the
# current API revision across replicas. Never print raw application logs.
# Preserve pod boundaries and the distinction between a publisher and an
# observer. Only the allowlisted fields reach the local verifier.
pg_binding_pod_records() {
  kn --request-timeout=15s logs "$1" -c kaname --tail=-1 |
    jq -Rc '
      # Keep only fixed diagnostics at the shell boundary. A failed ACK
      # often has the only typed cause of a subsequent P8 census failure.
      def error_class:
        if type!="string" then true
        elif contains("SQLSTATE 54000") then "SQLSTATE 54000"
        elif contains("SQLSTATE 40001") then "SQLSTATE 40001"
        elif contains("SQLSTATE 40P01") then "SQLSTATE 40P01"
        elif contains("SQLSTATE 55P03") then "SQLSTATE 55P03"
        elif contains("SQLSTATE 42501") then "SQLSTATE 42501"
        elif contains("SQLSTATE 57014") then "SQLSTATE 57014"
        elif contains("SQLSTATE 22023") then "SQLSTATE 22023"
        elif contains("SQLSTATE 23505") then "SQLSTATE 23505"
        elif contains("SQLSTATE 23514") then "SQLSTATE 23514"
        elif contains("context deadline exceeded") then "deadline"
        else true end;
      def p8_error_class:
        . as $err |
        (if type!="string" then null
         elif contains("binding pass inventory changed") then "binding pass inventory changed"
         elif contains("binding census incomplete after publication") then "binding census incomplete after publication"
         elif contains("binding pass report inconsistent") then "binding pass report inconsistent"
         else null end) as $reason |
        ($err | error_class) as $class |
        if $reason==null then $class
        elif $class==true then $reason
        else [$reason,$class] | join(" ") end;
      fromjson? | objects |
      if .msg=="boot security posture" then {msg}
      elif .component=="rsab_reconciler" and
           (.msg | IN("reconcile sweep: reconcile binding failed","binding claim cleanup unconfirmed")) then
        {component,msg,err:(.err | error_class),
         work_kind:(.work_kind | if IN("sweep","p8") then . else null end),
         conflict_stage:(.conflict_stage | if type=="string" and
           test("\\A(snapshot_capture|pre_admission_epoch|rebase_publication_v[1-5]|rebase_(account|project)_v1|epoch_(lock|recheck)|empty_account_(verify|receipt))\\z")
           then . else null end)}
      elif .component=="p8_backfill" then
        with_entries(select(.key | IN("component","msg","trigger","observer_trigger","level",
          "time","started_at","pass_id","startup_origin","bindings_fingerprint",
          "bindings_examined","bindings_reconciled","bindings_deferred","bindings_failed","chunks",
          "failed_bindings","err"))) |
        if has("err") then .err |= p8_error_class else . end |
        if .failed_bindings != null and .failed_bindings != [] then .failed_bindings=true else . end
      else empty end' | jq -cs .
}

pg_binding_census() {
  local uid=$1 pods pod
  pods=$(api_pods_for_current_revision "$uid" | jq -er --argjson replicas "$api_replicas" '
    .items | select(length == $replicas and all(.[];
      any(.status.containerStatuses[]?; .name=="kaname" and .ready))) | .[].metadata.name') || return
  for pod in $pods; do
    pg_binding_pod_records "$pod" || return
  done
}

pg_binding_verify_records() {
  local records=$1 sql=$2 query snapshot
  shift 2
  query=$(cat "$repo/.github/scripts/stand-binding-snapshot.sql") || return 1
  snapshot=$("$sql" "$@" "$query") || return 1
  [[ -n $snapshot ]] || return 1
  printf '%s\n' "$snapshot" "$records" | jq -sc . |
    python3 -B "$repo/.github/scripts/stand-binding-convergence.py" --kind-census
}

# A replacement may first finish an inherited pass on its predecessor's
# behalf. Wait for its own startup witness. Broken evidence fails immediately.
pg_wait_binding_census() {
  local collector=$1 target=$2 records summary status deadline=$((SECONDS + 360))
  shift 2
  while ((SECONDS < deadline)); do
    records=$("$collector" "$target") || return 1
    if jq -se 'any(.[][]; .component=="p8_backfill")' <<< "$records" >/dev/null; then
      if summary=$(pg_binding_verify_records "$records" "$@"); then
        printf '%s\n' "$summary"
        return 0
      else
        status=$?
        if ((status != 75)); then return "$status"; fi
      fi
    fi
    sleep 5
  done
  echo 'No verified initial binding census from the current Kaname replicas' >&2
  return 1
}

pg_verify_binding_convergence() {
  local summary
  summary=$(pg_wait_binding_census pg_binding_census "$1" pg_admin) || return 1
  stamp "Verified PostgreSQL binding reconciliation: $summary"
}

# Reuse the exact read-only volumes and ServiceAccount of the current API.
# The SQL client never mounts the migrator, the application keys or a token.
pg_verify_logins() (
  local name=kaname-ci-sql full=false
  if [[ ${binding_authority_mode:-} = FULL ]]; then full=true; fi
  assert_kind_context
  kn get deploy/kaname-api -o json | jq --arg name "$name" '
    .spec.template.spec as $pod | ($pod.containers[] | select(.name=="kaname")) as $app |
    def needed: .name=="trust" or .name=="database" or .name=="role-writer";
    {apiVersion:"v1",kind:"Pod",metadata:{name:$name},spec:{
      restartPolicy:"Never",activeDeadlineSeconds:200,automountServiceAccountToken:false,
      serviceAccountName:$pod.serviceAccountName,securityContext:$pod.securityContext,
      volumes:[$pod.volumes[] | select(needed)],
      containers:[{name:"psql",image:"mirror.gcr.io/library/postgres:16-alpine",
        command:["sleep","180"],securityContext:$app.securityContext,
        env:[$app.env[] | select(.name|startswith("KANAME_PG_"))],
        volumeMounts:[$app.volumeMounts[] | select(needed)]}]}}' | kn create -f -
  trap 'kn delete pod/"$name" --wait=false --ignore-not-found >/dev/null' EXIT
  kn wait --for=condition=Ready "pod/$name" --timeout=150s
  for role in runtime role_writer; do
    # Resolve the role, mounted files and PG variables inside the SQL pod.
    # shellcheck disable=SC2016
    kn exec -i "$name" -- sh -ec '
      case "$1" in runtime) dir=/run/kaname/postgres ;; role_writer) dir=/run/kaname/role-writer ;; esac
      export PGHOST=$KANAME_PG_HOST PGPORT=$KANAME_PG_PORT PGDATABASE=$KANAME_PG_DATABASE
      export PGSSLROOTCERT=$KANAME_PG_ROOT_CA PGSSLMODE=verify-full PGCONNECT_TIMEOUT=5
      PGUSER=$(cat "$dir/username")
      PGPASSWORD=$(cat "$dir/password")
      export PGUSER PGPASSWORD
      test "$PGUSER" = "kaname_$1"
      exec psql -XqwtA -v ON_ERROR_STOP=1 -v "full=$2"
    ' sh "$role" "$full" <<'SQL'
BEGIN;
CREATE TEMP TABLE ci_temporary (n int);
INSERT INTO ci_temporary VALUES (1);
DO $verify$
BEGIN
  IF session_user <> current_user OR NOT has_database_privilege(current_database(), 'CONNECT')
    OR NOT has_database_privilege(current_database(), 'TEMPORARY')
    OR has_database_privilege(current_database(), 'CREATE')
    OR NOT (SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())
    OR pg_has_role('kaname_migrator', 'SET') THEN
    RAISE EXCEPTION 'Unexpected application role or database grants';
  END IF;
  BEGIN
    CREATE TABLE kaname.ci_persistent (n int);
    RAISE EXCEPTION 'Unexpected DDL permission in kaname';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    CREATE TABLE public.ci_persistent (n int);
    RAISE EXCEPTION 'Unexpected DDL permission in public';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    SET LOCAL ROLE kaname_migrator;
    RAISE EXCEPTION 'Unexpected migration role membership';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END
$verify$;
\if :full
DO $verify$
BEGIN
  IF session_user = 'kaname_role_writer' THEN
    IF kaname.authority_role_actor_pair_ready_v1('kaname_runtime'::regrole, 'kaname_runtime') IS DISTINCT FROM true
       OR kaname.authority_group_create_ready_v1('kaname_runtime'::regrole, 'kaname_runtime') IS DISTINCT FROM true
       OR kaname.authority_account_create_ready_v1('kaname_runtime'::regrole, 'kaname_runtime') IS DISTINCT FROM true
       OR has_any_column_privilege(current_user, 'kaname.groups', 'INSERT')
       OR has_any_column_privilege(current_user, 'kaname.projects', 'INSERT') THEN
      RAISE EXCEPTION 'The restricted FULL role writer is not ready';
    END IF;
  ELSIF has_function_privilege(current_user, 'kaname.authority_group_create_ready_v1(oid,text)', 'EXECUTE')
     OR has_function_privilege(current_user, 'kaname.authority_account_create_ready_v1(oid,text)', 'EXECUTE') THEN
    RAISE EXCEPTION 'The runtime role has incorrect FULL creation privileges';
  END IF;
END
$verify$;
\else
DO $verify$
BEGIN
  IF session_user = 'kaname_role_writer' THEN
    IF kaname.authority_role_gen1_installation_required_v1() IS DISTINCT FROM true
       OR NOT has_function_privilege(current_user,
           'kaname._authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)', 'EXECUTE')
       OR kaname.authority_project_create_gen1_ready_v1('kaname_runtime'::regrole, 'kaname_runtime') IS DISTINCT FROM true
       OR kaname.authority_group_create_ready_v1('kaname_runtime'::regrole, 'kaname_runtime') IS DISTINCT FROM true
       OR has_any_column_privilege(current_user, 'kaname.groups', 'INSERT')
       OR has_any_column_privilege(current_user, 'kaname.projects', 'INSERT') THEN
      RAISE EXCEPTION 'The restricted Gen1 project or group creator is not ready';
    END IF;
  ELSIF NOT has_table_privilege(current_user, 'kaname.authority_project_create_executor', 'SELECT')
     OR has_function_privilege(current_user, 'kaname.authority_group_create_ready_v1(oid,text)', 'EXECUTE')
     OR has_function_privilege(current_user, 'kaname.authority_project_create_gen1_ready_v1(oid,text)', 'EXECUTE') THEN
    RAISE EXCEPTION 'The runtime role has incorrect project or group creation privileges';
  END IF;
END
$verify$;
\endif
ROLLBACK;
SQL
    stamp "Verified $role over verify-full, CONNECT and TEMPORARY, denied persistent DDL and SET ROLE migrator"
  done
)

pg_retained_resources() {
  kn get clusters.postgresql.cnpg.io/kaname-pg databases.postgresql.cnpg.io/kaname-pg \
    databaseroles.postgresql.cnpg.io/kaname-pg-{migrator,runtime,role-writer} \
    secret/kaname-pg-{app,runtime-password,role-writer-password} secret/kaname-authn \
    secret/kaname-trust-bundle secret/kaname-postgres-{server,replication}-tls \
    certificate/kaname-postgres-{server,replication} \
    -o 'custom-columns=KIND:.kind,NAME:.metadata.name,UID:.metadata.uid' --no-headers || return
  kn get pvc -l cnpg.io/cluster=kaname-pg -o json |
    jq -ce '.items | select(length==1 and .[0].status.phase=="Bound") | .[0] | [.metadata.uid,.spec.volumeName]'
}

pg_verify_retention() {
  [[ $profile = cnpg ]]
  assert_kind_context
  local before uid absent
  uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')
  before=$(pg_retained_resources)
  kn delete kanameinstallation/kaname --timeout=3m
  kn wait --for=delete pod -l "install.kaname.cloud/instance=$uid" --timeout=2m
  absent=$(kn get deploy/kaname-api svc/kaname-api --ignore-not-found -o name)
  [[ -z $absent ]]
  test "$(pg_retained_resources)" = "$before"
  test "$(pg_admin "SELECT value FROM public.kaname_ci_upgrade")" = "$revision"
  pg_verify_migrations
  stamp 'Retain preserved CNPG Cluster, Database, roles, credentials, TLS, PVC and the pre-upgrade write after uninstall'
}
