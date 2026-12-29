#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# shellcheck disable=SC2154 # Sourced by product.sh, which defines the test context.

# shellcheck source=operator/test/kind/pg-project-reader.sh
source "$fixtures/pg-project-reader.sh"
# shellcheck source=operator/test/kind/pg-recovery.sh
source "$fixtures/pg-recovery.sh"
# shellcheck source=operator/test/kind/pg-recovery-account-create.sh
source "$fixtures/pg-recovery-account-create.sh"
# shellcheck source=operator/test/kind/pg-response-review.sh
source "$fixtures/pg-response-review.sh"
# shellcheck source=operator/test/kind/pg-signing-retirement.sh
source "$fixtures/pg-signing-retirement.sh"

pg_restore_source_resources() {
  k -n kaname-external-db get deployment/postgres service/postgres --no-headers \
    -o 'custom-columns=KIND:.kind,NAME:.metadata.name,UID:.metadata.uid' || return
  k -n kaname-external-db get pvc/postgres-data --no-headers \
    -o 'custom-columns=NAME:.metadata.name,UID:.metadata.uid,PHASE:.status.phase,PV:.spec.volumeName' || return
  k -n kaname-external-db get pod -l app=external-postgres --no-headers \
    -o 'custom-columns=NAME:.metadata.name,UID:.metadata.uid' || return
  k -n kaname-external-db get secret/postgres-passwords --no-headers \
    -o 'custom-columns=NAME:.metadata.name,UID:.metadata.uid,VERSION:.metadata.resourceVersion' || return
  kn get secret/kaname-authn secret/kaname-runtime secret/kaname-migrator secret/kaname-role-writer --no-headers \
    -o 'custom-columns=NAME:.metadata.name,UID:.metadata.uid,VERSION:.metadata.resourceVersion'
}

pg_restore_state_sql() {
  cat <<'SQL'
SELECT jsonb_build_object(
  'databaseOwner', d.datdba::regrole,
  'databaseACL', (SELECT jsonb_agg(jsonb_build_array(role_name, privilege_type, is_grantable)
                                   ORDER BY role_name, privilege_type, is_grantable)
                  FROM aclexplode(coalesce(d.datacl, acldefault('d', d.datdba)))
                  CROSS JOIN LATERAL (
                    SELECT CASE WHEN grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(grantee)::text END AS role_name
                  ) AS grantees),
  'schemaOwner', (SELECT nspowner::regrole FROM pg_namespace WHERE nspname = 'kaname'),
  'markerTableOwner', (SELECT relowner::regrole FROM pg_class WHERE oid = 'kind_restore_fixture.marker'::regclass),
  'versions', (SELECT jsonb_agg(version_id ORDER BY version_id)
               FROM public.goose_db_version WHERE is_applied AND version_id > 0),
  'runtimeReadsMigrationVersion', has_column_privilege('kaname_runtime', 'public.goose_db_version', 'version_id', 'SELECT'),
  'authorityPhase', (SELECT phase FROM kaname.authority_semantic_identity WHERE singleton),
  'marker', (SELECT value FROM kind_restore_fixture.marker WHERE singleton)
)
FROM pg_database d WHERE d.datname = current_database();
SQL
}

pg_restore_identity_sql() {
  cat <<'SQL'
SELECT jsonb_build_object(
  'database', d.oid,
  'authority', 'kaname.authority_semantic_identity'::regclass::oid,
  'bindings', 'kaname.access_bindings'::regclass::oid,
  'recovery', 'kaname.recovery_dispatch'::regclass::oid,
  'migrations', 'public.goose_db_version'::regclass::oid,
  'marker', 'kind_restore_fixture.marker'::regclass::oid
)
FROM pg_database d WHERE d.datname = current_database();
SQL
}

pg_record_external() {
  [[ $profile = external ]]
  assert_kind_context
  [[ $revision =~ ^[a-f0-9]{40}$ ]]
  pg_admin "BEGIN;
    SET LOCAL ROLE kaname_migrator;
    CREATE SCHEMA IF NOT EXISTS kind_restore_fixture;
    CREATE TABLE IF NOT EXISTS kind_restore_fixture.marker (singleton bool PRIMARY KEY CHECK (singleton), value text NOT NULL);
    INSERT INTO kind_restore_fixture.marker VALUES (true, '$revision')
      ON CONFLICT (singleton) DO UPDATE SET value = EXCLUDED.value;
    COMMIT;" >/dev/null
  local run
  run=$(openssl rand -hex 6)
  pg_recovery_account_create_seed "$run"
  pg_response_triple_seed pg_admin "$run"
  pg_active_register_fixtures "$run"
  pg_wait 45 'abandoned work on the source database' pg_active_stage "$run" 3600
  pg_active_pending pg_admin > "$work/pg-external-pending"
  pg_active_quota_seed
  pg_recovery_verify_external_logins kaname 5432
  pg_recovery_stage "$run" kaname-internal pg_admin
  (umask 077; printf '%s\n' "$run" > "$work/pg-external-run")
  pg_recovery_snapshot pg_admin > "$work/pg-external-recovery"
  stamp 'S28 durably captured the matching known and unknown HTTP recovery requests on the source'
  pg_wait 68 'three exact response review states on the source database' \
    pg_response_triple_ready pg_admin "$run" > "$work/pg-external-response-review"
  pg_response_permissions pg_admin
  pg_restore_source_resources > "$work/pg-external-resources"
  pg_admin "$(pg_restore_state_sql)" > "$work/pg-external-state"
  pg_admin "$(pg_restore_identity_sql)" > "$work/pg-external-identity"
  jq -e --arg marker "$revision" '
    .databaseOwner == "kaname_migrator" and .schemaOwner == "kaname_migrator" and
    .markerTableOwner == "kaname_migrator" and
    (.versions | type == "array" and length > 0) and .runtimeReadsMigrationVersion and
    .authorityPhase == "active" and .marker == $marker
  ' "$work/pg-external-state" >/dev/null
  stamp 'Recorded external PostgreSQL marker, applied migrations and retained resource identities'
}

pg_restore_compare_source() {
  local run
  IFS= read -r run < "$work/pg-external-run" || return
  pg_response_triple_snapshot pg_admin "$run" | cmp -s "$work/pg-external-response-review" - || {
    printf 'Response review fixture changed on the retained source PostgreSQL\n' >&2
    return 1
  }
  pg_signing_compare_external pg_admin || return
  pg_restore_source_resources | diff -u "$work/pg-external-resources" - || return
  pg_active_pending pg_admin | cmp -s "$work/pg-external-pending" - || {
    printf 'Abandoned work or fixture audit changed on the retained source PostgreSQL\n' >&2
    return 1
  }
  pg_recovery_snapshot pg_admin | cmp -s "$work/pg-external-recovery" - || {
    printf 'S28 recovery queue or effects changed on the retained source PostgreSQL\n' >&2
    return 1
  }
  pg_admin "$(pg_active_quota_sql)" | cmp -s "$work/pg-external-quota" - || {
    printf 'The retained source OAuth quota window changed\n' >&2
    return 1
  }
  pg_admin "$(pg_restore_state_sql)" | cmp -s "$work/pg-external-state" - || {
    printf 'Source PostgreSQL state changed during recovery\n' >&2
    return 1
  }
  pg_admin "$(pg_restore_identity_sql)" | cmp -s "$work/pg-external-identity" - || {
    printf 'Source PostgreSQL object identities changed during recovery\n' >&2
    return 1
  }
}

pg_restore_physical() {
  # A physical backup preserves object identities used by the authority catalog.
  # Use a new data directory, socket and TLS port inside this disposable fixture.
  # shellcheck disable=SC2016 # The PostgreSQL container expands this script.
  k -n kaname-external-db exec deployment/postgres -c postgres -- timeout 180 sh -ec '
    copy=/tmp/kaname-pg-restore
    test ! -e "$copy"
    pg_basebackup -w -U postgres -D "$copy" --checkpoint=fast -X stream
    pg_verifybackup "$copy"
    pg_ctl -D "$copy" -l /tmp/kaname-pg-restore.log -t 60 -w \
      -o "-p 55432 -k /tmp -c ssl=on -c ssl_cert_file=/pg-tls/tls.crt -c ssl_key_file=/pg-tls/tls.key -c hba_file=/etc/postgres/pg_hba.conf" start
  '
}

pg_restore_logical() {
  local database=$1
  shift
  # The destination server already has the fixture logins. A new database from
  # template0 lets the archive recreate objects and their grants.
  # shellcheck disable=SC2016 # The PostgreSQL container expands this script.
  k -n kaname-external-db exec deployment/postgres -c postgres -- timeout 180 sh -ec '
    database=$1
    shift
    archive=$(mktemp)
    trap "rm -f -- \"$archive\"" EXIT
    if ! pg_dump -w -U postgres -p 5432 -d kaname -Fc -f "$archive" "$@" 2>/dev/null; then
      printf "Could not dump the source PostgreSQL database\n" >&2
      exit 1
    fi
    # A restore into an explicitly named database applies object grants. Its
    # database-level owner and grants are provisioned as in the source fixture.
    psql -Xqw -v ON_ERROR_STOP=1 -h /tmp -p 55432 -U postgres -d postgres -v database="$database" <<"SQL"
CREATE DATABASE :"database" WITH OWNER kaname_migrator TEMPLATE template0;
REVOKE ALL ON DATABASE :"database" FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE :"database" TO kaname_runtime, kaname_role_writer;
SQL
    if ! pg_restore -w -U postgres -h /tmp -p 55432 -d "$database" --single-transaction --exit-on-error "$archive" 2>/dev/null; then
      printf "Could not restore the PostgreSQL archive into the new database\n" >&2
      exit 1
    fi
  ' sh "$database" "$@"
}

pg_restore_sql() {
  local database=$1 sql=$2
  k -n kaname-external-db exec deployment/postgres -c postgres -- \
    psql -XqAtw -v ON_ERROR_STOP=1 -h /tmp -p 55432 -U postgres -d "$database" -c "$sql"
}

pg_restore_cluster_identity_sql() {
  cat <<'SQL'
SELECT jsonb_build_object(
  'systemIdentifier', (SELECT system_identifier::text FROM pg_control_system()),
  'serverMajor', current_setting('server_version_num')::int / 10000,
  'roles', (SELECT jsonb_object_agg(rolname, oid::bigint) FROM pg_roles
            WHERE rolname IN ('kaname_runtime', 'kaname_migrator', 'kaname_role_writer'))
);
SQL
}

pg_restore_fresh_cluster() {
  local identity_sql source source_oids
  identity_sql=$(pg_restore_cluster_identity_sql)
  source=$(pg_admin "$identity_sql") || return
  source_oids=$(jq -er '.roles | select(length == 3) | [.[]] | sort | join(",")' <<< "$source") || return

  # shellcheck disable=SC2016 # The PostgreSQL container expands this script.
  k -n kaname-external-db exec deployment/postgres -c postgres -- timeout 90 sh -ec '
    fresh=/tmp/kaname-pg-fresh
    test ! -e "$fresh"
    initdb -D "$fresh" --username=postgres --auth-local=trust \
      --auth-host=scram-sha-256 --pwfile="$POSTGRES_PASSWORD_FILE"
    pg_ctl -D "$fresh" -l /tmp/kaname-pg-fresh.log -t 60 -w \
      -o "-p 55432 -k /tmp -c listen_addresses=* -c ssl=on -c ssl_cert_file=/pg-tls/tls.crt -c ssl_key_file=/pg-tls/tls.key -c hba_file=/etc/postgres/pg_hba.conf" start
  ' || return

  # Rotation updates these application Secrets. The PostgreSQL Pod's fixture
  # Secret still contains the initial passwords. Pass the current values by stdin.
  # shellcheck disable=SC2016 # The PostgreSQL container expands this script.
  if ! {
    kn get secret/kaname-runtime secret/kaname-migrator secret/kaname-role-writer -o json |
      jq -er '
        (.items | INDEX(.metadata.name)) as $secrets |
        [("kaname-runtime", "kaname-migrator", "kaname-role-writer") as $name |
         $secrets[$name].data.password | @base64d] |
        select(all(.[]; length == 64 and test("^[0-9a-f]+$"))) | .[]
      ' 2>/dev/null || exit 1
    cat <<'SQL'
\getenv runtime_password PG_RUNTIME_NEW
\getenv migrator_password PG_MIGRATOR_NEW
\getenv writer_password PG_WRITER_NEW
BEGIN;
SET LOCAL kaname_restore.source_role_oids = :'source_oids';
DO $fixture$
DECLARE
  source_oids oid[] := string_to_array(current_setting('kaname_restore.source_role_oids'), ',')::oid[];
  last_source_oid oid := source_oids[cardinality(source_oids)];
  placeholder_name text;
  placeholder_oid oid;
BEGIN
  FOR placeholder_number IN 1..128 LOOP
    placeholder_name := format('kind_restore_unused_%s', placeholder_number);
    EXECUTE format('CREATE ROLE %I NOLOGIN NOINHERIT', placeholder_name);
    SELECT oid INTO STRICT placeholder_oid FROM pg_roles WHERE rolname = placeholder_name;
    EXIT WHEN placeholder_oid >= last_source_oid;
  END LOOP;
  IF (SELECT count(*) FROM pg_roles WHERE oid = ANY (source_oids)
      AND starts_with(rolname::text, 'kind_restore_unused_') AND NOT rolcanlogin) <> cardinality(source_oids) THEN
    RAISE EXCEPTION 'Source role identities were not occupied by NOLOGIN fixtures';
  END IF;
END;
$fixture$;
CREATE ROLE kaname_runtime LOGIN NOINHERIT PASSWORD :'runtime_password';
CREATE ROLE kaname_migrator LOGIN NOINHERIT PASSWORD :'migrator_password';
CREATE ROLE kaname_role_writer LOGIN NOINHERIT PASSWORD :'writer_password';
COMMIT;
SQL
  } | k -n kaname-external-db exec -i deployment/postgres -c postgres -- timeout 60 sh -ec '
    IFS= read -r PG_RUNTIME_NEW
    IFS= read -r PG_MIGRATOR_NEW
    IFS= read -r PG_WRITER_NEW
    export PG_RUNTIME_NEW PG_MIGRATOR_NEW PG_WRITER_NEW
    export PGOPTIONS="-c log_statement=none -c log_min_error_statement=panic"
    exec psql -Xqw -v ON_ERROR_STOP=1 -v source_oids="$1" \
      -h /tmp -p 55432 -U postgres -d postgres >/dev/null 2>&1
  ' sh "$source_oids"; then
    printf 'Could not provision roles on the fresh PostgreSQL cluster\n' >&2
    return 1
  fi

  pg_restore_sql postgres "$identity_sql" | jq -e --argjson source "$source" '
    .roles as $roles |
    .serverMajor == 16 and .systemIdentifier != $source.systemIdentifier and
    ($roles | keys) == ($source.roles | keys) and
    all($source.roles | to_entries[]; $roles[.key] != .value)
  ' >/dev/null || {
    printf 'The fresh PostgreSQL cluster did not have a new system identifier and three new role OIDs\n' >&2
    return 1
  }
  stamp 'Verified a separate PostgreSQL 16 system identifier and three changed Kaname role OIDs'
}

pg_restore_verify_function_acls() {
  local database=$1 result
  # Force the regression to exercise implicit defaults. Probe the two rejection
  # paths transactionally, before any application connection or migration.
  result=$(pg_restore_sql "$database" "
    BEGIN;
    SET LOCAL ROLE kaname_migrator;
    SELECT count(*) = 4 AND bool_and(proacl IS NULL AND proowner=current_user::regrole)
    FROM pg_catalog.pg_proc
    WHERE oid IN (
      'kaname.authority_access_label_fact_fresh_v1(text,text,text,text)'::regprocedure,
      'kaname.authority_role_own_retention_prepare_v1(integer,integer,integer)'::regprocedure,
      'kaname.authority_role_own_retention_verify_v1(jsonb,integer)'::regprocedure,
      'kaname.authority_role_gen1_installation_required_v1()'::regprocedure);
    SELECT kaname._authority_full_contract_storage_v3() AND kaname.authority_access_label_storage_valid_v1();
    SAVEPOINT original_acl;
    REVOKE EXECUTE ON FUNCTION kaname.authority_access_label_fact_fresh_v1(text,text,text,text) FROM PUBLIC;
    SELECT NOT kaname._authority_full_contract_storage_v3();
    ROLLBACK TO original_acl;
    GRANT EXECUTE ON FUNCTION kaname.authority_role_own_retention_verify_v1(jsonb,integer) TO kaname_runtime;
    SELECT NOT kaname.authority_access_label_storage_valid_v1();
    ROLLBACK;")
  [[ $result == $'t\nt\nt\nt' ]] || {
    printf 'Logical restore failed the default, revoked or additional function privilege checks\n' >&2
    return 1
  }
  stamp 'Logical restore verified four implicit function ACLs and rejected revoked and extra privileges'
}

pg_restore_assert_state() {
  local database=$1
  pg_restore_sql "$database" "$(pg_restore_state_sql)" | cmp -s "$work/pg-external-state" - || {
    printf 'Restored PostgreSQL owners, grants, migration history or fixture data differ in %s\n' "$database" >&2
    return 1
  }
}

pg_restore_assert_isolation() {
  local database=$1
  pg_restore_sql "$database" 'BEGIN;
    SET LOCAL ROLE kaname_migrator;
    CREATE TABLE kind_restore_fixture.restored_only (id integer PRIMARY KEY);
    INSERT INTO kind_restore_fixture.restored_only VALUES (1);
    COMMIT;'
  test "$(pg_restore_sql "$database" 'SELECT id = 1 FROM kind_restore_fixture.restored_only')" = t
  test "$(pg_admin "SELECT to_regclass('kind_restore_fixture.restored_only') IS NULL")" = t
}

pg_restore_workload_pods() {
  local uid=$1
  kn get pod -l "install.kaname.cloud/instance=$uid,install.kaname.cloud/workload=api" -o json |
    jq -c '.items |= map(select(.metadata.deletionTimestamp == null))'
}

pg_restore_check() {
  local method=$1 stage=$2 status
  shift 2
  # Report the first failed check without printing Kubernetes or SQL errors.
  "$@" 2>/dev/null || {
    status=$?
    printf 'External restore failed method=%s stage=%s status=%d\n' "$method" "$stage" "$status" >&2
    return "$status"
  }
}

# shellcheck disable=SC2016 # jq expands the variables passed with --arg.
# Check Ready, both initialization conditions and the replica count in one
# snapshot within the original wait. Pin the approval to the patched spec.
# Report fixed failure codes from the same snapshot.
pg_restore_ready_snapshot() {
  local method=$1 database=$2 name=$3 uid=$4 generation=$5 deadline=$6 installation decision remaining last=''
  while (( (remaining = deadline - SECONDS) > 0 )); do
    if (( remaining > 10 )); then remaining=10; fi
    installation=$(pg_restore_check "$method" installation-read kn --request-timeout="${remaining}s" get "kanameinstallation/$name" -o json) || return
    decision=$(pg_restore_check "$method" installation-status jq -er --arg uid "$uid" --arg db "$database" \
      --arg endpoint "$pg_host:6433" --arg deployment "$name-api" --argjson generation "$generation" '
        .status as $s |
        def condition($type): [$s.conditions[]? | select(.type==$type)] |
          if length == 1 then .[0] else null end;
        condition("Ready") as $ready |
        if .metadata.uid != $uid or .metadata.deletionTimestamp != null then "identity"
        elif .metadata.generation != $generation then "generation"
        elif .spec.postgres.database != $db then "database"
        elif $s.observedGeneration != $generation then "observed"
        elif $s.databaseEndpoint != $endpoint then "endpoint"
        elif $ready.observedGeneration != $generation then "ready-generation"
        elif $ready.status == "False" and
          ($ready.reason | IN("RolloutPending","DeliveryEvidencePending","ImagePending","Pruning",
            "DatabaseCheckPending","InitializationPending","PreviousProcessesUnconfirmed",
            "DeliveryDraining","DeliveryHandoff","PreviousMigrationPending"))
          then "pending-" + $ready.reason
        elif $ready.status != "True" then
          if $ready.status != "False" then "ready-status"
          elif $s.phase == "Rollout" and $ready.reason == "RolloutFailed" and
            ($ready.message | type == "string" and startswith(
              "Operation cannot be fulfilled on deployments.apps \"" + $deployment +
              "\": the object has been modified;")) then "ready-RolloutFailed-version-conflict"
          elif ($ready.reason | IN("AuthenticationFailed","CertificatesFailed","CertificatesPending","CleanupFailed",
            "DatabaseCheckFailed","DeliveryFailed","DeliveryPaused","DependencyMissing","ExposureFailed",
            "InitializationFailed","KeyRecoveryRequired","MigrationsFailed","PostgreSQLFailed",
            "ResourceConflict","RestoreReviewRequired","RolloutFailed","UnexpectedRuntimeIdentity"))
            then "ready-" + $ready.reason
          else "ready-reason" end
        elif $s.readyReplicas != 1 then "replicas"
        elif (condition("DatabaseReady") | .status != "True" or .observedGeneration != $generation) then "database-ready"
        elif (condition("MigrationsReady") | .status != "True" or .observedGeneration != $generation) then "migrations-ready"
        else "confirmed" end' <<< "$installation") || return
    (( SECONDS < deadline )) || break
    case "$decision" in
      confirmed) return 0 ;;
      pending-*)
        if [[ $last != "$decision" ]]; then
          printf 'External restore waiting method=%s stage=installation-ready reason=%s\n' "$method" "$decision" >&2
          last=$decision
        fi
        sleep 1 || return ;;
      *)
        printf 'External restore failed method=%s stage=installation-ready status=1 reason=%s\n' "$method" "$decision" >&2
        return 1 ;;
    esac
  done
  printf 'External restore failed method=%s stage=installation-ready status=1 reason=timeout\n' "$method" >&2
  return 1
}

pg_restore_application_pod() {
  local method=$1 database=$2 name=$3 uid=$4 deployment deployment_revision pods pod
  pg_restore_ready_snapshot "$@" || return
  deployment=$(pg_restore_check "$method" deployment-read kn get "deploy/$name-api" -o json) || return
  deployment_revision=$(pg_restore_check "$method" deployment-revision jq -er --arg uid "$uid" '
    select(any(.metadata.ownerReferences[]?; .uid == $uid and .controller)) |
    .spec.template.metadata.annotations["install.kaname.cloud/revision"] | strings | select(length > 0)
  ' <<< "$deployment") || return
  pods=$(pg_restore_check "$method" pods-read pg_restore_workload_pods "$uid") || return
  pod=$(pg_restore_check "$method" pod-revision jq -ce --arg revision "$deployment_revision" '
    [.items[] | select(.metadata.annotations["install.kaname.cloud/revision"] == $revision)] |
    select(length == 1) | .[0]
  ' <<< "$pods") || return
  pg_restore_check "$method" pod-template jq -e --arg database "$database" '
    any(.spec.volumes[]?; .name == "authn" and .secret.secretName == "kaname-authn" and
      .secret.optional != true) and all(.spec.volumes[]?; .name != "authn-ready") and
    any(.spec.containers[] | select(.name == "kaname") | .env[];
      .name == "KANAME_PG_DATABASE" and .value == $database) and
    any(.spec.containers[] | select(.name == "kaname") | .env[];
      .name == "KANAME_PG_PORT" and .value == "6433")
  ' <<< "$pod" >/dev/null || return
  pg_restore_check "$method" pod-ready jq -er '
    select(any(.status.containerStatuses[]?; .name == "kaname" and .ready)) |
    .metadata.name | strings | select(length > 0)
  ' <<< "$pod"
}

pg_restore_protected_session() {
  local name=$1
  forward "$name-internal" 9100
  # Reuse the account registered by product_tests and its verified gateway identity.
  timeout 40s python3 - "$fixtures/owner-session.py" "$work" "https://localhost:$forward_port" <<'PYTHON'
import json
from pathlib import Path
import runpy
import sys

session_file, workdir, url = sys.argv[1:]
session = runpy.run_path(session_file)
work = Path(workdir)
try:
    document = json.loads((work / "edge-environment.json").read_text())
    values = {item["key"]: item["value"] for item in document["values"]}
    session["check_session"](
        session["LaneHttp"](url, work / "pki"),
        values["loginLaneEmail"],
        values["loginLanePassword"],
    )
except (session["Finding"], session["Unmet"], OSError, KeyError, TypeError, ValueError):
    raise SystemExit("Restored user could not list their current session over mTLS") from None
print("Restored user signed in and listed their current session over mTLS; anonymous access was denied")
PYTHON
}


pg_restore_p8_sql() {
  local database=$1 action=$2 sql
  [[ $profile = external && $database =~ ^kaname_rebound_restore_[a-f0-9]{8}$ ]] || return 1
  sql=$(cat "$fixtures/pg-restore-p8-$action.sql") || return
  pg_restore_sql "$database" "$sql"
}

pg_restore_p8_ready() {
  local database=$1 result
  result=$(pg_restore_p8_sql "$database" check) || return
  # Stop the wait on a completed but invalid proof. A later pass cannot replace it.
  jq -ce 'select(.status == "verified" or .status == "invalid")' <<< "$result"
}

pg_restore_application_cleanup() {
  local status=$1
  if [[ $restore_p8_observed == true ]] && ! pg_restore_p8_sql "$database" cleanup >/dev/null; then
    printf 'Could not remove the Kind restore P8 observer\n' >&2
    status=1
  fi
  cleanup_forwards
  exit "$status"
}

pg_invitation_restore_admin() {
  pg_restore_sql "$invitation_database" "$1"
}

pg_restore_verify_application() (
  local database=$1 method=$2 name=$3 resource="kanameinstallation/$3" require_expired=${4:-false}
  local current uid generated pod summary run expected_recovery
  local response_before response_xmins response_modified response_method
  local signing_before signing_pending signing_since signing_started=$SECONDS
  local new_oids=false restore_p8_observed=false restore_p8
  local backup_kind=logical
  if [[ $method = Physical ]]; then backup_kind=physical; fi
  if [[ $require_expired == true ]]; then new_oids=true; fi
  local invitation_database=$database
  # shellcheck disable=SC2034 # forward and cleanup_forwards use this array.
  forwards=()
  trap 'pg_restore_application_cleanup "$?"' EXIT
  pg_active_pending pg_restore_sql "$database" | cmp -s "$work/pg-external-pending" -
  pg_active_quota_recovered "$database"
  pg_recovery_verify_external_logins "$database" 55432
  pg_recovery_snapshot pg_restore_sql "$database" | cmp -s "$work/pg-external-recovery" -
  stamp "$method restore preserved all fields of the two original S28 recovery requests"
  IFS= read -r run < "$work/pg-external-run"
  IFS= read -r expected_recovery < "$work/pg-external-recovery"
  IFS= read -r response_before < "$work/pg-external-response-review"
  IFS= read -r signing_before < "$work/pg-external-signing"
  signing_pending="kind-k07-$run-pending"
  pg_signing_compare_external pg_restore_sql "$database"
  pg_signing_protection pg_restore_sql "$database"
  pg_signing_probe remove pg_restore_sql "$signing_pending" '' "$database"
  pg_response_triple_matches false <<< "$response_before"
  test "$(pg_response_triple_snapshot pg_restore_sql "$run" "$database")" = "$response_before"
  pg_response_permissions pg_restore_sql "$database"
  response_xmins=$(pg_response_triple_xmins pg_restore_sql "$run" "$database")
  [[ $response_xmins =~ ^[0-9]+,[0-9]+$ ]]
  stamp "$method restore preserved three pending leases, their exact keys, registration audit and the OAuth proof window"
  installation | jq --arg name "$name" --arg database "$database" '
    .metadata.name = $name | .spec.replicas = 1 |
    .spec.postgres.database = $database | .spec.postgres.endpoint.port = 6433
  ' | kn create -f -
  kn wait '--for=jsonpath={.status.conditions[?(@.type=="Ready")].reason}=KeyRecoveryRequired' \
    "$resource" --timeout=100s
  current=$(kn get "$resource" -o json)
  uid=$(jq -er '
    .metadata.generation as $generation | .status as $status |
    select($status.observedGeneration == $generation and ($status.readyReplicas // 0) == 0 and
      all(("MigrationsReady", "Ready"); . as $type | any($status.conditions[];
        .type == $type and .status == "False" and .reason == "KeyRecoveryRequired" and .observedGeneration == $generation))) |
    .metadata.uid' <<< "$current")
  pg_restore_workload_pods "$uid" | jq -e '
    .items | length == 1 and all(.[];
      any(.status.initContainerStatuses[]?; .name == "db-check" and .state.terminated.exitCode == 0 and
        (.state.terminated.message | fromjson | .user == "kaname_runtime" and .hasSchema == true)) and
      all(.status.initContainerStatuses[]?; .name != "initialize-db" or .state.terminated == null) and
      all(.status.containerStatuses[]?; .name != "kaname" or
        (.state.running == null and .state.terminated == null and (.restartCount // 0) == 0)))
  ' >/dev/null
  generated=$(kn get "secret/$name-authn" --ignore-not-found -o name)
  [[ -z $generated ]]
  assert_no_installation_jobs "$uid"
  stamp "$method restore reached KeyRecoveryRequired and blocked application startup and replacement keys"

  # The generated key gate still holds the application. Reconcile the full
  # source history before any synthetic change to a restored operation.
  pg_restore_attach_writer "$database" "$name" "$uid" "$backup_kind"

  test "$(pg_response_triple_snapshot pg_restore_sql "$run" "$database")" = "$response_before"
  pg_active_resume pg_restore_sql "$database"
  response_modified=$(pg_response_triple_release pg_restore_sql "$run" "$database")
  signing_since=$(pg_signing_now pg_restore_sql "$database")
  if [[ $method == 'Fresh-cluster logical' ]]; then
    pg_restore_p8_sql "$database" observe >/dev/null
    restore_p8_observed=true
  fi
  local restore_generation restore_deadline
  restore_generation=$(kn patch "$resource" --type=json --patch '[{"op":"replace","path":"/spec/access/encryptionKeys/source",
    "value":{"secret":{"name":"kaname-authn"}}}]' -o 'jsonpath={.metadata.generation}') || return
  [[ $restore_generation =~ ^[1-9][0-9]*$ ]] || return 1
  pg_wait 150 'owner review for the attached backup on the new installation' \
    pg_restore_confirm_writer "$database" "$name" "$uid" "$backup_kind" || return
  local restore_method=${method,,} restored_writer
  restore_method=${restore_method// /-}
  restore_deadline=$((SECONDS + 180))
  pod=$(pg_restore_application_pod "$restore_method" "$database" "$name" "$uid" "$restore_generation" "$restore_deadline") || return
  pg_restore_source_fenced || return
  restored_writer=$(pg_restore_binding "$name" "$uid") || return
  pg_restore_attached "$database" "$restored_writer" "$backup_kind" active || return
  stamp "L06 Kind writer restored revision=$revision method=$restore_method new_role_oids=$new_oids source_fenced=true evidence_verified=true previous_epoch_closed=true active=true"
  pg_restore_check "$restore_method" installation-jobs assert_no_installation_jobs "$uid" || return
  pg_restore_check "$restore_method" signing-observation \
    pg_signing_observed "$signing_before" "$signing_pending" "$signing_since" pg_restore_sql "$database" || return
  pg_restore_check "$restore_method" signing-pending-removal \
    pg_signing_probe remove pg_restore_sql "$signing_pending" '' "$database" || return
  pg_restore_check "$restore_method" signing-seen-removal \
    pg_signing_probe remove pg_restore_sql "kind-k07-$run-seen" '' "$database" || return
  if [[ $require_expired = false ]]; then
    PG_RECOVERY_EXPECTED_FINGERPRINT="$expected_recovery" \
      pg_restore_check "$restore_method" s28-resume pg_recovery_resume "$run" "pod/$pod" pg_restore_sql "$database" || return
  else
    pg_restore_check "$restore_method" s28-ready-control pg_recovery_ready_control "$run" "pod/$pod" pg_restore_sql "$database" || return
  fi
  pg_restore_protected_session "$name"
  if [[ $method == 'Fresh-cluster logical' ]]; then
    pg_invitation_catalog pg_invitation_restore_admin | pg_invitation_catalog_matches "$pg_invitation_after"
    # Resolve owners and effective privileges against the new cluster.
    # Checking the catalog at the source would miss grants bound to old OIDs.
    if ! pg_invitation_role_output_restored "$shared_schema" "$source_role_outputs" pg_invitation_restore_admin; then
      printf 'Fresh-cluster logical restore role output catalog differs at schema %s\n' "$shared_schema" >&2
      return 1
    fi
    if (( shared_schema >= pg_invitation_empty_account )); then
      pg_invitation_empty_account_catalog "$shared_schema" pg_invitation_restore_admin >/dev/null
    fi
    if (( shared_schema >= pg_invitation_projection )); then
      pg_invitation_projection_catalog "$shared_schema" pg_invitation_restore_admin >/dev/null
    fi
    if (( shared_schema == pg_invitation_target_project )); then
      pg_invitation_target_project_catalog "$shared_schema" pg_invitation_restore_admin >/dev/null
    fi
    if (( shared_schema >= pg_invitation_registration_siem )); then
      pg_invitation_operation_suffix_catalog_matches "$shared_schema" pg_invitation_restore_admin fresh
    fi
    test "$(pg_restore_sql "$database" "
      SELECT count(*)=2 AND bool_and(
        p.proowner='kaname_migrator'::regrole AND
        has_function_privilege('kaname_migrator',p.oid,'EXECUTE') AND
        NOT has_function_privilege('kaname_runtime',p.oid,'EXECUTE') AND
        NOT has_function_privilege('kaname_role_writer',p.oid,'EXECUTE'))
      FROM pg_catalog.pg_proc p WHERE p.oid IN (
        'kaname._authority_role_gen1_outputs_v1(jsonb,jsonb,text,jsonb,jsonb)'::regprocedure,
        'kaname._authority_output_guards_v1(boolean,boolean)'::regprocedure)")" = t
    pg_invitation_prepare_tls "$name" "$work/pki-invitation-restore"
    pg_invitation_journey "$pod" "$pod" "$work/pki-invitation-restore" pg_invitation_restore_admin
  fi
  pg_wait 180 "$method restore reconciliation and binding expiry" pg_active_recovered pg_restore_sql "$database"
  stamp "$method restore recovered abandoned application work, acknowledged the original delivery and revoked the expired grant exactly once"
  summary=$(pg_wait_binding_census pg_binding_pod_records "$pod" pg_restore_sql "$database") || return 1
  stamp "$method restore binding reconciliation: $summary"
  if [[ $method == 'Fresh-cluster logical' ]]; then
    restore_p8=$(pg_wait 360 'the independently observed logical restore P8' pg_restore_p8_ready "$database")
    if ! jq -e '
      .status == "verified" and .controls == 6 and .expected > 0 and
      .expected == .planned and .expected == .converged and .expected == .witnessed and
      .deferred == 0 and .failed == 0
    ' <<< "$restore_p8" >/dev/null; then
      printf 'Fresh-cluster logical restore P8 disagrees with the independent obligations or control inputs\n' >&2
      return 1
    fi
    pg_restore_p8_sql "$database" cleanup >/dev/null
    restore_p8_observed=false
  fi
  if [[ $require_expired = true ]]; then
    PG_RECOVERY_EXPECTED_FINGERPRINT="$expected_recovery" PG_RECOVERY_REQUIRE_EXPIRED=true \
      pg_recovery_resume "$run" "pod/$pod" pg_restore_sql "$database"
  fi
  test "$(pg_restore_sql "$database" "
    SELECT count(DISTINCT usename) = 2 AND bool_and(ssl)
    FROM pg_stat_activity JOIN pg_stat_ssl USING (pid)
    WHERE datname = current_database() AND usename IN ('kaname_runtime', 'kaname_role_writer')")" = t
  pg_wait 68 'the pending response to finish on the restored database' \
    pg_response_triple_recovered "$response_before" "$response_modified" pg_restore_sql "$run" "$database"
  test "$(pg_response_triple_xmins pg_restore_sql "$run" "$database")" = "$response_xmins"
  pg_response_permissions pg_restore_sql "$database"
  if [[ $method == 'Fresh-cluster logical' ]]; then
    local reader_map selector_addresses
    reader_map=$(jq -cn --arg pod "$pod" --arg verifier "$project_verifier" '{($pod):$verifier}')
    selector_addresses=$(jq -cn --arg run "$run" '["aa-"+$run+"-queue@kaname.example.test"]')
    pg_recovery_account_create_restore "$database" "$pod" "$work/pki-invitation-restore" "$run"
    pg_project_readers pg_restore_sql "$database" "$reader_map" "$selector_addresses" restore_c07
    pg_invitation_restored_account "$pod" "$work/pki-invitation-restore" pg_invitation_restore_admin
    # I06 requires a new sweep after the activation. Neither the startup
    # census nor the generation already acknowledged for C07 can cover it.
    pg_project_readers pg_restore_sql "$database" "$reader_map" "$selector_addresses" restore_i06
  fi
  kn delete "$resource" --timeout=2m
  pg_response_triple_recovered "$response_before" "$response_modified" pg_restore_sql "$run" "$database"
  pg_active_recovered pg_restore_sql "$database"
  pg_active_quota_recovered "$database"
  pg_restore_assert_state "$database"
  pg_restore_compare_source
  response_method=${method,,}
  pg_signing_observed "$signing_before" "$signing_pending" "$signing_since" pg_restore_sql "$database"
  stamp "K07 Kind external signing restore revision=$revision method=${response_method// /-} active=1 retired=2 observed=1 preserved_observation=1 early_removal_rows=0 new_role_oids=$new_oids duration_s=$((SECONDS-signing_started))"
  if [[ $method == 'Fresh-cluster logical' ]]; then
    stamp "I05 Kind external invitation restore revision=$revision method=fresh-cluster-logical new_role_oids=true activation=true project_create=true source_unchanged=true role_output_acl=true"
    stamp "I06 Kind restored account invitation revision=$revision method=fresh-cluster-logical imported_home=true active_membership=true private_project_denied=true confirmation_keys=7 root_steps=2 home_steps=1 birth_revision=10 local_xid=true post_activation_reader=$project_verifier"
    stamp "I06 Kind restored P8 revision=$revision method=fresh-cluster-logical $(jq -cS '
      {controls,converged,deferred,expected,failed,planned,witnessed}
    ' <<< "$restore_p8")"
  fi
  stamp "R07 Kind external response review revision=$revision method=${response_method// /-} before=checked:1,review:1,pending:1 after=checked:2,review:1,pending:0 unchanged=2 source_unchanged=true owner_and_permissions=true"
)

pg_verify_restore() {
  [[ $profile = external ]]
  assert_kind_context
  local original suffix database run confirmation_catalog restored_confirmation_catalog invitation_database
  local shared_schema certificate_catalog restored_certificate_catalog source_role_outputs suffix_reference=''
  local source_empty_account_oids='' empty_account_fields=''
  local project_verifier=v4 source_projection_oids='' projection_fields=''
  local source_target_project_oids='' target_project_fields=''
  original=$(kn get kanameinstallation/kaname --ignore-not-found -o name)
  [[ -z $original ]]
  IFS= read -r run < "$work/pg-external-run"
  pg_signing_stage_external "$run"
  pg_restore_compare_source
  shared_schema=$(pg_invitation_shared_schema)
  pg_verify_migrations
  confirmation_catalog=$(pg_invitation_confirmation_catalog "$shared_schema" pg_admin)
  certificate_catalog=$(pg_invitation_certificate_catalog "$shared_schema" pg_admin)
  source_role_outputs=$(pg_invitation_role_output_catalog pg_admin)
  if (( shared_schema >= pg_invitation_empty_account )); then
    source_empty_account_oids=$(pg_invitation_empty_account_catalog "$shared_schema" pg_admin)
  fi
  if (( shared_schema >= pg_invitation_projection )); then
    source_projection_oids=$(pg_invitation_projection_catalog "$shared_schema" pg_admin)
    project_verifier=v5
  fi
  if (( shared_schema == pg_invitation_target_project )); then
    source_target_project_oids=$(pg_invitation_target_project_catalog "$shared_schema" pg_admin)
  fi
  pg_invitation_role_output_catalog_matches "$shared_schema" <<< "$source_role_outputs"
  if (( shared_schema >= pg_invitation_registration_siem )); then
    pg_invitation_operation_suffix_catalog_matches "$shared_schema" pg_admin capture
    # Require the reference before sealing the source for all three restores.
    [[ -n $suffix_reference ]] || return 1
  fi

  suffix=$(openssl rand -hex 4)
  pg_restore_seal_source
  pg_restore_physical
  pg_restore_assert_state kaname
  pg_restore_sql kaname "$(pg_restore_identity_sql)" | cmp -s "$work/pg-external-identity" -
  pg_restore_assert_isolation kaname
  if [[ -n $source_empty_account_oids ]]; then
    test "$(pg_invitation_empty_account_catalog "$shared_schema" pg_restore_sql kaname)" = "$source_empty_account_oids"
  fi
  if [[ -n $source_projection_oids ]]; then
    test "$(pg_invitation_projection_catalog "$shared_schema" pg_restore_sql kaname)" = "$source_projection_oids"
  fi
  if [[ -n $source_target_project_oids ]]; then
    test "$(pg_invitation_target_project_catalog "$shared_schema" pg_restore_sql kaname)" = "$source_target_project_oids"
  fi
  stamp 'Physical restore preserved PostgreSQL owners, grants, data, migration history and object identities'
  pg_restore_verify_application kaname Physical "kaname-recovery-$suffix"

  database="kaname_logical_restore_$suffix"
  pg_restore_logical "$database"
  pg_restore_assert_state "$database"
  pg_restore_verify_function_acls "$database"
  pg_restore_sql "$database" "$(pg_restore_identity_sql)" |
    jq -e --slurpfile source "$work/pg-external-identity" '
      keys == ($source[0] | keys) and
      all(to_entries[]; .key as $name | .value != $source[0][$name])
    ' >/dev/null
  pg_restore_assert_isolation "$database"
  if [[ -n $source_empty_account_oids ]]; then
    pg_invitation_empty_account_catalog "$shared_schema" pg_restore_sql "$database" >/dev/null
  fi
  if [[ -n $source_projection_oids ]]; then
    pg_invitation_projection_catalog "$shared_schema" pg_restore_sql "$database" >/dev/null
  fi
  if [[ -n $source_target_project_oids ]]; then
    pg_invitation_target_project_catalog "$shared_schema" pg_restore_sql "$database" >/dev/null
  fi
  stamp 'Logical pg_dump/pg_restore preserved PostgreSQL owners, grants, data and migration history with new object identities'
  pg_restore_verify_application "$database" Logical "kaname-logical-recovery-$suffix"

  k -n kaname-external-db exec deployment/postgres -c postgres -- \
    pg_ctl -D /tmp/kaname-pg-restore -m fast -w stop

  database="kaname_rebound_restore_$suffix"
  pg_restore_fresh_cluster
  pg_restore_capture_roles
  # This cache holds source transaction IDs. Preserve its schema and guards.
  pg_restore_logical "$database" --exclude-table-data=kaname.registration_catalog_fence
  pg_restore_assert_state "$database"
  pg_restore_rebind_roles "$database"
  pg_restore_verify_function_acls "$database"
  pg_restore_assert_isolation "$database"
  invitation_database=$database
  restored_confirmation_catalog=$(pg_invitation_confirmation_catalog "$shared_schema" pg_invitation_restore_admin)
  pg_invitation_confirmation_catalog_reapplied "$restored_confirmation_catalog" "$confirmation_catalog"
  restored_certificate_catalog=$(pg_invitation_certificate_catalog "$shared_schema" pg_invitation_restore_admin)
  test "$(jq -cS 'map_values(del(.oid))' <<< "$restored_certificate_catalog")" = \
    "$(jq -cS 'map_values(del(.oid))' <<< "$certificate_catalog")"
  stamp 'Logical pg_dump/pg_restore into the fresh cluster preserved PostgreSQL owners, grants, data and migration history'
  pg_restore_verify_application "$database" 'Fresh-cluster logical' "kaname-rebound-$suffix" true

  k -n kaname-external-db exec deployment/postgres -c postgres -- \
    pg_ctl -D /tmp/kaname-pg-fresh -m fast -w stop
  if [[ -n $source_empty_account_oids ]]; then
    empty_account_fields=' binding_empty_account_acl=true'
  fi
  if [[ -n $source_projection_oids ]]; then
    projection_fields=' binding_projection_acl=true'
  fi
  if [[ -n $source_target_project_oids ]]; then
    target_project_fields=' binding_target_project_acl=true'
  fi
  stamp 'All three restored installations started with the original wrapping keys and the retained source was unchanged'
  stamp "C07 Kind external account create restore revision=$revision method=fresh-cluster-logical migration=20261228044317 schema_version=$shared_schema new_role_oids=true imported=1 native=1 source_unchanged=true ${project_verifier}_ack=true$empty_account_fields$projection_fields$target_project_fields"
}
