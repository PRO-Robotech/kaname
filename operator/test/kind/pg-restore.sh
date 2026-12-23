#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# shellcheck disable=SC2154 # Sourced by product.sh, which defines the test context.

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
  'databaseACL', (SELECT jsonb_agg(jsonb_build_array(grantee, privilege_type, is_grantable)
                                   ORDER BY grantee, privilege_type, is_grantable)
                  FROM aclexplode(coalesce(d.datacl, acldefault('d', d.datdba)))),
  'schemaOwner', (SELECT nspowner::regrole FROM pg_namespace WHERE nspname = 'kaname'),
  'versions', (SELECT jsonb_agg(version_id ORDER BY version_id)
               FROM public.goose_db_version WHERE is_applied AND version_id > 0),
  'runtimeReadsMigrationVersion', has_column_privilege('kaname_runtime', 'public.goose_db_version', 'version_id', 'SELECT'),
  'authorityPhase', (SELECT phase FROM kaname.authority_semantic_identity WHERE singleton),
  'marker', (SELECT value FROM kind_restore_fixture.marker WHERE singleton)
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
  pg_restore_source_resources > "$work/pg-external-resources"
  pg_admin "$(pg_restore_state_sql)" > "$work/pg-external-state"
  jq -e --arg marker "$revision" '
    .databaseOwner == "kaname_migrator" and .schemaOwner == "kaname_migrator" and
    (.versions | type == "array" and length > 0) and .runtimeReadsMigrationVersion and
    .authorityPhase == "active" and .marker == $marker
  ' "$work/pg-external-state" >/dev/null
  stamp 'Recorded external PostgreSQL marker, applied migrations and retained resource identities'
}

pg_restore_compare_source() {
  pg_restore_source_resources | diff -u "$work/pg-external-resources" -
  pg_admin "$(pg_restore_state_sql)" | diff -u "$work/pg-external-state" -
}

pg_restore_copy_database() {
  # A physical backup preserves object identities used by the authority catalog.
  # Use a new data directory, socket and TLS port inside this disposable fixture.
  k -n kaname-external-db exec deployment/postgres -c postgres -- timeout 180 sh -ec '
    copy=/tmp/kaname-pg-restore
    test ! -e "$copy"
    pg_basebackup -w -U postgres -D "$copy" --checkpoint=fast -X stream
    pg_verifybackup "$copy"
    pg_ctl -D "$copy" -l /tmp/kaname-pg-restore.log -t 60 -w \
      -o "-p 55432 -k /tmp -c ssl=on -c ssl_cert_file=/pg-tls/tls.crt -c ssl_key_file=/pg-tls/tls.key -c hba_file=/etc/postgres/pg_hba.conf" start
  '
  pg_restore_sql "$(pg_restore_state_sql)" | diff -u "$work/pg-external-state" -
  pg_restore_sql 'CREATE TABLE kind_restore_fixture.restored_only (id integer)'
  test "$(pg_admin "SELECT to_regclass('kind_restore_fixture.restored_only') IS NULL")" = t
}

pg_restore_sql() {
  k -n kaname-external-db exec deployment/postgres -c postgres -- \
    psql -XqAtw -v ON_ERROR_STOP=1 -h /tmp -p 55432 -U postgres -d kaname -c "$1"
}

pg_restore_workload_pods() {
  local uid=$1
  kn get pod -l "install.kaname.cloud/instance=$uid,install.kaname.cloud/workload=api" -o json |
    jq -c '.items |= map(select(.metadata.deletionTimestamp == null))'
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

pg_verify_restore() (
  [[ $profile = external ]]
  assert_kind_context
  local original suffix name resource current uid generated
  # shellcheck disable=SC2034 # forward and cleanup_forwards use this array.
  forwards=()
  trap cleanup_forwards EXIT
  original=$(kn get kanameinstallation/kaname --ignore-not-found -o name)
  [[ -z $original ]]
  pg_restore_compare_source
  pg_restore_copy_database
  stamp 'Restored the external database with its owners, grants, data and migration history'

  suffix=$(openssl rand -hex 4)
  name="kaname-recovery-$suffix"
  resource="kanameinstallation/$name"
  installation | jq --arg name "$name" '
    .metadata.name = $name | .spec.replicas = 1 |
    .spec.postgres.endpoint.port = 6433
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
  stamp 'Restored schema blocked application startup and generation of replacement keys'

  kn patch "$resource" --type=json --patch '[{"op":"replace","path":"/spec/access/encryptionKeys/source",
    "value":{"secret":{"name":"kaname-authn"}}}]'
  kn wait --for=condition=Ready "$resource" --timeout=180s
  kn get "$resource" -o json | jq -e --arg uid "$uid" --arg endpoint "$pg_host:6433" '
    .metadata.generation as $generation | .status as $status |
    .metadata.uid == $uid and $status.observedGeneration == $generation and
    $status.readyReplicas == 1 and $status.databaseEndpoint == $endpoint and
    all(("DatabaseReady", "MigrationsReady", "Ready"); . as $type | any($status.conditions[];
      .type == $type and .status == "True" and .observedGeneration == $generation))
  ' >/dev/null
  local deployment_revision
  deployment_revision=$(kn get "deploy/$name-api" -o json | jq -er --arg uid "$uid" '
    select(any(.metadata.ownerReferences[]?; .uid == $uid and .controller)) |
    .spec.template.metadata.annotations["install.kaname.cloud/revision"]')
  pg_restore_workload_pods "$uid" | jq -e --arg revision "$deployment_revision" '
    [.items[] | select(.metadata.annotations["install.kaname.cloud/revision"] == $revision)] |
    length == 1 and all(.[]; any(.spec.volumes[]?; .name == "authn" and .secret.secretName == "kaname-authn" and
      .secret.optional != true) and all(.spec.volumes[]?; .name != "authn-ready") and
      any(.spec.containers[] | select(.name == "kaname") | .env[];
        .name == "KANAME_PG_DATABASE" and .value == "kaname") and
      any(.spec.containers[] | select(.name == "kaname") | .env[];
        .name == "KANAME_PG_PORT" and .value == "6433") and
      any(.status.containerStatuses[]?; .name == "kaname" and .ready))
  ' >/dev/null
  assert_no_installation_jobs "$uid"
  pg_restore_protected_session "$name"
  kn delete "$resource" --timeout=2m
  pg_restore_sql "$(pg_restore_state_sql)" | diff -u "$work/pg-external-state" -
  pg_restore_compare_source
  k -n kaname-external-db exec deployment/postgres -c postgres -- \
    pg_ctl -D /tmp/kaname-pg-restore -m fast -w stop
  stamp 'Restored Kaname started with the original wrapping keys and retained source resources were unchanged'
)
