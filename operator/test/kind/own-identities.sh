#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# Sourced by product.sh for the isolated CNPG import and external DB fixtures.
# shellcheck disable=SC2154

operation_owner_patch() {
  local uid=$1 generation=$2
  jq -ce --arg uid "$uid" --argjson generation "$generation" '
    select(.metadata.uid==$uid and .metadata.generation==$generation and .metadata.deletionTimestamp==null) |
    select(.status.deliveryHandoff==null and (.status.deliveryGeneration // "")=="") |
    select(any(.status.conditions[]?; .type=="Ready" and .observedGeneration==$generation and
      .status=="False" and .reason=="PreviousProcessesUnconfirmed")) |
    .metadata.resourceVersion as $version | .status.previousProcessesChallenge as $challenge |
    select($version | strings | length>0) |
    select($challenge | strings | test("^[a-f0-9]{96}$")) |
    select(.metadata.annotations["install.kaname.cloud/previous-processes-isolated"]==null) |
    [{op:"test",path:"/metadata/uid",value:$uid},
     {op:"test",path:"/metadata/generation",value:$generation},
     {op:"test",path:"/metadata/resourceVersion",value:$version},
     {op:"test",path:"/status/previousProcessesChallenge",value:$challenge},
     {op:"add",path:"/metadata/annotations",value:((.metadata.annotations // {})+
       {"install.kaname.cloud/previous-processes-isolated":$challenge})}]'
}

# Compare the actual local database before migrations and at the handoff.
# The system identifier alone also identifies a physical backup of PGDATA.
external_fixture_database() {
  local prerequisite=$1 identity
  [[ $profile = external || $profile = external-csi ]] || return 1
  identity=$(pg_admin "SET search_path = kaname, public;
    SELECT concat_ws(':', s.system_identifier, d.oid, d.datdba, extract(epoch FROM pg_postmaster_start_time()))
    FROM pg_control_system() s CROSS JOIN pg_database d
    WHERE d.datname=current_database() AND d.datname='kaname'
      AND d.datdba='kaname_migrator'::regrole AND current_user='postgres'
      AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off'
      AND to_regnamespace('kaname_bootstrap') IS NULL
      AND (SELECT count(*)=3 AND bool_and(rolcanlogin AND NOT (rolsuper OR rolcreatedb OR
           rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit)) FROM pg_roles
           WHERE rolname IN ('kaname_runtime','kaname_migrator','kaname_role_writer'))
      AND ($prerequisite)") || return
  [[ $identity =~ ^[0-9]+:[0-9]+:[0-9]+:[0-9]+\.[0-9]+$ ]] || return 1
  printf '%s\n' "$identity"
}

external_cold_database() {
  external_fixture_database "to_regnamespace('kaname') IS NULL AND to_regnamespace('kaname_reconcile') IS NULL
    AND to_regclass('public.goose_db_version') IS NULL
    AND NOT EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()
      AND backend_type='client backend')"
}

external_operation_installation() {
  local uid=$1 generation=$2 endpoint=$3
  jq -e --arg uid "$uid" --argjson g "$generation" --arg endpoint "$endpoint" --arg profile "$profile" '
    .spec.postgres as $pg |
    (if $profile=="external" then "secret" else "secretsStoreCSI" end) as $source |
    .metadata.name=="kaname" and .metadata.namespace=="kaname" and .metadata.uid==$uid and
    .metadata.generation==$g and .metadata.deletionTimestamp==null and .status.observedGeneration==$g and
    .spec.restartToken==null and .metadata.annotations["install.kaname.cloud/postgres-lineage"]==null and
    $pg.provider=="External" and $pg.database=="kaname" and $pg.tls.sslMode=="verify-full" and
    ($pg.credentials | .runtime.source=={($source):{name:"kaname-runtime"}} and
      .migrator.source=={($source):{name:"kaname-migrator"}} and
      .roleWriter.source=={($source):{name:"kaname-role-writer"}}) and
    ($pg.endpoint.host + ":" + (($pg.endpoint.port // 5432)|tostring))==$endpoint and
    .status.databaseEndpoint==$endpoint and
    (.status.conditions as $conditions | all("DatabaseReady", "MigrationsReady", "DeliveryReady"; . as $type |
      any($conditions[]?; .type==$type and .observedGeneration==$g and .status=="True")))' >/dev/null
}

external_operation_source() {
  local uid=$1 expected_pods=$2 deployment=$3 pods=$4
  local source
  source=$(jq -ce --arg uid "$uid" --arg image "$product_image" '
    select(.metadata.deletionTimestamp==null and
      any(.metadata.ownerReferences[]?; .controller and .kind=="KanameInstallation" and .uid==$uid)) |
    {uid:.metadata.uid,generation:.metadata.generation,
     revision:.spec.template.metadata.annotations["install.kaname.cloud/revision"],
     writer:(.spec.template.spec.initContainers[] | select(.name=="initialize-db" and .image==$image) |
       .env[] | select(.name=="KANAME_OPERATION_WRITER_BINDING").value)} |
    select((.uid | strings | length>0) and (.generation | numbers | .>0) and
      (.revision | strings | length>0) and (.writer | strings | test("^[a-f0-9]{64}$")))' <<< "$deployment") || return
  jq -ce --arg uid "$uid" --arg image "$product_image" --argjson replicas "$api_replicas" \
    --argjson source "$source" --argjson expected "$expected_pods" '
    .items | select(length==$replicas and
      ([.[].metadata.uid] | unique | length)==$replicas and ([.[].status.podIP] | unique | length)==$replicas and
      ($expected==null or ([.[].metadata.uid]|sort)==([$expected[].uid]|sort)) and all(.[];
        (.metadata.uid | strings | length>0) and .metadata.deletionTimestamp==null and
        .metadata.labels["install.kaname.cloud/instance"]==$uid and
        .metadata.annotations["install.kaname.cloud/revision"]==$source.revision and
        any(.spec.containers[]; .name=="kaname" and .image==$image) and
        any(.status.containerStatuses[]?; .name=="kaname" and .ready and (.imageID | strings | length>0)) and
        any(.status.conditions[]?; .type=="Ready" and .status=="True") and
        ((.status.podIP // "") | test("^[0-9a-fA-F:.]+$")))) |
    (map(.status.containerStatuses[]? | select(.name=="kaname" and .ready) | .imageID) | unique) as $images |
    select(($images|length)==1 and ($images[0]|strings|length>0)) |
    select(all(.[]; . as $pod | all("db-check", "initialize-db"; . as $init |
      any($pod.status.initContainerStatuses[]?; .name==$init and .imageID==$images[0] and
        .state.terminated.exitCode==0)))) |
    (map(.status.initContainerStatuses[] | select(.name=="initialize-db") |
      .state.terminated.message | fromjson |
      {generation:.deliveryGeneration,database:.deliveryDatabase,state:.deliveryState,review:.responseReviewPending}) | unique) as $evidence |
    select(($evidence | length)==1 and ($evidence[0] |
      .state=="leased" and .review==true and
      (.generation | strings | test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")) and
      (.database | strings | test("^[0-9a-f]{64}$")))) |
    $source + {pods:map(.metadata.uid),ips:map(.status.podIP),delivery:$evidence[0]}' <<< "$pods"
}

external_operation_database() {
  local source=$1 writer delivery ips versions ledger
  versions=$(pg_invitation_versions "$revision") || return
  pg_invitation_verify_versions "$versions" || return
  (( ${versions##*$'\n'} >= pg_invitation_operation )) || return 1
  ledger=$(paste -sd, <<< "$versions") || return
  writer=$(jq -er '.writer | strings | select(test("^[a-f0-9]{64}$"))' <<< "$source") || return
  delivery=$(jq -er '.delivery.generation | strings | select(test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"))' <<< "$source") || return
  ips=$(jq -ce '.ips | select(length>0 and all(.[]; strings | test("^[0-9a-fA-F:.]+$")))' <<< "$source") || return
  external_fixture_database "
    (SELECT array_agg(version_id ORDER BY id)=ARRAY[$ledger]::bigint[] AND bool_and(is_applied)
      FROM ONLY public.goose_db_version WHERE version_id>0)
    AND EXISTS (SELECT FROM ONLY kaname.delivery_protocol
      WHERE singleton AND leased AND NOT pending AND response_review_pending
        AND generation='$delivery' AND operation_attachment='$writer'
        AND operation_seal IS NULL AND operation_approved_epoch IS NULL
        AND (operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance))
    AND NOT EXISTS (SELECT FROM pg_stat_activity a LEFT JOIN pg_stat_ssl s USING(pid)
      WHERE a.datname=current_database() AND a.pid<>pg_backend_pid() AND a.backend_type='client backend'
        AND NOT coalesce(a.usename IN ('kaname_runtime','kaname_role_writer') AND s.ssl AND
          a.client_addr IN (SELECT jsonb_array_elements_text('$ips'::jsonb)::inet),false))
    AND NOT EXISTS (SELECT FROM jsonb_array_elements_text('$ips'::jsonb) as ip(addr)
      WHERE NOT EXISTS (SELECT FROM pg_stat_activity a JOIN pg_stat_ssl s USING(pid)
        WHERE a.datname=current_database() AND a.usename='kaname_runtime' AND s.ssl AND a.client_addr=ip.addr::inet))"
}

external_confirm_operation_isolation() {
  local uid=$1 generation=$2 endpoint=$3 original_database=$4 expected_pods=$5
  local installation patch deployment pods source current_database base
  installation=$(kn --request-timeout=10s get kanameinstallation/kaname -o json) || return
  external_operation_installation "$uid" "$generation" "$endpoint" <<< "$installation" || return
  patch=$(operation_owner_patch "$uid" "$generation" <<< "$installation") || return
  base=$(jq -er 'select(.status.phase=="Delivery") | .status.deliveryBaseRevision | strings | select(length>0)' <<< "$installation") || return
  deployment=$(kn --request-timeout=10s get deploy/kaname-api -o json) || return
  assert_api_deployment "$product_image" "$api_replicas" "$deployment" || return
  pods=$(kn --request-timeout=10s get pods -l 'install.kaname.cloud/workload=api' -o json) || return
  source=$(external_operation_source "$uid" "$expected_pods" "$deployment" "$pods") || return
  current_database=$(external_operation_database "$source") || return
  [[ -n $original_database && $current_database = "$original_database" ]] || return 1
  printf '%s\n' "$patch" |
    kn --request-timeout=15s patch kanameinstallation/kaname --type=json --patch-file=/dev/stdin >/dev/null 2>&1 || return
  jq -c --argjson patch "$patch" --arg base "$base" '. + {challenge:$patch[3].value,base:$base}' <<< "$source"
}

# The approval must roll the same Deployment to a new cohort, with the
# controller's receipt for this exact challenge and source revision.
external_operation_rollout() {
  local uid=$1 generation=$2 endpoint=$3 source=$4
  local installation deployment pods reported_image
  installation=$(kn get kanameinstallation/kaname -o json) || return
  external_operation_installation "$uid" "$generation" "$endpoint" <<< "$installation" || return
  jq -e --argjson g "$generation" --argjson source "$source" '
    .status.previousProcessesChallenge==null and (.status.deliveryReceipt | strings | length>0) and
    .metadata.annotations["install.kaname.cloud/previous-processes-isolated"]==$source.challenge and
    any(.status.conditions[]?; .type=="Ready" and .status=="True" and .observedGeneration==$g)' <<< "$installation" >/dev/null || return
  reported_image=$(jq -er '.status.image | strings | select(length>0)' <<< "$installation") || return
  deployment=$(kn get deploy/kaname-api -o json) || return
  assert_api_deployment "$product_image" "$api_replicas" "$deployment" || return
  jq -e --arg uid "$uid" --argjson g "$generation" --argjson source "$source" '
    .metadata.uid==$source.uid and .metadata.generation>$source.generation and .metadata.deletionTimestamp==null and
    (.spec.template | .metadata.annotations["install.kaname.cloud/revision"] as $revision |
      ($revision | strings | length>0) and $revision!=$source.revision and
      .metadata.annotations["install.kaname.cloud/delivery-base-revision"]==$source.base and
      any(.spec.initContainers[]; .name=="initialize-db" and
        any(.env[]; .name=="KANAME_DELIVERY_GENERATION" and .value==$source.delivery.generation) and
        any(.env[]; .name=="KANAME_DELIVERY_DATABASE" and .value==$source.delivery.database) and
        any(.env[]; .name=="KANAME_DELIVERY_BINDING" and (.value | fromjson |
          .installationUID==$uid and .installationGeneration==$g and .deploymentUID==$source.uid and
          .deploymentGeneration==$source.generation and .sourceRevision==$source.revision and
          .baseRevision==$source.base and .previousProcessesChallenge==$source.challenge and .revision==$revision))))' <<< "$deployment" >/dev/null || return
  pods=$(api_pods_for_current_revision "$uid" "$deployment") || return
  jq -e --argjson source "$source" '
    all(.items[]; .metadata.uid as $pod | ($pod | strings | length>0) and all($source.pods[]; .!=$pod))' <<< "$pods" >/dev/null || return
  assert_api_pods "$product_image" "$api_replicas" "$pods" "$reported_image"
}

prepare_external_operation() {
  local uid=$1 generation=$2 original_database=$3 expected_pods=${4:-null} endpoint="$pg_host:5432" source
  local deadline=$((SECONDS + 720)) remaining
  [[ $profile = external || $profile = external-csi ]] || return 1
  assert_kind_context || return
  if [[ $profile = external ]]; then
    [[ $uid = "$pg_preflight_uid" ]] || return 1
    endpoint="$pg_host:6432"
  else
    [[ $generation = 1 && $expected_pods != null ]] || return 1
  fi
  source=$(pg_wait 720 'owner confirmation for the original empty external database' \
    external_confirm_operation_isolation "$uid" "$generation" "$endpoint" "$original_database" "$expected_pods") || return
  remaining=$((deadline - SECONDS))
  ((remaining > 0)) || return 1
  kn wait --for=condition=Ready kanameinstallation/kaname --timeout="${remaining}s" || return
  external_operation_rollout "$uid" "$generation" "$endpoint" "$source" || return
  stamp 'Verified the current owner confirmation and its API rollout on the original external database'
}

# The disposable own cluster held back its first Pod startup and this fixture
# was its only importer. Confirm that the source Pods and database sessions
# belong to this installation before answering the owner's current challenge.
own_confirm_operation_isolation() {
  local uid=$1 generation=$2 deployment_uid=$3 primary=$4 installation patch deployment source_revision pod_ips
  installation=$(kn --request-timeout=10s get kanameinstallation/kaname -o json) || return
  patch=$(operation_owner_patch "$uid" "$generation" <<< "$installation") || return
  deployment=$(kn --request-timeout=10s get deploy/kaname-api -o json) || return
  source_revision=$(jq -er --arg uid "$uid" --arg deployment "$deployment_uid" --arg image "$product_image" '
    select(.metadata.uid==$deployment and .metadata.deletionTimestamp==null) |
    select(any(.metadata.ownerReferences[]?; .controller and .kind=="KanameInstallation" and .uid==$uid)) |
    select(any(.spec.template.spec.containers[]; .name=="kaname" and .image==$image)) |
    .spec.template.metadata.annotations["install.kaname.cloud/revision"] | strings | select(length>0)' <<< "$deployment") || return
  pod_ips=$(kn --request-timeout=10s get pods -l 'install.kaname.cloud/workload=api' -o json |
    jq -ce --arg uid "$uid" --arg revision "$source_revision" --arg image "$product_image" --argjson replicas "$api_replicas" '
      .items | select(length==$replicas and all(.[];
        .metadata.labels["install.kaname.cloud/instance"]==$uid and .metadata.deletionTimestamp==null and
        .metadata.annotations["install.kaname.cloud/revision"]==$revision and
        any(.spec.containers[]; .name=="kaname" and .image==$image) and
        any(.status.containerStatuses[]?; .name=="kaname" and .ready) and
        ((.status.podIP // "") | test("^[0-9a-fA-F:.]+$")))) | map(.status.podIP)') || return
  test "$(kn --request-timeout=10s get clusters.postgresql.cnpg.io/kaname-pg -o 'jsonpath={.status.currentPrimary}')" = "$primary" || return
  pg_admin "
DO \$isolated\$
BEGIN
  IF pg_is_in_recovery() OR NOT EXISTS (
    SELECT FROM ONLY kaname.delivery_protocol WHERE singleton AND response_review_pending
      AND (operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
  ) THEN
    RAISE EXCEPTION 'own operation activation requires the pending protocol on the original database';
  END IF;
  IF to_regnamespace('kaname_bootstrap') IS NOT NULL THEN
    IF NOT EXISTS (SELECT FROM ONLY kaname_bootstrap.creation WHERE singleton AND installation_uid='$uid'
          AND phase='retired' AND operation_instance IS NULL AND operation_epoch IS NULL) THEN
      RAISE EXCEPTION 'own operation activation requires retired fresh origin';
    END IF;
  END IF;
  IF EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()
      AND backend_type='client backend' AND NOT coalesce(
        usename IN ('kaname_runtime','kaname_role_writer') AND host(client_addr) IN (
          SELECT jsonb_array_elements_text('$pod_ips'::jsonb)
        ),false)) THEN
    RAISE EXCEPTION 'own operation activation found a session outside the verified source Pods';
  END IF;
END
\$isolated\$;" "$primary" >/dev/null || return
  printf '%s\n' "$patch" |
    kn --request-timeout=15s patch kanameinstallation/kaname --type=json --patch-file=/dev/stdin >/dev/null 2>&1
}

create_own_wrapping_secret() {
  local key directory=$1
  for key in jwks second-factor; do
    openssl rand -hex 32 | tr -d '\n' > "$directory/$key-keyring" || return
  done
  kn create secret generic kaname-ci-authn \
    --from-file="jwks-encryption-key-hex=$directory/jwks-keyring" \
    --from-file="second-factor-encryption-key-hex=$directory/second-factor-keyring"
}

prepare_clean_own_keys() (
  local existing keys
  existing=$(kn get kanameinstallation/kaname deploy/kaname-api clusters.postgresql.cnpg.io/kaname-pg \
    databases.postgresql.cnpg.io/kaname-pg secret/kaname-ci-authn secret/kaname-authn --ignore-not-found -o name) || return
  if [[ -n $existing ]]; then
    echo 'The clean own profile requires an unused installation and database' >&2
    return 1
  fi
  keys=$(mktemp -d "$work/own-keys.XXXXXXXX") || return
  trap 'rm -rf -- "$keys"' EXIT
  create_own_wrapping_secret "$keys"
)

# Hold AUTH through the import. Release INIT after the owner has committed
# retirement so only the Deployment applies migrations and prepares Gen1.
prepare_own_identities() (
  local plan="$work/passwordless-fixtures.json" pgpod importer fixture fixture_sql
  local installation uid generation deployment_uid missing operation_mode
  local namespace=$((0x4b414e41)) init=$((0x494e4954)) activation=$((0x41555448)) # KANA / INIT / AUTH
  local has_operation_schema="coalesce((SELECT is_applied FROM ONLY public.goose_db_version
      WHERE version_id=20261228044326 ORDER BY id DESC LIMIT 1),false)
    OR EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('kaname.delivery_protocol')
      AND attname='operation_epoch' AND attnum>0 AND NOT attisdropped)"
  [[ $scenario = own ]] || exit 1
  assert_kind_context || exit 1
  kn wait --for=create deploy/kaname-api --timeout=10m || exit 1
  pg_wait 120 'unavailable PostgreSQL volume kaname-ci-authn' pg_mount_failed kaname kaname-ci-authn || exit 1
  missing=$(kn get secret/kaname-ci-authn secret/kaname-authn --ignore-not-found -o name) || exit 1
  [[ -z $missing ]] || exit 1
  installation=$(kn get kanameinstallation/kaname -o json) || exit 1
  uid=$(jq -er '.metadata.uid | strings | select(test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"))' <<< "$installation") || exit 1
  generation=$(jq -er '.metadata.generation | numbers | select(.==1)' <<< "$installation") || exit 1
  deployment_uid=$(kn get deploy/kaname-api -o 'jsonpath={.metadata.uid}') || exit 1
  [[ -n $deployment_uid ]] || exit 1
  pgpod=$(kn get clusters.postgresql.cnpg.io/kaname-pg -o 'jsonpath={.status.currentPrimary}') || exit 1
  [[ $pgpod =~ ^kaname-pg-[0-9]+$ ]] || exit 1
  kn get configmap/kaname-config -o 'jsonpath={.data.config\.yaml}' > "$work/own-config.yaml" || exit 1
  python3 "$repo/tests/authz-fixtures/passwordless_stand.py" --config-file "$work/own-config.yaml" --output "$plan" \
    --f13-runs "${KANAME_STAND_ACCESS_KEYS_RUNS:-2}" || exit 1
  if [[ ${KANAME_BINDING_LOAD:-} = true ]]; then
    binding_prepare_invitations "$plan" || exit 1
  fi
  fixture=$(cat "$plan") || exit 1
  fixture_sql=$(
    printf "%s '%s'\n" '\set fixture' "$fixture"
    cat "$repo/tests/fixtures/stand-chart-passwordless.sql" || exit 1
    if [[ ${KANAME_BINDING_LOAD:-} = true ]]; then
      binding_invitation_sql || exit 1
    fi
  ) || exit 1

  local match="locktype='advisory' AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
    AND classid=$namespace AND objid=$activation AND objsubid=2 AND mode='ExclusiveLock'"
  {
    cat <<SQL
SET statement_timeout='5min';
BEGIN;
SELECT pg_advisory_xact_lock($namespace, $init);
DO \$retire\$
BEGIN
  IF NOT pg_try_advisory_lock($namespace, $activation) THEN
    RAISE EXCEPTION 'another session has reserved the own import';
  END IF;
  IF to_regnamespace('kaname') IS NOT NULL OR to_regclass('public.goose_db_version') IS NOT NULL
      OR EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database() AND client_addr IS NOT NULL) THEN
    RAISE EXCEPTION 'own import requires a previously unused database';
  END IF;
  -- Earlier operators did not provision a database origin record.
  IF to_regnamespace('kaname_bootstrap') IS NOT NULL THEN
    UPDATE ONLY kaname_bootstrap.creation SET phase='retired'
      WHERE singleton AND installation_uid='$uid' AND phase IN ('created','retired') AND initializer IS NULL
        AND operation_instance IS NULL AND operation_epoch IS NULL;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'own import requires the original unused database origin';
    END IF;
  END IF;
END
\$retire\$;
COMMIT;
SET application_name='kaname-ci-import-reserved';
DO \$handoff\$
BEGIN
  WHILE NOT EXISTS (SELECT FROM pg_locks WHERE $match AND NOT granted
      AND pg_backend_pid() = ANY(pg_blocking_pids(pid))) LOOP
    PERFORM pg_sleep(0.2);
  END LOOP;
  IF NOT EXISTS (SELECT FROM pg_locks JOIN pg_stat_activity USING (pid)
      WHERE $match AND NOT granted AND usename='kaname_migrator'
        AND pg_backend_pid() = ANY(pg_blocking_pids(pid))) THEN
    RAISE EXCEPTION 'Expected the installation migrator to wait for import';
  END IF;

  IF to_regnamespace('kaname_bootstrap') IS NOT NULL THEN
    IF NOT EXISTS (SELECT FROM ONLY kaname_bootstrap.creation WHERE singleton AND installation_uid='$uid'
          AND phase='retired' AND operation_instance IS NULL AND operation_epoch IS NULL) THEN
      RAISE EXCEPTION 'own import requires retired fresh origin before loading fixtures';
    END IF;
  END IF;
  IF $has_operation_schema THEN
    IF NOT EXISTS (SELECT FROM ONLY kaname.delivery_protocol WHERE singleton AND response_review_pending) THEN
      RAISE EXCEPTION 'own import requires closed operation admission before loading fixtures';
    END IF;
  END IF;
END
\$handoff\$;
SET ROLE kaname_migrator;
SQL
    printf '%s\n' "$fixture_sql"
  } | kn exec -i "$pgpod" -c postgres -- env PGAPPNAME=kaname-ci-import \
      psql -Xqtw -U postgres -d kaname -v ON_ERROR_STOP=1 > "$work/own-import.log" 2>&1 &
  importer=$!
  trap 'kill "$importer" 2>/dev/null || true' EXIT
  # Called by pg_wait. The session can only publish this label after COMMIT.
  # shellcheck disable=SC2329
  import_reserved() {
    kill -0 "$importer" 2>/dev/null &&
      test "$(pg_admin "SELECT count(*) FROM pg_locks JOIN pg_stat_activity USING (pid)
        WHERE $match AND granted AND application_name='kaname-ci-import-reserved' AND client_addr IS NULL" "$pgpod")" = 1
  }
  pg_wait 30 'the initial identity import lock after origin retirement' import_reserved || exit 1
  create_own_wrapping_secret "$work" || exit 1
  if ! wait "$importer"; then
    echo 'Pre-activation identity import failed. The SQL log remains private.' >&2
    exit 1
  fi
  trap - EXIT
  stamp 'Imported recovery and passkey fixtures after schema migration and before initial authority activation'
  operation_mode=$(pg_admin "SELECT $has_operation_schema" "$pgpod") || exit 1
  if [[ $operation_mode = t ]]; then
    pg_wait 150 'owner confirmation for the isolated own import' own_confirm_operation_isolation \
      "$uid" "$generation" "$deployment_uid" "$pgpod" || exit 1
    stamp 'Confirmed the owner handoff for the imported identities on the isolated installation'
  else
    [[ $operation_mode = f ]] || exit 1
  fi
)
