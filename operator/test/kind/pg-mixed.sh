#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # product.sh and pg-lock.sh supply the isolated Kind context.

# shellcheck source=operator/test/kind/pg-project-reader.sh
source "$fixtures/pg-project-reader.sh"
# shellcheck source=operator/test/kind/pg-signing-retirement.sh
source "$fixtures/pg-signing-retirement.sh"
# shellcheck source=operator/test/kind/pg-mixed-account-create.sh
source "$fixtures/pg-mixed-account-create.sh"
# shellcheck source=operator/test/kind/pg-mixed-account-binding.sh
source "$fixtures/pg-mixed-account-binding.sh"
# shellcheck source=operator/test/kind/pg-mixed-target-project.sh
source "$fixtures/pg-mixed-target-project.sh"

readonly pg_mixed_authority_key=$((0x41555448)) pg_mixed_migration_key=$((0x4d494752))

pg_mixed_lock_start() {
  local holder=$1 key=$2 primary
  primary=$(kn get cluster.postgresql.cnpg.io/kaname-pg -o 'jsonpath={.status.currentPrimary}') || return
  [[ $primary =~ ^kaname-pg-[0-9]+$ && $holder =~ ^kaname-ci-mixed-[0-9a-f]{12}-(init|auth|next)$ ]] || return 1
  k -n kaname exec "$primary" -c postgres -- env "PGAPPNAME=$holder" \
    PGOPTIONS='-c lock_timeout=180000 -c statement_timeout=540000' PGCONNECT_TIMEOUT=5 \
    psql -XqAtw -v ON_ERROR_STOP=1 -U postgres -d kaname \
    -c "SELECT pg_advisory_lock($pg_lock_namespace, $key);" -c 'SELECT pg_sleep(480);' \
    >/dev/null 2>&1 &
  mixed_lock_pids+=("$!")
}

pg_mixed_lock_state() {
  local holder=$1 key=$2 granted=$3
  [[ $holder =~ ^kaname-ci-mixed-[0-9a-f]{12}-(init|auth|next)$ &&
    ( $key == "$pg_lock_key" || $key == "$pg_mixed_authority_key" || $key == "$pg_mixed_migration_key" ) &&
    $granted =~ ^(true|false)$ ]] || return 1
  test "$(pg_admin "SELECT EXISTS (
      SELECT FROM pg_locks l JOIN pg_stat_activity a USING(pid)
      WHERE l.locktype='advisory' AND l.database=a.datid AND a.datname=current_database()
        AND l.classid=$pg_lock_namespace::oid AND l.objid=$key::oid AND l.objsubid=2
        AND l.mode='ExclusiveLock' AND l.granted=$granted
        AND a.usename='postgres' AND a.client_addr IS NULL AND a.application_name='$holder');")" = t
}

pg_mixed_lock_release() {
  local holder=$1 released
  [[ $holder =~ ^kaname-ci-mixed-[0-9a-f]{12}-(init|auth|next)$ ]] || return 1
  released=$(pg_admin "SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity
    WHERE datname=current_database() AND usename='postgres' AND client_addr IS NULL
      AND application_name='$holder';") || return
  [[ $released == t || -z $released ]]
}

pg_mixed_initializer_locks() {
  pg_admin "SELECT coalesce(json_agg(json_build_object(
      'pid', l.pid, 'client', host(a.client_addr), 'user', a.usename,
      'key', CASE l.objid WHEN $pg_lock_key::oid THEN 'INIT'
        WHEN $pg_mixed_authority_key::oid THEN 'AUTH' WHEN $pg_mixed_migration_key::oid THEN 'MIGR' END,
      'mode', l.mode, 'granted', l.granted,
      'advisory_wait', a.wait_event_type='Lock' AND a.wait_event='advisory') ORDER BY l.pid), '[]')
    FROM pg_locks l JOIN pg_stat_activity a USING(pid)
    WHERE l.locktype='advisory' AND l.database=a.datid AND a.datname=current_database()
      AND l.classid=$pg_lock_namespace::oid AND l.objsubid=2
      AND l.objid IN ($pg_lock_key::oid,$pg_mixed_authority_key::oid,$pg_mixed_migration_key::oid);"
}

pg_mixed_initializer_phase() {
  local uid=$1 image=$2 phase=$3 managed=$4 first=${5:-null} pods locks
  pods=$(api_pods_for_current_revision "$uid") || return
  locks=$(pg_mixed_initializer_locks) || return
  jq -ce --arg image "$image" --arg phase "$phase" --argjson managed "$managed" \
    --argjson locks "$locks" --argjson first "$first" '
    def held($key; $mode): any(.[]; .key == $key and .mode == $mode and .granted == true);
    def waiting($key): any(.[]; .key == $key and .mode == "ExclusiveLock" and
      .granted == false and .advisory_wait == true);
    [.items[] | select(.metadata.deletionTimestamp == null and (.metadata.uid | strings | length > 0) and
        (.status.podIP | strings | length > 0) and
        any(.spec.containers[]; .name == "kaname" and .image == $image) and
        any(.status.initContainerStatuses[]?; .name == "db-check" and .state.terminated.exitCode == 0) and
        any(.status.initContainerStatuses[]?; .name == "initialize-db" and .state.running != null)) |
      . as $pod |
      [$locks[] | select(.client == $pod.status.podIP and .user == "kaname_migrator" and
        (.pid | numbers | . > 0))] as $pod_locks |
      ($pod_locks | group_by(.pid)[]) |
      select(if $phase == "first-init" then
        waiting("INIT") and (if $managed then held("MIGR"; "ExclusiveLock") else true end)
      elif $phase == "first-auth" then
        if $managed then
          held("MIGR"; "ExclusiveLock") and held("INIT"; "ShareLock") and waiting("AUTH")
        else
          held("INIT"; "ExclusiveLock") and ($pod_locks | waiting("AUTH"))
        end
      elif $phase == "second-init" then
        if $managed then waiting("MIGR") and all(.[]; .key == "MIGR") else waiting("INIT") end
      else false end) |
      {uid:$pod.metadata.uid, client:$pod.status.podIP, pid:.[0].pid}] |
    select(length == 1) | .[0] |
    select(if $phase == "first-auth" then . == $first
      elif $phase == "second-init" then
        $first != null and .uid != $first.uid and .client != $first.client and .pid != $first.pid
      else true end)' <<< "$pods"
}

pg_mixed_image_pods() {
  local uid=$1 image=$2
  kn get pod -l "install.kaname.cloud/instance=$uid,install.kaname.cloud/workload=api" -o json |
    jq -ce --arg image "$image" '
      select(.items | type == "array") |
      .items |= map(select(any(.spec.containers[]; .name == "kaname" and .image == $image)))'
}

pg_mixed_image_retired() {
  pg_mixed_image_pods "$1" "$2" | jq -e '.items | length == 0' >/dev/null
}

pg_mixed_ready_pod() {
  pg_mixed_image_pods "$1" "$2" | jq -ce '
    .items |= map(select(.metadata.deletionTimestamp == null and
      any(.status.conditions[]?; .type == "Ready" and .status == "True"))) |
    select(.items | length > 0) | .items |= .[0:1]'
}

pg_mixed_ready_pair() {
  [[ $2 != "$3" ]] || return 1
  pg_mixed_ready_pod "$1" "$2" >/dev/null && pg_mixed_ready_pod "$1" "$3" >/dev/null
}

pg_mixed_endpoint() {
  local pod=$1
  kn get endpointslices.discovery.k8s.io -l kubernetes.io/service-name=kaname-internal -o json |
    jq -e --arg pod "$pod" 'any(.items[].endpoints[]?;
      .targetRef.name == $pod and .conditions.ready == true and .conditions.terminating != true)' >/dev/null
}

pg_mixed_single_revision_reader() {
  local uid=$1 image=$2 sha=$3 image_id=$4 verifier=$5 run=$6 reader_phase=$7 pod_evidence expected emails pod
  pod_evidence=$(pg_mixed_image_pods "$uid" "$image") || return
  pg_mixed_assert_pods "$image" 2 "$pod_evidence" "$image_id" "$sha" || return
  expected=$(jq -ce --arg verifier "$verifier" '
    [.items[] | select(.metadata.deletionTimestamp==null) | {key:.metadata.name,value:$verifier}] |
    from_entries | select(length==2)' <<< "$pod_evidence") || return
  emails=$(jq -cn --arg run "$run" '["aa-"+$run+"-queue@kaname.example.test"]') || return
  while IFS= read -r pod; do pg_mixed_endpoint "$pod" || return; done < <(jq -r 'keys[]' <<< "$expected")
  pg_project_readers pg_admin '' "$expected" "$emails" "$reader_phase" || return
  while IFS= read -r pod; do pg_mixed_endpoint "$pod" || return; done < <(jq -r 'keys[]' <<< "$expected")
}

pg_mixed_api() (
  local evidence=$1 pod run=${2:-} host=kaname-internal.kaname.svc.cluster.local
  # shellcheck disable=SC2034 # forward and cleanup_forwards use this local array.
  local -a forwards=()
  trap cleanup_forwards EXIT
  pod=$(jq -er '.items[0].metadata.name' <<< "$evidence")
  pg_mixed_endpoint "$pod"
  forward "pod/$pod" 9095
  curl -fsS --max-time 10 --cacert "$work/pki/ca.crt" --noproxy "$host" \
    --resolve "$host:$forward_port:127.0.0.1" "https://$host:$forward_port/readyz" |
    jq -e '.status == "ready"' >/dev/null
  test "$(curl -fsS --max-time 10 --cacert "$work/pki/ca.crt" --noproxy "$host" \
    --resolve "$host:$forward_port:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$host:$forward_port/healthz")" = 200
  if [[ -z $run ]]; then run=$(openssl rand -hex 6); fi
  [[ $run =~ ^[0-9a-f]{12}$ ]]
  forward "pod/$pod" 9100
  python3 -B "$fixtures/pg-ha-load.py" seed "$work" "$run" --port "$forward_port"
  test "$(pg_admin "SELECT count(*)=2 AND count(DISTINCT u.id)=2
    FROM kaname.users u JOIN kaname.accounts a ON a.id=u.account_id AND a.owner_user_id=u.id
    JOIN kaname.audit_outbox audit ON audit.event_type='iam.user.registered'
      AND audit.event_payload->>'user_id'=u.id AND audit.tenant_account_id=a.id
    WHERE u.email IN ('aa-$run-queue@kaname.example.test','aa-$run-expiry@kaname.example.test');")" = t
  pg_mixed_endpoint "$pod"
)

pg_mixed_rollout() {
  local uid=$1 image=$2 sha=$3 reported_image=$4 deployment pods
  wait_current_installation "$uid" || return
  deployment=$(kn get deploy/kaname-api -o json) || return
  assert_api_deployment "$image" 2 "$deployment" || return
  test "$(kn get kanameinstallation/kaname -o 'jsonpath={.status.image}')" = "$reported_image" || return
  pods=$(api_pods_for_current_revision "$uid" "$deployment") || return
  pg_mixed_assert_pods "$image" 2 "$pods" "$reported_image" "$sha"
}

pg_mixed_assert_pods() {
  assert_api_pods "$@" || return
  jq -e 'all(.items[];
    any(.status.initContainerStatuses[]?; .name == "db-check" and
      (.state.terminated.message | fromjson | .user == "kaname_runtime" and .hasSchema == true)))' \
    <<< "$3" >/dev/null
}

pg_mixed_database_identity() {
  kn get cluster.postgresql.cnpg.io/kaname-pg secret/kaname-authn -o json |
    jq -ce '[.items | sort_by(.kind) | .[].metadata.uid] | select(length == 2 and all(.[]; length > 0))' || return
  pg_admin "SET search_path=kaname,public;
    SELECT jsonb_build_object(
      'database',(SELECT oid FROM pg_database WHERE datname=current_database()),
      'roles',(SELECT jsonb_object_agg(rolname,oid::bigint) FROM pg_roles
        WHERE rolname IN ('kaname_runtime','kaname_migrator','kaname_role_writer')),
      'migrations',(SELECT jsonb_agg(to_jsonb(v) ORDER BY v.id) FROM goose_db_version v));"
}

pg_mixed_recovery() {
  local expected=$1
  test "$(pg_active_pending pg_admin)" = "$expected" || return
  pg_active_resume pg_admin || return
  pg_wait 180 'the original generations, delivery ACK and expiry audit' pg_active_recovered pg_admin
}

pg_mixed_delivery_pending() {
  local generation=$1
  test "$(pg_admin "SELECT generation::text='$generation' AND pending AND NOT leased
    FROM kaname.delivery_protocol WHERE singleton;")" = t || return
  kn get kanameinstallation/kaname -o json | jq -e '
    (.status.deliveryGeneration // "") == "" and (.status.deliveryDatabase // "") == "" and
    (.status.deliveryReceipt // "") == ""' >/dev/null
}

pg_mixed_delivery_leased() {
  local generation=$1 completed=$2
  test "$(pg_admin "SELECT generation::text='$generation' AND leased AND NOT pending
    FROM kaname.delivery_protocol WHERE singleton;")" = t || return
  kn get kanameinstallation/kaname -o json | jq -e --argjson completed "$completed" '
    .status | (.deliveryGeneration // "") == "" and (.deliveryDatabase // "") == "" and
    (((.deliveryReceipt // "") | length > 0) == $completed) and
    any(.conditions[]; .type == "DeliveryReady" and .status == "True" and .reason == "LeasedDelivery")' >/dev/null || return
  kn get deploy/kaname-api -o json | jq -e --arg generation "$generation" --argjson completed "$completed" '
    def approval: .name == "KANAME_DELIVERY_GENERATION" or .name == "KANAME_DELIVERY_DATABASE";
    .spec.template.spec as $spec |
    [$spec.initContainers[] | select(.name == "initialize-db") | (.env // [])[] | select(approval)] as $approval |
    all(($spec.containers[], ($spec.initContainers[] | select(.name != "initialize-db"))) | (.env // [])[]; approval | not) and
    ($approval | if $completed then
       length == 2 and any(.[]; .name == "KANAME_DELIVERY_GENERATION" and .value == $generation) and
         any(.[]; .name == "KANAME_DELIVERY_DATABASE" and (.value | test("^[0-9a-f]{64}$")))
     else length == 0 end)' >/dev/null
}

pg_mixed_active_delivery() {
  local expected=${1:-} snapshot
  # A compatible reinitialization reuses this active row. Retain xmin to
  # detect rewrites between probes while this test keeps the same primary.
  snapshot=$(pg_admin "SELECT jsonb_build_object('rowVersion', p.xmin::text, 'protocol', to_jsonb(p),
      'samePrimary', (p.operation_instance,p.operation_timeline) =
        (SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance))
    FROM ONLY kaname.delivery_protocol p WHERE p.singleton;" | jq -ceS '
    select(.samePrimary == true and (.rowVersion | strings | test("^[0-9]+$"))) |
    select(.protocol | .singleton == true and .leased == true and .pending == false and
      .response_review_pending == false and .operation_seal == null and
      (.operation_attachment | strings | test("^[0-9a-f]{64}$")) and
      (.operation_epoch | strings | length > 0) and .operation_approved_epoch == .operation_epoch)') || return
  if [[ -n $expected && $snapshot != "$expected" ]]; then
    printf 'The active delivery and operation authorization changed during the image transition\n' >&2
    return 1
  fi
  kn get kanameinstallation/kaname deploy/kaname-api -o json | jq -e '
    .items | select(length == 2) |
    any(.[]; .kind == "KanameInstallation" and .metadata.name == "kaname" and
      (.metadata.annotations["install.kaname.cloud/previous-processes-isolated"] // "") == "" and
      (.status | .deliveryHandoff == null and .deliveryActivation == null and
        all(.deliveryGeneration, .deliveryDatabase, .deliveryReceipt, .previousProcessesChallenge;
          (. // "") == ""))) and
    any(.[]; .kind == "Deployment" and .metadata.name == "kaname-api" and (.spec.template |
      (.metadata.annotations["install.kaname.cloud/delivery-base-revision"] // "") == "" and
      all(.spec.volumes[]?; .name != "delivery-api") and
      all((.spec.initContainers[], .spec.containers[]) | (.env // [])[];
        (.name | IN("KANAME_DELIVERY_GENERATION", "KANAME_DELIVERY_DATABASE",
                    "KANAME_DELIVERY_BINDING", "KANAME_DELIVERY_POD_NAME")) | not)))' >/dev/null || return
  if [[ -z $expected ]]; then printf '%s\n' "$snapshot"; fi
}

pg_mixed_review_pair() {
  local previous=$1 current=$2
  [[ $previous =~ ^[a-f0-9-]+$ && $current =~ ^[a-f0-9-]+$ && $previous != "$current" ]] || return 1
  test "$(pg_admin "SELECT EXISTS (SELECT FROM public.goose_db_version
    WHERE version_id=20261228044118 AND is_applied)
    AND EXISTS (SELECT FROM kaname.delivery_protocol WHERE singleton AND NOT response_review_pending)
    AND (SELECT count(DISTINCT application_name)=2 FROM pg_stat_activity
      WHERE datname=current_database() AND usename='kaname_runtime'
        AND application_name IN ('kaname-review:$previous','kaname-review:$current'));")" = t
}

pg_verify_mixed_version() (
  [[ $scenario == cnpg ]]
  assert_kind_context
  assert_provenance
  public_bundle > "$work/pki/ca.crt"
  local uid previous_sha previous_image previous_id current_id before run pending old_pod new_pod
  local signing_start=$SECONDS signing_active signing_previous signing_current signing_early
  local delivery_generation='' active_delivery='' first_current_revision recovery_before endpoint account_creates
  local previous_register current_register expected_readers selector_emails shared_schema certificate_catalog
  local empty_account_oids='' empty_account_fields='' account_grants account_binding
  local project_verifier=v4 previous_verifier=v3 mixed_phase=mixed previous_account_path=legacy
  local projection_oids='' projection_fields='' target_project_oids='' target_project_fields=''
  local target_fixture='' target_binding='' target_full_selector='' target_full_p8='' target_point_selector='' target_point_p8=''
  local target_workers target_run='' target_prior
  local account_run previous_account_ack upgrade_account_ack rollback_account_ack restored_account_ack
  local init_holder auth_holder next_holder first_initializer next_key managed=false
  local artifact="${RUNNER_TEMP:?}/kaname-previous-product"
  local -a pair mixed_lock_pids=()
  trap 'if [[ -n $target_binding ]]; then pg_mixed_target_project_resume "$target_binding" 0 || true; fi
    if [[ -n $target_run ]]; then pg_mixed_target_project_cleanup "$target_run"; fi
    if [[ -n ${auth_holder:-} ]]; then pg_mixed_lock_release "$auth_holder" || true; fi
    if [[ -n ${init_holder:-} ]]; then pg_mixed_lock_release "$init_holder" || true; fi
    if [[ -n ${next_holder:-} ]]; then pg_mixed_lock_release "$next_holder" || true; fi
    for pid in "${mixed_lock_pids[@]}"; do kill "$pid" 2>/dev/null || true; done' EXIT
  mapfile -t pair < "$artifact/pair.txt"
  [[ ${#pair[@]} == 3 && ${pair[0]} == "$revision" && ${pair[1]} =~ ^[a-f0-9]{40}$ && ${pair[1]} != "$revision" ]]
  previous_sha=${pair[1]}
  previous_image="kaname:$previous_sha"
  uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')
  current_id=$(kn get kanameinstallation/kaname -o 'jsonpath={.status.image}')
  shared_schema=$(pg_invitation_shared_schema)
  next_key=$pg_lock_key
  if (( shared_schema >= pg_invitation_operation )); then
    managed=true
    next_key=$pg_mixed_migration_key
    active_delivery=$(pg_mixed_active_delivery)
  fi
  before=$(pg_mixed_database_identity)
  if [[ -f $repo/internal/migrations/20261228044112_delivery_protocol.sql ]]; then
    test "$(pg_admin 'SELECT leased AND NOT pending FROM kaname.delivery_protocol WHERE singleton;')" = t
    kn get kanameinstallation/kaname -o json | jq -e '
      (.status.deliveryGeneration // "") == "" and (.status.deliveryDatabase // "") == "" and
      (.status.deliveryReceipt // "") == "" and any(.status.conditions[];
        .type == "DeliveryReady" and .status == "True" and .reason == "LeasedDelivery")' >/dev/null
  fi
  kind load docker-image --name "$cluster" "$previous_image"
  kn patch kanameinstallation/kaname --type=merge --patch "$(jq -cn --arg image "$previous_image" '{spec:{image:$image}}')"
  wait_current_installation "$uid"
  previous_id=$(kn get kanameinstallation/kaname -o 'jsonpath={.status.image}')
  [[ -n $previous_id && $previous_id != "$current_id" ]]
  pg_mixed_rollout "$uid" "$previous_image" "$previous_sha" "$previous_id"
  pg_wait 75 'the starting release to replace the current image' pg_mixed_image_retired "$uid" "$product_image"
  if [[ $managed == true ]]; then pg_mixed_active_delivery "$active_delivery"; fi
  pg_verify_migrations
  test "$(pg_mixed_database_identity)" = "$before"

  run=$(openssl rand -hex 6)
  pg_mixed_account_create_boundary "$shared_schema" >/dev/null
  certificate_catalog=$(pg_invitation_certificate_catalog "$shared_schema" pg_admin)
  if (( shared_schema >= pg_invitation_empty_account )); then
    empty_account_oids=$(pg_invitation_empty_account_catalog "$shared_schema" pg_admin)
  fi
  if (( shared_schema >= pg_invitation_projection )); then
    projection_oids=$(pg_invitation_projection_catalog "$shared_schema" pg_admin)
    project_verifier=v5
  fi
  if (( shared_schema == pg_invitation_target_project )); then
    # shellcheck source=operator/test/kind/pg-mixed-target-api.sh
    source "$fixtures/pg-mixed-target-api.sh"
    target_project_oids=$(pg_invitation_target_project_catalog "$shared_schema" pg_admin)
    previous_verifier=v5
    previous_account_path=fast
    mixed_phase=mixed_213
    target_run=$run
    endpoint=$(pg_mixed_ready_pod "$uid" "$previous_image" | jq -er '.items[0].metadata.name')
    target_fixture=$(pg_mixed_target_project_fixture "$endpoint" "$target_run")
    target_binding=$(pg_mixed_target_project_binding "$target_fixture")
    target_workers=$(pg_mixed_account_binding_workers "$uid" "$previous_image" "$previous_sha" "$previous_id")
    target_full_selector=$(pg_mixed_target_project_selector "$target_fixture" "$target_workers" scoped_v1 0)
    pg_mixed_target_project_access "$endpoint" "$target_run" "$target_fixture" allowed
  fi
  # Keep the separate registration workload out of target fixture setup.
  pg_active_register_fixtures "$run"
  pg_mixed_single_revision_reader "$uid" "$previous_image" "$previous_sha" "$previous_id" "$previous_verifier" "$run" previous_only
  if [[ -n $empty_account_oids ]]; then
    account_grants=$(pg_wait 75 'the registered owner binding to materialize' pg_mixed_account_binding_grants "$run")
    account_binding=$(jq -er '.binding' <<< "$account_grants")
    # Keep the same fixture across all four homogeneous rollouts. Mixed
    # workers stay free to race for the project's independent ACK checks.
    previous_account_ack=$(pg_mixed_account_binding_read "$uid" "$previous_image" "$previous_sha" \
      "$previous_id" "$account_binding" 0 previous_only "$previous_account_path")
  fi
  pg_wait 30 'pending work from the previous release' pg_active_stage "$run" 900
  pending=$(pg_active_pending pg_admin)
  endpoint=$(pg_mixed_ready_pod "$uid" "$previous_image" | jq -er '.items[0].metadata.name')
  pg_recovery_stage "$run" "pod/$endpoint" pg_admin
  recovery_before=$(pg_recovery_snapshot pg_admin)
  if [[ $managed == false && -f $repo/internal/migrations/20261228044112_delivery_protocol.sql ]]; then
    # Keep the pre-208 handoff on the disposable database. Once operation
    # execution is installed, this scenario uses the already approved epoch. The real cutover from legacy
    # delivery to a pending protocol is exercised by legacy-upgrade.
    delivery_generation=$(pg_admin "BEGIN;
      DO \$hold\$ BEGIN PERFORM pg_advisory_xact_lock($pg_lock_namespace, $pg_lock_key); END; \$hold\$;
      SET LOCAL ROLE kaname_migrator;
      UPDATE ONLY kaname.delivery_protocol SET generation=gen_random_uuid(), leased=false, pending=true
      WHERE singleton AND leased AND NOT pending RETURNING generation;
      COMMIT;")
    [[ $delivery_generation =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]
  fi

  init_holder="kaname-ci-mixed-$run-init"
  auth_holder="kaname-ci-mixed-$run-auth"
  next_holder="kaname-ci-mixed-$run-next"
  pg_mixed_lock_start "$init_holder" "$pg_lock_key"
  pg_mixed_lock_start "$auth_holder" "$pg_mixed_authority_key"
  pg_wait 25 'the two migration-stage controls' pg_mixed_lock_state "$init_holder" "$pg_lock_key" true
  pg_wait 25 'the post-migration authority control' pg_mixed_lock_state "$auth_holder" "$pg_mixed_authority_key" true
  kn patch kanameinstallation/kaname --type=json --patch '[{"op":"remove","path":"/spec/image"}]'
  first_initializer=$(pg_wait 75 'db-check and the first current initializer waiting for INIT' \
    pg_mixed_initializer_phase "$uid" "$product_image" first-init "$managed")
  pg_mixed_lock_release "$init_holder"
  pg_wait 40 'the same initializer holding INIT and waiting for AUTH' \
    pg_mixed_initializer_phase "$uid" "$product_image" first-auth "$managed" "$first_initializer" >/dev/null
  if [[ $managed == true ]]; then pg_mixed_active_delivery "$active_delivery"; fi
  # Queue on MIGR for managed initialization. Authority subprocesses still
  # need shared INIT at COMMIT after AUTH is released. The legacy launcher
  # holds INIT exclusively and its children do not take that lock.
  pg_mixed_lock_start "$next_holder" "$next_key"
  pg_wait 25 'the second fixture gate queued behind the first current initializer' \
    pg_mixed_lock_state "$next_holder" "$next_key" false
  pg_mixed_lock_release "$auth_holder"
  pg_wait 85 'both image revisions ready in the same Deployment' pg_mixed_ready_pair "$uid" "$previous_image" "$product_image"
  pg_wait 70 'the second current pod waiting after db-check' \
    pg_mixed_initializer_phase "$uid" "$product_image" second-init "$managed" "$first_initializer" >/dev/null
  pg_mixed_lock_state "$next_holder" "$next_key" true
  old_pod=$(pg_mixed_ready_pod "$uid" "$previous_image")
  new_pod=$(pg_mixed_ready_pod "$uid" "$product_image")
  test "$(jq -er '.items[0].metadata.uid' <<< "$new_pod")" = "$(jq -er '.uid' <<< "$first_initializer")"
  pg_mixed_assert_pods "$previous_image" 1 "$old_pod" "$previous_id" "$previous_sha"
  pg_mixed_assert_pods "$product_image" 1 "$new_pod" "$current_id" "$revision"
  if [[ $managed == true ]]; then pg_mixed_active_delivery "$active_delivery"; fi
  assert_no_installation_jobs "$uid"
  previous_register=$(openssl rand -hex 6)
  current_register=$(openssl rand -hex 6)
  pg_mixed_api "$old_pod" "$previous_register"
  pg_mixed_api "$new_pod" "$current_register"
  pg_mixed_review_pair "$(jq -er '.items[0].metadata.uid' <<< "$old_pod")" \
    "$(jq -er '.items[0].metadata.uid' <<< "$new_pod")"
  pg_signing_protection pg_admin
  signing_active=$(pg_signing_active pg_admin)
  signing_previous=$(jq -er '.items[0].metadata.name' <<< "$old_pod")
  signing_current=$(jq -er '.items[0].metadata.name' <<< "$new_pod")
  pg_signing_mixed_http "$signing_previous" "$signing_current" "$signing_active"
  signing_early="kind-k07-$run-seen"
  pg_signing_seed_retired pg_admin "$signing_early"
  pg_signing_probe observe pg_admin "$signing_early" t
  pg_signing_probe remove pg_admin "$signing_early" ''
  stamp "K07 Kind cnpg signing compatible revision=$revision previous=$previous_sha ready=2 active=1 guard=enabled issuance_http=200 peer_verification_http=200 early_removal_rows=0 migrations=20261228044118,20261228044119 duration_s=$((SECONDS-signing_start))"
  stamp "R07 Kind compatible response review revision=$revision previous=$previous_sha migration=20261228044118 ready=2 runtime_sessions=2"
  account_creates=$(pg_mixed_account_create_pair "$signing_previous" "$signing_current" "$run" "$shared_schema")
  expected_readers=$(jq -cn --arg old "$signing_previous" --arg new "$signing_current" \
    --arg previous "$previous_verifier" --arg verifier "$project_verifier" '{($old):$previous,($new):$verifier}')
  selector_emails=$(jq -cn --arg a "$previous_register" --arg b "$current_register" '
    [($a,$b) as $run | ("queue","expiry") as $purpose | "aa-"+$run+"-"+$purpose+"@kaname.example.test"]')
  pg_mixed_endpoint "$signing_previous"
  pg_mixed_endpoint "$signing_current"
  test "$(pg_mixed_database_identity)" = "$before"
  pg_project_readers pg_admin '' "$expected_readers" "$selector_emails" "$mixed_phase"
  if [[ -n $target_fixture ]]; then
    pg_mixed_target_project_access "$signing_previous" "$target_run" "$target_fixture" allowed
    pg_mixed_target_project_access "$signing_current" "$target_run" "$target_fixture" allowed
    test "$(pg_invitation_target_project_catalog "$shared_schema" pg_admin)" = "$target_project_oids"
  fi
  if [[ -n $projection_oids ]]; then
    test "$(pg_invitation_projection_catalog "$shared_schema" pg_admin)" = "$projection_oids"
  fi
  pg_mixed_endpoint "$signing_previous"
  pg_mixed_endpoint "$signing_current"
  test "$(pg_mixed_database_identity)" = "$before"
  test "$(pg_recovery_snapshot pg_admin)" = "$recovery_before"
  pg_mixed_recovery "$pending"
  pg_mixed_ready_pair "$uid" "$previous_image" "$product_image"
  if [[ $managed == true ]]; then
    pg_mixed_active_delivery "$active_delivery"
  elif [[ -n $delivery_generation ]]; then
    pg_mixed_delivery_pending "$delivery_generation"
    first_current_revision=$(jq -er '.items[0].metadata.annotations["install.kaname.cloud/revision"]' <<< "$new_pod")
  fi
  stamp 'Both product revisions were ready and committed public API registrations while the pre-upgrade work recovered'
  pg_mixed_lock_state "$next_holder" "$next_key" true
  pg_mixed_lock_release "$next_holder"
  pg_mixed_rollout "$uid" "$product_image" "$revision" "$current_id"
  pg_wait 75 'the previous API pods to shut down after upgrade' pg_mixed_image_retired "$uid" "$previous_image"
  pg_mixed_account_create_preserved "$account_creates"
  pg_mixed_single_revision_reader "$uid" "$product_image" "$revision" "$current_id" "$project_verifier" "$previous_register" upgrade
  if [[ -n $target_fixture ]]; then
    target_workers=$(pg_mixed_account_binding_workers "$uid" "$product_image" "$revision" "$current_id")
    target_point_selector=$(pg_mixed_target_project_selector "$target_fixture" "$target_workers" target_v1       "$(jq -er '.generation' <<< "$target_full_selector")")
  fi
  if [[ -n $empty_account_oids ]]; then
    upgrade_account_ack=$(pg_mixed_account_binding_read "$uid" "$product_image" "$revision" \
      "$current_id" "$account_binding" "$(jq -er '.generation' <<< "$previous_account_ack")" upgrade)
  fi
  if [[ $managed == true ]]; then
    pg_mixed_active_delivery "$active_delivery"
  elif [[ -n $delivery_generation ]]; then
    pg_mixed_delivery_leased "$delivery_generation" true
    test "$(kn get deploy/kaname-api -o json | jq -er '.spec.template.metadata.annotations["install.kaname.cloud/revision"]')" != "$first_current_revision"
    stamp 'Delivery stayed pending during mixed readiness and activated in the approved initialization rollout after the previous Pods exited'
  fi
  pg_active_recovered pg_admin
  test "$(pg_recovery_snapshot pg_admin)" = "$recovery_before"
  endpoint=$(pg_mixed_ready_pod "$uid" "$product_image" | jq -er '.items[0].metadata.name')
  pg_recovery_resume "$run" "pod/$endpoint" pg_admin
  pg_recovery_cleanup pg_admin
  stamp 'The current release consumed the previous release recovery requests after its last pod exited'
  pg_admin 'SET ROLE kaname_migrator; ALTER SCHEMA kind_aa_fixture RENAME TO kind_aa_fixture_upgrade;' >/dev/null

  account_run=$run
  run=$(openssl rand -hex 6)
  pg_active_register_fixtures "$run"
  pg_wait 30 'pending current work before rollback' pg_active_stage "$run" 900
  pending=$(pg_active_pending pg_admin)
  endpoint=$(pg_mixed_ready_pod "$uid" "$product_image" | jq -er '.items[0].metadata.name')
  pg_recovery_stage "$run" "pod/$endpoint" pg_admin
  recovery_before=$(pg_recovery_snapshot pg_admin)
  if [[ -n $target_fixture ]]; then
    target_prior=$(pg_wait 30 'the target fixture ready to stage before the image rollback' \
      pg_mixed_target_project_stage "$target_binding")
  fi
  kn patch kanameinstallation/kaname --type=merge --patch "$(jq -cn --arg image "$previous_image" '{spec:{image:$image}}')"
  pg_mixed_rollout "$uid" "$previous_image" "$previous_sha" "$previous_id"
  pg_wait 75 'the current API pods to shut down after rollback' pg_mixed_image_retired "$uid" "$product_image"
  if [[ -n $target_fixture ]]; then
    pg_wait 75 'a new P8 includes the retained target fixture' \
      pg_mixed_target_project_resume "$target_binding" "$target_prior"
  fi
  pg_mixed_account_create_preserved "$account_creates"
  pg_mixed_api "$(pg_mixed_ready_pod "$uid" "$previous_image")"
  pg_mixed_recovery "$pending"
  test "$(pg_recovery_snapshot pg_admin)" = "$recovery_before"
  endpoint=$(pg_mixed_ready_pod "$uid" "$previous_image" | jq -er '.items[0].metadata.name')
  pg_recovery_resume "$run" "pod/$endpoint" pg_admin
  pg_recovery_cleanup pg_admin
  stamp 'The previous release consumed the current release recovery requests after rollback'
  if [[ -n $target_fixture ]]; then
    target_workers=$(pg_mixed_account_binding_workers "$uid" "$previous_image" "$previous_sha" "$previous_id")
    target_full_p8=$(pg_wait 75 'the target fixture in the previous release startup P8' \
      pg_mixed_target_project_p8 "$target_fixture" "$target_workers" scoped_v1 "$target_prior")
    pg_mixed_target_project_access "$endpoint" "$target_run" "$target_fixture" allowed
  fi
  pg_mixed_single_revision_reader "$uid" "$previous_image" "$previous_sha" "$previous_id" "$previous_verifier" "$current_register" rollback
  if [[ -n $empty_account_oids ]]; then
    rollback_account_ack=$(pg_mixed_account_binding_read "$uid" "$previous_image" "$previous_sha" \
      "$previous_id" "$account_binding" "$(jq -er '.generation' <<< "$upgrade_account_ack")" rollback "$previous_account_path")
    pg_mixed_account_binding_preserved "$account_run" "$account_grants" \
      "$previous_account_ack" "$upgrade_account_ack" "$rollback_account_ack"
  fi
  pg_verify_logins
  test "$(pg_mixed_database_identity)" = "$before"
  if [[ $managed == true ]]; then
    pg_mixed_active_delivery "$active_delivery"
  elif [[ -n $delivery_generation ]]; then
    pg_mixed_delivery_leased "$delivery_generation" false
  fi
  stamp 'The previous product served requests and recovered the current release work after an actual image rollback'

  if [[ -n $target_fixture ]]; then
    target_prior=$(pg_wait 30 'the target fixture ready to stage before image restoration' \
      pg_mixed_target_project_stage "$target_binding")
  fi
  kn patch kanameinstallation/kaname --type=json --patch '[{"op":"remove","path":"/spec/image"}]'
  pg_mixed_rollout "$uid" "$product_image" "$revision" "$current_id"
  pg_wait 75 'the previous API pods to shut down after restoration' pg_mixed_image_retired "$uid" "$previous_image"
  if [[ -n $target_fixture ]]; then
    pg_wait 75 'a new P8 includes the retained target fixture' \
      pg_mixed_target_project_resume "$target_binding" "$target_prior"
  fi
  pg_mixed_account_create_preserved "$account_creates"
  pg_mixed_single_revision_reader "$uid" "$product_image" "$revision" "$current_id" "$project_verifier" "$previous_register" restored
  if [[ -n $empty_account_oids ]]; then
    restored_account_ack=$(pg_mixed_account_binding_read "$uid" "$product_image" "$revision" \
      "$current_id" "$account_binding" "$(jq -er '.generation' <<< "$rollback_account_ack")" restored)
    pg_mixed_account_binding_preserved "$account_run" "$account_grants" \
      "$previous_account_ack" "$upgrade_account_ack" "$rollback_account_ack" "$restored_account_ack"
  fi
  stamp 'Both mixed-version Account.Create results retained their account generations and protected owner grants through upgrade, rollback and restoration'
  pg_active_recovered pg_admin
  test "$(pg_admin 'SELECT verified FROM kind_aa_fixture_upgrade.recovered;')" = t
  test "$(pg_mixed_database_identity)" = "$before"
  if [[ $managed == true ]]; then
    pg_mixed_active_delivery "$active_delivery"
    stamp 'Delivery and operation authorization stayed active through the mixed rollout, image rollback and restoration'
  elif [[ -n $delivery_generation ]]; then
    pg_mixed_delivery_leased "$delivery_generation" false
  fi
  pg_verify_migrations
  assert_no_installation_jobs "$uid"
  test "$(pg_invitation_certificate_catalog "$shared_schema" pg_admin)" = "$certificate_catalog"
  if [[ -n $empty_account_oids ]]; then
    test "$(pg_invitation_empty_account_catalog "$shared_schema" pg_admin)" = "$empty_account_oids"
    empty_account_fields=" binding_empty_account_acl=true empty_account_previous_only_${previous_verifier}_ack=true empty_account_upgrade_${project_verifier}_ack=true"
    empty_account_fields+=" empty_account_rollback_${previous_verifier}_ack=true empty_account_restored_${project_verifier}_ack=true empty_account_receipts_preserved=true"
  fi
  if [[ -n $projection_oids ]]; then
    test "$(pg_invitation_projection_catalog "$shared_schema" pg_admin)" = "$projection_oids"
    projection_fields=' binding_projection_acl=true'
  fi
  if [[ -n $target_fixture ]]; then
    target_workers=$(pg_mixed_account_binding_workers "$uid" "$product_image" "$revision" "$current_id")
    target_point_p8=$(pg_wait 75 'the target fixture in the current release startup P8' \
      pg_mixed_target_project_p8 "$target_fixture" "$target_workers" target_v1 "$target_prior")
    pg_mixed_target_project_preserved "$target_fixture" "$target_full_selector" "$target_point_selector" "$target_full_p8" "$target_point_p8"
    endpoint=$(pg_mixed_ready_pod "$uid" "$product_image" | jq -er '.items[0].metadata.name')
    pg_mixed_target_project_revoke "$endpoint" "$target_run" "$target_fixture"
    while IFS= read -r endpoint; do
      pg_mixed_target_project_access "$endpoint" "$target_run" "$target_fixture" denied
    done < <(jq -er 'keys[]' <<< "$target_workers")
    test "$(pg_invitation_target_project_catalog "$shared_schema" pg_admin)" = "$target_project_oids"
    target_project_fields=' binding_target_project_acl=true'
    stamp "S20b Kind cnpg mixed target project revision=$revision previous=$previous_sha schema_version=$shared_schema mixed_access=2 selector_full=true selector_target=true p8_full=true p8_target=true image_rollback=true target_project_acl=true"
  fi
  local mixed_ack="${previous_verifier}_ack=true"
  if [[ $previous_verifier != "$project_verifier" ]]; then mixed_ack+=" ${project_verifier}_ack=true"; fi
  stamp "C08 Kind cnpg mixed Account.Create revision=$revision previous=$previous_sha migration=20261228044317 schema_version=$shared_schema ready=2 committed=2 upgrade=2 rollback=2 restored=2 previous_only_${previous_verifier}_ack=true $mixed_ack upgrade_${project_verifier}_ack=true rollback_${previous_verifier}_ack=true restored_${project_verifier}_ack=true$empty_account_fields$projection_fields$target_project_fields"
)
