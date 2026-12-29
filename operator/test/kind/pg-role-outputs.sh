#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # product.sh and pg-invitation.sh supply the isolated Kind context.
# shellcheck disable=SC2034 # The shared migration, readiness and cleanup helpers read the scenario's local state.

readonly pg_role_output_previous=2d7ae94300e030918dad1be8dc3efdc233b9d366

pg_role_output_installation_preserved() {
  local history=$1 role_outputs=$2 review=${3:-}
  pg_invitation_preserved "$history" "$current_catalog" "$registration" "$carrier" current "$role_outputs" "$review" &&
    test "$(pg_invitation_identity)" = "$identity"
}

pg_role_output_down_bindings() {
  # These snapshots belong to this installation. The old and new bodies
  # of the account certificate exist at different schema boundaries.
  pg_invitation_down_suffix "$1" "$2" "$3" "$4" "$5" "$pg_invitation_retention" \
    "$transition_confirmation" "$transition_certificate" "$transition_certificate_previous" "${head_certificate:-}"
}

pg_role_output_start_binding_up() {
  # Queue a fresh holder before replacing the image. Its lock budget covers
  # the binding migrations independently of the earlier COMMIT and Down.
  pg_invitation_lock_start upgrade "$pg_lock_key" "$pg_lock_namespace" || return
  pg_wait 20 'the next INIT holder queued for the binding migrations' pg_invitation_lock_state upgrade "$pg_lock_key" "$pg_lock_namespace" false || return
  pg_invitation_release up-init || return
  pg_wait 20 'the INIT barrier for the binding migrations' pg_invitation_lock_state upgrade "$pg_lock_key" "$pg_lock_namespace" true || return
  pg_invitation_patch_image "$product_image" || return
  pg_wait 90 'the candidate initializer held at INIT for the binding migrations' pg_invitation_initializer "$product_image" "$pg_lock_key" false
}

pg_role_output_observe_up() {
  local versions=$1 role_outputs=$2 review=${3:-} schema=${1##*$'\n'} boundary
  pg_invitation_applied "$versions" || return
  latest_history=$(pg_invitation_history) || return
  boundary=$(jq -er '.[-1].version_id' <<< "$transition_history") || return
  test "$(jq -ce --argjson version "$boundary" 'map(select(.version_id <= $version))' <<< "$latest_history")" = "$transition_history" || return
  pg_role_output_installation_preserved "$latest_history" "$role_outputs" "$review" || return
  if (( schema >= pg_invitation_binding_confirmation )); then
    test "$(pg_invitation_confirmation_catalog "$schema" pg_invitation_admin)" = "$transition_confirmation" || return
    head_certificate=$(pg_invitation_certificate_catalog_at_head "$schema" \
      "${transition_certificate:-$transition_certificate_previous}" pg_invitation_admin) || return
  fi
  if (( schema >= pg_invitation_empty_account )); then
    pg_invitation_empty_account_catalog "$schema" pg_invitation_admin >/dev/null || return
  fi
  if (( schema >= pg_invitation_projection )); then
    pg_invitation_projection_catalog "$schema" pg_invitation_admin >/dev/null || return
  fi
  if (( schema == pg_invitation_target_project )); then
    pg_invitation_target_project_catalog "$schema" pg_invitation_admin >/dev/null || return
  fi
  if (( schema >= pg_invitation_operation )); then
    if [[ -z $suffix_reference ]]; then
      pg_invitation_operation_suffix_catalog_matches "$schema" pg_invitation_admin capture || return
    elif [[ $review == true ]]; then
      # The second Up recreates the private SIEM helper from 209.
      pg_invitation_operation_suffix_catalog_matches "$schema" pg_invitation_admin reapply || return
    else
      pg_invitation_operation_suffix_catalog_matches "$schema" pg_invitation_admin || return
    fi
  fi
}

pg_role_output_finish_up() {
  local versions=$1 role_outputs=$2 old_image=$3 schema=${1##*$'\n'}
  local pending_protocol pending_certificate pending_history review=''
  if (( schema >= pg_invitation_operation )); then
    # Arm AUTH just before releasing the fresh INIT holder. The initializer
    # applies the operation migration and any successors under INIT, then waits at AUTH.
    pg_invitation_lock_start return-auth "$pg_mixed_authority_key" "$pg_lock_namespace" || return
    pg_wait 20 'the AUTH barrier for the operation migration' pg_invitation_lock_state return-auth "$pg_mixed_authority_key" "$pg_lock_namespace" true || return
  fi
  pg_invitation_lock_state upgrade "$pg_lock_key" "$pg_lock_namespace" true || return
  pg_invitation_release upgrade || return
  if (( schema >= pg_invitation_operation )); then
    pg_wait 130 'the operation migration committed and the initializer waiting at AUTH' \
      pg_invitation_initializer "$product_image" "$pg_mixed_authority_key" false || return
    pg_role_output_observe_up "$versions" "$role_outputs" true || return
    pending_certificate=$head_certificate
    pending_history=$latest_history
    pending_protocol=$(pg_invitation_operation_protocol true) || return
    if [[ -n $operation_protocol ]]; then
      jq -e --argjson previous "$operation_protocol" '.epoch!=$previous.epoch and .instance!=$previous.instance' \
        <<< "$pending_protocol" >/dev/null || return
    fi
    pg_invitation_lock_state return-auth "$pg_mixed_authority_key" "$pg_lock_namespace" true || return
    pg_invitation_release return-auth || return
    pg_invitation_confirm_operation "$old_image" "$pending_protocol" || return
    review=false
  fi
  pg_invitation_rollout "$product_image" "$revision" || return
  pg_wait 75 'the former 202 replicas retiring after Up' pg_mixed_image_retired "$invitation_uid" "$old_image" || return
  pg_role_output_observe_up "$versions" "$role_outputs" "$review" || return
  if (( schema >= pg_invitation_operation )); then
    test "$head_certificate" = "$pending_certificate" && test "$latest_history" = "$pending_history" &&
      test "$(pg_invitation_operation_protocol false)" = "$pending_protocol" || return
    operation_protocol=$pending_protocol
  fi
}

pg_role_output_original_login() (
  local pod=$1 email=$2 run=$3 legacy_mailbox active
  local -a forwards=()
  trap cleanup_forwards EXIT
  forward kaname-ci-mail 8025 || return
  legacy_mailbox="http://127.0.0.1:$forward_port"
  pg_signing_seed_client pg_invitation_admin "$run" || return
  pg_signing_http register "$pod" "$pod" '' "$pg_invitation_name" "$invitation_dir" \
    "$invitation_dir/pki" "$run" "$email" "$legacy_mailbox" pg_invitation_admin || return
  pg_wait 45 'the original user verification email' pg_legacy_mail_received "$email" 1 || return
  active=$(pg_signing_active pg_invitation_admin) || return
  pg_signing_http previous "$pod" "$pod" "$active" "$pg_invitation_name" "$invitation_dir" \
    "$invitation_dir/pki" "$run" "$email" "$legacy_mailbox" pg_invitation_admin
)

pg_role_output_original_get() {
  local port=$1 path=$2 status host=kaname.example.test response="$invitation_dir/original-response.json"
  # Pass the OAuth bearer through curl's private stdin, outside command arguments and logs.
  status=$(jq -er '
    .token | strings | select(test("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$")) |
    "header = \"Authorization: Bearer \(.)\""
  ' "$invitation_dir/k07-issue.json" |
    curl --disable --config - --silent --show-error --max-time 10 \
      --cacert "$invitation_dir/pki/ca.crt" --noproxy "$host" \
      --resolve "$host:$port:127.0.0.1" --header 'Accept: application/json' \
      --output "$response" --write-out '%{http_code}' "https://$host:$port$path") || return
  [[ $status == 200 ]] || return
  jq -ce 'objects' "$response"
}

pg_role_output_original_resource() {
  local port=$1 email=$2 requester user account resource
  requester=$(pg_role_output_original_get "$port" /iam/v1/me |
    jq -ce --arg email "$email" '
      select(.email == $email and (.userId | test("^usr[a-z0-9]{17}$")) and .subject == ("user:" + .userId)) |
      [.accounts[] | select((.roles | index("owner")) != null) | .accountId] as $owned |
      select(($owned | length) == 1 and ($owned[0] | test("^acc[a-z0-9]{17}$"))) |
      {userId, account: $owned[0]}') || return
  account=$(jq -er '.account' <<< "$requester") || return
  user=$(jq -er '.userId' <<< "$requester") || return
  resource=$(pg_role_output_original_get "$port" "/iam/v1/accounts/$account" |
    jq -ce --arg account "$account" --arg user "$user" '
      select(.id == $account and .ownerUserId == $user and (.name | strings | length > 0)) |
      {id,name,ownerUserId}') || return
  jq -nc --argjson requester "$requester" --argjson resource "$resource" '{requester:$requester,resource:$resource}'
}

pg_verify_role_output_upgrade() (
  [[ $scenario == cnpg ]]
  assert_kind_context
  local old_sha=${KANAME_ROLE_OUTPUT_PRODUCT_SHA:?} old_image=${KANAME_ROLE_OUTPUT_PRODUCT_IMAGE:?}
  [[ $old_sha == "$pg_role_output_previous" && $old_sha != "$revision" && $old_image == "kaname:$old_sha" ]]
  local versions retained_versions role_output_versions schema migration="${pg_invitation_role_output}_role_output_reservation"
  versions=$(pg_invitation_versions "$revision")
  pg_invitation_verify_versions "$versions"
  schema=${versions##*$'\n'}
  (( schema >= pg_invitation_role_output ))
  retained_versions=$(head -n 202 <<< "$versions")
  role_output_versions=$(head -n 203 <<< "$versions")

  local previous_history previous_catalog current_catalog registration carrier identity debt
  local after_history after_catalog latest_history reapplied_catalog reapplied_history
  local transition_history transition_confirmation transition_certificate_previous transition_certificate
  local first_confirmation first_certificate_198 first_certificate_199 first_head_certificate
  local operation_protocol='' head_certificate='' suffix_reference=''
  local first_empty_account_oids='' empty_account_fields=''
  local first_projection_oids='' projection_fields=''
  local old_id new_id mixed_old mixed_new old_peer new_peer old_process new_process old_port new_port
  local rollback_image=$product_image rollback_sha=$revision rollback_image_id operation_down_fields=''
  local original_email original_resource pod port
  local -a invitation_old_pods invitation_old_processes invitation_old_ports original_rest_ports=()
  # shellcheck disable=SC2034 # forward and cleanup_forwards use the local array.
  local -a forwards=()
  invitation_lock_pids=()
  invitation_run=$(openssl rand -hex 6)
  pg_invitation_name=$(pg_invitation_installation_name "$invitation_run")
  invitation_primary='' invitation_dir='' invitation_tool_pod=''
  invitation_up_pid='' invitation_barrier_active=false
  trap pg_invitation_cleanup EXIT
  trap 'printf "Role output transition failed at line %d after %ds\n" "$LINENO" "$SECONDS" >&2' ERR
  invitation_dir=$(mktemp -d "$work/pg-role-outputs.XXXXXXXX")

  pg_invitation_create_installation "$old_image" "$old_sha"
  old_id=$(kn get "kanameinstallation/$pg_invitation_name" -o 'jsonpath={.status.image}')
  pg_invitation_applied "$retained_versions"
  previous_history=$(pg_invitation_history)
  previous_catalog=$(pg_invitation_role_output_catalog pg_invitation_admin)
  pg_invitation_role_output_catalog_matches "$pg_invitation_retention" <<< "$previous_catalog"
  current_catalog=$(pg_invitation_catalog pg_invitation_admin)
  registration=$(pg_invitation_registration_catalog pg_invitation_admin)
  carrier=$(pg_invitation_carrier_catalog pg_invitation_admin)
  identity=$(pg_invitation_identity)
  pg_invitation_seed_debt
  debt=$(pg_invitation_debt)
  pg_invitation_prepare_tls "$pg_invitation_name" "$invitation_dir/pki"

  pg_invitation_capture_old "$old_image"
  pg_wait 25 'the original 202 replicas serving on the retention schema' pg_invitation_probe_old 200
  original_email="kind-role-$invitation_run-original@kaname.example.test"
  pg_role_output_original_login "${invitation_old_pods[0]}" "$original_email" "$invitation_run"
  for pod in "${invitation_old_pods[@]}"; do
    forward "pod/$pod" 9098
    original_rest_ports+=("$forward_port")
  done
  original_resource=$(pg_role_output_original_resource "${original_rest_ports[0]}" "$original_email")
  test "$(pg_role_output_original_resource "${original_rest_ports[1]}" "$original_email")" = "$original_resource"
  pg_invitation_probe_old 200

  invitation_tool_pod="$pg_invitation_name-migrator"
  pg_invitation_migrator_pod
  pg_invitation_lock_start up-init "$pg_lock_key" "$pg_lock_namespace"
  pg_wait 20 'the INIT barrier for the exact role output transition' pg_invitation_lock_state up-init "$pg_lock_key" "$pg_lock_namespace" true
  invitation_barrier_active=true
  pg_invitation_commit_barrier_install "$pg_invitation_role_output"
  pg_invitation_lock_start commit "$pg_invitation_commit_key" "$pg_lock_namespace"
  pg_wait 20 'the role output COMMIT barrier' pg_invitation_lock_state commit "$pg_invitation_commit_key" "$pg_lock_namespace" true
  pg_invitation_migrate up "$pg_invitation_role_output" 120s &
  invitation_up_pid=$!
  pg_invitation_observe_commit "$pg_invitation_role_output" pg_invitation_role_output_catalog
  if wait "$invitation_up_pid"; then
    printf 'Role output Up committed after its COMMIT was canceled\n' >&2
    return 1
  fi
  invitation_up_pid=''
  pg_invitation_up_canceled "$invitation_dir/up.log" "$migration"
  pg_invitation_lock_state commit "$pg_invitation_commit_key" "$pg_lock_namespace" true
  pg_invitation_probe_old 200
  pg_role_output_installation_preserved "$previous_history" "$previous_catalog"
  pg_invitation_release commit
  pg_invitation_commit_barrier_remove
  invitation_barrier_active=false

  pg_invitation_migrate up "$pg_invitation_role_output" 120s
  pg_invitation_applied "$role_output_versions"
  after_history=$(pg_invitation_history)
  after_catalog=$(pg_invitation_role_output_catalog pg_invitation_admin)
  pg_invitation_role_output_catalog_matches "$pg_invitation_role_output" <<< "$after_catalog"
  test "$(jq -c --argjson version "$pg_invitation_retention" 'map(select(.version_id <= $version))' <<< "$after_history")" = "$previous_history"
  test "$(jq -cS '._authority_role_gen1_outputs_v1 | del(.body)' <<< "$after_catalog")" = \
    "$(jq -cS '._authority_role_gen1_outputs_v1 | del(.body)' <<< "$previous_catalog")"
  pg_wait 35 'both unchanged 202 processes live but withdrawn on the role output schema' pg_invitation_probe_old 503
  pg_role_output_installation_preserved "$after_history" "$after_catalog"

  # Retain the same two old processes throughout the first downgrade and show
  # that their endpoints return as soon as their supported schema is restored.
  pg_invitation_migrate down "$pg_invitation_retention" 20s
  pg_invitation_applied "$retained_versions"
  pg_role_output_installation_preserved "$previous_history" "$previous_catalog"
  pg_wait 35 'both unchanged 202 processes serving again on the retention schema' pg_invitation_probe_old 200
  for port in "${original_rest_ports[@]}"; do
    test "$(pg_role_output_original_resource "$port" "$original_email")" = "$original_resource"
  done
  pg_invitation_probe_old 200
  stamp 'Both original replicas served the same authenticated account after the role output rollback'
  rm -f -- "$invitation_dir/k07-issue.json"

  pg_invitation_migrate up "$pg_invitation_role_output" 120s
  pg_invitation_applied "$role_output_versions"
  reapplied_history=$(pg_invitation_history)
  reapplied_catalog=$(pg_invitation_role_output_catalog pg_invitation_admin)
  pg_invitation_role_output_reapplied "$reapplied_catalog" "$after_catalog"
  test "$(jq -c --argjson version "$pg_invitation_retention" 'map(select(.version_id <= $version))' <<< "$reapplied_history")" = "$previous_history"
  pg_role_output_installation_preserved "$reapplied_history" "$reapplied_catalog"
  pg_wait 35 'both 202 processes withdrawing again after repeat Up' pg_invitation_probe_old 503
  pg_role_output_start_binding_up
  pg_invitation_up_binding_suffix "$versions" "$reapplied_history" "$registration" "$carrier" "$reapplied_catalog"
  pg_role_output_finish_up "$versions" "$reapplied_catalog" "$old_image"
  first_confirmation=$transition_confirmation
  first_certificate_198=$transition_certificate_previous
  first_certificate_199=$transition_certificate
  first_head_certificate=$head_certificate
  if (( schema >= pg_invitation_empty_account )); then
    first_empty_account_oids=$(pg_invitation_empty_account_catalog "$schema" pg_invitation_admin)
  fi
  if (( schema >= pg_invitation_projection )); then
    first_projection_oids=$(pg_invitation_projection_catalog "$schema" pg_invitation_admin)
  fi
  local first_target_project_oids='' target_project_fields=''
  if (( schema == pg_invitation_target_project )); then
    first_target_project_oids=$(pg_invitation_target_project_catalog "$schema" pg_invitation_admin)
  fi
  new_id=$(kn get "kanameinstallation/$pg_invitation_name" -o 'jsonpath={.status.image}')
  [[ -n $old_id && -n $new_id && $old_id != "$new_id" ]]
  rollback_image_id=$new_id
  pg_invitation_lock_start init "$pg_lock_key" "$pg_lock_namespace"
  pg_wait 20 'the INIT barrier for the candidate rollback' pg_invitation_lock_state init "$pg_lock_key" "$pg_lock_namespace" true
  if (( schema >= pg_invitation_operation )); then
    pg_operation_begin_down
  else
    kn patch "kanameinstallation/$pg_invitation_name" --type=merge -p '{"spec":{"restartToken":"role-output-before-down"}}' >/dev/null
    pg_wait 90 'the candidate initializer held for rollback' pg_invitation_initializer "$product_image" "$pg_lock_key" false
  fi
  pg_role_output_down_bindings "$versions" "$latest_history" "$registration" "$carrier" "$reapplied_catalog"
  if [[ -n $first_projection_oids ]]; then
    pg_invitation_projection_catalog "$pg_invitation_role_output" pg_invitation_admin >/dev/null
  fi
  if (( schema >= pg_invitation_operation )); then
    test "$rollback_image" = "$(pg_operation_previous_image)"
    operation_down_fields=" operation_previous=$rollback_sha operation_down_ready=503 operation_down_live=200 operation_down_worker=down operation_down_endpoints=0 operation_return_ready=2"
  fi
  pg_invitation_down_step "$migration" "$pg_invitation_retention" \
    "$reapplied_history" "$registration" "$carrier" "$pg_invitation_retention" current "$reapplied_catalog"
  pg_invitation_applied "$retained_versions"
  pg_role_output_installation_preserved "$previous_history" "$previous_catalog"

  pg_invitation_lock_start return-auth "$pg_mixed_authority_key" "$pg_lock_namespace"
  pg_wait 20 'the AUTH barrier for the 202 return' pg_invitation_lock_state return-auth "$pg_mixed_authority_key" "$pg_lock_namespace" true
  pg_invitation_patch_image "$old_image"
  pg_wait 90 'only the returning 202 initializer waiting for INIT' pg_invitation_return_waiting "$old_image"
  pg_invitation_release init
  pg_wait 90 'the 202 initializer holding INIT while waiting for AUTH' pg_invitation_initializer "$old_image" "$pg_mixed_authority_key" false
  pg_invitation_lock_start next-init "$pg_lock_key" "$pg_lock_namespace"
  pg_wait 20 'the next INIT barrier for the mixed role output pair' pg_invitation_lock_state next-init "$pg_lock_key" "$pg_lock_namespace" false
  pg_invitation_release return-auth
  pg_wait 90 'both real builds serving together on the retention schema' pg_mixed_ready_pair "$invitation_uid" "$old_image" "$rollback_image"
  pg_wait 90 'the second 202 initializer kept behind the mixed pair' pg_invitation_initializer "$old_image" "$pg_lock_key" false
  mixed_old=$(pg_mixed_ready_pod "$invitation_uid" "$old_image")
  mixed_new=$(pg_mixed_ready_pod "$invitation_uid" "$rollback_image")
  pg_mixed_assert_pods "$old_image" 1 "$mixed_old" "$old_id" "$old_sha" "$pg_invitation_name"
  pg_mixed_assert_pods "$rollback_image" 1 "$mixed_new" "$rollback_image_id" "$rollback_sha" "$pg_invitation_name"
  old_peer=$(jq -er '.items[0].metadata.name' <<< "$mixed_old")
  new_peer=$(jq -er '.items[0].metadata.name' <<< "$mixed_new")
  old_process=$(pg_invitation_process "$old_peer")
  new_process=$(pg_invitation_process "$new_peer")
  forward "pod/$old_peer" 9095; old_port=$forward_port
  forward "pod/$new_peer" 9095; new_port=$forward_port
  pg_invitation_probe "$old_peer" "$old_process" "$old_port" 200
  pg_invitation_probe "$new_peer" "$new_process" "$new_port" 200
  pg_invitation_lock_state next-init "$pg_lock_key" "$pg_lock_namespace" true
  pg_invitation_applied "$retained_versions"
  pg_invitation_journey "$old_peer" "$new_peer" "$invitation_dir/pki" pg_invitation_admin current role-output
  pg_invitation_applied "$retained_versions"
  pg_invitation_lock_state next-init "$pg_lock_key" "$pg_lock_namespace" true
  pg_invitation_probe "$old_peer" "$old_process" "$old_port" 200
  pg_invitation_probe "$new_peer" "$new_process" "$new_port" 200
  pg_role_output_installation_preserved "$previous_history" "$previous_catalog"
  pg_invitation_release next-init
  pg_invitation_rollout "$old_image" "$old_sha"
  pg_wait 75 'the candidate retiring after the 202 return' pg_mixed_image_retired "$invitation_uid" "$rollback_image"

  pg_invitation_lock_start up-init "$pg_lock_key" "$pg_lock_namespace"
  pg_wait 20 'the INIT barrier before the final 203 reapplication' pg_invitation_lock_state up-init "$pg_lock_key" "$pg_lock_namespace" true
  pg_invitation_migrate up "$pg_invitation_role_output" 120s
  pg_invitation_applied "$role_output_versions"
  reapplied_history=$(pg_invitation_history)
  reapplied_catalog=$(pg_invitation_role_output_catalog pg_invitation_admin)
  pg_invitation_role_output_reapplied "$reapplied_catalog" "$after_catalog"
  test "$(jq -c --argjson version "$pg_invitation_retention" 'map(select(.version_id <= $version))' <<< "$reapplied_history")" = "$previous_history"
  pg_role_output_installation_preserved "$reapplied_history" "$reapplied_catalog"
  pg_role_output_start_binding_up
  pg_invitation_up_binding_suffix "$versions" "$reapplied_history" "$registration" "$carrier" "$reapplied_catalog"
  if (( schema >= pg_invitation_binding_confirmation )); then
    pg_invitation_confirmation_catalog_reapplied "$transition_confirmation" "$first_confirmation"
    test "$transition_certificate_previous" = "$first_certificate_198"
    test "$transition_certificate" = "$first_certificate_199"
  fi
  pg_role_output_finish_up "$versions" "$reapplied_catalog" "$old_image"
  test "$head_certificate" = "$first_head_certificate"
  # A newly queued role can occupy authority during reconciliation. Exercise
  # the current schema after the final Up, outside the controlled Down.
  new_peer=$(pg_mixed_ready_pod "$invitation_uid" "$product_image" | jq -er '.items[0].metadata.name')
  pg_invitation_journey "$new_peer" "$new_peer" "$invitation_dir/pki" pg_invitation_admin current role-output
  pg_invitation_applied "$versions"
  if (( schema >= pg_invitation_operation )); then
    test "$(pg_invitation_operation_protocol false)" = "$operation_protocol"
    pg_role_output_installation_preserved "$latest_history" "$reapplied_catalog" false
  fi
  if (( schema >= pg_invitation_empty_account )); then
    local restored_empty_account_oids
    restored_empty_account_oids=$(pg_invitation_empty_account_catalog "$schema" pg_invitation_admin)
    pg_invitation_empty_account_recreated "$first_empty_account_oids" "$restored_empty_account_oids"
    empty_account_fields=' binding_empty_account_removed=true binding_empty_account_restored=true'
  fi
  if [[ -n $first_projection_oids ]]; then
    local restored_projection_oids
    restored_projection_oids=$(pg_invitation_projection_catalog "$schema" pg_invitation_admin)
    pg_invitation_projection_recreated "$first_projection_oids" "$restored_projection_oids"
    projection_fields=' binding_projection_removed=true binding_projection_restored=true'
  fi
  if [[ -n $first_target_project_oids ]]; then
    local restored_target_project_oids
    restored_target_project_oids=$(pg_invitation_target_project_catalog "$schema" pg_invitation_admin)
    pg_invitation_empty_account_recreated "$first_target_project_oids" "$restored_target_project_oids"
    target_project_fields=' binding_target_project_removed=true binding_target_project_restored=true'
  fi
  assert_no_installation_jobs "$invitation_uid"
  kn delete "kanameinstallation/$pg_invitation_name" --timeout=2m >/dev/null
  stamp "I04 Kind cnpg role output rollout revision=$revision previous=$old_sha schema_version=$schema transition=202,203,202,203 pre_commit_ready=200 canceled_ready=200 committed_ready=503 committed_live=200 committed_endpoint=false restored_ready=200 same_process=true mixed_ready=2 busy=55P03 role_create=true role_update=true peer_read=true catalog_ledger_debt_preserved=true$operation_down_fields$empty_account_fields$projection_fields$target_project_fields"
)
