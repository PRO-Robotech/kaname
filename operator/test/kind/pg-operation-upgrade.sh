#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # Sourced with pg-invitation.sh in the disposable CNPG scenario.
# shellcheck disable=SC2034 # The transition helpers share the enclosing scenario's locals.

pg_operation_previous_image() {
  [[ ${KANAME_OPERATION_PRODUCT_SHA:-} == "$pg_operation_previous" && $pg_operation_previous != "$revision" ]] || return 1
  printf 'kaname:%s\n' "$pg_operation_previous"
}

# Check the pre-208 catalog via the system catalogs. A SELECT on operations
# or delivery_protocol would instead wait on the uncommitted DDL.
pg_operation_prior_catalog() {
  local runner=$1
  "$runner" "SELECT count(*) FROM pg_catalog.pg_attribute a
    JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
    JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='kaname' AND a.attnum>0 AND NOT a.attisdropped
      AND ((c.relname='delivery_protocol' AND a.attname LIKE 'operation\_%') OR
           (c.relname='operations' AND a.attname LIKE 'execution\_%') OR
           c.relname='operation_execution_instance');"
}

pg_operation_nowait_refusal() {
  pg_operation_nowait_relation "$@" >/dev/null
}

# PG16 can include the explicitly named schema in a NOWAIT refusal. Check
# the pair before reducing it to a diagnostic label. The exact statement
# below still decides whether the transition may retry.
pg_operation_lock_label() {
  local name=${1##*.} schema
  case "$name" in
    operations|delivery_protocol|operation_admissions|resource_mirror|operation_live_instances|\
    audit_outbox|audit_outbox_sink_deliveries|workload_siem_budget) schema=kaname ;;
    operation_transfer_receipt) schema=kaname_reconcile ;;
    creation) schema=kaname_bootstrap ;;
    goose_db_version) schema='' ;;
    *) return 1 ;;
  esac
  [[ $1 == "$name" || ( -n $schema && $1 == "$schema.$name" ) ]] || return 1
  printf '%s\n' "$name"
}

pg_operation_nowait_relation() {
  local log=$1 direction=$2 migration=${3:-${pg_invitation_operation}_operation_execution} diagnostic statement relation
  local prefix="Error: ERROR $migration.sql: failed to run SQL migration: failed to execute SQL query "
  local suffix='^"([^"]+)": ERROR: could not obtain lock on relation "([a-z_.]+)" \(SQLSTATE 55P03\)$'
  diagnostic=$(grep '^Error: ' "$log") || return
  [[ $diagnostic == "$prefix"* && $diagnostic != *$'\n'* ]] || return 1
  [[ ${diagnostic#"$prefix"} =~ $suffix ]] || return 1
  statement=${BASH_REMATCH[1]%'\n'}
  relation=$(pg_operation_lock_label "${BASH_REMATCH[2]}") || return 1
  # The catalog-only rollbacks cannot emit locks for admissions or live instances.
  if [[ $migration == "${pg_invitation_target_project:-}_binding_target_project" ||
        $migration == "${pg_invitation_empty_account:-}_binding_empty_account" ||
        $migration == "${pg_invitation_projection:-}_binding_project_projection" ]]; then
    [[ $direction == down ]] || return 1
    case "$relation" in
      operations|delivery_protocol) [[ $statement != 'LOCK TABLE ONLY '* ]] || return 1 ;;
      goose_db_version|operation_transfer_receipt) ;;
      *) return 1 ;;
    esac
  fi
  # Match the exact pre-DDL LOCK and the relation mentioned in its error.
  case "$direction:$statement" in
    'up:LOCK TABLE ONLY kaname.operations, ONLY kaname.delivery_protocol IN ACCESS EXCLUSIVE MODE NOWAIT;'|\
    'down:LOCK TABLE ONLY kaname.operations, ONLY kaname.delivery_protocol IN ACCESS EXCLUSIVE MODE NOWAIT;'|\
    'down:LOCK TABLE kaname.operations, kaname.delivery_protocol IN ACCESS EXCLUSIVE MODE NOWAIT;')
      [[ $relation == operations || $relation == delivery_protocol ]] || return 1 ;;
    'down:LOCK TABLE kaname.operations, kaname.delivery_protocol, kaname.audit_outbox, kaname.audit_outbox_sink_deliveries, kaname.workload_siem_budget IN ACCESS EXCLUSIVE MODE NOWAIT;')
      [[ $migration == "${pg_invitation_registration_siem}_registration_siem" &&
        $relation =~ ^(operations|delivery_protocol|audit_outbox|audit_outbox_sink_deliveries|workload_siem_budget)$ ]] || return 1 ;;
    'down:LOCK TABLE goose_db_version IN EXCLUSIVE MODE NOWAIT;') [[ $relation == goose_db_version ]] || return 1 ;;
    'down:LOCK TABLE ONLY kaname_reconcile.operation_transfer_receipt IN ACCESS EXCLUSIVE MODE NOWAIT;')
      [[ $relation == operation_transfer_receipt ]] || return 1 ;;
    'down:LOCK TABLE ONLY kaname.operation_admissions, ONLY kaname.resource_mirror IN ACCESS EXCLUSIVE MODE NOWAIT;')
      [[ $relation == operation_admissions || $relation == resource_mirror ]] || return 1 ;;
    'down:LOCK TABLE ONLY kaname.operation_live_instances IN EXCLUSIVE MODE NOWAIT;')
      [[ $relation == operation_live_instances ]] || return 1 ;;
    *) return 1 ;;
  esac
  printf '%s\n' "$relation"
}

pg_operation_down_lock_context() {
  local log=$1 relation diagnostic
  if relation=$(pg_operation_nowait_relation "$log" down); then
    printf 'preflight_relation=%s' "$relation"
    return
  fi

  # A relation named in a different statement is diagnostic only. Emit
  # names from the migration and its bootstrap check without logging SQL.
  local suffix=': ERROR: could not obtain lock on relation "([a-z_.]+)" \(SQLSTATE 55P03\)$'
  diagnostic=$(grep '^Error: ' "$log") || return
  [[ $diagnostic != *$'\n'* && $diagnostic =~ $suffix ]] || return 1
  relation=$(pg_operation_lock_label "${BASH_REMATCH[1]}") || relation=other
  printf 'unclassified_relation=%s' "$relation"
}

pg_operation_predecessor_preserved() {
  local history=$1
  test "$(pg_invitation_history)" = "$history" &&
    test "$(pg_operation_prior_catalog pg_invitation_admin)" = 0 &&
    test "$(pg_invitation_certificate_catalog "$pg_invitation_binding_certificate" pg_invitation_admin)" = "$transition_certificate" &&
    pg_invitation_debt_matches
}

pg_operation_wait_for_commit_or_exit() {
  local deadline=$1 now poll_deadline
  while kill -0 "$invitation_up_pid" 2>/dev/null; do
    now=${EPOCHREALTIME//[.,]/}
    (( now < deadline )) || return 1
    poll_deadline=$((now + 5000000))
    if (( poll_deadline > deadline )); then poll_deadline=$deadline; fi
    if invitation_sql_deadline=$poll_deadline pg_invitation_commit_waiting; then
      pg_invitation_remaining_timeout "$deadline" >/dev/null
      return
    fi
    sleep 0.2
  done
  return 2
}

pg_operation_reach_commit() {
  local history=$1 started=${EPOCHREALTIME//[.,]/} commit_deadline migrate_deadline budget observed status
  commit_deadline=$((started + 20000000))
  migrate_deadline=$((started + 120000000))
  while pg_invitation_remaining_timeout "$commit_deadline" >/dev/null; do
    budget=$(pg_invitation_remaining_timeout "$migrate_deadline") || return
    pg_invitation_migrate up "$pg_invitation_operation" "$budget" &
    invitation_up_pid=$!
    if pg_operation_wait_for_commit_or_exit "$commit_deadline"; then return 0; else observed=$?; fi
    [[ $observed == 2 ]] || break
    status=0
    wait "$invitation_up_pid" || status=$?
    invitation_up_pid=''
    if [[ $status != 1 ]] || ! pg_operation_nowait_refusal "$invitation_dir/up.log" up; then
      printf 'Operation Up exited without reaching the COMMIT barrier\n' >&2
      return 1
    fi
    pg_invitation_remaining_timeout "$commit_deadline" >/dev/null || break
    invitation_sql_deadline=$commit_deadline pg_operation_predecessor_preserved "$history" || return
    invitation_sql_deadline=$commit_deadline \
      pg_invitation_lock_state commit "$pg_invitation_commit_key" "$pg_lock_namespace" true || return
  done
  printf 'Operation Up did not reach the COMMIT barrier within 20s\n' >&2
  return 1
}

# Keep the 207 pair in service for the failed COMMIT and through the next
# successful Up. The operator's initializer commits operation execution with the
# installation binding. The owner CLI here must roll back at its barrier.
pg_operation_cancel_upgrade() {
  local previous_history=$transition_history previous_catalog=0 status=0
  local migration="${pg_invitation_operation}_operation_execution"
  pg_operation_predecessor_preserved "$previous_history" || return
  invitation_barrier_active=true
  pg_invitation_commit_barrier_install "$pg_invitation_operation" || return
  pg_invitation_lock_start commit "$pg_invitation_commit_key" "$pg_lock_namespace" || return
  pg_wait 20 'the 208 COMMIT barrier' pg_invitation_lock_state commit "$pg_invitation_commit_key" "$pg_lock_namespace" true || return
  pg_operation_reach_commit "$previous_history" || return
  pg_invitation_observe_commit "$pg_invitation_operation" pg_operation_prior_catalog observed || return
  wait "$invitation_up_pid" || status=$?
  invitation_up_pid=''
  if [[ $status == 0 ]]; then
    printf 'Operation Up committed despite the cancellation barrier\n' >&2
    return 1
  fi
  [[ $status == 1 ]] || return 1
  pg_invitation_up_canceled "$invitation_dir/up.log" "$migration" || return
  pg_invitation_lock_state commit "$pg_invitation_commit_key" "$pg_lock_namespace" true || return
  pg_invitation_probe_old 200 || return
  pg_operation_predecessor_preserved "$previous_history" || return
  pg_invitation_release commit || return
  pg_invitation_commit_barrier_remove || return
  invitation_barrier_active=false
}

pg_operation_start_upgrade() {
  local predecessor=$1
  test "$predecessor" = "$(pg_operation_previous_image)" || return
  pg_invitation_release upgrade || return
  pg_invitation_release up-init || return
  pg_invitation_rollout "$predecessor" "$pg_operation_previous" || return
  pg_wait 75 'the invitation predecessor to retire on 207' pg_mixed_image_retired "$invitation_uid" "$old_image" || return
  pg_invitation_capture_old "$predecessor" || return
  pg_wait 25 'the two 207 processes serving before Up' pg_invitation_probe_old 200 || return
  pg_invitation_lock_start up-init "$pg_lock_key" "$pg_lock_namespace" || return
  pg_wait 20 'the INIT barrier before operation Up' pg_invitation_lock_state up-init "$pg_lock_key" "$pg_lock_namespace" true || return
  pg_operation_cancel_upgrade || return
  pg_invitation_lock_start upgrade "$pg_mixed_authority_key" "$pg_lock_namespace" || return
  pg_wait 20 'the AUTH barrier after operation Up' pg_invitation_lock_state upgrade "$pg_mixed_authority_key" "$pg_lock_namespace" true || return
  pg_invitation_patch_image "$product_image" || return
  pg_wait 90 'the candidate initializer before the committed Up' pg_invitation_initializer "$product_image" "$pg_lock_key" false || return
  pg_invitation_probe_old 200
}

# Start only the intended 207 initializer behind INIT while both candidate
# pods are still Ready. A blocked surge pod could otherwise outlive the
# old ReplicaSet when both candidate endpoints are withdrawn together.
pg_operation_begin_down() {
  local previous
  previous=$(pg_operation_previous_image) || return
  pg_invitation_capture_old "$product_image" || return
  pg_invitation_probe_old 200 || return
  pg_invitation_lock_state init "$pg_lock_key" "$pg_lock_namespace" true || return
  pg_invitation_patch_image "$previous" || return
  pg_wait 90 'only the 207 initializer queued for INIT' pg_invitation_return_waiting "$previous" || return
  pg_invitation_probe_old 200 || return
  rollback_image=$previous
}

# Return to an actual 207 build before any additional Down. A process with
# operation execution enabled cannot remain ready without the worker schema.
pg_operation_return_previous() {
  local previous versions=$1
  previous=$(pg_operation_previous_image) || return
  pg_wait 35 'both live operation processes withdrawn on 207' pg_invitation_probe_old 503 lro-worker || return
  [[ $rollback_image == "$previous" ]] || return 1
  pg_invitation_initializer "$previous" "$pg_lock_key" false || return
  pg_invitation_lock_state init "$pg_lock_key" "$pg_lock_namespace" true || return
  pg_invitation_release init || return
  pg_invitation_rollout "$previous" "$pg_operation_previous" || return
  pg_wait 75 'the operation release retiring after Down' pg_mixed_image_retired "$invitation_uid" "$product_image" || return
  pg_invitation_applied "$versions" || return
  pg_invitation_debt_matches || return
  test "$(pg_operation_prior_catalog pg_invitation_admin)" = 0 || return
  rollback_sha=$pg_operation_previous
  rollback_image_id=$(kn get "kanameinstallation/$pg_invitation_name" -o 'jsonpath={.status.image}') || return
  [[ -n $rollback_image_id ]] || return 1
  pg_invitation_capture_old "$previous" || return
  pg_wait 25 'the 207 processes serving before the remaining Down' pg_invitation_probe_old 200 || return
  pg_invitation_lock_start init "$pg_lock_key" "$pg_lock_namespace" || return
  pg_wait 20 'the INIT barrier on the restored 207 release' pg_invitation_lock_state init "$pg_lock_key" "$pg_lock_namespace" true || return
  kn patch "kanameinstallation/$pg_invitation_name" --type=merge -p '{"spec":{"restartToken":"operation-return-predecessor"}}' >/dev/null || return
  pg_wait 90 'the 207 initializer held for earlier boundaries' pg_invitation_initializer "$previous" "$pg_lock_key" false || return
  pg_invitation_probe_old 200
}
