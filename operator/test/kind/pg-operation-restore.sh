#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154
# Sourced by product.sh in the disposable external PostgreSQL scenario.

readonly pg_restore_no_delivery_attempts_sql='NOT EXISTS (SELECT FROM ONLY kaname.audit_delivery)
  AND NOT EXISTS (SELECT FROM ONLY kaname.invite_mail_delivery WHERE lease_token IS NOT NULL)'

pg_restore_binding() {
  kn --request-timeout=10s get "deploy/$1-api" -o json |
    jq -er --arg uid "$2" --arg image "$product_image" '
      select(.metadata.deletionTimestamp==null and
        any(.metadata.ownerReferences[]?; .controller and .kind=="KanameInstallation" and .uid==$uid)) |
      [.spec.template.spec.initContainers[] | select(.name=="initialize-db" and .image==$image) |
        .env[] | select(.name=="KANAME_OPERATION_WRITER_BINDING") | .value] |
      select(length==1) | .[0] | strings | select(test("^[0-9a-f]{64}$"))'
}

pg_restore_source_delivery_drained() {
  local drained
  # Healthy fixture workers can finish this backlog before teardown. Check
  # the outboxes too so an empty attempt table between claims cannot pass.
  drained=$(pg_admin "SELECT $pg_restore_no_delivery_attempts_sql
    AND NOT EXISTS (SELECT FROM ONLY kaname.audit_outbox WHERE status='pending')
    AND NOT EXISTS (SELECT FROM ONLY kaname.invite_mail_outbox m
      LEFT JOIN ONLY kaname.invite_mail_delivery d ON d.mail_id=m.id
      WHERE m.sent_at IS NULL AND d.terminal IS DISTINCT FROM true)") || return
  [[ $drained = t ]]
}

# Keep a mount of the original external database credentials until the last
# application Pod is gone. It is never an application writer.
pg_restore_prepare_source() {
  local uid=$1
  [[ $profile = external && $uid =~ ^[0-9a-f-]{36}$ ]] || return 1
  pg_restore_source_writer=$(pg_restore_binding kaname "$uid") || return
  pg_restore_source_pod="kaname-owner-${uid:0:12}"
  if pg_operation_owner_start kaname "$pg_restore_source_pod" &&
     pg_wait 60 'source audit and invitation delivery to drain before teardown' pg_restore_source_delivery_drained; then
    stamp 'Drained source audit and invitation delivery before stopping the original installation'
    return 0
  fi
  pg_operation_owner_stop "$pg_restore_source_pod" || return
  return 1
}

pg_restore_source_absent() {
  local original
  original=$(kn --request-timeout=10s get kanameinstallation/kaname --ignore-not-found -o name) || return
  [[ -z $original ]]
}

pg_restore_source_fenced() {
  local fenced
  pg_restore_source_absent || return
  fenced=$(pg_admin "SELECT EXISTS (
    SELECT FROM ONLY kaname.delivery_protocol p
    JOIN ONLY kaname_reconcile.operation_transfer_receipt r ON r.seal=p.operation_seal
    WHERE p.singleton AND p.operation_seal='$pg_restore_seal' AND p.operation_attachment='$pg_restore_source_writer'
      AND NOT p.leased AND NOT p.pending AND p.response_review_pending AND p.operation_approved_epoch IS NULL
      AND NOT r.live_switchover AND r.flush_lsn IS NOT NULL AND r.target_timeline IS NULL
      AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance))
    AND NOT EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database()
      AND usename IN ('kaname_runtime','kaname_role_writer'))
    AND $pg_restore_no_delivery_attempts_sql") || return
  [[ $fenced = t ]]
}

pg_restore_seal_source() {
  local review sealed quiescent
  [[ $profile = external && $pg_restore_source_writer =~ ^[0-9a-f]{64}$ ]] || return 1
  pg_restore_source_absent || return
  if ! quiescent=$(pg_admin "SELECT NOT EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database()
      AND usename IN ('kaname_runtime','kaname_role_writer'))
    AND $pg_restore_no_delivery_attempts_sql") || [[ $quiescent != t ]]; then
    printf 'Source PostgreSQL did not confirm closed writer sessions and drained delivery attempts\n' >&2
    return 1
  fi
  pg_restore_seal=$(pg_admin 'SELECT gen_random_uuid()') || return
  [[ $pg_restore_seal =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] || return 1
  local -a flags=(--binding "$pg_restore_source_writer" --seal "$pg_restore_seal")
  review=$(pg_operation_owner_run "$pg_restore_source_pod" transfer inspect-source "${flags[@]}") || return
  [[ $review =~ ^[0-9]+\.[0-9a-f]{64}$ ]] || return 1
  pg_restore_source_absent || return
  sealed=$(pg_operation_owner_run "$pg_restore_source_pod" transfer seal "${flags[@]}" --writers-isolated --review "$review") || return
  [[ $sealed =~ ^sealed\ [0-9A-F]+/[0-9A-F]+$ ]] || return 1
  pg_restore_source_fenced || return
  pg_restore_evidence=$(pg_operation_owner_run "$pg_restore_source_pod" restore evidence "${flags[@]}") || return
  [[ $pg_restore_evidence =~ ^[0-9a-f]{64}$ ]] || return 1
  pg_operation_owner_stop "$pg_restore_source_pod" || return
  stamp 'L06 source sealing and independent operation history recorded before backup'
}

pg_restore_attached() {
  local database=$1 writer=$2 kind=$3 state=$4 check
  case "$state" in
    pending) check='p.pending AND NOT p.leased AND p.response_review_pending AND p.operation_approved_epoch IS NULL' ;;
    active) check='NOT p.pending AND p.leased AND NOT p.response_review_pending AND p.operation_approved_epoch=p.operation_epoch' ;;
    *) return 1 ;;
  esac
  [[ $writer =~ ^[0-9a-f]{64}$ && ($kind = logical || $kind = physical) ]] || return 1
  test "$(pg_restore_sql "$database" "SELECT EXISTS (
    SELECT FROM ONLY kaname.delivery_protocol p CROSS JOIN ONLY kaname_reconcile.operation_transfer_receipt r
    WHERE p.singleton AND p.operation_seal IS NULL AND $check AND r.seal='$pg_restore_seal'
      AND r.restore_kind='$kind' AND r.restore_evidence='$pg_restore_evidence' AND r.restore_attachment='$writer'
      AND r.attachment='$pg_restore_source_writer' AND r.operation_epoch<>p.operation_epoch
      AND r.restore_instance=p.operation_instance AND r.restore_epoch=p.operation_epoch
      AND r.restore_attachment=p.operation_attachment AND r.target_timeline=p.operation_timeline
      AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance))")" = t
}

pg_restore_attach_writer() (
  local database=$1 name=$2 uid=$3 kind=$4 writer review owner="kaname-owner-${3:0:12}"
  writer=$(pg_restore_binding "$name" "$uid") || exit 1
  [[ $writer != "$pg_restore_source_writer" ]] || exit 1
  local -a flags=(--binding "$writer" --kind "$kind" --seal "$pg_restore_seal" --evidence "$pg_restore_evidence")
  trap 'pg_operation_owner_stop "$owner" || exit 1' EXIT
  pg_operation_owner_start "$name" "$owner" || exit 1
  review=$(pg_operation_owner_run "$owner" restore inspect "${flags[@]}") || exit 1
  [[ $review =~ ^[0-9]+\.[0-9a-f]{64}$ ]] || exit 1
  pg_restore_source_fenced || exit 1
  test "$(pg_operation_owner_run "$owner" restore attach "${flags[@]}" --review "$review" --source-fenced --complete-copy)" = attached || exit 1
  test "$(pg_operation_owner_run "$owner" restore status "${flags[@]}")" = attached || exit 1
  pg_restore_attached "$database" "$writer" "$kind" pending
)

pg_restore_confirm_writer() {
  local database=$1 name=$2 uid=$3 kind=$4 installation generation writer patch
  installation=$(kn --request-timeout=10s get "kanameinstallation/$name" -o json) || return
  generation=$(jq -er --arg endpoint "$pg_host:6433" --arg db "$database" '
    select(.status.observedGeneration==.metadata.generation and .status.databaseEndpoint==$endpoint and
      .spec.postgres.database==$db and .spec.access.encryptionKeys.source.secret.name=="kaname-authn"
      and .status.phase=="Delivery") | .metadata.generation' <<< "$installation") || return
  patch=$(operation_owner_patch "$uid" "$generation" <<< "$installation") || return
  writer=$(pg_restore_binding "$name" "$uid") || return
  pg_restore_source_fenced || return
  pg_restore_attached "$database" "$writer" "$kind" pending || return
  pg_restore_workload_pods "$uid" | jq -e '
    .items | length==1 and all(.[];
      any(.status.initContainerStatuses[]?; .name=="initialize-db" and .state.terminated.exitCode==0) and
      any(.status.containerStatuses[]?; .name=="kaname" and .ready and .state.running!=null))' >/dev/null || return
  printf '%s\n' "$patch" | kn --request-timeout=15s patch "kanameinstallation/$name" --type=json --patch-file=/dev/stdin >/dev/null
}
