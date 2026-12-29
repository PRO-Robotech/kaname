#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=operator/test/kind/pg-invitation.sh
source "$fixtures/pg-invitation.sh"
# shellcheck source=operator/test/kind/pg-operation-upgrade.sh
source "$fixtures/pg-operation-upgrade.sh"
# shellcheck source=operator/test/kind/pg-role-outputs.sh
source "$fixtures/pg-role-outputs.sh"

# shellcheck source=operator/test/kind/pg-target-project-upgrade.sh
source "$fixtures/pg-target-project-upgrade.sh"

expect_failure() {
  if "$@" >/dev/null 2>&1; then
    printf 'Expected failure from %s\n' "$1" >&2
    exit 1
  fi
}

pg_invitation_name=$(pg_invitation_installation_name 0123456789ab)
test "$pg_invitation_name" = kaname-invitation-0123456789ab
test "$pg_invitation_name" != "$(pg_invitation_installation_name fedcba987654)"
expect_failure pg_invitation_installation_name '../other-installation'
for suffix in -api-0123456789-abcde -internal-abcde -pg-rw -pg-12345 -pg-role-writer-password \
  -postgres-replication-tls-abcde -delivery-activation -migrator; do
  derived_name="$pg_invitation_name$suffix"
  [[ $derived_name =~ ^[a-z][a-z0-9-]*[a-z0-9]$ && ${#derived_name} -le 63 ]]
done

(
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  test_home=acc11111111111111111
  test_owner=usr22222222222222222
  test_user=usr33333333333333333
  test_personal=acc44444444444444444
  test_project=prj55555555555555555
  test_member=mbr-66666666666666666
  generation=90071992547409931
  snapshot=20:27:21,24
  test_witness=$(jq -cn --args '$ARGS.positional' "$test_user" "$test_personal" "$test_project" "$test_member")
  jq -cn --arg owner "$test_owner" --arg home "$test_home" --arg generation "$generation" \
    '{keys:[$owner,$home],event_xid:$generation}' > "$work/pg-external-account-create"
  pg_invitation_journey() {
    [[ $* == "restored-pod restored-pod restored-pki mock_restore_sql absent restored-account $test_home $test_owner" ]] || return 1
    printf '%s\n' "$test_witness"
  }
  answer=t
  # shellcheck disable=SC2329 # Called through the restored journey's SQL runner.
  mock_restore_sql() {
    if [[ $1 == 'SELECT pg_current_snapshot()::text;' ]]; then
      printf '%s\n' "$snapshot"
      return
    fi
    [[ $1 == *"SELECT '$snapshot'::pg_snapshot AS held,pg_current_snapshot() AS observed"* &&
      $1 == *"m.id='$test_member' AND m.account_id=home.scope AND m.user_id=u.id"* &&
      $1 == *"p.id='$test_project' AND p.account_id=a.id AND p.name='default'"* &&
      $1 == *"d.keys=ARRAY[u.id,a.id,p.id,own.id,admin.id,home.scope,m.id]"* &&
      $1 == *"d.home_generation='$generation'"* &&
      $1 == *'d.revision-d.previous_revision=2 AND d.home_revision-d.home_previous_revision=1'* &&
      $1 == *'d.account_revision=10'* &&
      $1 == *'d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid'* &&
      $1 == *'NOT pg_visible_in_snapshot(d.event_xid,s.held)'* &&
      $1 == *'AND pg_visible_in_snapshot(d.event_xid,s.observed)'* ]] || return 1
    printf '%s\n' "$answer"
  }
  pg_invitation_restored_account restored-pod restored-pki mock_restore_sql
  answer=f
  expect_failure pg_invitation_restored_account restored-pod restored-pki mock_restore_sql
  answer=t
  expect_failure pg_invitation_restored_witness mock_restore_sql "$test_home" "$test_owner" "$generation" "$snapshot" \
    "$(jq -c --arg home "$test_home" '.[1]=$home' <<< "$test_witness")"
  expect_failure pg_invitation_restored_witness mock_restore_sql "$test_home" "$test_owner" "$generation" "$snapshot" \
    "$(jq -c --arg owner "$test_owner" '.[0]=$owner' <<< "$test_witness")"
  expect_failure pg_invitation_restored_witness mock_restore_sql "$test_home" "$test_owner" "$generation" "$snapshot" \
    "$(jq -c '.[3]="wrong-membership"' <<< "$test_witness")"
  expect_failure pg_invitation_restored_witness mock_restore_sql "$test_home" "$test_owner" "$generation" "$snapshot" \
    "$test_witness"$'\n'"$test_witness"
)

migration_error="Error: ERROR ${pg_invitation_after}_invitation_delivery.sql: failed to run SQL migration:"
# shellcheck disable=SC2016 # These are literal Goose log fixtures.
busy_query='failed to execute SQL query "DO $delivery_authority$\nBEGIN\nRAISE EXCEPTION '\''rollback authority protocol is busy'\'' USING ERRCODE='\''55P03'\'';\nEND\n$delivery_authority$;":'
busy_cause='ERROR: rollback authority protocol is busy (SQLSTATE 55P03)'
pg_invitation_down_busy /dev/stdin <<< "$migration_error $busy_query $busy_cause"
registration_migration="${pg_invitation_registration}_registration_order"
registration_error="Error: ERROR $registration_migration.sql: failed to run SQL migration:"
pg_invitation_down_busy /dev/stdin "$registration_migration" <<< "$registration_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$registration_migration" <<< "$migration_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin <<< "$registration_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin <<< "$migration_error $busy_query ERROR: wrong predecessor (SQLSTATE 55000)"
expect_failure pg_invitation_down_busy /dev/stdin <<< "$migration_error $busy_query ERROR: could not obtain lock on relation (SQLSTATE 55P03)"
expect_failure pg_invitation_down_busy /dev/stdin <<< "$migration_error $busy_query ERROR: rollback authority protocol is busy (SQLSTATE 55000)"
expect_failure pg_invitation_down_busy /dev/stdin <<< "$migration_error $busy_query ERROR: other lock refusal\": $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin <<< "$migration_error ${busy_query//delivery_authority/other} $busy_cause"
registration_query=${busy_query//delivery_authority/registration_order_down}
registration_query=${registration_query//rollback authority protocol is busy/registration authority is busy}
registration_cause='ERROR: registration authority is busy (SQLSTATE 55P03)'
registration_refusal="$registration_error $registration_query $registration_cause"
pg_invitation_down_busy /dev/stdin "$registration_migration" released <<< "$registration_refusal"
expect_failure pg_invitation_down_busy /dev/stdin "$registration_migration" <<< "$registration_refusal"
expect_failure pg_invitation_down_busy /dev/stdin "$registration_migration" released <<< "$registration_error $busy_query $registration_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$registration_migration" released <<< "$registration_error $registration_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$registration_migration" released <<< "${registration_refusal%55P03)*}55000)"
carrier_migration=20261228044305_registration_carrier
carrier_error="Error: ERROR $carrier_migration.sql: failed to run SQL migration:"
pg_invitation_down_busy /dev/stdin "$carrier_migration" <<< "$carrier_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$carrier_migration" <<< "$registration_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$carrier_migration" released <<< "$carrier_error $registration_query $registration_cause"
retention_migration="${pg_invitation_retention}_bearer_letter_retention"
retention_error="Error: ERROR $retention_migration.sql: failed to run SQL migration:"
role_output_migration="${pg_invitation_role_output}_role_output_reservation"
role_output_error="Error: ERROR $role_output_migration.sql: failed to run SQL migration:"
binding_account_migration="${pg_invitation_binding_account}_binding_account_create_delta"
binding_account_error="Error: ERROR $binding_account_migration.sql: failed to run SQL migration:"
binding_confirmation_migration="${pg_invitation_binding_confirmation}_binding_invite_confirmation_delta"
binding_confirmation_error="Error: ERROR $binding_confirmation_migration.sql: failed to run SQL migration:"
certificate_migration="${pg_invitation_binding_certificate}_binding_account_certificate"
certificate_error="Error: ERROR $certificate_migration.sql: failed to run SQL migration:"
certificate_refusal="$certificate_error $busy_query $busy_cause"
pg_invitation_down_busy /dev/stdin "$certificate_migration" <<< "$certificate_refusal"
# The CLI must move the raw drain into the transactional rollback preflight.
certificate_query='failed to execute SQL query "SELECT kaname.authority_protocol_drain();\n":'
certificate_cause='ERROR: canceling statement due to lock timeout (SQLSTATE 55P03)'
expect_failure pg_invitation_down_busy /dev/stdin "$certificate_migration" <<< "$certificate_error $certificate_query $certificate_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$certificate_migration" <<< "${certificate_refusal/delivery_authority/other}"
expect_failure pg_invitation_down_busy /dev/stdin "$certificate_migration" <<< "${certificate_refusal%55P03)*}57014)"
siem_migration="${pg_invitation_registration_siem}_registration_siem"
provider_migration="${pg_invitation_provider_replacement}_provider_replacement_order"
empty_account_migration="${pg_invitation_empty_account}_binding_empty_account"
empty_account_error="Error: ERROR $empty_account_migration.sql: failed to run SQL migration:"
projection_migration="${pg_invitation_projection}_binding_project_projection"
projection_error="Error: ERROR $projection_migration.sql: failed to run SQL migration:"
pg_invitation_down_busy /dev/stdin "$empty_account_migration" forced <<< "$empty_account_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$empty_account_migration" forced <<< "$empty_account_error $certificate_query $certificate_cause"
siem_error="Error: ERROR $siem_migration.sql: failed to run SQL migration:"
provider_error="Error: ERROR $provider_migration.sql: failed to run SQL migration:"
expect_failure pg_invitation_down_busy /dev/stdin "$empty_account_migration" forced <<< "$provider_error $busy_query $busy_cause"
pg_invitation_down_busy /dev/stdin "$siem_migration" forced <<< "$siem_error $busy_query $busy_cause"
pg_invitation_down_busy /dev/stdin "$provider_migration" forced <<< "$provider_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$siem_migration" forced <<< "$siem_error $certificate_query $certificate_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$provider_migration" forced <<< "$siem_error $busy_query $busy_cause"
(
  error_log=$(mktemp)
  trap 'rm -f -- "$error_log"' EXIT
  queue_query=${busy_query//delivery_authority/registration_siem_queue}
  queue_refusal='ERROR: registration SIEM entry queue is busy (SQLSTATE 55P03)'
  printf '%s\n' "$siem_error $queue_query $queue_refusal" > "$error_log"
  pg_invitation_down_busy "$error_log" "$siem_migration" released
  expect_failure pg_invitation_down_busy "$error_log" "$siem_migration" forced
  expect_failure pg_invitation_down_busy "$error_log" "$provider_migration" released
  printf '%s\n' "$siem_error $queue_query ${queue_refusal/55P03/57014}" > "$error_log"
  expect_failure pg_invitation_down_busy "$error_log" "$siem_migration" released
  siem_lock='LOCK TABLE kaname.operations, kaname.delivery_protocol, kaname.audit_outbox, kaname.audit_outbox_sink_deliveries, kaname.workload_siem_budget IN ACCESS EXCLUSIVE MODE NOWAIT;'
  printf '%s failed to execute SQL query "%s\\n": ERROR: could not obtain lock on relation "workload_siem_budget" (SQLSTATE 55P03)\n' \
    "$siem_error" "$siem_lock" > "$error_log"
  pg_invitation_down_busy "$error_log" "$siem_migration" released
  expect_failure pg_invitation_down_busy "$error_log" "$siem_migration" forced
)
operation_migration="${pg_invitation_operation}_operation_execution"
operation_error="Error: ERROR $operation_migration.sql: failed to run SQL migration:"
pg_invitation_down_busy /dev/stdin "$retention_migration" <<< "$retention_error $busy_query $busy_cause"
pg_invitation_down_busy /dev/stdin "$role_output_migration" <<< "$role_output_error $busy_query $busy_cause"
pg_invitation_down_busy /dev/stdin "$binding_confirmation_migration" <<< "$binding_confirmation_error $busy_query $busy_cause"
pg_invitation_down_busy /dev/stdin "$operation_migration" <<< "$operation_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$retention_migration" <<< "$carrier_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$role_output_migration" <<< "$retention_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$operation_migration" <<< "$role_output_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$binding_confirmation_migration" <<< "$operation_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$binding_confirmation_migration" <<< "$binding_confirmation_error $busy_query ERROR: wrong predecessor (SQLSTATE 55000)"

operation_lock_error() {
  local end='\n'
  if [[ ${3:-} == inline ]]; then end=''; fi
  printf '%s failed to execute SQL query "%s%s": ERROR: could not obtain lock on relation "%s" (SQLSTATE 55P03)\n' \
    "$operation_error" "$1" "$end" "$2"
}
operation_up_lock='LOCK TABLE ONLY kaname.operations, ONLY kaname.delivery_protocol IN ACCESS EXCLUSIVE MODE NOWAIT;'
operation_up_refusal=$(operation_lock_error "$operation_up_lock" delivery_protocol)
pg_operation_nowait_refusal /dev/stdin up <<< "$operation_up_refusal"
pg_operation_nowait_refusal /dev/stdin up <<< "$(operation_lock_error "$operation_up_lock" kaname.delivery_protocol inline)"
pg_operation_nowait_refusal /dev/stdin up <<< "$(operation_lock_error "$operation_up_lock" operations)"
expect_failure pg_operation_nowait_refusal /dev/stdin up <<< "$(operation_lock_error "$operation_up_lock" audit_outbox)"
expect_failure pg_operation_nowait_refusal /dev/stdin up <<< "$(operation_lock_error "${operation_up_lock/NOWAIT;/;}" operations)"
expect_failure pg_operation_nowait_refusal /dev/stdin up <<< "${operation_up_refusal/$pg_invitation_operation/$pg_invitation_binding_certificate}"
expect_failure pg_operation_nowait_refusal /dev/stdin up <<< "${operation_up_refusal/55P03/57014}"
expect_failure pg_operation_nowait_refusal /dev/stdin up <<< "$operation_up_refusal"$'\n'"Error: connection lost"

operation_down_lock='LOCK TABLE kaname.operations, kaname.delivery_protocol IN ACCESS EXCLUSIVE MODE NOWAIT;'
operation_down_refusal=$(operation_lock_error "$operation_down_lock" operations)
while IFS='|' read -r relation statement; do
  # The PG16 CLI preserves the spelling in LOCK TABLE and quotes the query
  # without a trailing newline. The ledger is the only unqualified name.
  case "$relation" in
    goose_db_version) qualified=$relation ;;
    operation_transfer_receipt) qualified=kaname_reconcile.$relation ;;
    *) qualified=kaname.$relation ;;
  esac
  refusal=$(operation_lock_error "$statement" "$qualified" inline)
  pg_invitation_down_busy /dev/stdin "$operation_migration" released <<< "$refusal"
  test "$(pg_operation_down_lock_context /dev/stdin <<< "$refusal")" = "preflight_relation=$relation"
  expect_failure pg_invitation_down_busy /dev/stdin "$operation_migration" forced <<< "$refusal"
  expect_failure pg_invitation_down_busy /dev/stdin "$operation_migration" released <<< \
    "$(operation_lock_error "$statement" "other.$relation" inline)"
  refusal=$(operation_lock_error "$statement" "$relation")
  pg_invitation_down_busy /dev/stdin "$operation_migration" released <<< "$refusal"
  expect_failure pg_invitation_down_busy /dev/stdin "$operation_migration" forced <<< "$refusal"
  expect_failure pg_operation_nowait_refusal /dev/stdin up <<< "$refusal"
  refusal=${refusal/"$operation_error"/"$empty_account_error"}
  case "$relation" in
    operations|delivery_protocol|goose_db_version|operation_transfer_receipt)
      pg_invitation_down_busy /dev/stdin "$empty_account_migration" released <<< "$refusal" ;;
    *) expect_failure pg_invitation_down_busy /dev/stdin "$empty_account_migration" released <<< "$refusal" ;;
  esac
  expect_failure pg_invitation_down_busy /dev/stdin "$empty_account_migration" forced <<< "$refusal"
done <<'LOCKS'
operations|LOCK TABLE kaname.operations, kaname.delivery_protocol IN ACCESS EXCLUSIVE MODE NOWAIT;
delivery_protocol|LOCK TABLE kaname.operations, kaname.delivery_protocol IN ACCESS EXCLUSIVE MODE NOWAIT;
goose_db_version|LOCK TABLE goose_db_version IN EXCLUSIVE MODE NOWAIT;
operation_transfer_receipt|LOCK TABLE ONLY kaname_reconcile.operation_transfer_receipt IN ACCESS EXCLUSIVE MODE NOWAIT;
operation_admissions|LOCK TABLE ONLY kaname.operation_admissions, ONLY kaname.resource_mirror IN ACCESS EXCLUSIVE MODE NOWAIT;
resource_mirror|LOCK TABLE ONLY kaname.operation_admissions, ONLY kaname.resource_mirror IN ACCESS EXCLUSIVE MODE NOWAIT;
operation_live_instances|LOCK TABLE ONLY kaname.operation_live_instances IN EXCLUSIVE MODE NOWAIT;
LOCKS
qualified_refusal=$(operation_lock_error "$operation_down_lock" kaname.operations inline)
for wrong in "$(operation_lock_error "$operation_down_lock" kaname.resource_mirror inline)" \
  "$(operation_lock_error "$operation_down_lock" kaname_reconcile.operations inline)" \
  "$(operation_lock_error "$operation_down_lock" kaname.other.operations inline)" \
  "$(operation_lock_error 'LOCK TABLE goose_db_version IN EXCLUSIVE MODE NOWAIT;' kaname.goose_db_version inline)" \
  "$(operation_lock_error 'LOCK TABLE ONLY kaname_reconcile.operation_transfer_receipt IN ACCESS EXCLUSIVE MODE NOWAIT;' kaname.operation_transfer_receipt inline)" \
  "${qualified_refusal/55P03/57014}" "$qualified_refusal"$'\n'"Error: connection lost"; do
  expect_failure pg_invitation_down_busy /dev/stdin "$operation_migration" released <<< "$wrong"
done
empty_account_refusal=${operation_down_refusal/"$operation_error"/"$empty_account_error"}
pg_invitation_down_busy /dev/stdin "$empty_account_migration" released <<< "$empty_account_error $busy_query $busy_cause"
for wrong in "$operation_down_refusal" "${empty_account_refusal/55P03/57014}" \
  "${empty_account_refusal/\"operations\"/\"resource_mirror\"}" "${operation_up_refusal/"$operation_error"/"$empty_account_error"}" \
  "$empty_account_refusal"$'\n'"Error: connection lost" \
  "$empty_account_error $busy_query $busy_cause"$'\n'"$empty_account_refusal"; do
  expect_failure pg_invitation_down_busy /dev/stdin "$empty_account_migration" released <<< "$wrong"
done
projection_busy="$projection_error $busy_query $busy_cause"
projection_refusal=${operation_down_refusal/"$operation_error"/"$projection_error"}
pg_invitation_down_busy /dev/stdin "$projection_migration" forced <<< "$projection_busy"
pg_invitation_down_busy /dev/stdin "$projection_migration" released <<< "$projection_busy"
pg_invitation_down_busy /dev/stdin "$projection_migration" released <<< "$projection_refusal"
expect_failure pg_invitation_down_busy /dev/stdin "$projection_migration" forced <<< "$projection_refusal"
expect_failure pg_invitation_down_busy /dev/stdin "$projection_migration" forced <<< "$empty_account_error $busy_query $busy_cause"
for wrong in "$empty_account_refusal" "${projection_refusal/55P03/57014}" \
  "${projection_refusal/\"operations\"/\"resource_mirror\"}" "$projection_error $certificate_query $certificate_cause" \
  "$projection_busy"$'\n'"$projection_refusal"; do
  expect_failure pg_invitation_down_busy /dev/stdin "$projection_migration" released <<< "$wrong"
done
pg_invitation_down_busy /dev/stdin "$operation_migration" released <<< "$operation_up_refusal"
expect_failure pg_invitation_down_busy /dev/stdin "$operation_migration" released <<< \
  "$(operation_lock_error "$operation_down_lock" resource_mirror)"
expect_failure pg_invitation_down_busy /dev/stdin "$operation_migration" released <<< \
  "$(operation_lock_error 'ALTER TABLE kaname.operations DROP COLUMN execution_token;' operations)"
expect_failure pg_invitation_down_busy /dev/stdin "$operation_migration" released <<< \
  "$operation_error $busy_query ERROR: resolve pending operations before rollback (SQLSTATE 55000)"
expect_failure pg_invitation_down_busy /dev/stdin "$operation_migration" released <<< \
  "$operation_error failed to commit transaction: ERROR: canceling statement due to lock timeout (SQLSTATE 55P03)"

dependency_cause='ERROR: rollback authority dependencies are busy (SQLSTATE 55P03)'
dependency_authority_query=${busy_query/rollback authority protocol is busy/rollback authority dependencies are busy}
dependency_query=${dependency_authority_query//delivery_authority/delivery_dependencies}
dependency_statement=${dependency_query%\":}
dependency_refusal="$binding_account_error $dependency_query $dependency_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$empty_account_migration" released <<< "$empty_account_error $dependency_query $dependency_cause"
pg_invitation_down_busy /dev/stdin "$binding_account_migration" released <<< "$dependency_refusal"
pg_invitation_down_busy /dev/stdin "$binding_account_migration" released <<< "$binding_account_error $dependency_statement"'\n": '"$dependency_cause"
pg_invitation_down_busy /dev/stdin "$binding_account_migration" released <<< "$binding_account_error $dependency_authority_query $dependency_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$binding_account_migration" forced <<< "$dependency_refusal"
expect_failure pg_invitation_down_busy /dev/stdin "$binding_account_migration" forced <<< "$binding_account_error $dependency_authority_query $dependency_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$binding_account_migration" released <<< "$binding_confirmation_error $dependency_query $dependency_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$role_output_migration" released <<< "$role_output_error $dependency_query $dependency_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$binding_account_migration" released <<< "${dependency_refusal%55P03)*}40P01)"
expect_failure pg_invitation_down_busy /dev/stdin "$binding_account_migration" released <<< "$dependency_refusal private detail"
expect_failure pg_invitation_down_busy /dev/stdin "$binding_account_migration" released <<< "${dependency_refusal/delivery_dependencies/other}"
expect_failure pg_invitation_down_busy /dev/stdin "$binding_account_migration" released <<< "$binding_account_error $dependency_statement"'\nDROP TABLE fixture;\n": '"$dependency_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$binding_account_migration" released <<< "$binding_account_error $dependency_query ERROR: could not obtain lock on relation (SQLSTATE 55P03)"
expect_failure pg_invitation_down_busy /dev/stdin "$binding_account_migration" released <<< "$binding_account_error $certificate_query $dependency_cause"

(
  debt='{"protocol":{"leased":true,"pending":false,"generation":"delivery","response_review_pending":false},"audit":[1],"mail":[2]}'
  observed_debt=$debt
  pg_invitation_debt() { printf '%s\n' "$observed_debt"; }
  pg_invitation_debt_matches
  observed_debt=$(jq -c '.protocol += {response_review_pending:true, operation_instance:"origin",
    operation_timeline:"00000001", operation_epoch:"epoch", operation_attachment:"binding",
    operation_seal:null, operation_approved_epoch:null}' <<< "$debt")
  pg_invitation_debt_matches true
  expect_failure pg_invitation_debt_matches false
  expect_failure pg_invitation_debt_matches
  pending_debt=$observed_debt
  for change in '.protocol.generation="replaced"' '.protocol.pending=true' '.protocol.leased=false' '.audit=[]' '.mail=[]'; do
    observed_debt=$(jq -c "$change" <<< "$pending_debt")
    expect_failure pg_invitation_debt_matches true
  done
  observed_debt=$(jq -c '.protocol.response_review_pending=false | .protocol.operation_approved_epoch="epoch"' <<< "$pending_debt")
  pg_invitation_debt_matches false
  expect_failure pg_invitation_debt_matches true
)

(
  pg_invitation_name=fixture invitation_uid=fixture-uid product_image=current
  challenge=$(printf 'a%.0s' {1..96})
  installation=$(jq -cn --arg challenge "$challenge" '
    {metadata:{uid:"fixture-uid",generation:3,resourceVersion:"10",annotations:{keep:"original"}},spec:{image:"current"},
     status:{previousProcessesChallenge:$challenge,conditions:[{type:"Ready",observedGeneration:3,
       status:"False",reason:"PreviousProcessesUnconfirmed"}]}}')
  kn() {
    [[ $* == 'get kanameinstallation/fixture -o json' ]] || return 1
    printf '%s\n' "$observed_installation"
  }
  observed_installation=$installation
  pg_invitation_operation_owner_patch | jq -e --arg challenge "$challenge" '
    . == [{op:"test",path:"/metadata/uid",value:"fixture-uid"},
          {op:"test",path:"/metadata/generation",value:3},
          {op:"test",path:"/metadata/resourceVersion",value:"10"},
          {op:"test",path:"/status/previousProcessesChallenge",value:$challenge},
          {op:"add",path:"/metadata/annotations",value:{keep:"original",
            "install.kaname.cloud/previous-processes-isolated":$challenge}}]' >/dev/null
  observed_installation=$(jq -c '.metadata.annotations["install.kaname.cloud/previous-processes-isolated"]=("b"*96)' <<< "$installation")
  pg_invitation_operation_owner_patch >/dev/null
  for change in '.metadata.uid="other"' '.metadata.generation+=1' '.status.previousProcessesChallenge="invalid"' \
    '.spec.image="previous"' '.status.conditions[0].reason="DeliveryDraining"' '.status.deliveryHandoff={}' \
    '.metadata.annotations["install.kaname.cloud/previous-processes-isolated"]=.status.previousProcessesChallenge'; do
    observed_installation=$(jq -c "$change" <<< "$installation")
    expect_failure pg_invitation_operation_owner_patch
  done
)

(
  invitation_dir=$(mktemp -d)
  trap 'rm -rf -- "$invitation_dir"' EXIT
  current_catalog=invite
  product_image=current
  pg_lock_key=100
  pg_lock_namespace=200
  # The fixture advances the clock only while a command or observation runs.
  unset EPOCHREALTIME
  retry_preserved=true
  retry_init_held=true
  retry_certificate_matches=true
  retry_confirmation_matches=true
  retry_status=0
  retry_error=''
  forced_status=1
  forced_binding_result=unchanged
  retry_binding_result=unchanged
  target_binding_result=unchanged
  pg_invitation_lock_start() { [[ $* == "busy 0 $pg_invitation_authority" ]]; }
  pg_wait() {
    [[ $1 == 20 && $3 == pg_invitation_lock_state ]] && "${@:3}"
  }
  pg_invitation_lock_state() {
    if [[ $1 == busy ]]; then
      [[ $busy_released == false && $* == "busy 0 $pg_invitation_authority true" ]]
      return
    fi
    [[ $* == 'init 100 200 true' && $busy_released == true ]] || return 1
    if [[ -n ${invitation_sql_deadline:-} ]]; then
      [[ $invitation_sql_deadline == 1700000020000000 && $retry_init_held == true ]] || return 1
      retry_init_checked=true
      if (( call_count == forced_calls + 2 )); then EPOCHREALTIME=1700000020.000000; fi
    fi
  }
  pg_invitation_preserved() {
    local review=''
    if (( ${down_migration%%_*} >= pg_invitation_operation )); then review=false; fi
    [[ $* == "ledger invite registration carrier $expected_retention $expected_role_output $review" ]] || return 1
    preserved_count=$((preserved_count + 1))
    [[ $busy_released == true ]] || return 0
    [[ ${invitation_sql_deadline:-} == 1700000020000000 && $retry_preserved == true ]] || return 1
    if ((call_count == forced_calls + 1)); then
      EPOCHREALTIME=1700000005.000000
    fi
  }
  pg_invitation_release() {
    [[ $1 == busy && $call_count == "$forced_calls" && $preserved_count == 1 ]] || return 1
    busy_released=true
  }
  pg_invitation_initializer() {
    [[ $* == 'current 100 false' && $busy_released == true ]] || return 1
    initializer_checked=true
  }
  pg_invitation_migrate() {
    call_count=$((call_count + 1))
    if [[ $busy_released == false ]]; then
      case "$call_count" in
        1)
          [[ $* == "down $busy_target 20s" ]] || return 99
          printf '%s\n' "${forced_error:-$busy_error $busy_query $busy_cause}" > "$invitation_dir/down.log"
          return "$forced_status" ;;
        2)
          [[ $forced_calls == 2 && $* == "down $combined_down_target 20.000000s" ]] || return 99
          printf '%s\n' "$combined_error" > "$invitation_dir/down.log"
          return "$combined_status" ;;
        *) return 99 ;;
      esac
    fi
    case "$((call_count - forced_calls))" in
      1)
        [[ $* == "down $down_target 20.000000s" && $busy_released == true ]] || return 99
        EPOCHREALTIME=1700000003.000000
        printf '%s\n' "$down_error" > "$invitation_dir/down.log"
        return "$down_status" ;;
      2)
        [[ $* == "down $down_target 15.000000s" && $retry_init_checked == true && $preserved_count == 2 ]] || return 99
        EPOCHREALTIME=1700000008.000000
        printf '%s\n' "$retry_error" > "$invitation_dir/down.log"
        return "$retry_status" ;;
      *) return 99 ;;
    esac
  }

  # shellcheck disable=SC2329 # Called through the binding catalog's SQL runner.
  pg_invitation_admin() {
    local schema_version=${down_migration%%_*} result=unchanged expected_objects=9
    local trigger_state=A pointer_column=subject
    [[ ${invitation_sql_deadline:-} == 1700000020000000 && $# == 1 && $1 == 'BEGIN READ ONLY;'* &&
      $1 == *'FROM evidence HAVING count(*)='* &&
      $1 == *'binding_account_create_delta_xid'* &&
      $1 == *'binding_account_create_pointer_subject'* &&
      $1 == *'binding_account_create_mirror_parent'* &&
      $1 == *"t.tgenabled='A'"* &&
      $1 == *'authority_binding_stage_rebase_publication_v3('* &&
      $1 == *"encode(sha256(convert_to(jsonb_object_agg(name,shape)::text,'UTF8')),'hex')"* &&
      $1 != *'FROM kaname_reconcile.binding_account_create_delta'* ]] || return 1
    if [[ $busy_released == true ]]; then
      if (( (call_count == forced_calls + 1 && down_status != 0) ||
            (call_count == forced_calls + 2 && retry_status != 0) )); then
        result=$retry_binding_result
      else
        schema_version=$down_target
        result=$target_binding_result
      fi
    elif (( call_count == forced_calls )); then
      result=$forced_binding_result
    fi
    if (( schema_version < pg_invitation_binding_account )); then
      expected_objects=1
    fi
    [[ $1 == *"HAVING count(*)=$expected_objects AND count(DISTINCT name)=$expected_objects"* ]] || return 1
    if (( schema_version >= pg_invitation_binding_full )); then
      [[ $1 == *"'51be21134ae3495c5f5ceb4697fc5eb82f58b8bac8e5678c4d5ce498444274c5'"* ]] || return 1
    else
      [[ $1 == *"'ffbfdc1b65bb191ffc12242ca98aa35a69765e5b497eb905c32e39be6760426d'"* ]] || return 1
    fi
    case "$result" in
      trigger_disabled) trigger_state=D ;;
      pointer_replaced) pointer_column=account_id ;;
      error) printf 'private query failure\n' >&2; return 1 ;;
      missing) return 0 ;;
    esac
    printf '%s\n' "$schema_version $trigger_state $pointer_column" | sha256sum | cut -d' ' -f1
  }

  pg_invitation_certificate_catalog() {
    [[ $* == "${down_migration%%_*} pg_invitation_admin" ]] || return 1
    if [[ $busy_released == true ]]; then
      [[ ${invitation_sql_deadline:-} == 1700000020000000 && $retry_certificate_matches == true ]] || return 1
      printf '%s\n' "${retry_certificate_catalog:-$test_certificate_catalog}"
    else
      printf '%s\n' "$test_certificate_catalog"
    fi
  }

  pg_invitation_operation_protocol() {
    [[ $1 == false ]] || return 1
    if [[ -n ${invitation_sql_deadline:-} ]]; then
      printf '%s\n' "$retry_protocol"
    else
      printf '%s\n' "$test_protocol"
    fi
  }

  suffix_checks=0 retry_suffix_matches=true
  pg_invitation_operation_suffix_catalog_matches() {
    [[ $* == "${down_migration%%_*} pg_invitation_admin" ]] || return 1
    ((suffix_checks+=1))
    if [[ $busy_released == true ]]; then
      [[ ${invitation_sql_deadline:-} == 1700000020000000 && $retry_suffix_matches == true ]]
    fi
  }

  check_down() {
    local expected_status=$1 diagnostic=$2 expected_calls=${3:-2} expected_preserved=${4:-1} status=0 forced_calls=1
    if [[ -n ${combined_down_target:-} ]]; then forced_calls=2; fi
    call_count=0
    preserved_count=0
    busy_released=false
    retry_init_checked=false
    initializer_checked=false
    EPOCHREALTIME=1700000000.000000
    pg_invitation_down_step "$down_migration" "$down_target" ledger registration carrier "$busy_target" "$expected_retention" "$expected_role_output" "${expected_binding_confirmation:-}" "${expected_certificate:-}" "${combined_down_target:-}" \
      2> "$invitation_dir/diagnostic" || status=$?
    [[ $status == "$expected_status" && $call_count == "$expected_calls" && $preserved_count == "$expected_preserved" &&
      $(cat "$invitation_dir/diagnostic") == "$diagnostic" ]] || return 1
    if [[ $expected_status == 0 ]]; then
      [[ $initializer_checked == true ]]
    else
      [[ $initializer_checked == false ]]
    fi
  }

  pg_invitation_confirmation_catalog() {
    [[ $2 == pg_invitation_admin && ($1 == "$pg_invitation_binding_confirmation" ||
      $1 == "$pg_invitation_binding_certificate" || $1 == "$pg_invitation_operation" ||
      $1 == "$pg_invitation_registration_siem" || $1 == "$pg_invitation_provider_replacement" ||
      $1 == "$pg_invitation_empty_account" || $1 == "$pg_invitation_projection") ]] || return 1
    if [[ $busy_released == true ]]; then
      [[ ${invitation_sql_deadline:-} == 1700000020000000 && $retry_confirmation_matches == true ]] || return 1
    fi
    printf '%s\n' "$test_confirmation_catalog"
  }
  expected_retention=current expected_role_output=role-snapshot busy_target=$pg_invitation_before
  down_status=0 down_error=''
  down_migration=$operation_migration busy_error=$operation_error down_target=$pg_invitation_role_output
  operation_protocol=approved-operation-protocol
  test_protocol=$operation_protocol retry_protocol=$operation_protocol
  check_down 0 ''
  forced_status=0
  check_down 1 "Invitation Down from=${pg_invitation_operation: -6} to=${pg_invitation_before: -6} stage=forced failure=unexpected_success" 1 0
  forced_status=124
  check_down 1 "Invitation Down from=${pg_invitation_operation: -6} to=${pg_invitation_before: -6} stage=forced failure=timeout_or_killed" 1 0
  forced_status=1
  down_migration=$binding_account_migration busy_error=$binding_account_error down_target=$pg_invitation_binding_full
  busy_target=$down_target
  down_status=1 down_error=$dependency_refusal
  check_down 0 '' 3 2
  for binding_result in trigger_disabled error; do
    forced_binding_result=$binding_result
    check_down 1 "Invitation Down from=${pg_invitation_binding_account: -6} to=${pg_invitation_binding_full: -6} stage=forced failure=binding_state_unverified" 1 1
  done
  forced_binding_result=unchanged
  for binding_result in pointer_replaced error; do
    retry_binding_result=$binding_result
    check_down 1 "Invitation Down from=${pg_invitation_binding_account: -6} to=${pg_invitation_binding_full: -6} stage=released failure=retry_state_unverified" 2 2
  done
  retry_binding_result=unchanged
  target_binding_result=missing
  check_down 1 "Invitation Down from=${pg_invitation_binding_account: -6} to=${pg_invitation_binding_full: -6} stage=released failure=binding_state_unverified" 3 2
  target_binding_result=unchanged
  down_error="${dependency_refusal%55P03)*}40P01)"
  check_down 1 "Invitation Down from=${pg_invitation_binding_account: -6} to=${pg_invitation_binding_full: -6} stage=released failure=sqlstate_40P01"
  forced_error=$dependency_refusal
  check_down 1 "Invitation Down from=${pg_invitation_binding_account: -6} to=${pg_invitation_binding_full: -6} stage=forced failure=sqlstate_55P03_authority_dependencies" 1 0
  forced_error='' down_status=0 down_error=''
  down_migration=$binding_confirmation_migration busy_error=$binding_confirmation_error down_target=$pg_invitation_binding_account
  busy_target=$down_target
  expected_binding_confirmation='binding-confirmation-snapshot'
  test_confirmation_catalog=$expected_binding_confirmation
  check_down 0 ''
  down_status=1 down_error="$binding_confirmation_error $busy_query $busy_cause"
  check_down 0 '' 3 2
  down_error="$binding_confirmation_error $busy_query ERROR: deadlock detected (SQLSTATE 40P01)"
  check_down 1 "Invitation Down from=${pg_invitation_binding_confirmation: -6} to=${pg_invitation_binding_account: -6} stage=released failure=sqlstate_40P01"
  down_status=0 down_error=''
  test_confirmation_catalog='changed-catalog'
  check_down 1 '' 1 1
  down_migration=$certificate_migration down_target=$pg_invitation_binding_confirmation busy_target=$pg_invitation_binding_confirmation
  forced_error=$certificate_refusal
  test_confirmation_catalog=$expected_binding_confirmation
  expected_certificate='certificate-catalog'
  test_certificate_catalog=$expected_certificate
  check_down 0 ''
  down_status=1 down_error="$certificate_error $dependency_query $dependency_cause"
  check_down 0 '' 3 2
  retry_confirmation_matches=false
  check_down 1 "Invitation Down from=${pg_invitation_binding_certificate: -6} to=${pg_invitation_binding_confirmation: -6} stage=released failure=retry_state_unverified" 2 2
  retry_confirmation_matches=true retry_certificate_matches=false
  check_down 1 "Invitation Down from=${pg_invitation_binding_certificate: -6} to=${pg_invitation_binding_confirmation: -6} stage=released failure=retry_state_unverified" 2 2
  retry_certificate_matches=true down_status=0 down_error=''
  test_certificate_catalog='changed-catalog'
  check_down 1 '' 1 1
  down_migration=$operation_migration down_target=$pg_invitation_binding_certificate busy_target=$pg_invitation_before
  operation_released="Invitation Down from=${pg_invitation_operation: -6} to=${pg_invitation_binding_certificate: -6} stage=released"
  forced_error="$operation_error $busy_query $busy_cause"
  expected_certificate=operation-catalog test_certificate_catalog=operation-catalog retry_certificate_catalog=operation-catalog
  check_down 0 ''
  test_certificate_catalog='certificate-catalog'
  check_down 1 '' 1 1
  test_certificate_catalog='operation-catalog'
  down_status=1 down_error=$operation_down_refusal
  suffix_checks=0
  check_down 0 '' 3 2
  test "$suffix_checks" = 2
  retry_suffix_matches=false
  check_down 1 "$operation_released failure=retry_state_unverified attempts=1 preflight_relation=operations" 2 2
  test "$suffix_checks" = 4
  retry_suffix_matches=true
  (
    # A second 55P03 after releasing ROOT has to preserve the suffix too.
    down_migration=$siem_migration down_target=$pg_invitation_operation busy_target=$pg_invitation_operation
    forced_error="$siem_error $busy_query $busy_cause"
    down_error="$siem_error ${busy_query//delivery_authority/registration_siem_queue} ERROR: registration SIEM entry queue is busy (SQLSTATE 55P03)"
    suffix_checks=0
    check_down 0 '' 3 2
    test "$suffix_checks" = 2
    retry_suffix_matches=false
    check_down 1 "Invitation Down from=${pg_invitation_registration_siem: -6} to=${pg_invitation_operation: -6} stage=released failure=retry_state_unverified" 2 2
    test "$suffix_checks" = 4
  )
  (
    down_migration=$empty_account_migration down_target=$pg_invitation_provider_replacement busy_target=$pg_invitation_provider_replacement
    forced_error="$empty_account_error $busy_query $busy_cause"
    down_error="$empty_account_error $busy_query $busy_cause"
    original_oids=49000,49001 forced_oids=49000,49001 retry_oids=49000,49001 target_routines_absent=true
    pg_invitation_empty_account_catalog() {
      [[ $2 == pg_invitation_admin ]] || return 1
      case "$1" in
        "$pg_invitation_empty_account")
          if [[ $busy_released == true ]]; then
            [[ ${invitation_sql_deadline:-} == 1700000020000000 ]] || return 1
            printf '%s\n' "$retry_oids"
          elif (( call_count > 0 )); then
            printf '%s\n' "$forced_oids"
          else
            printf '%s\n' "$original_oids"
          fi ;;
        "$pg_invitation_provider_replacement")
          [[ ${invitation_sql_deadline:-} == 1700000020000000 && $target_routines_absent == true ]] ;;
        *) return 1 ;;
      esac
    }
    check_down 0 '' 3 2
    down_error=$empty_account_refusal
    check_down 0 '' 3 2
    for changed_oids in 69000,49001 49000,69001; do
      forced_oids=$changed_oids
      check_down 1 '' 1 1
      forced_oids=$original_oids retry_oids=$changed_oids
      check_down 1 "Invitation Down from=${pg_invitation_empty_account: -6} to=${pg_invitation_provider_replacement: -6} stage=released failure=retry_state_unverified" 2 2
      retry_oids=$original_oids
    done
    target_routines_absent=false
    check_down 1 '' 3 2
  )
  (
    down_migration=$projection_migration down_target=$pg_invitation_empty_account busy_target=$pg_invitation_empty_account
    combined_down_target=$pg_invitation_before combined_error=$projection_busy combined_status=1
    forced_error=$projection_busy down_error=$projection_busy
    original_projection=49000,49001,49002 busy_projection=49000,49001,49002 released_projection=49000,49001,49002
    retained_account=49010,49011 surviving_account=$retained_account projection_removed=true
    pg_invitation_projection_catalog() {
      [[ $2 == pg_invitation_admin ]] || return 1
      if ((call_count > 0)); then
        [[ ${invitation_sql_deadline:-} == 1700000020000000 ]] || return 1
      fi
      case "$1" in
        "$pg_invitation_projection")
          if [[ $busy_released == true ]]; then
            printf '%s\n' "$released_projection"
          elif ((call_count > 0)); then
            printf '%s\n' "$busy_projection"
          else
            printf '%s\n' "$original_projection"
          fi ;;
        "$pg_invitation_empty_account")
          [[ $busy_released == true && $projection_removed == true ]] ;;
        *) return 1 ;;
      esac
    }
    pg_invitation_empty_account_catalog() {
      [[ $2 == pg_invitation_admin ]] || return 1
      if ((call_count > 0)); then
        [[ ${invitation_sql_deadline:-} == 1700000020000000 ]] || return 1
      fi
      case "$1" in
        "$pg_invitation_projection") printf '%s\n' "$retained_account" ;;
        "$pg_invitation_empty_account")
          [[ $busy_released == true ]] && printf '%s\n' "$surviving_account" ;;
        *) return 1 ;;
      esac
    }
    check_down 0 '' 4 2
    down_error=$projection_refusal
    check_down 0 '' 4 2

    combined_status=0
    check_down 1 "Invitation Down from=${pg_invitation_projection: -6} to=${pg_invitation_before: -6} stage=forced failure=unexpected_success" 2 0
    combined_status=1
    combined_error=$projection_refusal
    check_down 1 "Invitation Down from=${pg_invitation_projection: -6} to=${pg_invitation_before: -6} stage=forced failure=sqlstate_55P03_relation" 2 0
    combined_error=$projection_busy
    for changed in 69000,49001,49002 49000,69001,49002 49000,49001,69002 49000,49001; do
      busy_projection=$changed
      check_down 1 '' 2 1
      busy_projection=$original_projection released_projection=$changed
      check_down 1 "Invitation Down from=${pg_invitation_projection: -6} to=${pg_invitation_empty_account: -6} stage=released failure=retry_state_unverified" 3 2
      released_projection=$original_projection
    done
    projection_removed=false
    check_down 1 '' 4 2
    projection_removed=true surviving_account=49010,69011
    check_down 1 '' 4 2
  )
  retry_certificate_catalog='certificate-catalog'
  check_down 1 "$operation_released failure=retry_state_unverified attempts=1 preflight_relation=operations" 2 2
  retry_certificate_catalog=operation-catalog retry_protocol='changed-operation-protocol'
  check_down 1 "$operation_released failure=retry_state_unverified attempts=1 preflight_relation=operations" 2 2
  retry_protocol=$operation_protocol test_protocol='changed-operation-protocol'
  check_down 1 '' 1 1
  test_protocol=$operation_protocol
  down_status=124
  check_down 124 "$operation_released failure=timeout_or_killed attempts=1"
  down_status=1 down_error=$(operation_lock_error "$operation_down_lock" resource_mirror)
  check_down 1 "$operation_released failure=sqlstate_55P03_relation attempts=1 unclassified_relation=resource_mirror"

  # Reproduce the same SQLSTATE from the admission/mirror NOWAIT and from
  # DDL. Only the former may retry, and only after the original observations.
  down_error=$(operation_lock_error 'LOCK TABLE ONLY kaname.operation_admissions, ONLY kaname.resource_mirror IN ACCESS EXCLUSIVE MODE NOWAIT;' resource_mirror)
  check_down 0 '' 3 2
  down_error=$(operation_lock_error 'LOCK TABLE ONLY kaname.operation_admissions, ONLY kaname.resource_mirror IN ACCESS EXCLUSIVE MODE NOWAIT;' kaname.resource_mirror inline)
  check_down 0 '' 3 2
  retry_status=1 retry_error=$down_error
  check_down 1 "$operation_released failure=sqlstate_55P03_relation attempts=2 preflight_relation=resource_mirror retry_deadline=exhausted" 3 3
  retry_status=0 retry_error=''

  down_error=$(operation_lock_error 'ALTER TABLE kaname.operations DROP COLUMN execution_token;' operations)
  check_down 1 "$operation_released failure=sqlstate_55P03_relation attempts=1 unclassified_relation=operations"
  down_error=$(operation_lock_error 'ALTER TABLE kaname.operations DROP COLUMN execution_token;' kaname.operations inline)
  check_down 1 "$operation_released failure=sqlstate_55P03_relation attempts=1 unclassified_relation=operations"
  down_error=$(operation_lock_error "$operation_down_lock" other.operations inline)
  check_down 1 "$operation_released failure=sqlstate_55P03_relation attempts=1 unclassified_relation=other"
  down_error=$(operation_lock_error "$operation_down_lock" private_fixture_relation)
  check_down 1 "$operation_released failure=sqlstate_55P03_relation attempts=1 unclassified_relation=other"
  down_status=0 down_error=''
  expected_certificate='' expected_binding_confirmation='' forced_error=''
  down_migration="${pg_invitation_binding_full}_binding_publication_full"
  busy_error="Error: ERROR $down_migration.sql: failed to run SQL migration:"
  down_target=$pg_invitation_role_output busy_target=$pg_invitation_role_output
  check_down 0 ''
  target_binding_result=error
  check_down 1 "Invitation Down from=${pg_invitation_binding_full: -6} to=${pg_invitation_role_output: -6} stage=released failure=binding_state_unverified"
  target_binding_result=unchanged
  down_migration=$role_output_migration busy_error=$role_output_error down_target=$pg_invitation_retention
  busy_target=$down_target
  check_down 0 ''
  expected_role_output='' busy_target=$pg_invitation_before
  down_migration=$retention_migration busy_error=$retention_error down_target=$pg_invitation_carrier
  check_down 0 ''
  down_migration=$carrier_migration busy_error=$carrier_error down_target=$pg_invitation_registration
  busy_target=$down_target
  expected_retention=legacy
  check_down 0 ''
  expected_retention=absent
  check_down 0 ''
  released="Invitation Down from=${pg_invitation_carrier: -6} to=${pg_invitation_registration: -6} stage=released"
  down_status=1 down_error='Error: private test identifier (SQLSTATE 55P03)'
  check_down 1 "$released failure=sqlstate_55P03"
  down_error="$carrier_error $busy_query $busy_cause"
  check_down 0 '' 3 2
  retry_preserved=false
  check_down 1 "$released failure=retry_state_unverified" 2 2
  retry_preserved=true retry_init_held=false
  check_down 1 "$released failure=retry_state_unverified" 2 2
  retry_init_held=true
  retry_status=1 retry_error=$down_error
  check_down 1 "$released failure=sqlstate_55P03_authority retry_deadline=exhausted" 3 3
  retry_status=0 retry_error=''
  down_error="$registration_error $busy_query $busy_cause"
  check_down 1 "$released failure=sqlstate_55P03_authority"
  down_error='Error: ERROR: could not obtain lock on relation "private test relation" (SQLSTATE 55P03)'
  check_down 1 "$released failure=sqlstate_55P03_relation"
  down_error='Error: ERROR: canceling statement due to lock timeout (SQLSTATE 55P03)'
  check_down 1 "$released failure=sqlstate_55P03_lock_timeout"
  down_error='Error: private test identifier (SQLSTATE 55000)'
  check_down 1 "$released failure=sqlstate_55000"
  down_error='error: unable to upgrade connection: private pod identifier'
  check_down 1 "$released failure=kubectl_transport"
  down_error='command terminated with exit code 1'
  check_down 1 "$released failure=remote_process"
  down_error='Error: private test identifier (SQLSTATE ABCDE)'
  check_down 1 "$released failure=cli_or_transport"
  down_status=124 down_error='private test timeout'
  check_down 124 "$released failure=timeout_or_killed"
  down_error="$carrier_error $busy_query $busy_cause"
  check_down 124 "$released failure=timeout_or_killed"
  down_migration=$registration_migration busy_error=$registration_error down_target=$pg_invitation_after
  busy_target=$pg_invitation_before down_status=1 down_error=$registration_refusal
  check_down 0 '' 3 2
  forced_error=$registration_refusal
  check_down 1 "Invitation Down from=${pg_invitation_registration: -6} to=${pg_invitation_before: -6} stage=forced failure=sqlstate_55P03_authority" 1 0
  expect_failure pg_invitation_report_down_failure private-identifier "$pg_invitation_after" released 1
  expect_failure pg_invitation_report_down_failure "$pg_invitation_registration" private-identifier released 1
  expect_failure pg_invitation_report_down_failure "$pg_invitation_registration" "$pg_invitation_after" private-identifier 1
)

(
  unset EPOCHREALTIME
  EPOCHREALTIME=1700000003.250000
  cluster=fixture config=fixture invitation_primary=fixture
  timeout_calls=0
  timeout() {
    timeout_calls=$((timeout_calls + 1))
    [[ $1 == "$expected_timeout" && $2 == kubectl ]]
  }
  expected_timeout=25s
  pg_invitation_admin 'SELECT true;'
  expected_timeout=16.750000s
  invitation_sql_deadline=1700000020000000 pg_invitation_admin 'SELECT true;'
  invitation_sql_deadline=1700000003250000 expect_failure pg_invitation_admin 'SELECT true;'
  test "$timeout_calls" = 2
)

(
  # shellcheck disable=SC2329 # Called by the witness verifier.
  witness_runner() {
    [[ $# == 1 && $1 == BEGIN* && $1 == *'SET LOCAL ROLE kaname_runtime;'* &&
      $1 == *'kind-invite-0123456789ab-owner@kaname.example.test'* &&
      $1 == *"COALESCE((payload->>'code_valid_minutes')::int,0)"* &&
      $1 == *'retired IS DISTINCT FROM -2 OR NOT EXISTS'* &&
      $1 == *'ROLLBACK;'* && $1 != *'COMMIT;'* ]] || return
    printf '%s\n' "$witness_result"
  }
  witness_result=t
  pg_invitation_legacy_retention_witness witness_runner 0123456789ab
  expect_failure pg_invitation_legacy_retention_witness witness_runner invalid
  witness_result=f
  expect_failure pg_invitation_legacy_retention_witness witness_runner 0123456789ab

  # shellcheck disable=SC2329 # Called by the catalog verifier.
  catalog_runner() {
    [[ $# == 1 &&
      $1 == *'bearer_letter_deadline_v1(text,jsonb,text,timestamptz)'* &&
      $1 == *'guard_bearer_letter_retention_v1()'* &&
      $1 == *"tgname IN ('bearer_letter_retention','bearer_letter_retention_legacy')"* &&
      $1 == *"tgname='$expected_trigger'"* ]] || return
    printf '%s\n' "$catalog_result"
  }
  catalog_result=t
  expected_trigger=''
  pg_invitation_retention_catalog_matches absent catalog_runner
  expected_trigger=bearer_letter_retention
  pg_invitation_retention_catalog_matches current catalog_runner
  expected_trigger=bearer_letter_retention_legacy
  pg_invitation_retention_catalog_matches legacy catalog_runner
  expect_failure pg_invitation_retention_catalog_matches current catalog_runner
  expect_failure pg_invitation_retention_catalog_matches unknown catalog_runner
  catalog_result=f
  expect_failure pg_invitation_retention_catalog_matches legacy catalog_runner
)

cancel_cause='ERROR: canceling statement due to user request (SQLSTATE 57014)'
pg_invitation_up_canceled /dev/stdin <<< "$migration_error failed to commit transaction: $cancel_cause"
pg_invitation_up_canceled /dev/stdin "$role_output_migration" <<< "$role_output_error failed to commit transaction: $cancel_cause"
expect_failure pg_invitation_up_canceled /dev/stdin "$role_output_migration" <<< "$migration_error failed to commit transaction: $cancel_cause"
expect_failure pg_invitation_up_canceled /dev/stdin <<< "$registration_error failed to commit transaction: $cancel_cause"
expect_failure pg_invitation_up_canceled /dev/stdin <<< "$migration_error $busy_query $cancel_cause"
expect_failure pg_invitation_up_canceled /dev/stdin <<< "$migration_error failed to commit transaction: ERROR: canceling statement due to lock timeout (SQLSTATE 55P03)"

invitation_old_pods=(first second)
invitation_old_processes=(before-first before-second)
invitation_old_ports=(10001 10002)
pg_invitation_probe() {
  if [[ $1 == first ]]; then
    [[ $2 == before-first && $3 == 10001 && $4 == "$ready_first" ]]
  else
    [[ $1 == second && $2 == before-second && $3 == 10002 && $4 == "$ready_second" ]]
  fi
}
ready_first=200 ready_second=200
pg_invitation_probe_old 200
ready_first=503
expect_failure pg_invitation_probe_old 503
expect_failure pg_invitation_probe_old 200
ready_second=503
pg_invitation_probe_old 503

# Read the ledger, catalog and delivery obligations while the original pods
# are probed. A failed observation must still cancel the exact pending COMMIT.
(
  marker=$(mktemp)
  trap 'rm -f -- "$marker"' EXIT
  previous_history=history previous_catalog=catalog debt=debt
  pg_wait() { [[ $3 == pg_invitation_commit_waiting && $fault != missing ]]; }
  pg_invitation_commit_waiter() {
    [[ $1 == 'pg_cancel_backend(a.pid)' ]] || return 1
    printf 'cancel\n' >> "$marker"
    if [[ $fault == refused ]]; then echo f; else echo t; fi
    [[ $fault != disconnect ]]
  }
  observation() {
    if [[ $fault == "$1" ]]; then echo changed; else echo "$1"; fi
    [[ $fault != "error-$1" ]]
  }
  pg_invitation_history() { observation history; }
  # shellcheck disable=SC2329 # pg_invitation_observe_commit calls this catalog reader by name.
  pg_invitation_catalog() { [[ $1 == pg_invitation_admin ]] && observation catalog; }
  pg_invitation_debt() { observation debt; }
  for fault in none missing history catalog debt error-history error-catalog error-debt first second refused disconnect; do
    : > "$marker"
    ready_first=200 ready_second=200
    if [[ $fault == first ]]; then ready_first=503; fi
    if [[ $fault == second ]]; then ready_second=503; fi
    if [[ $fault == none ]]; then pg_invitation_observe_commit; else expect_failure pg_invitation_observe_commit; fi
    if [[ $fault == missing ]]; then test ! -s "$marker"; else test "$(cat "$marker")" = cancel; fi
  done
)

(
  unset EPOCHREALTIME
  EPOCHREALTIME=1700000000.000000
  sleep 2 &
  invitation_up_pid=$!
  trap 'if [[ -n $invitation_up_pid ]]; then
    kill "$invitation_up_pid" 2>/dev/null || true
    wait "$invitation_up_pid" 2>/dev/null || true
  fi' EXIT
  pg_invitation_commit_waiting() { [[ $invitation_sql_deadline == "$poll_deadline_expected" ]]; }
  poll_deadline_expected=1700000005000000
  pg_operation_wait_for_commit_or_exit 1700000020000000
  poll_deadline_expected=1700000001000000
  pg_operation_wait_for_commit_or_exit 1700000001000000
  wait_status=0
  pg_operation_wait_for_commit_or_exit 1700000000000000 || wait_status=$?
  [[ $wait_status == 1 ]]
  kill "$invitation_up_pid"
  wait "$invitation_up_pid" 2>/dev/null || true
  wait_status=0
  pg_operation_wait_for_commit_or_exit 1700000020000000 || wait_status=$?
  [[ $wait_status == 2 ]]
  invitation_up_pid=''
)

(
  invitation_dir=$(mktemp -d)
  invitation_up_pid='' invitation_barrier_active=false
  trap 'if [[ -n $invitation_up_pid ]]; then
    kill "$invitation_up_pid" 2>/dev/null || true
    wait "$invitation_up_pid" 2>/dev/null || true
  fi; rm -rf -- "$invitation_dir"' EXIT
  pg_lock_namespace=200
  transition_history=ledger-207 transition_certificate=certificate-207
  debt='{"protocol":{"leased":true},"audit":[1],"mail":[2]}'
  unset EPOCHREALTIME
  pg_invitation_history() {
    if [[ $up_fault == history && -n ${invitation_sql_deadline:-} ]]; then
      printf 'changed-history\n'
    else
      printf '%s\n' "$transition_history"
    fi
  }
  pg_operation_prior_catalog() {
    if [[ $up_fault == catalog && -n ${invitation_sql_deadline:-} ]]; then printf '1\n'; else printf '0\n'; fi
  }
  pg_invitation_certificate_catalog() {
    [[ $* == "$pg_invitation_binding_certificate pg_invitation_admin" ]] || return 1
    if [[ $up_fault == certificate && -n ${invitation_sql_deadline:-} ]]; then
      printf 'changed-certificate\n'
    else
      printf '%s\n' "$transition_certificate"
    fi
  }
  pg_invitation_debt() {
    if [[ ${1:-} == transport ]]; then
      [[ -f $invitation_dir/blocked && ! -f $invitation_dir/canceled ]] || return 1
      jq -ce 'del(.protocol)' <<< "$debt"
    elif [[ $up_fault == debt && -n ${invitation_sql_deadline:-} ]]; then
      printf '{}\n'
    else
      printf '%s\n' "$debt"
    fi
  }
  pg_invitation_commit_barrier_install() { [[ $1 == "$pg_invitation_operation" && $invitation_barrier_active == true ]]; }
  pg_invitation_commit_barrier_remove() { [[ -f $invitation_dir/released ]]; }
  pg_invitation_lock_start() { [[ $* == "commit $pg_invitation_commit_key $pg_lock_namespace" ]]; }
  pg_invitation_lock_state() {
    [[ $* == "commit $pg_invitation_commit_key $pg_lock_namespace true" &&
      ( -z ${invitation_sql_deadline:-} || $invitation_sql_deadline == 1700000020000000 ) ]]
  }
  pg_wait() { [[ $1 == 20 && $3 == pg_invitation_lock_state ]] && "${@:3}"; }
  pg_invitation_release() {
    [[ $1 == commit && -f $invitation_dir/canceled && -z $invitation_up_pid ]] || return 1
    : > "$invitation_dir/released"
  }
  pg_invitation_probe_old() {
    [[ $1 == 200 && ${invitation_old_processes[*]} == 'before-first before-second' ]] || return 1
    printf 'ready\n' >> "$invitation_dir/probes"
  }
  pg_invitation_commit_waiting() { [[ -f $invitation_dir/blocked && ! -f $invitation_dir/canceled ]]; }
  pg_invitation_commit_waiter() {
    [[ $1 == 'pg_cancel_backend(a.pid)' && -f $invitation_dir/blocked && ! -f $invitation_dir/canceled ]] || return 1
    : > "$invitation_dir/canceled"
    printf 't\n'
  }
  pg_invitation_migrate() {
    local poll
    [[ $1 == up && $2 == "$pg_invitation_operation" ]] || return 99
    if [[ ! -s $invitation_dir/attempts ]]; then
      printf '%s\n' "$3" >> "$invitation_dir/attempts"
      case "$up_fault" in
        relation) operation_lock_error "$operation_up_lock" audit_outbox ;;
        *) printf '%s\n' "$operation_up_refusal" ;;
      esac > "$invitation_dir/up.log"
      if [[ $up_fault == unknown ]]; then return 124; fi
      return 1
    fi
    printf '%s\n' "$3" >> "$invitation_dir/attempts"
    : > "$invitation_dir/blocked"
    for ((poll=0; poll<100; poll++)); do
      if [[ -f $invitation_dir/canceled ]]; then
        printf '%s failed to commit transaction: %s\n' "$operation_error" "$cancel_cause" > "$invitation_dir/up.log"
        return 1
      fi
      sleep 0.01
    done
    return 99
  }
  pg_operation_wait_for_commit_or_exit() {
    local poll
    [[ $1 == 1700000020000000 ]] || return 1
    for ((poll=0; poll<100; poll++)); do
      if pg_invitation_commit_waiting; then return 0; fi
      if ! kill -0 "$invitation_up_pid" 2>/dev/null; then
        if [[ $up_fault == deadline ]]; then
          EPOCHREALTIME=1700000020.000000
        else
          EPOCHREALTIME=1700000002.000000
        fi
        return 2
      fi
      sleep 0.01
    done
    return 1
  }
  for up_fault in none relation unknown history catalog certificate debt deadline; do
    rm -f -- "$invitation_dir/"{attempts,blocked,canceled,probes,released}
    invitation_barrier_active=false invitation_up_pid=''
    EPOCHREALTIME=1700000000.000000
    if [[ $up_fault == none ]]; then
      pg_operation_cancel_upgrade
      test "$(cat "$invitation_dir/attempts")" = $'120.000000s\n118.000000s'
      test "$(cat "$invitation_dir/probes")" = $'ready\nready'
      [[ -f $invitation_dir/released && $invitation_barrier_active == false ]]
    else
      expect_failure pg_operation_cancel_upgrade
      test "$(cat "$invitation_dir/attempts")" = 120.000000s
      [[ ! -e $invitation_dir/canceled && ! -e $invitation_dir/released ]]
    fi
  done
)

kn() { printf '%s\n' "$kn_reply"; }
kn_reply='{"items":[{"endpoints":[{"targetRef":{"name":"api","uid":"observed"},"conditions":{"ready":true}}]}]}'
pg_invitation_endpoint observed true
expect_failure pg_invitation_endpoint observed false
expect_failure pg_invitation_endpoint replaced true
kn_reply=$(jq -c '.items[0].endpoints[0].conditions.terminating=true' <<< "$kn_reply")
pg_invitation_endpoint observed false
expect_failure pg_invitation_endpoint observed true
kn_reply=$(jq -c '.items[0].endpoints[0].conditions.ready=false' <<< "$kn_reply")
pg_invitation_endpoint observed false
expect_failure pg_invitation_endpoint observed true
kn_reply='{"items":[]}'
expect_failure pg_invitation_endpoint observed false

(
  invitation_dir=$(mktemp -d)
  trap 'rm -rf -- "$invitation_dir"' EXIT
  printf '%s\n' '{"token":"synthetic.jwt.fixture"}' > "$invitation_dir/k07-issue.json"
  email=original@example.invalid
  user=usr00000000000000001 account=acc00000000000000001
  me_reply=$(jq -nc --arg email "$email" --arg user "$user" --arg account "$account" '
    {$email, userId:$user, subject:("user:" + $user), accounts:[{accountId:$account, roles:["owner"]}]}')
  account_reply=$(jq -nc --arg user "$user" --arg account "$account" '{id:$account, ownerUserId:$user, name:"original"}')
  http_status=200
  curl() {
    local url=${!#} output='' response
    test "$(cat)" = 'header = "Authorization: Bearer synthetic.jwt.fixture"' || return
    while (($# > 1)); do
      if [[ $1 == --output ]]; then output=$2; break; fi
      shift
    done
    case "$url" in
      https://kaname.example.test:42[12]/iam/v1/me) response=$me_reply ;;
      https://kaname.example.test:42[12]/iam/v1/accounts/"$account") response=$account_reply ;;
      *) return 1 ;;
    esac
    printf '%s\n' "$response" > "$output"
    printf '%s' "$http_status"
  }
  original=$(pg_role_output_original_resource 421 "$email")
  test "$(pg_role_output_original_resource 422 "$email")" = "$original"
  http_status=503 expect_failure pg_role_output_original_resource 422 "$email"
  expect_failure pg_role_output_original_resource 422 other@example.invalid
  account_reply=$(jq -c '.ownerUserId = "usr00000000000000002"' <<< "$account_reply")
  expect_failure pg_role_output_original_resource 422 "$email"
)

pg_invitation_admin() { printf '%s\n' "$test_history"; }
test_history='[{"id":1,"version_id":0,"is_applied":true},{"id":2,"version_id":1,"is_applied":true},{"id":3,"version_id":2,"is_applied":true}]'
versions=$'1\n2'
pg_invitation_applied "$versions"
expect_failure pg_invitation_applied '2'
for change in '.[1:]' '.[1].is_applied=false' '.[1:3] |= reverse' \
  '. += [{id:4,version_id:2,is_applied:true}]' '. += [{id:4,version_id:2,is_applied:false}]'; do
  invalid_history=$(jq -c "$change" <<< "$test_history")
  test_history=$invalid_history expect_failure pg_invitation_applied "$versions"
done

versions=$(
  seq 158
  printf '%s\n' 20261223170000 20261223173000 20261224140000 20261224140100 \
    20261224140200 20261225180000 20261227190000 20261228010000
  seq 20261228044050 20261228044059
  seq 20261228044100 20261228044120
  printf '%s\n' "$pg_invitation_before" "$pg_invitation_after" "$pg_invitation_registration" "$pg_invitation_carrier"
)
pg_invitation_verify_versions "$versions"
retention_versions="$versions"$'\n'"$pg_invitation_retention"
pg_invitation_verify_versions "$retention_versions"
role_output_versions="$retention_versions"$'\n'"$pg_invitation_role_output"
pg_invitation_verify_versions "$role_output_versions"
binding_full_versions="$role_output_versions"$'\n'"$pg_invitation_binding_full"
pg_invitation_verify_versions "$binding_full_versions"
binding_account_versions="$binding_full_versions"$'\n'"$pg_invitation_binding_account"
pg_invitation_verify_versions "$binding_account_versions"
binding_confirmation_versions="$binding_account_versions"$'\n'"$pg_invitation_binding_confirmation"
pg_invitation_verify_versions "$binding_confirmation_versions"
certificate_versions="$binding_confirmation_versions"$'\n'"$pg_invitation_binding_certificate"
pg_invitation_verify_versions "$certificate_versions"
expect_failure pg_invitation_verify_versions "$binding_confirmation_versions"$'\n'"$pg_invitation_operation"
expect_failure pg_invitation_verify_versions "${certificate_versions/$pg_invitation_binding_certificate/20261228044324}"
operation_versions="$certificate_versions"$'\n'"$pg_invitation_operation"
pg_invitation_verify_versions "$operation_versions"
siem_versions="$operation_versions"$'\n'"$pg_invitation_registration_siem"
provider_versions="$siem_versions"$'\n'"$pg_invitation_provider_replacement"
pg_invitation_verify_versions "$siem_versions"
pg_invitation_verify_versions "$provider_versions"
empty_account_versions="$provider_versions"$'\n'"$pg_invitation_empty_account"
pg_invitation_verify_versions "$empty_account_versions"
projection_versions="$empty_account_versions"$'\n'"$pg_invitation_projection"
pg_invitation_verify_versions "$projection_versions"
target_project_versions="$projection_versions"$'\n'"$pg_invitation_target_project"
pg_invitation_verify_versions "$target_project_versions"
expect_failure pg_invitation_verify_versions "$empty_account_versions"$'\n'"$pg_invitation_target_project"
expect_failure pg_invitation_verify_versions "$provider_versions"$'\n'"$pg_invitation_projection"
expect_failure pg_invitation_verify_versions "$projection_versions"$'\n'20261229000000
expect_failure pg_invitation_verify_versions "$siem_versions"$'\n'"$pg_invitation_empty_account"
expect_failure pg_invitation_verify_versions "$empty_account_versions"$'\n'20261229000000
expect_failure pg_invitation_verify_versions "$operation_versions"$'\n'"$pg_invitation_provider_replacement"
expect_failure pg_invitation_verify_versions "$certificate_versions"$'\n'"$pg_invitation_registration_siem"
expect_failure pg_invitation_verify_versions "$provider_versions"$'\n'20261229000000
expect_failure pg_invitation_verify_versions "$binding_account_versions"$'\n'"$pg_invitation_operation"
expect_failure pg_invitation_verify_versions "$binding_full_versions"$'\n'"$pg_invitation_binding_confirmation"
expect_failure pg_invitation_verify_versions "${binding_confirmation_versions/$pg_invitation_binding_confirmation/20261228044321}"
expect_failure pg_invitation_verify_versions "$role_output_versions"$'\n'"$pg_invitation_binding_account"
expect_failure pg_invitation_verify_versions "$binding_full_versions"$'\n'"$pg_invitation_operation"
expect_failure pg_invitation_verify_versions "$role_output_versions"$'\n'"$pg_invitation_operation"
expect_failure pg_invitation_verify_versions "${binding_account_versions/$pg_invitation_binding_full/20261228044315}"
expect_failure pg_invitation_verify_versions "${binding_account_versions/$pg_invitation_binding_account/20261228044318}"
expect_failure pg_invitation_verify_versions "${versions%$'\n'*}"
expect_failure pg_invitation_verify_versions "${versions/$pg_invitation_after/20261228044300}"
expect_failure pg_invitation_verify_versions "${versions/$pg_invitation_registration/20261228044303}"
expect_failure pg_invitation_verify_versions "${versions/$pg_invitation_carrier/20261228044306}"
expect_failure pg_invitation_verify_versions "$versions"$'\n'"$pg_invitation_operation"
expect_failure pg_invitation_verify_versions "$versions"$'\n'"$pg_invitation_role_output"
expect_failure pg_invitation_verify_versions "$retention_versions"$'\n'"$pg_invitation_operation"
expect_failure pg_invitation_verify_versions "${role_output_versions/$pg_invitation_role_output/20261228044312}"
expect_failure pg_invitation_verify_versions "$role_output_versions"$'\n'"$pg_invitation_role_output"
expect_failure pg_invitation_verify_versions "$operation_versions"$'\n'20261229000000
expect_failure pg_invitation_verify_versions "${versions%$'\n'*}"$'\n'"$pg_invitation_operation"
expect_failure pg_invitation_verify_versions "${versions/20261228044050/20261228044049}"
expect_failure pg_invitation_verify_versions "${versions/20261228044051/20261228044052}"
for position in {159..166}; do
  expect_failure pg_invitation_verify_versions "$(sed "${position}d" <<< "$operation_versions")"
done
expect_failure pg_invitation_verify_versions "$versions"$'\n'20261229000000

(
  original_versions=$target_project_versions
  confirmation_snapshot='{"routines":{"authority_binding_stage_rebase_publication_v3":{"oid":10}}}'
  rolled_back_snapshot=$confirmation_snapshot
  certificate_snapshot=certificate-catalog prior_certificate=previous-certificate-catalog operation_snapshot=operation-catalog
  restored_certificate=$prior_certificate restored_207=$certificate_snapshot
  current_catalog=invitation-catalog
  identity=shared-roles
  ledger=$(jq -cRn '[inputs | tonumber] | map({version_id:., is_applied:true})' <<< "$original_versions")
  current_versions=$original_versions
  current_history=$ledger
  down_calls=0
  operation_protocol='operation-protocol'
  provider_catalog_valid=true
  operation_ready=true
  pg_invitation_operation_protocol() {
    [[ $1 == false ]] && printf '%s\n' "$operation_protocol"
  }
  pg_invitation_operation_suffix_catalog_matches() {
    [[ $provider_catalog_valid == true && ${current_versions##*$'\n'} == "$1" && $2 == pg_invitation_admin ]]
  }
  pg_wait() {
    [[ $1 == 35 && $3 == pg_invitation_probe_old && $4 == 200 && $operation_ready == true &&
      ${current_versions##*$'\n'} == "$pg_invitation_operation" ]]
  }
  pg_invitation_down_step() {
    ((down_calls += 1))
    local migration=$1 target=$2 history=$3 busy_target=$6
    local version=${migration%%_*} expected_snapshot='' expected_certificate=''
    if [[ $version == "$pg_invitation_target_project" ]]; then
      [[ $migration == "${pg_invitation_target_project}_binding_target_project" && $target == "$pg_invitation_projection" ]] || return 1
    fi
    if [[ $version == "$pg_invitation_projection" ]]; then
      [[ $migration == "$projection_migration" && $target == "$pg_invitation_empty_account" ]] || return 1
    fi
    if (( version >= pg_invitation_binding_confirmation )); then expected_snapshot=$confirmation_snapshot; fi
    case "$version" in
      "$pg_invitation_operation"|"$pg_invitation_registration_siem"|"$pg_invitation_provider_replacement"|"$pg_invitation_empty_account"|"$pg_invitation_projection"|"$pg_invitation_target_project")
        expected_certificate=$operation_snapshot ;;
      "$pg_invitation_binding_certificate") expected_certificate=$certificate_snapshot ;;
      "$pg_invitation_binding_confirmation") expected_certificate=$prior_certificate ;;
    esac
    [[ $9 == "$expected_snapshot" && ${10} == "$expected_certificate" ]] || return
    [[ $current_versions == *$'\n'"${migration%%_*}" && ${current_versions%$'\n'*} == *$'\n'"$target" &&
      $history == "$current_history" && $4 == registration && $5 == carrier && $7 == current && $8 == role-catalog ]] || return
    if [[ $migration == "$operation_migration" ]]; then
      [[ $busy_target == "$expected_operation_target" ]] || return
    else
      [[ $busy_target == "$target" ]] || return
    fi
    if [[ $version == "$pg_invitation_provider_replacement" || $version == "$pg_invitation_empty_account" ||
          $version == "$pg_invitation_projection" ]]; then
      [[ ${11} == "$expected_operation_target" ]] || return
    else
      [[ -z ${11} ]] || return
    fi
    current_versions=${current_versions%$'\n'*}
    current_history=$(jq -c '.[0:-1]' <<< "$current_history")
  }
  pg_invitation_identity() { printf '%s\n' shared-roles; }
  pg_invitation_applied() { [[ $1 == "$current_versions" ]]; }
  pg_operation_return_previous() {
    [[ $1 == "$current_versions" && ${1##*$'\n'} == "$pg_invitation_binding_certificate" ]]
  }
  pg_invitation_history() { printf '%s\n' "$current_history"; }
  pg_invitation_preserved() {
    local review=''
    if (( ${current_versions##*$'\n'} >= pg_invitation_operation )); then review=false; fi
    [[ $1 == "$current_history" && $2 == invitation-catalog && $3 == registration && $4 == carrier &&
      $5 == current && $6 == role-catalog && $7 == "$review" ]]
  }
  pg_invitation_confirmation_catalog() {
    [[ $2 == pg_invitation_admin ]] || return 1
    case "$1" in
      "$pg_invitation_binding_certificate"|"$pg_invitation_binding_confirmation"|"$pg_invitation_operation"|"$pg_invitation_registration_siem"|"$pg_invitation_provider_replacement"|"$pg_invitation_empty_account"|"$pg_invitation_projection")
        printf '%s\n' "$confirmation_snapshot" ;;
      "$pg_invitation_binding_account") printf '%s\n' "$rolled_back_snapshot" ;;
      *) return 1 ;;
    esac
  }
  pg_invitation_certificate_catalog() {
    [[ $2 == pg_invitation_admin ]] || return 1
    case "$1" in
      "$pg_invitation_operation"|"$pg_invitation_registration_siem"|"$pg_invitation_provider_replacement"|"$pg_invitation_empty_account"|"$pg_invitation_projection") printf '%s\n' "$operation_snapshot" ;;
      "$pg_invitation_binding_certificate") printf '%s\n' "$restored_207" ;;
      "$pg_invitation_binding_confirmation") printf '%s\n' "$restored_certificate" ;;
      *) return 1 ;;
    esac
  }
  run_down_suffix() {
    expected_operation_target=$pg_invitation_before
    current_versions=$1
    current_history=$(jq -c --argjson version "${current_versions##*$'\n'}" \
      'map(select(.version_id <= $version))' <<< "$ledger")
    pg_invitation_down_suffix "$current_versions" "$current_history" registration carrier role-catalog \
      "$pg_invitation_before" "$confirmation_snapshot" "$certificate_snapshot" "$prior_certificate" "$operation_snapshot"
  }
  for head in "$binding_confirmation_versions" "$certificate_versions" "$operation_versions" "$siem_versions" "$provider_versions" "$empty_account_versions" "$projection_versions" "$target_project_versions"; do
    run_down_suffix "$head"
    [[ $current_versions == "$role_output_versions" && $current_history == "$(jq -c '.[0:203]' <<< "$ledger")" ]]
  done
  # The independent 202 rollout must pass its own 206, 207 and 208 snapshots.
  # The shared helper refuses an incomplete snapshot before the first Down.
  run_role_output_down() {
    down_calls=0
    current_versions=$1
    current_history=$(jq -c --argjson version "${current_versions##*$'\n'}" \
      'map(select(.version_id <= $version))' <<< "$ledger")
    expected_operation_target=$pg_invitation_retention
    transition_confirmation=$2 transition_certificate=$3 transition_certificate_previous=$4 head_certificate=$5 \
      pg_role_output_down_bindings "$current_versions" "$current_history" registration carrier role-catalog
  }
  snapshot_names=(confirmation certificate previous-certificate operation)
  for head in "$binding_confirmation_versions" "$certificate_versions" "$operation_versions" "$siem_versions" "$provider_versions" "$empty_account_versions" "$projection_versions" "$target_project_versions"; do
    run_role_output_down "$head" "$confirmation_snapshot" "$certificate_snapshot" "$prior_certificate" "$operation_snapshot"
    head_count=$(wc -l <<< "$head")
    ((down_calls == head_count - 203))
    [[ $current_versions == "$role_output_versions" && $current_history == "$(jq -c '.[0:203]' <<< "$ledger")" ]]
    case "$head_count" in
      206) required_snapshots=(0 2) ;;
      207)
        required_snapshots=(0 1 2)
        printf '%s\n' 'I06 snapshots complete down_calls=4 migrations=203'
        ;;
      208|209|210|211|212|213) required_snapshots=(0 1 2 3) ;;
      *) exit 1 ;;
    esac
    for missing in "${required_snapshots[@]}"; do
      snapshots=("$confirmation_snapshot" "$certificate_snapshot" "$prior_certificate" "$operation_snapshot")
      snapshots[missing]=''
      expect_failure run_role_output_down "$head" "${snapshots[@]}"
      ((down_calls == 0))
      [[ $current_versions == "$head" && $current_history == "$(jq -c --argjson count "$head_count" '.[0:$count]' <<< "$ledger")" ]]
      if ((head_count == 207)); then
        printf 'I06 snapshot missing=%s down_calls=0 migrations=207 history=unchanged\n' "${snapshot_names[missing]}"
      fi
    done
  done
  expect_failure run_role_output_down "$operation_versions" "$confirmation_snapshot" "$certificate_snapshot" "$prior_certificate" "$certificate_snapshot"
  provider_catalog_valid=false expect_failure run_down_suffix "$provider_versions"
  operation_ready=false expect_failure run_down_suffix "$provider_versions"
  restored_certificate='changed-certificate'
  expect_failure run_down_suffix "$certificate_versions"
  restored_certificate=$prior_certificate
  restored_207=$operation_snapshot
  expect_failure run_down_suffix "$operation_versions"
  restored_207=$certificate_snapshot
  rolled_back_snapshot='{"routines":{"authority_binding_stage_rebase_publication_v3":{"oid":11}}}'
  expect_failure run_down_suffix "$operation_versions"
)

test_role_output_up() {
  local transition_history transition_confirmation transition_certificate_previous transition_certificate
  local observed_history
  pg_lock_key=100 pg_lock_namespace=200 pg_mixed_authority_key=300
  product_image=current revision=revision invitation_uid=fixture
  stage=original-init fault=''
  pg_wait() { "${@:3}"; }
  pg_invitation_lock_start() {
    case "$stage $*" in
      'original-init upgrade 100 200') stage=queued ;;
      'binding-init return-auth 300 200') stage=auth-held ;;
      *) return 1 ;;
    esac
  }
  pg_invitation_lock_state() {
    case "$stage $*" in
      'queued upgrade 100 200 false'|'binding-init upgrade 100 200 true'|\
      'auth-held upgrade 100 200 true'|'auth-held return-auth 300 200 true'|\
      'managed-up return-auth 300 200 true') ;;
      *) return 1 ;;
    esac
    [[ $fault != lost-init || $* != 'upgrade 100 200 true' ]]
  }
  pg_invitation_release() {
    case "$stage $1" in
      'queued up-init') stage='binding-init' ;;
      'binding-init upgrade') stage=ordinary-up ;;
      'auth-held upgrade') stage=managed-up ;;
      'managed-up return-auth') stage=awaiting-owner ;;
      *) return 1 ;;
    esac
  }
  pg_invitation_patch_image() { [[ $stage == binding-init && $1 == current ]]; }
  # shellcheck disable=SC2329 # Invoked by the staged pg_wait witness.
  pg_invitation_initializer() {
    [[ $stage == binding-init && $* == 'current 100 false' ]] ||
      [[ $stage == managed-up && $* == 'current 300 false' ]]
  }
  pg_role_output_start_binding_up
  test "$stage" = binding-init
  stage=original-init fault=lost-init
  expect_failure pg_role_output_start_binding_up
  fault=''

  transition_history='[{"version_id":20261228044320,"id":206},{"version_id":20261228044323,"id":207}]'
  transition_confirmation='confirmation-catalog'
  transition_certificate_previous='{"routine":{"oid":11,"body":"v206"}}'
  transition_certificate='{"routine":{"oid":11,"body":"v207"}}'
  operation_certificate='{"routine":{"oid":11,"body":"v208"}}'
  new_protocol='{"epoch":"epoch-1","instance":"instance-1"}'
  operation_protocol='' head_certificate='' suffix_reference=''
  pg_invitation_operation_suffix_catalog_matches() {
    [[ $1 == "$pg_invitation_operation" && $2 == pg_invitation_admin && $fault != suffix ]] || return 1
    case "$stage ${3:-same}" in
      'managed-up capture') [[ -z $suffix_reference ]] && suffix_reference=recorded ;;
      'managed-up reapply'|'managing-ready same') [[ $suffix_reference == recorded ]] ;;
      *) return 1 ;;
    esac
  }
  pg_invitation_applied() { [[ $1 == "$versions" && ($stage == managing-ready || $stage == managed-up) ]]; }
  pg_invitation_history() {
    if [[ $fault == ledger ]]; then jq -c '.[0].id+=1' <<< "$observed_history"; else printf '%s\n' "$observed_history"; fi
  }
  pg_role_output_installation_preserved() {
    [[ $1 == "$observed_history" && $2 == role-catalog && $fault != debt ]] || return
    case "$stage $3" in
      'managed-up true'|'managing-ready '|'managing-ready false') ;;
      *) return 1 ;;
    esac
  }
  pg_invitation_confirmation_catalog() {
    [[ $* == "${versions##*$'\n'} pg_invitation_admin" ]] || return
    printf '%s\n' "$transition_confirmation"
  }
  pg_invitation_certificate_catalog() {
    [[ $* == "${versions##*$'\n'} pg_invitation_admin" ]] || return
    if [[ $fault == certificate && $stage == managed-up ]]; then
      jq -c '.routine.oid+=1' <<< "$observed_certificate"
    else
      printf '%s\n' "$observed_certificate"
    fi
  }
  pg_invitation_operation_protocol() {
    case "$stage $1" in
      'managed-up true') printf '%s\n' "$new_protocol" ;;
      'managing-ready false')
        if [[ $fault == active-epoch ]]; then printf '%s\n' '{"epoch":"other"}'; else printf '%s\n' "$new_protocol"; fi ;;
      *) return 1 ;;
    esac
  }
  pg_invitation_confirm_operation() {
    [[ $stage == awaiting-owner && $1 == previous && $2 == "$new_protocol" && $fault != approval ]] || return
    stage=approved
  }
  pg_invitation_rollout() {
    [[ $* == 'current revision' && ($stage == approved || $stage == ordinary-up) ]] || return
    stage=managing-ready
  }
  # shellcheck disable=SC2329 # Invoked by pg_wait after the rollout.
  pg_mixed_image_retired() { [[ $* == 'fixture previous' && $stage == managing-ready ]]; }
  run_role_output_up() {
    versions=$1 stage=binding-init
    pg_role_output_finish_up "$versions" role-catalog previous
  }

  history_207=$transition_history certificate_207=$transition_certificate
  transition_history=$(jq -c '.[0:1]' <<< "$history_207")
  transition_certificate=''
  observed_history=$transition_history observed_certificate=$transition_certificate_previous
  run_role_output_up "$binding_confirmation_versions"
  [[ -z $operation_protocol && $head_certificate == "$transition_certificate_previous" ]]
  transition_history=$history_207 transition_certificate=$certificate_207
  observed_history=$transition_history observed_certificate=$transition_certificate
  run_role_output_up "$certificate_versions"
  [[ -z $operation_protocol && $head_certificate == "$transition_certificate" ]]
  observed_history=$(jq -c --argjson version "$pg_invitation_operation" '.+[{version_id:$version,id:208}]' <<< "$transition_history")
  observed_certificate=$operation_certificate
  for fault in lost-init ledger certificate debt suffix approval active-epoch; do
    suffix_reference=''
    expect_failure run_role_output_up "$operation_versions"
  done
  fault='' suffix_reference=''
  run_role_output_up "$operation_versions"
  [[ $operation_protocol == "$new_protocol" && $head_certificate == "$operation_certificate" ]]
  expect_failure run_role_output_up "$operation_versions"
  new_protocol='{"epoch":"epoch-2","instance":"instance-1"}'
  expect_failure run_role_output_up "$operation_versions"
  new_protocol='{"epoch":"epoch-2","instance":"instance-2"}'
  run_role_output_up "$operation_versions"
  [[ $operation_protocol == "$new_protocol" ]]
}
(test_role_output_up)

(
  # Each successful targeted Up has to append its own row, keep the earlier
  # rows, and preserve the prior definitions across the function-only change.
  current_catalog=invitation-catalog
  ledger=$(jq -cRn '[inputs | tonumber] | to_entries |
    map({id:(.key+1), version_id:.value, is_applied:true})' <<< "$operation_versions")
  role_output_history=$(jq -c '.[0:203]' <<< "$ledger")
  unchanged_v3='{"routines":{"authority_binding_stage_rebase_publication_v3":{"oid":10}}}'
  confirmed='{"routines":{"authority_binding_stage_rebase_publication_v3":{"oid":10},
                          "authority_binding_stage_rebase_publication_v4":{"oid":11}}}'
  prior_certificate='{"capture":{"body":"original","oid":12,"acl":[]}}'
  revised_certificate='{"capture":{"body":"revised","oid":12,"acl":[]}}'
  operation_certificate='{"capture":{"body":"operation","oid":12,"acl":[]}}'
  expected_certificate=$revised_certificate expected_head=$operation_certificate
  pg_invitation_migrate() {
    [[ $1 == up && $3 == 120s ]] || return 1
    test_history=$(jq -ce --argjson target "$2" --argjson before "$test_history" '
      map(select(.version_id <= $target)) | select(length == ($before|length)+1)' <<< "$ledger")
  }
  pg_invitation_applied() { [[ $(jq -r '.[].version_id' <<< "$test_history") == "$1" ]]; }
  pg_invitation_history() { printf '%s\n' "$test_history"; }
  pg_invitation_preserved() {
    [[ $1 == "$test_history" && $2 == invitation-catalog && $3 == registration && $4 == carrier &&
      $5 == current && $6 == role-catalog ]]
  }
  pg_invitation_confirmation_catalog() {
    [[ $2 == pg_invitation_admin ]] || return 1
    case "$1" in
      "$pg_invitation_binding_account") printf '%s\n' "$unchanged_v3" ;;
      "$pg_invitation_binding_confirmation"|"$pg_invitation_binding_certificate") printf '%s\n' "$confirmed" ;;
      *) return 1 ;;
    esac
  }
  pg_invitation_certificate_catalog() {
    [[ $2 == pg_invitation_admin ]] || return 1
    case "$1" in
      "$pg_invitation_binding_confirmation") printf '%s\n' "$prior_certificate" ;;
      "$pg_invitation_binding_certificate") printf '%s\n' "$expected_certificate" ;;
      "$pg_invitation_operation"|"$pg_invitation_registration_siem"|"$pg_invitation_provider_replacement"|"$pg_invitation_empty_account"|"$pg_invitation_projection")
        printf '%s\n' "$expected_head" ;;
      *) return 1 ;;
    esac
  }
  run_up_suffix() {
    test_history=$role_output_history
    pg_invitation_up_binding_suffix "$1" "$role_output_history" registration carrier role-catalog
  }
  for head in "$binding_confirmation_versions" "$certificate_versions" "$operation_versions" "$siem_versions" "$provider_versions" "$empty_account_versions" "$projection_versions"; do
    run_up_suffix "$head"
    case "${head##*$'\n'}" in
      "$pg_invitation_binding_confirmation") expected=$prior_certificate count=206 expected_207='' ;;
      "$pg_invitation_binding_certificate") expected=$revised_certificate count=207 expected_207=$revised_certificate ;;
      "$pg_invitation_operation"|"$pg_invitation_registration_siem"|"$pg_invitation_provider_replacement"|"$pg_invitation_empty_account"|"$pg_invitation_projection")
        expected=$operation_certificate count=207 expected_207=$revised_certificate ;;
    esac
    [[ $transition_history == "$(jq -c --argjson count "$count" '.[0:$count]' <<< "$ledger")" &&
      $transition_confirmation == "$confirmed" && $transition_certificate_previous == "$prior_certificate" &&
      $transition_certificate == "$expected_207" ]]
    [[ $(pg_invitation_certificate_catalog_at_head "${head##*$'\n'}" "${transition_certificate:-$transition_certificate_previous}" pg_invitation_admin) == "$expected" ]]
  done
  expected_certificate=$(jq -c '.capture.oid += 1' <<< "$revised_certificate")
  expect_failure run_up_suffix "$certificate_versions"
  expected_certificate=$revised_certificate
  expected_head=$(jq -c '.capture.acl += [["PUBLIC","kaname_migrator","EXECUTE",false]]' <<< "$operation_certificate")
  expect_failure pg_invitation_certificate_catalog_at_head "$pg_invitation_operation" "$transition_certificate" pg_invitation_admin
  ledger=$(jq -c '.[202].id += 1000' <<< "$ledger")
  expect_failure run_up_suffix "$certificate_versions"
)

(
  # No cross-cluster OID equality: the same signatures resolve in each database.
  # shellcheck disable=SC2329 # Invoked by the catalog verifier.
  projection_reader() {
    [[ $1 == "$target_database" ]] || return 1
    if [[ $2 == *'SELECT count(*)=0'*'authority_binding_stage_capture_scoped_delta_v2'*'authority_binding_stage_rebase_publication_v5'*'_authority_binding_confirm_projection_v1'* ]]; then
      printf '%s\n' "$absent"
      return
    fi
    [[ $2 == *"$pg_invitation_projection_capture_body"*"$pg_invitation_projection_rebase_body"*"$pg_invitation_projection_proof_body"* &&
      $2 == *'to_regprocedure(e.signature)'*"owner.rolname='kaname_migrator'"*'p.prosecdef=(e.pos<>3)'* &&
      $2 == *'pg_get_function_result(p.oid)=e.ret'*'=e.body'*'aclexplode('* &&
      $2 == *'a.grantee=0)=CASE WHEN e.pos=3 THEN 0 ELSE 1 END'* &&
      $2 == *"has_function_privilege(r.rolname,p.oid,'EXECUTE')=(e.pos<>3)"*"'EXECUTE WITH GRANT OPTION'"* &&
      $2 == *"'kaname_runtime','kaname_role_writer'"*'HAVING count(*)=3'* ]] || return
    printf '%s\n' "$oids"
  }
  target_database=source oids=40120,40124,40125
  test "$(pg_invitation_projection_catalog "$pg_invitation_projection" projection_reader source)" = "$oids"
  target_database=restored oids=90021,90050,90060
  test "$(pg_invitation_projection_catalog "$pg_invitation_projection" projection_reader restored)" = "$oids"
  # Losing the private proof yields no row because HAVING requires all three.
  oids=''
  expect_failure pg_invitation_projection_catalog "$pg_invitation_projection" projection_reader restored
  for oids in 90021 90021,90050 90021,90050,90021 90021,0,90050 90021,90050,90060,90070 $'1,2,3\n4,5,6'; do
    expect_failure pg_invitation_projection_catalog "$pg_invitation_projection" projection_reader restored
  done
  absent=t
  pg_invitation_projection_catalog "$pg_invitation_empty_account" projection_reader restored
  absent=f
  expect_failure pg_invitation_projection_catalog "$pg_invitation_empty_account" projection_reader restored
  pg_invitation_projection_recreated 100,101,102 200,201,202
  for oids in 100,201,202 200,101,202 200,201,102 102,100,101; do
    expect_failure pg_invitation_projection_recreated 100,101,102 "$oids"
  done
)

(
  # Check the catalog query's contract and both lookup paths without a server.
  # shellcheck disable=SC2329 # Called by the catalog verifier.
  empty_account_reader() {
    [[ $1 == "$target_database" ]] || return 1
    if [[ $2 == *'SELECT count(*)=0'*"proname IN ('authority_binding_verify_empty_account_v1','authority_binding_finalize_empty_account_v1')"* ]]; then
      printf '%s\n' "$absent"
      return
    fi
    [[ $2 == *"('$pg_invitation_empty_account_verify_signature','$pg_invitation_empty_account_verify_body',true)"* &&
      $2 == *"('$pg_invitation_empty_account_finalize_signature','$pg_invitation_empty_account_finalize_body',false)"* &&
      $2 == *"to_regprocedure(expected.signature)"* &&
      $2 == *"owner.rolname='kaname_migrator'"* &&
      $2 == *'p.prosecdef=expected.definer'*'pg_get_function_result(p.oid)'*'=expected.body'* &&
      $2 == *"p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']"* &&
      $2 == *'count(*) FILTER (WHERE a.grantee=0)=1'*'a.grantee IN (0,owner.oid)'*'aclexplode('* &&
      $2 == *"has_function_privilege(owner.rolname,p.oid,'EXECUTE')"* &&
      $2 == *"'EXECUTE WITH GRANT OPTION'"*"'kaname_runtime','kaname_role_writer'"*'HAVING count(*)=2'* ]] || return
    printf '%s\n' "$oids"
  }
  target_database=source oids=40120,40124
  test "$(pg_invitation_empty_account_catalog "$pg_invitation_empty_account" empty_account_reader source)" = 40120,40124
  target_database=restored oids=90021,90050
  test "$(pg_invitation_empty_account_catalog "$pg_invitation_empty_account" empty_account_reader restored)" = 90021,90050
  for oids in '' 90021 90021,90021 90021,0 90021,90050,90060 $'90021\n90050'; do
    expect_failure pg_invitation_empty_account_catalog "$pg_invitation_empty_account" empty_account_reader restored
  done
  absent=t
  pg_invitation_empty_account_catalog "$pg_invitation_provider_replacement" empty_account_reader restored
  absent=f
  expect_failure pg_invitation_empty_account_catalog "$pg_invitation_provider_replacement" empty_account_reader restored
  pg_invitation_empty_account_recreated 40120,40124 90021,90050
  for oids in 40120,90050 90021,40124 40120,40124; do
    expect_failure pg_invitation_empty_account_recreated 40120,40124 "$oids"
  done
)

role_output_catalog='{
  "_authority_role_gen1_outputs_v1": {
    "oid": 10001,
    "body": "a0cfea3aae85be5492c9f48a3c99fd24229cdf9fc3a77aae1ef0132c7724a3ee",
    "owner": "kaname_migrator",
    "acl": [["kaname_migrator", "kaname_migrator", "EXECUTE", false]]
  },
  "_authority_output_guards_v1": {
    "oid": 10002,
    "body": "3ef69533eb05d64b2b0b0d2ecdadda77c10ae04fba2575a25fedfbc727db7d7c",
    "owner": "kaname_migrator",
    "acl": [["kaname_migrator", "kaname_migrator", "EXECUTE", false]],
    "shape": {"proargnames":["p_audit","p_reconcile"],"proargtypes":["16","16"],
              "proconfig":["search_path=pg_catalog, pg_temp"],"prokind":"f","prosecdef":false,"provolatile":"v"}
  }
}'
legacy_role_output_catalog=$(jq -c 'del(._authority_output_guards_v1) |
  ._authority_role_gen1_outputs_v1.body = "f50577f0f351a25f3d536b985f4d70eadd77bdbdda293d8646f955e2a3127529"' <<< "$role_output_catalog")
pg_invitation_role_output_catalog_matches "$pg_invitation_retention" <<< "$legacy_role_output_catalog"
pg_invitation_role_output_catalog_matches "$pg_invitation_role_output" <<< "$role_output_catalog"
pg_invitation_role_output_catalog_matches "$pg_invitation_operation" <<< "$role_output_catalog"
siem_role_output_catalog=$(jq -c '._authority_output_guards_v1.body =
  "85e56df8fd1d36ce3288a36df4bd12fcb647c4dde108244b810e5c5ce4006b9c"' <<< "$role_output_catalog")
for version in "$pg_invitation_registration_siem" "$pg_invitation_provider_replacement" "$pg_invitation_empty_account"; do
  pg_invitation_role_output_catalog_matches "$version" <<< "$siem_role_output_catalog"
  expect_failure pg_invitation_role_output_catalog_matches "$version" <<< "$role_output_catalog"
done
expect_failure pg_invitation_role_output_catalog_matches "$pg_invitation_operation" <<< "$siem_role_output_catalog"
expect_failure pg_invitation_role_output_catalog_matches 20261228044333 <<< "$siem_role_output_catalog"
expect_failure pg_invitation_role_output_catalog_matches "$pg_invitation_retention" <<< "$role_output_catalog"
expect_failure pg_invitation_role_output_catalog_matches "$pg_invitation_role_output" <<< "$legacy_role_output_catalog"
for change in '._authority_role_gen1_outputs_v1.body = "changed"' '._authority_output_guards_v1.body = "changed"' \
  '._authority_output_guards_v1.owner = "kaname_runtime"' '._authority_output_guards_v1.acl = null' \
  '._authority_role_gen1_outputs_v1.acl += [["PUBLIC", "kaname_migrator", "EXECUTE", false]]' \
  '._authority_output_guards_v1.shape.prosecdef = true' '._authority_output_guards_v1.shape.proargtypes = ["16"]'; do
  invalid_catalog=$(jq -c "$change" <<< "$role_output_catalog")
  expect_failure pg_invitation_role_output_catalog_matches "$pg_invitation_role_output" <<< "$invalid_catalog"
  invalid_catalog=$(jq -c "$change" <<< "$siem_role_output_catalog")
  expect_failure pg_invitation_role_output_catalog_matches "$pg_invitation_provider_replacement" <<< "$invalid_catalog"
done
(
  # shellcheck disable=SC2329 # Called via pg_invitation_role_output_catalog.
  role_snapshot_reader() { printf '%s\n' "$actual_snapshot"; }
  actual_snapshot=$siem_role_output_catalog
  for version in "$pg_invitation_provider_replacement" "$pg_invitation_registration_siem"; do
    pg_invitation_role_output_snapshot_matches "$version" "$role_output_catalog" role_snapshot_reader
  done
  expect_failure pg_invitation_role_output_snapshot_matches "$pg_invitation_operation" "$role_output_catalog" role_snapshot_reader
  actual_snapshot=$role_output_catalog
  pg_invitation_role_output_snapshot_matches "$pg_invitation_operation" "$role_output_catalog" role_snapshot_reader
  expect_failure pg_invitation_role_output_snapshot_matches "$pg_invitation_registration_siem" "$role_output_catalog" role_snapshot_reader
  actual_snapshot=$(jq -c 'map_values(.oid+=2)' <<< "$siem_role_output_catalog")
  pg_invitation_role_output_restored "$pg_invitation_provider_replacement" "$siem_role_output_catalog" role_snapshot_reader
  expect_failure pg_invitation_role_output_restored "$pg_invitation_provider_replacement" "$role_output_catalog" role_snapshot_reader
  for change in '._authority_role_gen1_outputs_v1.shape.proparallel="s"' \
    '._authority_output_guards_v1.shape.proisstrict=true' 'del(._authority_role_gen1_outputs_v1.oid)' \
    '._authority_output_guards_v1.oid=._authority_role_gen1_outputs_v1.oid'; do
    invalid_catalog=$(jq -c "$change" <<< "$siem_role_output_catalog")
    actual_snapshot=$invalid_catalog expect_failure pg_invitation_role_output_restored \
      "$pg_invitation_provider_replacement" "$siem_role_output_catalog" role_snapshot_reader
  done
  expect_failure pg_invitation_role_output_snapshot_matches "$pg_invitation_provider_replacement" "$role_output_catalog" role_snapshot_reader
  pg_invitation_role_output_snapshot_matches "$pg_invitation_provider_replacement" "$role_output_catalog" role_snapshot_reader true
  actual_snapshot=$(jq -c '._authority_role_gen1_outputs_v1.shape.proparallel="s"' <<< "$actual_snapshot")
  expect_failure pg_invitation_role_output_snapshot_matches "$pg_invitation_provider_replacement" "$role_output_catalog" role_snapshot_reader true
)
reapplied_catalog=$(jq -c '._authority_output_guards_v1.oid += 1' <<< "$role_output_catalog")
pg_invitation_role_output_reapplied "$reapplied_catalog" "$role_output_catalog"
for change in '._authority_role_gen1_outputs_v1.oid += 1' '._authority_output_guards_v1.owner = "kaname_runtime"'; do
  invalid_catalog=$(jq -c "$change" <<< "$reapplied_catalog")
  expect_failure pg_invitation_role_output_reapplied "$invalid_catalog" "$role_output_catalog"
done


confirmation_catalog=$(jq -cn '
  {oid:10, body:("a"*64), owner:"kaname_migrator", language:"plpgsql",
   acl:[["PUBLIC","kaname_migrator","EXECUTE",false], ["kaname_migrator","kaname_migrator","EXECUTE",false]],
   shape:{proargtypes:"25 1009 3802 20 2950 23 23", prosecdef:true}} as $reader |
  {ready:true,
   relations:{binding_invite_confirmation_delta:"r", binding_invite_confirmation_delta_pkey:"i",
              binding_invite_confirmation_delta_range:"i"},
   triggers:{binding_epoch_invite_capture:"AFTER UPDATE", binding_invite_confirmation_delta:"AFTER INSERT"},
   routines:{
     _authority_binding_invite_confirmation_capture_v1:{oid:12},
     _authority_binding_invite_confirmation_history_v1:{oid:17},
     _authority_binding_invite_confirmation_reader_ready_v1:{oid:13},
     _authority_binding_invite_confirmation_sources_v1:{oid:14},
     _authority_binding_invite_confirmation_stage_v1:{oid:15},
     _authority_binding_record_invite_confirmation_v1:{oid:16},
     authority_binding_stage_rebase_publication_v3:$reader,
     authority_binding_stage_rebase_publication_v4:($reader | .oid=11 | .body=("b"*64))
   }}')
rolled_back_catalog=$(jq -c '.ready=false | .relations={} | .triggers={} |
  .routines |= with_entries(select(.key=="authority_binding_stage_rebase_publication_v3"))' <<< "$confirmation_catalog")
pg_invitation_confirmation_catalog_matches "$pg_invitation_binding_confirmation" <<< "$confirmation_catalog" >/dev/null
pg_invitation_confirmation_catalog_matches "$pg_invitation_binding_account" <<< "$rolled_back_catalog" >/dev/null
expect_failure pg_invitation_confirmation_catalog_matches "$pg_invitation_binding_account" <<< "$confirmation_catalog"
expect_failure pg_invitation_confirmation_catalog_matches "$pg_invitation_binding_confirmation" <<< "$rolled_back_catalog"
for change in '.ready=false' 'del(.relations.binding_invite_confirmation_delta_pkey)' \
  'del(.relations.binding_invite_confirmation_delta_range)' 'del(.triggers.binding_epoch_invite_capture)' \
  'del(.routines._authority_binding_invite_confirmation_history_v1)' \
  'del(.triggers.binding_invite_confirmation_delta)' 'del(.routines._authority_binding_invite_confirmation_sources_v1)' \
  'del(.routines.authority_binding_stage_rebase_publication_v3)' 'del(.routines.authority_binding_stage_rebase_publication_v4)' \
  '.routines.authority_binding_stage_rebase_publication_v4.shape.prosecdef=false' \
  '.routines.authority_binding_stage_rebase_publication_v4.acl |= .[1:]' \
  '.routines.authority_binding_stage_rebase_publication_v4.body = .routines.authority_binding_stage_rebase_publication_v3.body'; do
  invalid_catalog=$(jq -c "$change" <<< "$confirmation_catalog")
  expect_failure pg_invitation_confirmation_catalog_matches "$pg_invitation_binding_confirmation" <<< "$invalid_catalog"
done
reapplied_catalog=$(jq -c '.routines[].oid += 10' <<< "$confirmation_catalog")
pg_invitation_confirmation_catalog_reapplied "$reapplied_catalog" "$confirmation_catalog"
invalid_catalog=$(jq -c '.routines.authority_binding_stage_rebase_publication_v4.body=("c"*64)' <<< "$reapplied_catalog")
expect_failure pg_invitation_confirmation_catalog_reapplied "$invalid_catalog" "$confirmation_catalog"
expect_failure pg_invitation_confirmation_catalog_reapplied '' ''

certificate_catalog=$(jq -cn '
  {authority_binding_stage_sequence_capture_v3:"7979b44c22e4afcafa81cf1e54c3c9a743259585212cb41f817c2e7ee8ab7907",
   _authority_crud_storage_v3:"8a61ce8b075171071c8774b4b159330e003c2056880d049492aa4456daa5c408",
   _authority_full_contract_storage_v3:"43452bca65d884dcc05995e6c2b2769993b71a90e94df52e442652ba3834d770",
   authority_metadata_service_account_access_label_ready_v1:"ab57966338954ec88192cd3b0944768a922d82184e90e54b682e1533492b9871",
   _authority_metadata_user_exports_v1:"977f1ebf892c4d79e450a1f8fdd52b792e17c1589cc6d84c96d1ea6f66346d0b",
   authority_metadata_user_install_v1:"71dabc959e6248712f0b11427555df024fa52c2b1c4b40db5a8cff42128938bb"} |
   to_entries | to_entries | map({key:.value.key, value:{
     oid:(1000+.key), body:.value.value, owner:"kaname_migrator", acl:[],
     shape:{prokind:"f",prosecdef:true}}}) | from_entries')
prior_catalog=$(jq -c '
  .authority_binding_stage_sequence_capture_v3.body="d2fc9a65325a3c540c83333dafd9065120d668cf10b908b2e8e68f718437c2ee" |
  ._authority_crud_storage_v3.body="32a7e27df24bbe9660b4951c6caab7b46bb22ce1517ca8b4174a73a3a6bdb6f8" |
  ._authority_full_contract_storage_v3.body="8906313f49b66750a797df74f08676f2b0c3307f8494902182f508300f055c7f" |
  .authority_metadata_service_account_access_label_ready_v1.body="2b94e1b2c9d42e089c9106c867ff89d7e4d57268b604940856c99d912f2320f4" |
  ._authority_metadata_user_exports_v1.body="47f5860eaac817fdae9cde190c33f680d4239ac170109957833b5dac67d2e96a" |
  .authority_metadata_user_install_v1.body="bd9492ca918e9e00bf79ef8576150ee96776b0c0b42740e6297d77f79d68e78f"' <<< "$certificate_catalog")
operation_catalog=$(jq -c '
  ._authority_metadata_user_exports_v1.body="7703eb57d32d8f62b689d88692b907bfe41dfd2d1b8e029de781ba66997c226a" |
  .authority_metadata_user_install_v1.body="d66204529e8137143346e900827d51143acb81f448bb9496b4ad42fc84b8acf4"' <<< "$certificate_catalog")
catalog_versions=("$pg_invitation_binding_confirmation" "$pg_invitation_binding_certificate" "$pg_invitation_operation")
catalog_snapshots=("$prior_catalog" "$certificate_catalog" "$operation_catalog")
for index in "${!catalog_versions[@]}"; do
  version=${catalog_versions[index]}
  catalog=${catalog_snapshots[index]}
  pg_invitation_certificate_catalog_matches "$version" <<< "$catalog" >/dev/null
  for other in "${!catalog_versions[@]}"; do
    if [[ $other != "$index" ]]; then
      expect_failure pg_invitation_certificate_catalog_matches "$version" <<< "${catalog_snapshots[other]}"
    fi
  done
  for routine in $(jq -r 'keys[]' <<< "$catalog"); do
    # shellcheck disable=SC2016 # The name is a jq variable.
    for change in '.[$name].body = ("a"*64)' '.[$name].owner="kaname_runtime"' 'del(.[$name])'; do
      expect_failure pg_invitation_certificate_catalog_matches "$version" \
        <<< "$(jq -c --arg name "$routine" "$change" <<< "$catalog")"
    done
  done
done
for routine in _authority_metadata_user_exports_v1 authority_metadata_user_install_v1; do
  mixed=$(jq -c --arg name "$routine" --argjson old "$certificate_catalog" '.[$name].body=$old[$name].body' <<< "$operation_catalog")
  expect_failure pg_invitation_certificate_catalog_matches "$pg_invitation_binding_certificate" <<< "$mixed"
  expect_failure pg_invitation_certificate_catalog_matches "$pg_invitation_operation" <<< "$mixed"
done
for index in 1 2; do
  before=${catalog_snapshots[index-1]} after=${catalog_snapshots[index]}
  pg_invitation_certificate_catalog_replaced "$after" "$before"
  for change in '._authority_metadata_user_exports_v1.oid += 1' '._authority_metadata_user_exports_v1.shape.prosecdef=false' \
    '._authority_metadata_user_exports_v1.owner="kaname_runtime"' \
    '._authority_metadata_user_exports_v1.acl=[["PUBLIC","kaname_migrator","EXECUTE",false]]'; do
    expect_failure pg_invitation_certificate_catalog_replaced "$(jq -c "$change" <<< "$after")" "$before"
  done
done

(
  # The 209 SIEM callback and all three credential functions change at
  # different boundaries. A valid snapshot for a neighbour must fail here.
  pg_invitation_routine_catalog() {
    [[ $1 == *'authority_sa_key_issue_prewait_v1('* &&
       $1 == *'authority_sa_key_issue_execute_v1(timestamptz)'* &&
       $1 == *'authority_sa_key_issue_ready_v1('* &&
       $1 == *'workload_siem_account_event()'* &&
       $1 == *'workload_siem_account_receipt()'* && $1 == *'workload_siem_after_retention()'* &&
       $1 == *"_authority_registration_siem_take_v1"* &&
       $1 == *"p.prorettype = 'kaname.service_account_oauth_clients'::regtype"* &&
       $2 == pg_invitation_admin ]] || return
    printf '%s\n' "$observed"
  }
  at_operation=$(jq -cn '{
    authority_sa_key_issue_prewait_v1:"451e938979631e3d43d84c1205af4917d474b613d50b717540eb209075066bad",
    authority_sa_key_issue_execute_v1:"7380045512e2c49f9fbacf7960d2dba6c8ee104e4d63c837197be0f46bf84a70",
    authority_sa_key_issue_ready_v1:"cc8811def1f89d40e6f4d3652fd27f15a8f3b802d78ec786a0893707083942ad",
    workload_siem_account_receipt:"e14096cbbc416f977d7fb4fafc9638f0b5014763b63c5e03512a328709522326",
    workload_siem_after_retention:"87df9333734cc55e562d7bdb32f8047b2f3a92460096d3322e1efc15afde5db9",
    workload_siem_account_event:"78b6d9f3b3aea201cfb8899c3915d65c486e0efe3d61ffd387061625ca02ff1a"
  } | to_entries | to_entries | map({key:.value.key,value:{body:.value.value,oid:(100+.key),
    owner:"kaname_migrator",shape:{proconfig:["search_path=pg_catalog, pg_temp"],prorettype:42},
    acl:[["kaname_migrator","kaname_migrator","EXECUTE",false]]}}) | from_entries')
  at_siem=$(jq -c '
    .workload_siem_account_event.body="fc3837bf7e1f13c4fb968ce411262c7e34b668c51d85a6c531ef96f4936667e6" |
    .workload_siem_account_receipt.body="9c0db9768cc1f67bf07dbc602a3431e9ae0d8460da718c94a167fec687422670" |
    .workload_siem_after_retention.body="31de318b3b5a2f97e91776ec3038d7cfa88475128c4854d4e3f7a58d56694032" |
    ._authority_registration_siem_take_v1=(.workload_siem_account_event |
      .body="51c7084035c82486310b8a14e850f8d0c0b07d0d7e96604383e43ddcc120814f" |
      .oid=200 | .shape.proargtypes=[] | .shape.prorettype="20" | .shape.prosecdef=false)
  ' <<< "$at_operation")
  at_replacement=$(jq -c '
    .authority_sa_key_issue_prewait_v1.body="b9b2bd364e7280821fd8eb4717aa0708f67ed4dd46ce7bda9d76909009bde0f7" |
    .authority_sa_key_issue_execute_v1.body="ab6642c7336572374ad1ad57adba2bf7f3322333844fef2b6b804fc5751d6adf" |
    .authority_sa_key_issue_ready_v1.body="f191a979652588e8576de1744c900346eeab1722fd6e10293dfe6ef31cdd60d2"' <<< "$at_siem")
  versions=("$pg_invitation_operation" "$pg_invitation_registration_siem" "$pg_invitation_provider_replacement")
  snapshots=("$at_operation" "$at_siem" "$at_replacement")
  suffix_reference=''
  observed=$at_replacement
  expect_failure pg_invitation_operation_suffix_catalog_matches "$pg_invitation_provider_replacement" pg_invitation_admin
  pg_invitation_operation_suffix_catalog_matches "$pg_invitation_provider_replacement" pg_invitation_admin capture
  expect_failure pg_invitation_operation_suffix_catalog_matches "$pg_invitation_provider_replacement" pg_invitation_admin capture
  observed=$(jq -c 'map_values(.oid+=900) | .authority_sa_key_issue_execute_v1.shape.prorettype=43' <<< "$at_replacement")
  expect_failure pg_invitation_operation_suffix_catalog_matches "$pg_invitation_provider_replacement" pg_invitation_admin
  pg_invitation_operation_suffix_catalog_matches "$pg_invitation_provider_replacement" pg_invitation_admin fresh
  for routine in _authority_registration_siem_take_v1 workload_siem_account_receipt workload_siem_after_retention; do
    observed=$(jq -c --arg k "$routine" --argjson changed "$at_siem" '.[$k]=$changed[$k]' <<< "$at_operation")
    expect_failure pg_invitation_operation_suffix_catalog_matches "$pg_invitation_operation" pg_invitation_admin
  done
  observed=$(jq -c '._authority_registration_siem_take_v1.oid+=500' <<< "$at_replacement")
  expect_failure pg_invitation_operation_suffix_catalog_matches "$pg_invitation_provider_replacement" pg_invitation_admin
  (
    pg_invitation_operation_suffix_catalog_matches "$pg_invitation_provider_replacement" pg_invitation_admin reapply
    pg_invitation_operation_suffix_catalog_matches "$pg_invitation_provider_replacement" pg_invitation_admin
    observed=$(jq -c '.workload_siem_account_event.oid+=500' <<< "$observed")
    expect_failure pg_invitation_operation_suffix_catalog_matches "$pg_invitation_provider_replacement" pg_invitation_admin reapply
  )
  observed=$(jq -c '._authority_registration_siem_take_v1.acl=[]' <<< "$at_replacement")
  expect_failure pg_invitation_operation_suffix_catalog_matches "$pg_invitation_provider_replacement" pg_invitation_admin fresh
  for change in '.authority_sa_key_issue_ready_v1.acl=[]' '.authority_sa_key_issue_prewait_v1.shape.proconfig=[]' \
    '.workload_siem_account_event.shape.prorettype=43' '.authority_sa_key_issue_execute_v1.shape.proretset=false'; do
    observed=$(jq -c "$change" <<< "$at_replacement")
    expect_failure pg_invitation_operation_suffix_catalog_matches "$pg_invitation_provider_replacement" pg_invitation_admin
    expect_failure pg_invitation_operation_suffix_catalog_matches "$pg_invitation_provider_replacement" pg_invitation_admin fresh
  done
  for i in "${!versions[@]}"; do
    for j in "${!snapshots[@]}"; do
      observed=${snapshots[j]}
      if [[ $i == "$j" ]]; then
        pg_invitation_operation_suffix_catalog_matches "${versions[i]}" pg_invitation_admin
      else
        expect_failure pg_invitation_operation_suffix_catalog_matches "${versions[i]}" pg_invitation_admin
      fi
    done
  done
  for change in 'del(.authority_sa_key_issue_execute_v1)' '.authority_sa_key_issue_execute_v1.owner="kaname_runtime"' \
    '.authority_sa_key_issue_execute_v1.body=("a"*64)' '.workload_siem_account_event.body=("a"*64)'; do
    observed=$(jq -c "$change" <<< "$at_replacement")
    expect_failure pg_invitation_operation_suffix_catalog_matches "$pg_invitation_provider_replacement" pg_invitation_admin
  done
)

(
  prior_registration='{"authority_parallel_registration_enter_v1":{"body":"prior-v1","oid":123,"acl":[]},
                      "authority_parallel_registration_enter_v2":{"body":"prior-v2","oid":234,"acl":[]},
                      "_authority_parallel_registration_consumer_v1":{"body":"consumer","oid":345,"acl":[]}}'
  prior_carrier='{"_authority_parallel_registration_epoch_flush_v1":{"body":"prior-epoch","oid":456,"acl":[]},
                  "authority_policy_carrier_flush":{"body":"carrier","oid":567,"acl":[]}}'
  pg_invitation_registration_catalog() { printf '%s\n' "$registration_observed"; }
  pg_invitation_carrier_catalog() { printf '%s\n' "$carrier_observed"; }
  registration_observed=$prior_registration
  carrier_observed=$prior_carrier
  pg_invitation_registration_snapshot_matches registration "$pg_invitation_operation" "$prior_registration" pg_invitation_admin
  pg_invitation_registration_snapshot_matches carrier "$pg_invitation_operation" "$prior_carrier" pg_invitation_admin
  expect_failure pg_invitation_registration_snapshot_matches registration "$pg_invitation_registration_siem" "$prior_registration" pg_invitation_admin
  expect_failure pg_invitation_registration_snapshot_matches carrier "$pg_invitation_registration_siem" "$prior_carrier" pg_invitation_admin
  registration_observed=$(jq -c '
    .authority_parallel_registration_enter_v1.body="992b5dffec63c64dab3c68b79080913cea58cfd31184706edaa5423c9ef0d1c5" |
    .authority_parallel_registration_enter_v2.body="062eab9bee3305703c84e9f1786620120c15861159cff6aad577cd50839ac6a2"' <<< "$prior_registration")
  carrier_observed=$(jq -c --arg epoch "$pg_invitation_siem_epoch_body" \
    '._authority_parallel_registration_epoch_flush_v1.body=$epoch' <<< "$prior_carrier")
  pg_invitation_registration_snapshot_matches registration "$pg_invitation_registration_siem" "$prior_registration" pg_invitation_admin
  pg_invitation_registration_snapshot_matches carrier "$pg_invitation_provider_replacement" "$prior_carrier" pg_invitation_admin
  expect_failure pg_invitation_registration_snapshot_matches carrier "$pg_invitation_operation" "$prior_carrier" pg_invitation_admin
  for change in 'del(.authority_parallel_registration_enter_v2)' \
      '.authority_parallel_registration_enter_v2.acl=["PUBLIC"]' \
      '._authority_parallel_registration_consumer_v1.body="changed"'; do
    registration_observed=$(jq -c "$change" <<< "$registration_observed") \
      expect_failure pg_invitation_registration_snapshot_matches registration "$pg_invitation_provider_replacement" "$prior_registration" pg_invitation_admin
  done
  carrier_observed=$(jq -c 'map_values(.oid += 200)' <<< "$carrier_observed")
  pg_invitation_registration_snapshot_matches carrier "$pg_invitation_provider_replacement" "$prior_carrier" pg_admin true
  expect_failure pg_invitation_registration_snapshot_matches carrier "$pg_invitation_provider_replacement" "$prior_carrier" pg_invitation_admin
)

(
phase_fixture=$(mktemp -d)
trap 'rm -rf -- "$phase_fixture"' EXIT
# Feed the verifier all supported Git trees, independent of the local
# checkout's head. The application side still reads the exact requested tree.
bash "$fixtures/previous-image.sh" manifest . HEAD > "$phase_fixture/current"
head -n 201 "$phase_fixture/current" > "$phase_fixture/carrier"
cp "$phase_fixture/carrier" "$phase_fixture/retention"
printf '100644 blob 2732906497332dcc49a7d488ae2a2a191ebec52c\t20261228044308_bearer_letter_retention.sql\n' >> "$phase_fixture/retention"
cp "$phase_fixture/retention" "$phase_fixture/role-output"
printf '100644 blob faa2873a0056bfd3ae8712f563dfc6daa837609f\t20261228044311_role_output_reservation.sql\n' >> "$phase_fixture/role-output"
cp "$phase_fixture/role-output" "$phase_fixture/binding-full"
printf '100644 blob %040d\t20261228044314_binding_publication_full.sql\n' 3 >> "$phase_fixture/binding-full"
cp "$phase_fixture/binding-full" "$phase_fixture/binding-account"
printf '100644 blob %040d\t20261228044317_binding_account_create_delta.sql\n' 4 >> "$phase_fixture/binding-account"
cp "$phase_fixture/binding-account" "$phase_fixture/binding-confirmation"
printf '100644 blob %040d\t20261228044320_binding_invite_confirmation_delta.sql\n' 5 >> "$phase_fixture/binding-confirmation"
cp "$phase_fixture/binding-confirmation" "$phase_fixture/binding-certificate"
printf '100644 blob %040d\t20261228044323_binding_account_certificate.sql\n' 6 >> "$phase_fixture/binding-certificate"
cp "$phase_fixture/binding-certificate" "$phase_fixture/operation"
printf '100644 blob %040d\t20261228044326_operation_execution.sql\n' 7 >> "$phase_fixture/operation"
cp "$phase_fixture/operation" "$phase_fixture/registration-siem"
printf '100644 blob %040d\t20261228044329_registration_siem.sql\n' 8 >> "$phase_fixture/registration-siem"
cp "$phase_fixture/registration-siem" "$phase_fixture/provider-replacement"
printf '100644 blob %040d\t20261228044332_provider_replacement_order.sql\n' 9 >> "$phase_fixture/provider-replacement"
cp "$phase_fixture/provider-replacement" "$phase_fixture/empty-account"
printf '100644 blob %040d\t20261228044335_binding_empty_account.sql\n' 10 >> "$phase_fixture/empty-account"
if (( $(wc -l < "$phase_fixture/current") >= 212 )); then
  head -n 212 "$phase_fixture/current" > "$phase_fixture/project-projection"
else
  cp "$phase_fixture/empty-account" "$phase_fixture/project-projection"
  printf '100644 blob %040d\t20261228044338_binding_project_projection.sql\n' 11 >> "$phase_fixture/project-projection"
fi
cp "$phase_fixture/project-projection" "$phase_fixture/target-project"
printf '100644 blob e8e3503c5fe428708f589242ece58962325306fb\t20261229001342_binding_target_project.sql\n' >> "$phase_fixture/target-project"
sed '212d' "$phase_fixture/target-project" > "$phase_fixture/without-project-projection"
sed '213s/binding_target_project/other/' "$phase_fixture/target-project" > "$phase_fixture/wrong-target-project"
sed '213s/e8e3503/a1a3503/' "$phase_fixture/target-project" > "$phase_fixture/wrong-target-project-body"
(
  # shellcheck source=operator/test/kind/previous-image.sh
  source "$fixtures/previous-image.sh"
  mode='target-project'
  compare_migrations "$phase_fixture/project-projection" "$phase_fixture/target-project"
  expect_failure compare_migrations "$phase_fixture/project-projection" "$phase_fixture/project-projection"
  expect_failure compare_migrations "$phase_fixture/empty-account" "$phase_fixture/target-project"
  expect_failure compare_migrations "$phase_fixture/project-projection" "$phase_fixture/wrong-target-project-body"
  expect_failure compare_migrations "$phase_fixture/wrong-project-projection" "$phase_fixture/target-project"
)
target_busy_log="$phase_fixture/target-up.log"
cat > "$target_busy_log" <<'LOG'
Error: ERROR 20261229001342_binding_target_project.sql: failed to run SQL migration: failed to execute SQL query "SELECT pg_catalog.pg_advisory_xact_lock(1262569283,0);\n": ERROR: canceling statement due to lock timeout (SQLSTATE 55P03)
LOG
pg_target_project_up_busy "$target_busy_log"
for mutation in 's/55P03/55000/' 's/1262569283/1262569284/' 's/SELECT pg_catalog/CREATE FUNCTION pg_catalog/' \
    's/binding_target_project/binding_project_projection/'; do
  sed "$mutation" "$target_busy_log" > "$phase_fixture/rejected-up.log"
  expect_failure pg_target_project_up_busy "$phase_fixture/rejected-up.log"
done
(
  invitation_run=0123456789ab invitation_primary=target-fixture-pg-1 pg_lock_namespace=200
  fixture_account=acc12345678901234567
  answer=$fixture_account
  pg_invitation_admin() {
    [[ $1 == *'JOIN ONLY kaname.projects p ON p.account_id=a.id'* &&
       $1 == *"p.name ~ '^kind-invitation-[0-9a-f]{12}$'"* ]] || return 1
    printf '%s\n' "$answer"
  }
  test "$(pg_target_project_writer_account)" = "$fixture_account"
  answer='' expect_failure pg_target_project_writer_account
  answer="$fixture_account"$'\n'"$fixture_account" expect_failure pg_target_project_writer_account
  answer=act12345678901234567 expect_failure pg_target_project_writer_account

  kn() {
    local -a expected=(
      exec -i "$invitation_primary" -c postgres -- env "PGAPPNAME=kind-invite-$invitation_run-writer"
      LC_ALL=C 'PGOPTIONS=-c statement_timeout=90000' psql -XqAtw -v ON_ERROR_STOP=1
      -v VERBOSITY=sqlstate -v "writer_account=$fixture_account" -U postgres -d kaname
      -c 'BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL ROLE kaname_runtime;'
      -f - -c "SELECT pg_advisory_xact_lock($pg_lock_namespace,$pg_invitation_commit_key);" -c 'COMMIT;'
    )
    local argument
    [[ $# == "${#expected[@]}" ]] || return 1
    for argument in "${expected[@]}"; do
      [[ $1 == "$argument" ]] || return 1
      shift
    done
    cmp -s - "$fixtures/pg-target-project-writer.sql"
  }
  pg_target_project_run_writer "$fixture_account"
  expect_failure pg_target_project_run_writer invalid

  expected_migrator=false answer=t
  pg_invitation_admin() {
    [[ $1 == *"l.mode='ShareLock' AND l.granted"* &&
       $1 == *'WHERE waiting.pid=a.pid'* &&
       $1 == *"waiting.mode='ExclusiveLock' AND NOT waiting.granted AND held.granted"* &&
       $1 == *"control.application_name='kind-invite-$invitation_run-commit'"* &&
       $1 == *'AND held.pid=ANY(pg_blocking_pids(a.pid))'* &&
       $1 == *"AND (NOT $expected_migrator OR EXISTS ("* &&
       $1 == *"w.mode='ExclusiveLock' AND NOT w.granted"* &&
       $1 == *'a.pid=ANY(pg_blocking_pids(w.pid))'* ]] || return 1
    printf '%s\n' "$answer"
  }
  pg_target_project_writer_admitted false
  answer=f expect_failure pg_target_project_writer_admitted false
  expected_migrator=true pg_target_project_writer_admitted true

  pg_wait() {
    [[ $1 == 20 && $2 == 'shared AUTH witness (up)' ]] || return 1
    shift 2
    "$@"
  }
  pg_target_project_wait_writer 20 'shared AUTH witness' up "$$" /dev/null false
  answer=f expect_failure pg_target_project_wait_writer 20 'shared AUTH witness' up "$$" /dev/null false
  writer_log="$phase_fixture/failed-target-writer"
  writer_diagnostics="$phase_fixture/failed-target-writer-diagnostics"
  (
    printf 'psql:<stdin>:8: ERROR:  P1036\nsynthetic raw message\n' >&2
    exit 3
  ) 2>"$writer_log" &
  writer_pid=$!
  code=0
  wait "$writer_pid" || code=$?
  [[ $code == 3 ]]
  if pg_target_project_wait_writer 20 'shared AUTH witness' up "$writer_pid" "$writer_log" false 2>"$writer_diagnostics"; then
    printf 'A failed runtime writer satisfied the shared AUTH witness\n' >&2
    exit 1
  fi
  test "$(cat "$writer_diagnostics")" = 'Target project up runtime writer exited during shared AUTH witness (status=3 SQLSTATE=P1036)'
)
(
  for control in predecessor-installation:37 auth-before-catalog:43; do
    stage=${control%:*}
    expected_status=${control#*:}
    work="$phase_fixture/target-exit-$stage"
    mkdir -- "$work"
    status=0
    # A separate shell keeps errexit active while the test captures the status.
    bash -euo pipefail -s -- "$fixtures" "$work" "$stage" >"$work/stdout" 2>"$work/stderr" <<'BASH' || status=$?
fixtures=$1 work=$2 stage=$3
source "$fixtures/pg-invitation.sh"
source "$fixtures/pg-target-project-upgrade.sh"

if [[ $stage == auth-before-catalog ]]; then
  invitation_dir=$work
  pg_invitation_projection_catalog() { return 43; }
  pg_invitation_release() { printf '%s\n' "$1" >>"$work/cleanup"; }
  pg_target_project_auth_transition up "$pg_invitation_projection" "$pg_invitation_target_project" history binding generation ack account
else
  scenario=cnpg cluster=fixture revision=$(printf '%040d' 1)
  RUNNER_TEMP=$work
  KANAME_TARGET_PROJECT_PREDECESSOR_SHA=$pg_target_project_predecessor
  digest=sha256:$(printf '%064d' 0)
  mkdir -- "$work/kaname-target-project-predecessor"
  printf '%s\n' "$revision" "$pg_target_project_predecessor" "$digest" >"$work/kaname-target-project-predecessor/pair.txt"
  assert_kind_context() { :; }
  docker() { printf '%s\n' "$digest"; }
  kind() { :; }
  openssl() { printf '0123456789ab\n'; }
  pg_invitation_versions() { printf '%s\n' "$pg_invitation_projection" "$pg_invitation_target_project"; }
  pg_invitation_verify_versions() { :; }
  pg_invitation_create_installation() {
    (exit 37)
    printf 'Continued after the failed installation command\n'
  }
  cleanup_forwards() { printf 'forwards\n' >>"$work/cleanup"; }
  pg_verify_target_project_upgrade
fi
printf 'Continued after the failed target project stage\n'
BASH
    test "$status" = "$expected_status"
    test ! -s "$work/stdout"
    test "$(cat "$work/stderr")" = "Target project upgrade failed stage=$stage status=$expected_status"
    if [[ $stage == auth-before-catalog ]]; then
      test "$(cat "$work/cleanup")" = $'writer\ncommit'
    else
      test "$(cat "$work/cleanup")" = forwards
      shopt -s nullglob
      remaining=("$work"/pg-target-project.*)
      test "${#remaining[@]}" = 0
    fi
  done
)
sed '211d' "$phase_fixture/project-projection" > "$phase_fixture/without-empty-account"
sed '212s/binding_project_projection/other/' "$phase_fixture/project-projection" > "$phase_fixture/wrong-project-projection"
sed '210d' "$phase_fixture/empty-account" > "$phase_fixture/without-provider-replacement"
sed '211s/binding_empty_account/other/' "$phase_fixture/empty-account" > "$phase_fixture/wrong-empty-account"
sed '209d' "$phase_fixture/provider-replacement" > "$phase_fixture/without-registration-siem"
sed '210s/provider_replacement_order/other/' "$phase_fixture/provider-replacement" > "$phase_fixture/wrong-provider-replacement"
sed '202d' "$phase_fixture/operation" > "$phase_fixture/without-retention"
sed '203d' "$phase_fixture/operation" > "$phase_fixture/without-role-output"
sed '204d' "$phase_fixture/operation" > "$phase_fixture/without-binding-full"
sed '205d' "$phase_fixture/operation" > "$phase_fixture/without-binding-account"
sed '206d' "$phase_fixture/operation" > "$phase_fixture/without-binding-confirmation"
sed '206s/binding_invite_confirmation_delta/other/' "$phase_fixture/operation" > "$phase_fixture/wrong-binding-confirmation"
sed '207d' "$phase_fixture/operation" > "$phase_fixture/without-binding-certificate"
sed '207s/binding_account_certificate/other/' "$phase_fixture/operation" > "$phase_fixture/wrong-binding-certificate"
# shellcheck disable=SC2329 # Exported for the Bash verifier called by Python.
git() {
  [[ $# == 4 && $1 == -C && $3 == ls-tree && $4 == "$GITHUB_SHA:internal/migrations" ]] || return 1
  cat -- "$TEST_KIND_MANIFEST"
}
export -f git
python3 -B - "$fixtures" "$phase_fixture" <<'PYTHON'
import os
from pathlib import Path
import runpy
import subprocess
import sys

fixtures = Path(sys.argv[1])
manifest_fixtures = Path(sys.argv[2])
checker = fixtures / "check-phases.py"
verdict = runpy.run_path(str(checker))
restore = "I05 Kind external invitation restore"
sha = "a" * 40

def line(profile, phase, fields):
    header = f"2026-12-26T10:10:10Z [{profile} {sha}] {phase} revision={sha} ".encode()
    return header + b" ".join(fields) + b"\n"

def check(profile, action, lines, passed, manifest=None, *, phase_control=None):
    if manifest is None:
        manifest = "binding-certificate" if action == "mixed-version" or profile == "external" else "carrier"
    report = b"".join(lines)
    proc = subprocess.run(
        [sys.executable, str(checker), action], input=report,
        env=dict(os.environ, KANAME_KIND_PROFILE=profile, GITHUB_SHA=sha,
                 TEST_KIND_MANIFEST=str(manifest_fixtures / manifest)), capture_output=True, check=False,
    )
    case = phase_control or "anonymized markers"
    if proc.returncode != int(not passed):
        raise SystemExit(f"Unexpected {profile} {action} verdict for {case}: {proc.stderr!r}")
    if (passed or phase_control) and proc.stdout != report:
        raise SystemExit(f"Changed {profile} {action} report for {case}")
    if phase_control and not passed and not proc.stderr.startswith(b"Kind phase observations differ"):
        raise SystemExit(f"Unexpected {profile} {action} failure for {case}: {proc.stderr!r}")

def check_phase_counts(profile, action, lines, manifest=None):
    check(profile, action, lines, True, manifest)
    head = sha.encode()
    foreign = b"c" * 40
    for index, marker in enumerate(lines):
        without = lines[:index] + lines[index + 1:]
        check(profile, action, without, False, manifest, phase_control=f"missing marker {index}")
        check(profile, action, lines + [marker], False, manifest, phase_control=f"duplicate marker {index}")
        for old, new in (
            (b" " + head + b"]", b" " + foreign + b"]"),
            (b"revision=" + head, b"revision=" + foreign),
        ):
            check(profile, action, lines + [marker.replace(old, new)], False, manifest,
                  phase_control=f"foreign SHA in marker {index} at {old!r}")

def check_final_account_phase(profile, action, preceding, phase, fields, manifest=None):
    final = line(profile, phase, fields)
    complete = preceding + [final]
    check_phase_counts(profile, action, complete, manifest)
    check(profile, action, preceding[:-1] + [final, preceding[-1]], False, manifest,
          phase_control=f"{phase} before the preceding marker")
    check(profile, action, complete + [final.replace(b"revision=" + sha.encode(), b"")], False, manifest,
          phase_control=f"{phase} extra marker with no revision")
    check(profile, action, preceding + [line(profile, phase, (*fields, b"unexpected=1"))], False, manifest,
          phase_control=f"{phase} extra field")
    for index, field in enumerate(fields):
        alterations = [(), (field, field), (field + b"_invalid",)]
        if b"v5_ack=true" in field:
            stale = field.replace(b"v5_ack=true", b"v4_ack=true")
            alterations += [(stale,), (field, stale)]
        for replacement in alterations:
            altered = fields[:index] + replacement + fields[index + 1:]
            check(profile, action, preceding + [line(profile, phase, altered)], False, manifest,
                  phase_control=f"{phase} replaced {field!r} with {replacement!r}")

required = (
    "I04 Kind cnpg invitation rollback",
    "I04 Kind cnpg invitation rollout",
    "I04 Kind cnpg invitation down-up",
)
carrier = b"20261228044305"
retention = b"20261228044308"
role_output = b"20261228044311"
binding_full = b"20261228044314"
binding_account = b"20261228044317"
binding_confirmation = b"20261228044320"
binding_certificate = b"20261228044323"
future = b"20261228044326"
registration_siem = b"20261228044329"
provider_replacement = b"20261228044332"
empty_account = b"20261228044335"
project_projection = b"20261228044338"
target_project = b"20261229001342"

def invitation_markers(schema):
    return [line("cnpg", phase, verdict["invitation_fields"](phase, schema)) for phase in required]

markers = invitation_markers(carrier)
retained = invitation_markers(retention)
role_outputs = invitation_markers(role_output)
full = invitation_markers(binding_full)
account = invitation_markers(binding_account)
confirmation = invitation_markers(binding_confirmation)
certificate = invitation_markers(binding_certificate)
later = invitation_markers(future)
for field in (*verdict["OPERATION_UP"], *verdict["OPERATION_DOWN"]):
    assert any(field in row.split() for row in later)
    check("cnpg", "invitation-upgrade", [row.replace(field, b"") for row in later], False, "operation")
    check("cnpg", "invitation-upgrade", [row.replace(field, field + b"0") for row in later], False, "operation")
check_phase_counts("cnpg", "invitation-upgrade", markers)
check("cnpg", "invitation-upgrade", retained, True, "retention")
check("cnpg", "invitation-upgrade", role_outputs, True, "role-output")
check("cnpg", "invitation-upgrade", full, True, "binding-full")
check("cnpg", "invitation-upgrade", account, True, "binding-account")
check_phase_counts("cnpg", "invitation-upgrade", confirmation, "binding-confirmation")
check_phase_counts("cnpg", "invitation-upgrade", certificate, "binding-certificate")
for records, fields in (
    (confirmation, (b"migrations=206", b"suite_migrations=40",
                    b"migrations=198,199,200,201,202,203,204,205,206",
                    b"down_migrations=206,205,204,203,202,201,200,199,198")),
    (certificate, (b"migrations=207", b"suite_migrations=41",
                   b"migrations=198,199,200,201,202,203,204,205,206,207",
                   b"down_migrations=207,206,205,204,203,202,201,200,199,198")),
    (later, (b"migrations=208", b"suite_migrations=42",
             b"migrations=198,199,200,201,202,203,204,205,206,207,208",
             b"down_migrations=208,207,206,205,204,203,202,201,200,199,198")),
):
    observed = [field for record in records[1:] for field in record.split()]
    for field in (*fields, b"binding_confirmation_version=20261228044320",
                  b"binding_confirmation_removed=true", b"binding_confirmation_restored=true"):
        if observed.count(field) != 1:
            raise SystemExit(f"Missing exact invitation observation: {field!r}")
for field in (b"binding_confirmation_version=20261228044320", b"binding_confirmation_removed=true",
              b"binding_confirmation_restored=true"):
    for altered in (b"", field + b" " + field, field + b"_invalid"):
        check("cnpg", "invitation-upgrade", [m.replace(field, altered) for m in confirmation],
              False, "binding-confirmation")
check("cnpg", "invitation-upgrade", account, False, "binding-confirmation")
check("cnpg", "invitation-upgrade", confirmation, False, "binding-account")
check("cnpg", "invitation-upgrade", confirmation, False, "operation")
check("cnpg", "invitation-upgrade", confirmation, False, "binding-certificate")
check("cnpg", "invitation-upgrade", certificate, False, "operation")
check("cnpg", "invitation-upgrade", later, False, "binding-certificate")
for field in (b"binding_certificate_version=20261228044323", b"binding_certificate_reverted=true",
              b"binding_certificate_restored=true"):
    for records, manifest in ((certificate, "binding-certificate"), (later, "operation")):
        assert sum(record.split().count(field) for record in records) == 1
        for altered in (b"", field + b" " + field, field + b"_invalid"):
            check("cnpg", "invitation-upgrade", [m.replace(field, altered) for m in records], False, manifest)
check("cnpg", "invitation-upgrade", later, True, "operation")
for version, manifest, total, span, predecessor in (
    (registration_siem, "registration-siem", b"209", b"43", b"208"),
    (provider_replacement, "provider-replacement", b"210", b"44", b"209,208"),
    (empty_account, "empty-account", b"211", b"45", b"210,209,208"),
    (project_projection, "project-projection", b"212", b"46", b"211,210,209"),
    (target_project, "target-project", b"213", b"47", b"212,211,210"),
):
    records = invitation_markers(version)
    check_phase_counts("cnpg", "invitation-upgrade", records, manifest)
    assert b"migrations=" + total in records[1].split()
    assert b"suite_migrations=" + span in records[1].split()
    assert b"down_migrations=" + total + b"," + predecessor + b"," in records[2]
    check("cnpg", "invitation-upgrade", later, False, manifest)
    check("cnpg", "invitation-upgrade", records, False, "operation")
    for witnessed in (*verdict["OPERATION_UP"], *verdict["OPERATION_DOWN"]):
        check("cnpg", "invitation-upgrade", [row.replace(witnessed, b"") for row in records], False, manifest)
final = invitation_markers(provider_replacement)
assert b"migrations=198,199,200,201,202,203,204,205,206,207,208,209,210" in final[2].split()
assert b"down_migrations=210,209,208,207,206,205,204,203,202,201,200,199,198" in final[2].split()
check("cnpg", "invitation-upgrade", final, False, "without-registration-siem")
check("cnpg", "invitation-upgrade", final, False, "wrong-provider-replacement")
check("cnpg", "invitation-upgrade", [row.replace(b",208,209,210", b",208,210") for row in final],
      False, "provider-replacement")
check("cnpg", "invitation-upgrade", [row.replace(b"down_migrations=210,209,208,", b"down_migrations=210,208,") for row in final],
      False, "provider-replacement")

latest = invitation_markers(empty_account)
check("cnpg", "invitation-upgrade", final, False, "empty-account")
check("cnpg", "invitation-upgrade", latest, False, "provider-replacement")
check("cnpg", "invitation-upgrade", latest, False, "without-provider-replacement")
check("cnpg", "invitation-upgrade", latest, False, "wrong-empty-account")
assert b"migrations=198,199,200,201,202,203,204,205,206,207,208,209,210,211" in latest[2].split()
assert b"down_migrations=211,210,209,208,207,206,205,204,203,202,201,200,199,198" in latest[2].split()
for field in (b"binding_empty_account_version=20261228044335", b"binding_empty_account_acl=true",
              b"binding_empty_account_removed=true", b"binding_empty_account_restored=true"):
    assert sum(record.split().count(field) for record in latest) == 1
    for replacement in (b"", field + b" " + field, field + b"_invalid"):
        check("cnpg", "invitation-upgrade", [row.replace(field, replacement) for row in latest], False, "empty-account")

project_markers = invitation_markers(project_projection)
check("cnpg", "invitation-upgrade", latest, False, "project-projection")
for wrong_manifest in ("empty-account", "without-empty-account", "wrong-project-projection"):
    check("cnpg", "invitation-upgrade", project_markers, False, wrong_manifest)
assert b"migrations=198,199,200,201,202,203,204,205,206,207,208,209,210,211,212" in project_markers[2].split()
assert b"down_migrations=212,211,210,209,208,207,206,205,204,203,202,201,200,199,198" in project_markers[2].split()
for field in (b"binding_projection_version=20261228044338", b"binding_projection_acl=true",
              b"binding_projection_removed=true", b"binding_projection_restored=true",
              b"binding_empty_account_version=20261228044335", b"binding_empty_account_acl=true",
              b"binding_empty_account_removed=true", b"binding_empty_account_restored=true"):
    assert sum(record.split().count(field) for record in project_markers) == 1
    for replacement in (b"", field + b" " + field, field + b"_invalid"):
        check("cnpg", "invitation-upgrade", [row.replace(field, replacement) for row in project_markers],
              False, "project-projection", phase_control=f"unexpected migration proof {replacement!r}")

target_markers = invitation_markers(target_project)
check_phase_counts("cnpg", "invitation-upgrade", target_markers, "target-project")
check("cnpg", "invitation-upgrade", project_markers, False, "target-project")
for wrong_manifest in ("project-projection", "without-project-projection", "wrong-target-project", "wrong-target-project-body"):
    check("cnpg", "invitation-upgrade", target_markers, False, wrong_manifest)
for field in (b"binding_target_project_version=20261229001342", b"binding_target_project_acl=true",
              b"binding_target_project_removed=true", b"binding_target_project_restored=true",
              b"binding_projection_version=20261228044338", b"binding_projection_restored=true"):
    for replacement in (b"", field + b" " + field, field + b"_invalid"):
        check("cnpg", "invitation-upgrade", [row.replace(field, replacement) for row in target_markers], False, "target-project")

transition = line("cnpg", verdict["TARGET_PROJECT_TRANSITION"], (
    b"previous=dd99a629f8881626591606336994cb9747c866d6", b"schema_version=20261229001342",
    b"transition=212,213,212,213", b"unknown_ready=503", b"unknown_live=200", b"unknown_endpoint=false",
    b"returned_ready=2", b"current_ready=2", b"catalog_recreated=true", b"history_preserved=true", b"repeated_up=true",
    b"up_busy=55P03", b"down_busy=55P03", b"rr_snapshots=2", b"committed_ack_preserved=true",
))
check_phase_counts("cnpg", "target-project-upgrade", [transition], "target-project")
check("cnpg", "target-project-upgrade", [transition], False, "project-projection")
for field in (b"unknown_live=200", b"unknown_ready=503", b"transition=212,213,212,213", b"returned_ready=2",
              b"history_preserved=true", b"catalog_recreated=true", b"repeated_up=true",
              b"up_busy=55P03", b"down_busy=55P03", b"rr_snapshots=2", b"committed_ack_preserved=true"):
    check("cnpg", "target-project-upgrade", [transition.replace(field, b"")], False, "target-project")

check("cnpg", "invitation-upgrade", markers, False, "retention")
check("cnpg", "invitation-upgrade", retained, False, "operation")
check("cnpg", "invitation-upgrade", later, False, "retention")
check("cnpg", "invitation-upgrade", retained, False, "role-output")
check("cnpg", "invitation-upgrade", role_outputs, False, "operation")
check("cnpg", "invitation-upgrade", later, False, "role-output")
check("cnpg", "invitation-upgrade", later, False, "without-retention")
check("cnpg", "invitation-upgrade", later, False, "without-role-output")
check("cnpg", "invitation-upgrade", later, False, "without-binding-full")
check("cnpg", "invitation-upgrade", later, False, "without-binding-account")
check("cnpg", "invitation-upgrade", later, False, "without-binding-confirmation")
check("cnpg", "invitation-upgrade", later, False, "wrong-binding-confirmation")
check("cnpg", "invitation-upgrade", later, False, "without-binding-certificate")
check("cnpg", "invitation-upgrade", later, False, "wrong-binding-certificate")
check("cnpg", "invitation-upgrade", full, False, "binding-account")
check("cnpg", "invitation-upgrade", account, False, "binding-full")
check("cnpg", "invitation-upgrade", markers[:-1] + retained[-1:], False)
check("cnpg", "invitation-upgrade", retained[:-1] + later[-1:], False, "retention")
check("cnpg", "invitation-upgrade", markers[:-1], False)
check("cnpg", "invitation-upgrade", [markers[1], markers[0], markers[2]], False)
check("cnpg", "invitation-upgrade", markers + markers[:1], False)
check("cnpg", "invitation-upgrade", [m.replace(b"old_endpoint=false", b"old_endpoint=true") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"old_live=200", b"old_live=503") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"busy=55P03", b"busy=55000") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"canceled_version=20261228044259", b"canceled_version=20261228044302") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"registration_version=20261228044302", b"registration_version=20261228044326") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"carrier_version=20261228044305", b"carrier_version=20261228044302") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"schema_version=20261228044305", b"schema_version=20261228044302") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"carrier_restored=true", b"carrier_restored=false") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"suite_migrations=35", b"suite_migrations=34") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"suite_migrations=36", b"suite_migrations=35") for m in retained], False, "retention")
check("cnpg", "invitation-upgrade", [m.replace(b"suite_migrations=37", b"suite_migrations=36") for m in role_outputs], False, "role-output")
check("cnpg", "invitation-upgrade", [m.replace(b"suite_migrations=40", b"suite_migrations=39") for m in confirmation], False, "binding-confirmation")
check("cnpg", "invitation-upgrade", [m.replace(b"suite_migrations=41", b"suite_migrations=40") for m in certificate], False, "binding-certificate")
check("cnpg", "invitation-upgrade", [m.replace(b"suite_migrations=42", b"suite_migrations=41") for m in later], False, "operation")
check("cnpg", "invitation-upgrade", [m.replace(b"retention_version=20261228044308", b"retention_version=20261228044326") for m in retained], False, "retention")
check("cnpg", "invitation-upgrade", [m.replace(b"role_output_version=20261228044311", b"role_output_version=20261228044308") for m in role_outputs], False, "role-output")
check("cnpg", "invitation-upgrade", [m.replace(b"role_output_restored=true", b"") for m in role_outputs], False, "role-output")
check("cnpg", "invitation-upgrade", [m.replace(b"role_output_restored=true", b"role_output_restored=false") for m in later], False, "operation")
check("cnpg", "invitation-upgrade", [m.replace(b"retention_restored=true", b"") for m in later], False, "operation")
check("cnpg", "invitation-upgrade", [m.replace(b"legacy_retention_live_recovery=preserved", b"") for m in retained], False, "retention")
check("cnpg", "invitation-upgrade", [m.replace(b"legacy_retention_live_recovery=preserved", b"legacy_retention_live_recovery=deleted") for m in later], False, "operation")
check("cnpg", "invitation-upgrade", [m.replace(b"migrations=198,199,200,201", b"migrations=198,199,200") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"migrations=198,199,200,201,202", b"migrations=198,199,200,202") for m in retained], False, "retention")
check("cnpg", "invitation-upgrade", [m.replace(b"migrations=198,199,200,201,202,203", b"migrations=198,199,200,201,203") for m in role_outputs], False, "role-output")
check("cnpg", "invitation-upgrade", [m.replace(b"migrations=198,199,200,201,202,203,204,205,206", b"migrations=198,199,200,201,202,203,205,206") for m in later], False, "operation")
check("cnpg", "invitation-upgrade", [m.replace(b"down_migrations=201,200,199,198", b"down_migrations=201,199,200,198") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"down_migrations=202,201,200,199,198", b"down_migrations=202,200,199,198") for m in retained], False, "retention")
check("cnpg", "invitation-upgrade", [m.replace(b"down_migrations=203,202,201,200,199,198", b"down_migrations=203,201,200,199,198") for m in role_outputs], False, "role-output")
check("cnpg", "invitation-upgrade", [m.replace(b"down_migrations=207,206,", b"down_migrations=207,") for m in certificate], False, "binding-certificate")
check("cnpg", "invitation-upgrade", [m.replace(b"down_migrations=208,207,", b"down_migrations=208,") for m in later], False, "operation")
check("cnpg", "invitation-upgrade", [m.replace(b",206,207,208", b",206,208") for m in later], False, "operation")
check("cnpg", "invitation-upgrade", [m.replace(b"intermediate_ready=200", b"intermediate_ready=503") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"revision=" + sha.encode(), b"revision=" + b"b" * 40) for m in markers], False)

role_phase = "I04 Kind cnpg role output rollout"
role_fields = verdict["ROLE_OUTPUT_FIELDS"]
role_marker = line("cnpg", role_phase, role_fields + (b"schema_version=" + role_output,))
account_marker = line("cnpg", role_phase, role_fields + (b"schema_version=" + binding_account,))
confirmation_marker = line("cnpg", role_phase, role_fields + (b"schema_version=" + binding_confirmation,))
certificate_marker = line("cnpg", role_phase, role_fields + (b"schema_version=" + binding_certificate,))
operation_marker = line("cnpg", role_phase, role_fields + (b"schema_version=" + future,) + verdict["OPERATION_DOWN"])
for field in verdict["OPERATION_DOWN"]:
    check("cnpg", "role-output-upgrade", [operation_marker.replace(field, b"")], False, "operation")
    check("cnpg", "role-output-upgrade", [operation_marker.replace(field, field + b"0")], False, "operation")
check_phase_counts("cnpg", "role-output-upgrade", [role_marker], "role-output")
check("cnpg", "role-output-upgrade", [account_marker], True, "binding-account")
check("cnpg", "role-output-upgrade", [account_marker], False, "binding-full")
check("cnpg", "role-output-upgrade", [confirmation_marker], True, "binding-confirmation")
check("cnpg", "role-output-upgrade", [certificate_marker], True, "binding-certificate")
check("cnpg", "role-output-upgrade", [certificate_marker], False, "operation")
check("cnpg", "role-output-upgrade", [operation_marker], True, "operation")
final_role = operation_marker.replace(b"schema_version=" + future, b"schema_version=" + provider_replacement)
check("cnpg", "role-output-upgrade", [final_role], True, "provider-replacement")
check("cnpg", "role-output-upgrade", [operation_marker], False, "provider-replacement")
for field in verdict["OPERATION_DOWN"]:
    check("cnpg", "role-output-upgrade", [final_role.replace(field, b"")], False, "provider-replacement")

latest_role = line("cnpg", role_phase, role_fields + (b"schema_version=" + empty_account,)
                   + verdict["OPERATION_DOWN"] + verdict["EMPTY_ACCOUNT_DOWN_UP"])
check("cnpg", "role-output-upgrade", [latest_role], True, "empty-account")
check("cnpg", "role-output-upgrade", [final_role], False, "empty-account")
check("cnpg", "role-output-upgrade", [latest_role], False, "provider-replacement")
for field in (b"binding_empty_account_removed=true", b"binding_empty_account_restored=true"):
    check("cnpg", "role-output-upgrade", [latest_role.replace(field, b"")], False, "empty-account")

project_role = latest_role.replace(b"schema_version=" + empty_account, b"schema_version=" + project_projection)
project_role = project_role.rstrip(b"\n") + b" binding_projection_removed=true binding_projection_restored=true\n"
check_phase_counts("cnpg", "role-output-upgrade", [project_role], "project-projection")
check("cnpg", "role-output-upgrade", [project_role], False, "empty-account")
check("cnpg", "role-output-upgrade", [latest_role], False, "project-projection")
for field in (b"binding_projection_removed=true", b"binding_projection_restored=true",
              b"binding_empty_account_removed=true", b"binding_empty_account_restored=true"):
    for replacement in (b"", field + b" " + field, field.replace(b"=true", b"=false")):
        check("cnpg", "role-output-upgrade", [project_role.replace(field, replacement)], False, "project-projection",
              phase_control=f"unexpected role rollback proof {replacement!r}")

check("cnpg", "role-output-upgrade", [operation_marker], False, "without-binding-certificate")
check("cnpg", "role-output-upgrade", [operation_marker], False, "without-binding-confirmation")
check("cnpg", "role-output-upgrade", [], False, "role-output")
check("cnpg", "role-output-upgrade", [role_marker, role_marker], False, "role-output")
check("cnpg", "role-output-upgrade", [role_marker], False, "retention")
check("cnpg", "role-output-upgrade", [role_marker], False, "operation")
check("cnpg", "role-output-upgrade", [operation_marker], False, "without-role-output")
check("cnpg", "role-output-upgrade", role_outputs, False, "role-output")
check("cnpg", "invitation-upgrade", role_outputs + [role_marker], False, "role-output")
for field in role_fields + (b"schema_version=" + role_output,):
    check("cnpg", "role-output-upgrade", [role_marker.replace(field, b"")], False, "role-output")
for observed, changed in (
    (b"transition=202,203,202,203", b"transition=202,203,203,202"),
    (b"canceled_ready=200", b"canceled_ready=503"),
    (b"committed_ready=503", b"committed_ready=200"),
    (b"committed_live=200", b"committed_live=503"),
    (b"committed_endpoint=false", b"committed_endpoint=true"),
):
    check("cnpg", "role-output-upgrade", [role_marker.replace(observed, changed)], False, "role-output")

invitation_restore = line("external", restore, verdict["INVITATION_FIELDS"][restore])
restored_home = "I06 Kind restored account invitation"
home_fields = verdict["invitation_fields"](restored_home, binding_certificate)
home_record = line("external", restored_home, home_fields)
p8_record = line("external", "I06 Kind restored P8", [
    b"method=fresh-cluster-logical",
    b'{"controls":6,"converged":12,"deferred":0,"expected":12,"failed":0,"planned":12,"witnessed":12}',
])
restores = []
for method in ("physical", "logical", "fresh-cluster-logical"):
    method_field = ("method=" + method).encode()
    oid_field = b"new_role_oids=true" if method == "fresh-cluster-logical" else b"new_role_oids=false"
    restores.append(line("external", "K07 Kind external signing restore", [method_field, oid_field]))
    if method == "fresh-cluster-logical":
        restores.append(invitation_restore)
        restores.append(home_record)
        restores.append(p8_record)
    restores.append(line("external", "R07 Kind external response review", [method_field]))
account_restore = "C07 Kind external account create restore"
restore_fields = (
    b"method=fresh-cluster-logical", b"migration=20261228044317", b"schema_version=20261228044323", b"new_role_oids=true",
    b"imported=1", b"native=1", b"source_unchanged=true", b"v4_ack=true",
)
check_final_account_phase("external", "test", restores, account_restore, restore_fields)
complete_restore = restores + [line("external", account_restore, restore_fields)]
check("external", "test", complete_restore, False, "operation")
operation_restore = restores + [complete_restore[-1].replace(b"schema_version=" + binding_certificate, b"schema_version=" + future)]
check("external", "test", operation_restore, False, "operation")
writer_proofs = [line("external", "L06 Kind writer restored", [
    b"method=" + method, b"new_role_oids=true" if method == b"fresh-cluster-logical" else b"new_role_oids=false",
    b"source_fenced=true", b"evidence_verified=true", b"previous_epoch_closed=true", b"active=true"])
    for method in (b"physical", b"logical", b"fresh-cluster-logical")]
for proof in writer_proofs:
    check("external", "test", [row for row in writer_proofs if row != proof] + operation_restore, False, "operation")
    check("external", "test", [proof, *writer_proofs, *operation_restore], False, "operation")
    for field in (b"source_fenced", b"evidence_verified", b"previous_epoch_closed", b"active", b"new_role_oids"):
        wrong = proof.replace(field+b"=", field+b"=invalid")
        check("external", "test", [wrong if row==proof else row for row in writer_proofs] + operation_restore, False, "operation")
operation_restore = writer_proofs + operation_restore
check("external", "test", operation_restore, True, "operation")
check("external", "test", operation_restore, False, "binding-certificate")
check("external", "test", complete_restore, False, "binding-confirmation")
check("external", "test", [m for m in complete_restore if m != home_record], False)
check("external", "test", [m for m in complete_restore if m != p8_record], False)
check("external", "test", complete_restore + [p8_record], False)
for field in (b"converged", b"expected", b"planned", b"witnessed"):
    incomplete = p8_record.replace(b'"' + field + b'":12', b'"' + field + b'":11')
    check("external", "test", [incomplete if m == p8_record else m for m in complete_restore], False)
check("external", "test", restores + [home_record, complete_restore[-1]], False)
for field in home_fields:
    for replacement in (b"", field + b" " + field, field.partition(b"=")[0] + b"=incorrect"):
        modified = home_record.replace(field, replacement)
        check("external", "test", [modified if m == home_record else m for m in complete_restore], False)
check("external", "test", restores + [complete_restore[-1].replace(b"v4_ack=true", b"v3_ack=true")], False,
      phase_control="old project reader in the restored application")
for marker in (invitation_restore, complete_restore[-1]):
    for observed, changed in (
        (b"method=fresh-cluster-logical", b"method=logical"),
        (b"new_role_oids=true", b"new_role_oids=false"),
    ):
        check("external", "test", [m.replace(observed, changed) if m == marker else m for m in complete_restore], False)
for invalid in (b"", b"role_output_acl=false"):
    check("external", "test", [
        m.replace(b"role_output_acl=true", invalid) if m == invitation_restore else m for m in complete_restore
    ], False)
check("external", "test", [
    m.replace(b"new_role_oids=false", b"new_role_oids=true")
    if b"K07 Kind external signing restore" in m else m for m in complete_restore
], False)

project_home = home_record.replace(b"post_activation_reader=v4", b"post_activation_reader=v5")
project_restores = writer_proofs + [project_home if row == home_record else row for row in restores]
project_restore_fields = (
    *restore_fields[:2], b"schema_version=" + project_projection, *restore_fields[3:-1],
    b"v5_ack=true", b"binding_empty_account_acl=true", b"binding_projection_acl=true",
)
check_final_account_phase("external", "test", project_restores, account_restore, project_restore_fields, "project-projection")
project_restore = line("external", account_restore, project_restore_fields)
target_restore_fields = (
    *project_restore_fields[:2], b"schema_version=" + target_project, *project_restore_fields[3:],
    b"binding_target_project_acl=true",
)
check_final_account_phase("external", "test", project_restores, account_restore, target_restore_fields, "target-project")
check("external", "test", project_restores + [project_restore], False, "target-project")

check("external", "test", project_restores + [project_restore], False, "empty-account")
check("external", "test", operation_restore, False, "project-projection")
for replacement in (b"", b"post_activation_reader=v4",
                    b"post_activation_reader=v5 post_activation_reader=v4"):
    bad_home = project_home.replace(b"post_activation_reader=v5", replacement)
    check("external", "test", [bad_home if row == project_home else row for row in project_restores] + [project_restore],
          False, "project-projection", phase_control=f"unexpected restored activation reader {replacement!r}")

previous = b"previous=" + b"b" * 40
mixed = [
    line("cnpg", "K07 Kind cnpg signing compatible", (previous, b"ready=2")),
    line("cnpg", "R07 Kind compatible response review", (previous, b"runtime_sessions=2")),
]
account_mixed = "C08 Kind cnpg mixed Account.Create"
mixed_fields = (
    previous, b"migration=20261228044317", b"schema_version=20261228044323", b"ready=2", b"committed=2",
    b"upgrade=2", b"rollback=2", b"restored=2", b"previous_only_v3_ack=true", b"v3_ack=true", b"v4_ack=true",
    b"upgrade_v4_ack=true", b"rollback_v3_ack=true", b"restored_v4_ack=true",
)
check_final_account_phase("cnpg", "mixed-version", mixed, account_mixed, mixed_fields)
complete_mixed = mixed + [line("cnpg", account_mixed, mixed_fields)]
check("cnpg", "mixed-version", complete_mixed, False, "operation")
operation_mixed = mixed + [complete_mixed[-1].replace(b"schema_version=" + binding_certificate, b"schema_version=" + future)]
check("cnpg", "mixed-version", operation_mixed, True, "operation")
check("cnpg", "mixed-version", operation_mixed, False, "binding-certificate")
check("cnpg", "mixed-version", complete_mixed, False, "binding-confirmation")

latest_mixed_fields = (
    b"binding_empty_account_acl=true", b"empty_account_previous_only_v3_ack=true",
    b"empty_account_upgrade_v4_ack=true", b"empty_account_rollback_v3_ack=true",
    b"empty_account_restored_v4_ack=true", b"empty_account_receipts_preserved=true",
)
latest_mixed = complete_mixed[-1].replace(b"schema_version=" + binding_certificate, b"schema_version=" + empty_account)
latest_mixed = latest_mixed.rstrip(b"\n") + b" " + b" ".join(latest_mixed_fields) + b"\n"
check_phase_counts("cnpg", "mixed-version", mixed + [latest_mixed], "empty-account")
check("cnpg", "mixed-version", complete_mixed, False, "empty-account")
check("cnpg", "mixed-version", mixed + [latest_mixed.replace(b"schema_version=" + empty_account,
      b"schema_version=" + binding_certificate)], False, "binding-certificate")
for field in latest_mixed_fields:
    for replacement in (b"", field + b" " + field, field.replace(b"=true", b"=false")):
        check("cnpg", "mixed-version", mixed + [latest_mixed.replace(field, replacement)], False, "empty-account",
              phase_control=f"unexpected empty account confirmation {replacement!r}")
project_mixed_fields = tuple(
    field.replace(b"schema_version=" + binding_certificate, b"schema_version=" + project_projection)
         .replace(b"v4_ack=true", b"v5_ack=true")
    for field in (*mixed_fields, *latest_mixed_fields)
) + (b"binding_projection_acl=true",)
check_final_account_phase("cnpg", "mixed-version", mixed, account_mixed, project_mixed_fields, "project-projection")
check("cnpg", "mixed-version", mixed + [line("cnpg", account_mixed, project_mixed_fields)], False, "empty-account")
check("cnpg", "mixed-version", mixed + [latest_mixed], False, "project-projection")
target_mixed_marker = line("cnpg", verdict["TARGET_PROJECT_MIXED"], (
    previous, b"schema_version=" + target_project, b"mixed_access=2", b"selector_full=true",
    b"selector_target=true", b"p8_full=true", b"p8_target=true", b"image_rollback=true", b"target_project_acl=true",
))
target_mixed_fields = tuple(field.replace(b"schema_version=" + project_projection, b"schema_version=" + target_project)
                            .replace(b"v3_ack=true", b"v5_ack=true")
                            for field in project_mixed_fields if field != b"v3_ack=true") + (b"binding_target_project_acl=true",)
target_account_mixed = line("cnpg", account_mixed, target_mixed_fields)
target_mixed = [*mixed, target_mixed_marker, target_account_mixed]
check_phase_counts("cnpg", "mixed-version", target_mixed, "target-project")
check("cnpg", "mixed-version", [*mixed, target_account_mixed], False, "target-project")
check("cnpg", "mixed-version", [*mixed, target_account_mixed, target_mixed_marker], False, "target-project")
check("cnpg", "mixed-version", target_mixed, False, "project-projection")
for field in (b"selector_full=true", b"selector_target=true", b"p8_full=true", b"p8_target=true", b"image_rollback=true"):
    check("cnpg", "mixed-version", [row.replace(field, b"") for row in target_mixed], False, "target-project")
for observed, changed in (
    (b"schema_version=20261228044323", b"schema_version=20261228044320"),
    (b" v3_ack=true v4_ack=true", b" v2_ack=true v3_ack=true"),
    (b"rollback_v3_ack=true", b"rollback_v4_ack=true"),
):
    check("cnpg", "mixed-version", mixed + [complete_mixed[-1].replace(observed, changed)], False,
          phase_control=f"unexpected mixed observation {changed!r}")
for index, marker in enumerate(complete_mixed):
    for replacement in (b"", previous + b" " + previous, b"previous=" + b"c" * 40):
        check("cnpg", "mixed-version", complete_mixed[:index] + [marker.replace(previous, replacement)]
              + complete_mixed[index + 1:], False,
              phase_control=f"previous SHA {replacement!r} at marker {index}")
for invalid_sha in (sha.encode(), b"B" * 40, b"b" * 39):
    check("cnpg", "mixed-version", [m.replace(previous, b"previous=" + invalid_sha) for m in complete_mixed],
          False, phase_control=f"invalid common previous SHA {invalid_sha!r}")

ha = [
    line("cnpg-ha", "K07 Kind cnpg-ha signing pod-stop", ()),
    line("cnpg-ha", "K07 Kind cnpg-ha signing primary-failover", ()),
    line("cnpg-ha", "R07 Kind cnpg-ha response review", ()),
]
check_phase_counts("cnpg-ha", "test", ha)
writer_fields = (b"replayed=2", b"prior_stopped=true", b"rejoined=true", b"endpoints=1",
                 b"epoch_preserved=true", b"active=true", b"api_ready=2")
live_writer = line("cnpg-ha", "L06 Kind cnpg-ha writer transfer", writer_fields)
check_phase_counts("cnpg-ha", "test", [*ha, live_writer], "operation")
check("cnpg-ha", "test", [*ha, live_writer], False, "binding-certificate")
check_phase_counts("cnpg-ha", "test", [*ha, live_writer], "provider-replacement")
check_phase_counts("cnpg-ha", "test", [*ha, live_writer], "project-projection")

for field in writer_fields:
    for replacement in (b"", field + b" " + field, field.split(b"=")[0] + b"=0"):
        check("cnpg-ha", "test", [*ha, live_writer.replace(field, replacement)], False,
              "operation", phase_control="missing or inconsistent live transfer evidence")
legacy_previous = b"previous=ee5ff5e20d58bc59f865fbad6b7edfc0ec01cf4c"
legacy_signing = "K07 Kind cnpg signing legacy"
legacy_review = "R01 Kind legacy response review"
legacy_signing_fields = (
    legacy_previous, b"issuance_http=200", b"peer_verification_http=200",
    b"transitions=1", b"observed=1", b"early_removal_rows=0", b"duration_s=127",
)
legacy_review_fields = (
    legacy_previous, b"pre_ddl_update=1", b"post_ddl_update=1", b"held_until_retired=true",
    b"manual_pause=true", b"resumed=true", b"checked=3", b"unchanged_on_repeat=3",
)
legacy = [
    line("cnpg", legacy_signing, legacy_signing_fields),
    line("cnpg", legacy_review, legacy_review_fields),
]
check_phase_counts("cnpg", "legacy-upgrade", legacy)
check("cnpg", "legacy-upgrade", legacy[::-1], False, phase_control="R01 before K07")
check("cnpg", "legacy-upgrade", [
    line("cnpg", legacy_signing, (*legacy_signing_fields[:-1], b"duration_s=0")), legacy[1],
], True)
for duration in (b"-1", b"+1", b"01", b"1.5"):
    check("cnpg", "legacy-upgrade", [
        line("cnpg", legacy_signing, (*legacy_signing_fields[:-1], b"duration_s=" + duration)), legacy[1],
    ], False, phase_control=f"invalid K07 duration {duration!r}")
for index, (phase, fields) in enumerate(((legacy_signing, legacy_signing_fields),
                                         (legacy_review, legacy_review_fields))):
    alterations = [(), fields[::-1], (*fields, b"unexpected=1")]
    for position, field in enumerate(fields):
        empty = field.partition(b"=")[0] + b"="
        for replacement in ((), (field, field), (empty,), (field + b"invalid",)):
            alterations.append(fields[:position] + replacement + fields[position + 1:])
    for previous in (b"previous=" + sha.encode(), b"previous=" + b"b" * 40):
        alterations.append((previous, *fields[1:]))
    for altered in alterations:
        check("cnpg", "legacy-upgrade", legacy[:index] + [line("cnpg", phase, altered)] + legacy[index + 1:],
              False, phase_control=f"{phase} fields {altered!r}")
for profile in ("cnpg", "external-csi"):
    check(profile, "test", [], True)
    check(profile, "test", [line(profile, account_mixed, mixed_fields)], False,
          phase_control=f"{account_mixed} in the {profile} test")
    check(profile, "test", [line(profile, account_restore, restore_fields)], False,
          phase_control=f"{account_restore} in the {profile} test")
PYTHON
)

printf 'Kind phase, migration history, exact migrator errors and readiness controls passed\n'
