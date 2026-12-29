#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=operator/test/kind/own-identities.sh
source "$fixtures/own-identities.sh"
# shellcheck source=operator/test/kind/pg-operation-restore.sh
source "$fixtures/pg-operation-restore.sh"

temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
profile=external
pg_host=postgres.kaname-external-db.svc.cluster.local
product_image=kaname:fixture
fixture_source_uid=a1111111-0000-4000-8000-000000000001
fixture_target_uid=b2222222-0000-4000-8000-000000000002
fixture_source_writer=$(printf 'a%.0s' {1..64})
fixture_target_writer=$(printf 'b%.0s' {1..64})
fixture_evidence=$(printf 'c%.0s' {1..64})
fixture_source_review=12345.$(printf 'd%.0s' {1..64})
fixture_target_review=12346.$(printf 'e%.0s' {1..64})
fixture_challenge=$(printf 'f%.0s' {1..96})
fixture_seal=00000000-0000-4000-8000-000000000003
fixture_source_pod="kaname-owner-${fixture_source_uid:0:12}"
fixture_target_pod="kaname-owner-${fixture_target_uid:0:12}"
fixture_target=kaname-recovery-fixture
fixture_database=kaname
fixture_kind=physical
fixture_returning_source=false
fixture_review_valid=true
fixture_source_sessions=false
fixture_source_attempt=''
fixture_source_outbox=''
fixture_source_workers_drain=true
fixture_source_read_fails=false
fixture_pods_ready=true
fixture_patch_allowed=true
fixture_generation=2

expect_failure() {
  if "$@" >/dev/null 2>&1; then
    printf 'Expected failure from %s\n' "$1" >&2
    exit 1
  fi
}

trace() { printf '%s\n' "$*" >> "$temp/trace"; }
stamp() { :; }

pg_wait() {
  [[ $# = 3 && $1 = 60 && $3 = pg_restore_source_delivery_drained &&
    -e $temp/source-exists && -e $temp/owner-$fixture_source_pod ]] || return 1
  if "$3"; then return 0; fi
  [[ $fixture_source_workers_drain = true ]] || return 1
  trace 'source workers finished delivery'
  fixture_source_attempt=''
  fixture_source_outbox=''
  "$3"
}

fixture_deployment() {
  jq -cn --arg uid "$1" --arg binding "$2" --arg image "$product_image" '
    {metadata:{ownerReferences:[{kind:"KanameInstallation",controller:true,uid:$uid}]},
     spec:{template:{spec:{initContainers:[{name:"initialize-db",image:$image,
       env:[{name:"KANAME_OPERATION_WRITER_BINDING",value:$binding}]}]}}}}'
}

fixture_installation() {
  jq -cn --arg uid "$fixture_target_uid" --argjson g "$fixture_generation" --arg db "$fixture_database" \
    --arg endpoint "$pg_host:6433" --arg challenge "$fixture_challenge" '
    {metadata:{uid:$uid,generation:$g,resourceVersion:"72",annotations:{retained:"fixture"}},
     spec:{postgres:{database:$db},access:{encryptionKeys:{source:{secret:{name:"kaname-authn"}}}}},
     status:{observedGeneration:$g,phase:"Delivery",databaseEndpoint:$endpoint,previousProcessesChallenge:$challenge,
       conditions:[{type:"Ready",status:"False",reason:"PreviousProcessesUnconfirmed",observedGeneration:$g}]}}'
}

kn() {
  if [[ $1 = --request-timeout=* ]]; then shift; fi
  case "$1 $2" in
    'get deploy/kaname-api') cat "$temp/source-deployment" ;;
    "get deploy/$fixture_target-api") cat "$temp/target-deployment" ;;
    'get kanameinstallation/kaname')
      trace 'source CR'
      if [[ -f $temp/source-exists ]]; then printf '%s\n' kanameinstallation/kaname; fi
      ;;
    "get kanameinstallation/$fixture_target") cat "$temp/target-installation" ;;
    "patch kanameinstallation/$fixture_target")
      [[ $3 = --type=json && $4 = --patch-file=/dev/stdin ]] || return 1
      trace 'patch target'
      jq -e --arg uid "$fixture_target_uid" --argjson g "$fixture_generation" --arg challenge "$fixture_challenge" '
        .==[{op:"test",path:"/metadata/uid",value:$uid},{op:"test",path:"/metadata/generation",value:$g},
          {op:"test",path:"/metadata/resourceVersion",value:"72"},
          {op:"test",path:"/status/previousProcessesChallenge",value:$challenge},
          {op:"add",path:"/metadata/annotations",value:{retained:"fixture",
            "install.kaname.cloud/previous-processes-isolated":$challenge}}]' >/dev/null || return
      [[ $fixture_patch_allowed = true ]] || return 1
      printf '%s\n' active > "$temp/target-state"
      ;;
    *) return 1 ;;
  esac
}

pg_admin() {
  if [[ $1 != 'SELECT gen_random_uuid()' ]]; then
    [[ $1 = *'NOT EXISTS (SELECT FROM ONLY kaname.audit_delivery)'* &&
      $1 = *'NOT EXISTS (SELECT FROM ONLY kaname.invite_mail_delivery WHERE lease_token IS NOT NULL)'* ]] || return 1
    if [[ $fixture_source_read_fails = true ]]; then
      printf '%s\n' t
      return 1
    fi
  fi
  case "$1" in
    'SELECT gen_random_uuid()') printf '%s\n' "$fixture_seal" ;;
    'SELECT NOT EXISTS (SELECT FROM ONLY kaname.audit_delivery)'*)
      [[ $1 = *"NOT EXISTS (SELECT FROM ONLY kaname.audit_outbox WHERE status='pending')"* &&
        $1 = *'LEFT JOIN ONLY kaname.invite_mail_delivery d ON d.mail_id=m.id'* &&
        $1 = *'m.sent_at IS NULL AND d.terminal IS DISTINCT FROM true'* ]] || return 1
      trace 'read source outboxes'
      if [[ -z $fixture_source_attempt && -z $fixture_source_outbox ]]; then printf '%s\n' t; else printf '%s\n' f; fi
      ;;
    'SELECT NOT EXISTS'*)
      [[ $1 = *"usename IN ('kaname_runtime','kaname_role_writer')"* ]] || return 1
      if [[ $fixture_source_sessions = false && -z $fixture_source_attempt ]]; then printf '%s\n' t; else printf '%s\n' f; fi
      ;;
    'SELECT EXISTS'*)
      [[ $1 = *"p.operation_seal='$fixture_seal'"* && $1 = *"p.operation_attachment='$fixture_source_writer'"* &&
         $1 = *'NOT p.leased AND NOT p.pending AND p.response_review_pending AND p.operation_approved_epoch IS NULL'* &&
         $1 = *'r.flush_lsn IS NOT NULL AND r.target_timeline IS NULL'* &&
         $1 = *'(p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)'* &&
         $1 = *"usename IN ('kaname_runtime','kaname_role_writer')"* ]] || return 1
      trace 'read source seal'
      if [[ $(<"$temp/source-state") = sealed && $fixture_source_sessions = false && -z $fixture_source_attempt ]]; then
        printf '%s\n' t
      else
        printf '%s\n' f
      fi
      ;;
    *) return 1 ;;
  esac
}

pg_restore_sql() {
  local expected
  [[ $1 = "$fixture_database" && $2 = *"r.seal='$fixture_seal'"* && $2 = *"r.restore_kind='$fixture_kind'"* &&
    $2 = *"r.restore_evidence='$fixture_evidence'"* && $2 = *"r.restore_attachment='$fixture_target_writer'"* &&
    $2 = *"r.attachment='$fixture_source_writer' AND r.operation_epoch<>p.operation_epoch"* &&
    $2 = *'r.restore_instance=p.operation_instance AND r.restore_epoch=p.operation_epoch'* &&
    $2 = *'r.restore_attachment=p.operation_attachment AND r.target_timeline=p.operation_timeline'* ]] || return 1
  case "$2" in
    *'p.pending AND NOT p.leased AND p.response_review_pending AND p.operation_approved_epoch IS NULL'*) expected=pending ;;
    *'NOT p.pending AND p.leased AND NOT p.response_review_pending AND p.operation_approved_epoch=p.operation_epoch'*) expected=active ;;
    *) return 1 ;;
  esac
  trace "read target $expected"
  if [[ $(<"$temp/target-state") = "$expected" ]]; then printf '%s\n' t; else printf '%s\n' f; fi
}

pg_restore_workload_pods() {
  [[ $1 = "$fixture_target_uid" ]] || return 1
  jq -cn --argjson ready "$fixture_pods_ready" '
    {items:[{status:{initContainerStatuses:[{name:"initialize-db",state:{terminated:{exitCode:0}}}],
      containerStatuses:[{name:"kaname",ready:$ready,state:{running:{}}}]}}]}'
}

pg_operation_owner_start() {
  [[ ($1 = kaname && $2 = "$fixture_source_pod") ||
    ($1 = "$fixture_target" && $2 = "$fixture_target_pod") ]] || return 1
  printf '%s\n' "$1" > "$temp/owner-$2"
  trace "start $1"
}

pg_operation_owner_stop() {
  if [[ -e $temp/owner-$1 ]]; then
    trace "stop $(<"$temp/owner-$1")"
    rm -- "$temp/owner-$1"
  fi
}

pg_operation_owner_run() {
  local cli_pod=$1 group=$2 action=$3
  shift 3
  [[ -e $temp/owner-$cli_pod ]] || return 1
  trace "$group $action"
  case "$group $action" in
    'transfer inspect-source')
      [[ $cli_pod = "$fixture_source_pod" && $* = "--binding $fixture_source_writer --seal $fixture_seal" ]] || return 1
      if [[ $fixture_returning_source = true ]]; then touch "$temp/source-exists"; fi
      printf '%s\n' "$fixture_source_review"
      ;;
    'transfer seal')
      [[ $cli_pod = "$fixture_source_pod" &&
         $* = "--binding $fixture_source_writer --seal $fixture_seal --writers-isolated --review $fixture_source_review" ]] || return 1
      printf '%s\n' sealed > "$temp/source-state"
      printf 'sealed 0/EF\n'
      ;;
    'restore evidence')
      [[ $cli_pod = "$fixture_source_pod" && $(<"$temp/source-state") = sealed &&
         $* = "--binding $fixture_source_writer --seal $fixture_seal" ]] || return 1
      printf '%s\n' "$fixture_evidence"
      ;;
    'restore inspect'|'restore attach'|'restore status')
      [[ $cli_pod = "$fixture_target_pod" ]] || return 1
      local expected="--binding $fixture_target_writer --kind $fixture_kind --seal $fixture_seal --evidence $fixture_evidence"
      case "$action" in
        inspect)
          [[ $* = "$expected" ]] || return 1
          if [[ $fixture_review_valid = true ]]; then printf '%s\n' "$fixture_target_review"
          else printf '%s\n' invalid; fi
          ;;
        attach)
          [[ $* = "$expected --review $fixture_target_review --source-fenced --complete-copy" ]] || return 1
          printf '%s\n' pending > "$temp/target-state"
          printf '%s\n' attached
          ;;
        status)
          [[ $* = "$expected" && $(<"$temp/target-state") = pending ]] || return 1
          printf '%s\n' attached
          ;;
      esac
      ;;
    *) return 1 ;;
  esac
}

fixture_deployment "$fixture_source_uid" "$fixture_source_writer" > "$temp/source-deployment"
fixture_deployment "$fixture_target_uid" "$fixture_target_writer" > "$temp/target-deployment"
fixture_installation > "$temp/target-installation"
touch "$temp/source-exists"
printf '%s\n' live > "$temp/source-state"
printf '%s\n' copied > "$temp/target-state"
expect_failure pg_restore_prepare_source "$fixture_target_uid"

: > "$temp/trace"
fixture_source_attempt=audit
fixture_source_workers_drain=false
expect_failure pg_restore_prepare_source "$fixture_source_uid"
test "$(cat "$temp/trace")" = $'start kaname\nread source outboxes\nstop kaname'
test ! -e "$temp/owner-$fixture_source_pod"
test -e "$temp/source-exists"

: > "$temp/trace"
fixture_source_attempt=''
fixture_source_outbox=mail
fixture_source_workers_drain=true
pg_restore_prepare_source "$fixture_source_uid"
test "$(cat "$temp/trace")" = $'start kaname\nread source outboxes\nsource workers finished delivery\nread source outboxes'
test "$pg_restore_source_writer" = "$fixture_source_writer"
test "$pg_restore_source_pod" = "$fixture_source_pod"

: > "$temp/trace"
expect_failure pg_restore_seal_source
test "$(cat "$temp/trace")" = 'source CR'
rm -- "$temp/source-exists"
fixture_source_sessions=true
expect_failure pg_restore_seal_source
fixture_source_sessions=false
fixture_returning_source=true
expect_failure pg_restore_seal_source
test "$(cat "$temp/trace")" = $'source CR\nsource CR\nsource CR\ntransfer inspect-source\nsource CR'
test "$(<"$temp/source-state")" = live
rm -- "$temp/source-exists"
fixture_returning_source=false

for fixture_source_attempt in audit mail; do
  : > "$temp/trace"
  expect_failure pg_restore_seal_source
  test "$(cat "$temp/trace")" = 'source CR'
  test "$(<"$temp/source-state")" = live
done
fixture_source_attempt=''
fixture_source_read_fails=true
: > "$temp/trace"
expect_failure pg_restore_seal_source
test "$(cat "$temp/trace")" = 'source CR'
fixture_source_read_fails=false

: > "$temp/trace"
pg_restore_seal_source
test "$(cat "$temp/trace")" = $'source CR\ntransfer inspect-source\nsource CR\ntransfer seal\nsource CR\nread source seal\nrestore evidence\nstop kaname'
test "$pg_restore_evidence" = "$fixture_evidence"
test ! -e "$temp/owner-$fixture_source_pod"

: > "$temp/trace"
fixture_deployment "$fixture_target_uid" "$fixture_source_writer" > "$temp/target-deployment"
expect_failure pg_restore_attach_writer "$fixture_database" "$fixture_target" "$fixture_target_uid" "$fixture_kind"
test ! -s "$temp/trace"
fixture_deployment "$fixture_target_uid" "$fixture_target_writer" > "$temp/target-deployment"
fixture_review_valid=false
expect_failure pg_restore_attach_writer "$fixture_database" "$fixture_target" "$fixture_target_uid" "$fixture_kind"
test "$(cat "$temp/trace")" = $'start kaname-recovery-fixture\nrestore inspect\nstop kaname-recovery-fixture'
fixture_review_valid=true
touch "$temp/source-exists"
: > "$temp/trace"
expect_failure pg_restore_attach_writer "$fixture_database" "$fixture_target" "$fixture_target_uid" "$fixture_kind"
test "$(cat "$temp/trace")" = $'start kaname-recovery-fixture\nrestore inspect\nsource CR\nstop kaname-recovery-fixture'
test "$(<"$temp/target-state")" = copied
rm -- "$temp/source-exists"

: > "$temp/trace"
fixture_source_attempt=mail
expect_failure pg_restore_attach_writer "$fixture_database" "$fixture_target" "$fixture_target_uid" "$fixture_kind"
test "$(cat "$temp/trace")" = $'start kaname-recovery-fixture\nrestore inspect\nsource CR\nread source seal\nstop kaname-recovery-fixture'
test "$(<"$temp/target-state")" = copied
fixture_source_attempt=''

for fixture_kind in physical logical; do
  if [[ $fixture_kind = logical ]]; then fixture_database=kaname_logical_restore_fixture; fi
  fixture_installation > "$temp/target-installation"
  printf '%s\n' copied > "$temp/target-state"
  : > "$temp/trace"
  pg_restore_attach_writer "$fixture_database" "$fixture_target" "$fixture_target_uid" "$fixture_kind"
  test "$(cat "$temp/trace")" = $'start kaname-recovery-fixture\nrestore inspect\nsource CR\nread source seal\nrestore attach\nrestore status\nread target pending\nstop kaname-recovery-fixture'
  test "$(<"$temp/target-state")" = pending
  test "$(<"$temp/source-state")" = sealed
  expect_failure pg_restore_attached "$fixture_database" "$fixture_target_writer" "$fixture_kind" active

  : > "$temp/trace"
  for mutation in \
    '.metadata.uid="foreign"' '.status.observedGeneration=1' \
    '.status.conditions[0].observedGeneration=1' '.status.conditions[0].reason="RolloutPending"' \
    '.status.databaseEndpoint="other:6433"' '.spec.access.encryptionKeys.source={generated:{}}' \
    '.status.previousProcessesChallenge="stale"'; do
    fixture_installation | jq -c "$mutation" > "$temp/target-installation"
    expect_failure pg_restore_confirm_writer "$fixture_database" "$fixture_target" "$fixture_target_uid" "$fixture_kind"
  done
  fixture_installation > "$temp/target-installation"
  fixture_pods_ready=false
  expect_failure pg_restore_confirm_writer "$fixture_database" "$fixture_target" "$fixture_target_uid" "$fixture_kind"
  fixture_pods_ready=true
  printf '%s\n' live > "$temp/source-state"
  expect_failure pg_restore_confirm_writer "$fixture_database" "$fixture_target" "$fixture_target_uid" "$fixture_kind"
  printf '%s\n' sealed > "$temp/source-state"
  if grep -Fxq 'patch target' "$temp/trace"; then exit 1; fi
  fixture_patch_allowed=false
  expect_failure pg_restore_confirm_writer "$fixture_database" "$fixture_target" "$fixture_target_uid" "$fixture_kind"
  test "$(<"$temp/target-state")" = pending
  fixture_patch_allowed=true

  : > "$temp/trace"
  pg_restore_confirm_writer "$fixture_database" "$fixture_target" "$fixture_target_uid" "$fixture_kind"
  pg_restore_attached "$fixture_database" "$fixture_target_writer" "$fixture_kind" active
  pg_restore_source_fenced
  test "$(cat "$temp/trace")" = $'source CR\nread source seal\nread target pending\npatch target\nread target active\nsource CR\nread source seal'
  test "$(<"$temp/source-state")" = sealed
done
printf 'Physical and logical restore fixtures verified delivery drain, guarded destination approval and retained source fencing\n'

restore_application_checks() (
  # shellcheck source=operator/test/kind/pg-restore.sh
  source "$fixtures/pg-restore.sh"
  local fixture_ready_installation fixture_ready_deployment fixture_api_pods failed_read=''
  fixture_ready_installation=$(fixture_installation | jq -c '
    .status |= (.observedGeneration as $generation | .phase = "Ready" | .readyReplicas = 1 |
      .conditions = [{type:"DatabaseReady",reason:"RuntimeVerified"},
        {type:"MigrationsReady",reason:"Migrated"},{type:"Ready",reason:"Ready"}] |
      .conditions[] += {status:"True", observedGeneration:$generation})')
  fixture_ready_deployment=$(fixture_deployment "$fixture_target_uid" "$fixture_target_writer" | jq -c '
    .spec.template.metadata.annotations["install.kaname.cloud/revision"] = "restore-revision"')
  fixture_api_pods=$(jq -cn --arg db "$fixture_database" '
    {metadata:{name:"restored-pod", annotations:{"install.kaname.cloud/revision":"restore-revision"}},
     spec:{volumes:[{name:"authn", secret:{secretName:"kaname-authn"}}], containers:[{name:"kaname", env:[
       {name:"KANAME_PG_DATABASE", value:$db}, {name:"KANAME_PG_PORT", value:"6433"}]}]},
     status:{containerStatuses:[{name:"kaname", ready:true}]}} |
    {items:[., (.metadata.deletionTimestamp = "terminating")]}')

  # shellcheck disable=SC2329 # pg_restore_check calls this fixture.
  kn() {
    local stage response
    if [[ $1 = --request-timeout=* ]]; then
      [[ $1 =~ ^--request-timeout=([1-9]|10)s$ ]] || return 72
      shift
    fi
    [[ $1 = get ]] || return 1
    case "$2" in
      "kanameinstallation/$fixture_target")
        stage='installation-read'
        response=$fixture_ready_installation
        if [[ -s $temp/pending ]]; then
          IFS= read -r response < "$temp/pending" || return
          sed -i '1d' "$temp/pending" || return
        fi ;;
      "deploy/$fixture_target-api") stage='deployment-read'; response=$fixture_ready_deployment ;;
      pod) stage='pods-read'; response=$fixture_api_pods ;;
      *) return 1 ;;
    esac
    if [[ $stage = "$failed_read" ]]; then
      printf '%s\n' 'synthetic transport detail' >&2
      return 42
    fi
    printf '%s\n' "$response"
  }

  read_restored_pod() {
    pg_restore_application_pod logical "$fixture_database" "$fixture_target" "$fixture_target_uid" \
      "$fixture_generation" "${fixture_deadline:-$((SECONDS+180))}"
  }

  expect_pod_failure() {
    local stage=$1 expected_status=$2 output status=0 suffix=${3:+ reason=$3}
    output=$(read_restored_pod 2>&1) || status=$?
    if [[ $status != "$expected_status" || $output != "External restore failed method=logical stage=$stage status=$expected_status$suffix" ]]; then
      printf 'Unexpected restore diagnostic or status for %s (status=%s)\n' "$stage" "$status" >&2
      return 1
    fi
  }

  test "$(read_restored_pod)" = restored-pod
  for failed_read in installation-read deployment-read pods-read; do
    expect_pod_failure "$failed_read" 42
  done
  failed_read=''
  local mutation reason
  while IFS='|' read -r reason mutation; do
    fixture_ready_installation=$(jq -c "$mutation" <<< "$fixture_ready_installation") \
      failed_read='deployment-read' expect_pod_failure installation-ready 1 "$reason"
  done <<'READINESS'
identity|.metadata.uid="other"
identity|.metadata.deletionTimestamp="terminating"
generation|.metadata.generation+=1
database|.spec.postgres.database="other"
observed|.status.observedGeneration=1
endpoint|.status.databaseEndpoint="unexpected"
ready-generation|.status.conditions[2].observedGeneration=1
ready-generation|.status.conditions+= [.status.conditions[2]]
ready-reason|.status.conditions[2] += {status:"False",reason:"synthetic detail",message:"synthetic message"}
ready-reason|.status.conditions[2] += {status:"False",reason:["RolloutPending"]}
ready-status|.status.conditions[2].status="Unknown"
ready-DatabaseCheckFailed|.status.conditions[2] += {status:"False",reason:"DatabaseCheckFailed"}
ready-InitializationFailed|.status.conditions[2] += {status:"False",reason:"InitializationFailed"}
ready-DeliveryPaused|.status.conditions[2] += {status:"False",reason:"DeliveryPaused"}
ready-RestoreReviewRequired|.status.conditions[2] += {status:"False",reason:"RestoreReviewRequired"}
ready-RolloutFailed|.status.phase="Rollout" | .status.conditions[2] += {status:"False",reason:"RolloutFailed",message:"synthetic rollout detail"}
ready-RolloutFailed|.status.phase="Rollout" | .status.conditions[2] += {status:"False",reason:"RolloutFailed",message:"Operation cannot be fulfilled on deployments.apps \"foreign-api\": the object has been modified; please apply your changes to the latest version and try again"}
replicas|.status.readyReplicas=0
database-ready|.status.conditions[0].status="False"
migrations-ready|.status.conditions[1].observedGeneration=1
READINESS
  local progress output rc
  # Advance the subshell clock without crossing a wall-clock second in the fixture.
  sleep() { [[ $1 == 1 ]] && SECONDS=$((SECONDS+10)); }
  for progress in RolloutPending DeliveryEvidencePending ImagePending Pruning DatabaseCheckPending InitializationPending \
    PreviousProcessesUnconfirmed DeliveryDraining DeliveryHandoff PreviousMigrationPending; do
    jq -c --arg reason "$progress" '.status.conditions[2] += {status:"False",reason:$reason}' \
      <<< "$fixture_ready_installation" >"$temp/pending"
    output=$(read_restored_pod 2>"$temp/reason")
    [[ $output == restored-pod && ! -s $temp/pending &&
       $(<"$temp/reason") == "External restore waiting method=logical stage=installation-ready reason=pending-$progress" ]]
  done
  # A ready snapshot cannot pass after the original deadline, even on a retry.
  fixture_deadline=$SECONDS expect_pod_failure installation-ready 1 timeout
  jq -c '.status.conditions[2] += {status:"False",reason:"RolloutPending"}' \
    <<< "$fixture_ready_installation" >"$temp/pending"
  rc=0
  output=$(fixture_deadline=$((SECONDS+8)) read_restored_pod 2>&1) || rc=$?
  [[ $rc == 1 && $output == $'External restore waiting method=logical stage=installation-ready reason=pending-RolloutPending\nExternal restore failed method=logical stage=installation-ready status=1 reason=timeout' ]]
  jq -c --arg deployment "$fixture_target-api" '
    .status.phase="Rollout" |
    (.status.conditions[2] += {status:"False",reason:"RolloutPending"}),
    (.status.conditions[2] += {status:"False",reason:"RolloutFailed",
      message:("Operation cannot be fulfilled on deployments.apps \"" + $deployment +
        "\": the object has been modified; please apply your changes to the latest version and try again")})
    ' <<< "$fixture_ready_installation" > "$temp/pending"
  printf '%s\n' "$fixture_ready_installation" >> "$temp/pending"
  rc=0
  output=$(read_restored_pod 2>&1) || rc=$?
  [[ $rc == 1 && $(<"$temp/pending") == "$fixture_ready_installation" &&
    $output == $'External restore waiting method=logical stage=installation-ready reason=pending-RolloutPending\nExternal restore failed method=logical stage=installation-ready status=1 reason=ready-RolloutFailed-version-conflict' ]]
  : > "$temp/pending"
  fixture_ready_deployment=$(jq -c '.metadata.ownerReferences[0].uid = "foreign"' <<< "$fixture_ready_deployment") \
    expect_pod_failure deployment-revision 4
  fixture_api_pods=$(jq -c '.items[0].metadata.annotations["install.kaname.cloud/revision"] = "previous"' <<< "$fixture_api_pods") \
    expect_pod_failure pod-revision 4
  fixture_api_pods=$(jq -c 'del(.items[1].metadata.deletionTimestamp)' <<< "$fixture_api_pods") \
    expect_pod_failure pod-revision 4
  fixture_api_pods=$(jq -c '.items[0].spec.containers[0].env[0].value = "foreign"' <<< "$fixture_api_pods") \
    expect_pod_failure pod-template 1
  fixture_api_pods=$(jq -c '.items[0].status.containerStatuses[0].ready = false' <<< "$fixture_api_pods") \
    expect_pod_failure pod-ready 4
)

restore_application_checks
printf 'External restore fixture verified ready workload checks and sanitized first failure stages\n'
