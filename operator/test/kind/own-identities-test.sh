#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=operator/test/kind/own-identities.sh
source "$fixtures/own-identities.sh"
# shellcheck source=operator/test/kind/pg-invitation.sh
source "$fixtures/pg-invitation.sh"

expect_failure() {
  if "$@" >/dev/null 2>&1; then
    printf 'Expected failure from %s\n' "$1" >&2
    exit 1
  fi
}

fixture_uid=00000000-0000-4000-8000-000000000001
deployment_uid=00000000-0000-4000-8000-000000000002
product_image=kaname:fixture
api_replicas=1
challenge=$(printf '%096d' 1)
fixture_installation=$(jq -cn --arg uid "$fixture_uid" --arg challenge "$challenge" '
  {metadata:{uid:$uid,generation:1,resourceVersion:"52",annotations:{fixture:"retained"}},
   status:{previousProcessesChallenge:$challenge,conditions:[
     {type:"Ready",status:"False",observedGeneration:1,reason:"PreviousProcessesUnconfirmed"}]}}')

patch=$(operation_owner_patch "$fixture_uid" 1 <<< "$fixture_installation")
jq -e --arg uid "$fixture_uid" --arg challenge "$challenge" '
  .==[{op:"test",path:"/metadata/uid",value:$uid},
      {op:"test",path:"/metadata/generation",value:1},
      {op:"test",path:"/metadata/resourceVersion",value:"52"},
      {op:"test",path:"/status/previousProcessesChallenge",value:$challenge},
      {op:"add",path:"/metadata/annotations",value:{
        fixture:"retained","install.kaname.cloud/previous-processes-isolated":$challenge}}]' <<< "$patch" >/dev/null
for mutation in \
  '.metadata.uid="replacement"' '.metadata.generation=2' '.metadata.deletionTimestamp="deleting"' \
  '.metadata.resourceVersion=""' '.status.conditions[0].observedGeneration=0' \
  '.status.conditions[0].reason="RolloutPending"' '.status.conditions[0].status="True"' \
  '.status.previousProcessesChallenge |= .[0:95]' '.status.previousProcessesChallenge |= "G"+.[1:]' \
  '.status.deliveryGeneration="already-approved"' '.status.deliveryHandoff={}' \
  '.metadata.annotations["install.kaname.cloud/previous-processes-isolated"]="previous"'; do
  stale=$(jq -c "$mutation" <<< "$fixture_installation")
  expect_failure operation_owner_patch "$fixture_uid" 1 <<< "$stale"
done

fixture_deployment=$(jq -cn --arg uid "$deployment_uid" --arg owner "$fixture_uid" --arg image "$product_image" '
  {metadata:{uid:$uid,ownerReferences:[{kind:"KanameInstallation",controller:true,uid:$owner}]},
   spec:{template:{metadata:{annotations:{"install.kaname.cloud/revision":"source"}},
     spec:{containers:[{name:"kaname",image:$image}]}}}}')
fixture_pods=$(jq -cn --arg uid "$fixture_uid" --arg image "$product_image" '
  {items:[{metadata:{labels:{"install.kaname.cloud/instance":$uid},
      annotations:{"install.kaname.cloud/revision":"source"}},
    spec:{containers:[{name:"kaname",image:$image}]},
    status:{podIP:"192.0.2.42",containerStatuses:[{name:"kaname",ready:true}]}}]}')
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
fixture_primary=kaname-pg-1
database_safe=true
patch_allowed=true

kn() {
  if [[ $1 = --request-timeout=* ]]; then shift; fi
  case "$1 $2" in
    'get kanameinstallation/kaname') printf '%s\n' "$fixture_installation" ;;
    'get deploy/kaname-api') printf '%s\n' "$fixture_deployment" ;;
    'get pods') printf '%s\n' "$fixture_pods" ;;
    'get clusters.postgresql.cnpg.io/kaname-pg') printf '%s\n' "$fixture_primary" ;;
    'patch kanameinstallation/kaname')
      [[ $patch_allowed == true && $* == *'--patch-file=/dev/stdin'* ]] || return 1
      cat > "$temp/patch"
      ;;
    'wait --for=condition=Ready') return 0 ;;
    *) return 1 ;;
  esac
}

pg_admin() {
  [[ $database_safe == true && $2 == "$fixture_primary" && $1 == *response_review_pending* &&
     $1 == *"phase='retired'"* && $1 == *"pg_stat_activity"* && $1 == *'["192.0.2.42"]'* ]]
}

original_pods=$fixture_pods
for mutation in \
  '.items += .items' '.items[0].metadata.deletionTimestamp="deleting"' \
  '.items[0].metadata.annotations["install.kaname.cloud/revision"]="previous"' \
  '.items[0].status.containerStatuses[0].ready=false' 'del(.items[0].status.podIP)'; do
  fixture_pods=$(jq -c "$mutation" <<< "$original_pods")
  expect_failure own_confirm_operation_isolation "$fixture_uid" 1 "$deployment_uid" "$fixture_primary"
done
fixture_pods=$original_pods
expect_failure own_confirm_operation_isolation "$fixture_uid" 1 "$deployment_uid" kaname-pg-2
expect_failure own_confirm_operation_isolation "$fixture_uid" 1 other-deployment "$fixture_primary"
database_safe=false
expect_failure own_confirm_operation_isolation "$fixture_uid" 1 "$deployment_uid" "$fixture_primary"
database_safe=true
patch_allowed=false
expect_failure own_confirm_operation_isolation "$fixture_uid" 1 "$deployment_uid" "$fixture_primary"
test ! -e "$temp/patch"

patch_allowed=true
own_confirm_operation_isolation "$fixture_uid" 1 "$deployment_uid" "$fixture_primary"
test "$(cat "$temp/patch")" = "$patch"
printf 'Own operation handoff rejects stale evidence and patches only the verified current installation\n'

profile=external-csi
pg_host=postgres.kaname-external-db.svc.cluster.local
endpoint="$pg_host:5432"
api_replicas=2
database_identity=812346789:16400:16401:1797000000.123456
database_result=$database_identity
fixture_writer=$(printf '%064d' 2)
database_binding=$(printf '%064d' 3)
delivery_generation=00000000-0000-4000-8000-000000000004
fixture_installation=$(jq -c --arg host "$pg_host" --arg endpoint "$endpoint" '
  .metadata += {name:"kaname",namespace:"kaname"} |
  .spec.postgres={provider:"External",database:"kaname",endpoint:{host:$host},tls:{sslMode:"verify-full"},
    credentials:{runtime:{source:{secretsStoreCSI:{name:"kaname-runtime"}}},
      migrator:{source:{secretsStoreCSI:{name:"kaname-migrator"}}},
      roleWriter:{source:{secretsStoreCSI:{name:"kaname-role-writer"}}}}} |
  .status += {observedGeneration:1,phase:"Delivery",databaseEndpoint:$endpoint,deliveryBaseRevision:"source"} |
  .status.conditions += ["DatabaseReady","MigrationsReady","DeliveryReady"] |
  .status.conditions |= map(if type=="string" then {type:.,status:"True",observedGeneration:1} else . end)
' <<< "$fixture_installation")
fixture_deployment=$(jq -c --arg writer "$fixture_writer" --arg image "$product_image" '
  .metadata.generation=5 | .spec.replicas=2 |
  .status={observedGeneration:5,replicas:2,updatedReplicas:2,readyReplicas:2,availableReplicas:2} |
  .spec.template.spec.initContainers=[{name:"initialize-db",image:$image,
    env:[{name:"KANAME_OPERATION_WRITER_BINDING",value:$writer}]}]' <<< "$fixture_deployment")
fixture_pods=$(jq -c --arg delivery "$delivery_generation" --arg db "$database_binding" '
  .items[0] |= (.metadata.uid="source-a" | .status.containerStatuses[0].imageID="fixture-digest" |
    .status.conditions=[{type:"Ready",status:"True"}] |
    .status.initContainerStatuses=[{name:"db-check",imageID:"fixture-digest",state:{terminated:{exitCode:0}}},
      {name:"initialize-db",imageID:"fixture-digest",state:{terminated:{exitCode:0,message:(
        {deliveryState:"leased",responseReviewPending:true,deliveryGeneration:$delivery,deliveryDatabase:$db}|tojson)}}}]) |
  .items += [(.items[0] | .metadata.uid="source-b" | .status.podIP="192.0.2.43")]
' <<< "$fixture_pods")
expected_pods='[{"uid":"source-a"},{"uid":"source-b"}]'
repo=$(cd -- "$fixtures/../../.." && pwd)
revision=$(git -C "$repo" rev-parse HEAD)
operation_versions=$(pg_invitation_versions "$revision" | sed -n '1,208p')
current_versions="$operation_versions"$'\n'"$pg_invitation_registration_siem"$'\n'"$pg_invitation_provider_replacement"
pg_invitation_versions() {
  [[ $1 == "$revision" ]] || return 1
  printf '%s\n' "$current_versions"
}
expected_ledger=$(paste -sd, <<< "$current_versions")

pg_admin() {
  [[ $1 == *pg_control_system* && $1 == *pg_postmaster_start_time* &&
     $1 == *"d.datdba='kaname_migrator'"* && $1 == *"to_regnamespace('kaname_bootstrap') IS NULL"* &&
     $1 == *"rolcanlogin AND NOT"* ]] || return 1
  if [[ $1 == *"to_regclass('public.goose_db_version') IS NULL"* ]]; then
    [[ $1 == *"to_regnamespace('kaname') IS NULL"* && $1 == *"backend_type='client backend'"* ]] || return 1
  else
    [[ $1 == *"array_agg(version_id ORDER BY id)=ARRAY[$expected_ledger]::bigint[] AND bool_and(is_applied)"* &&
       $1 == *"FROM ONLY public.goose_db_version WHERE version_id>0"* &&
       $1 == *"response_review_pending"* && $1 == *"operation_seal IS NULL AND operation_approved_epoch IS NULL"* &&
       $1 == *"(operation_instance,operation_timeline)"* && $1 == *"operation_attachment='$fixture_writer'"* &&
       $1 == *"generation='$delivery_generation'"* && $1 == *'["192.0.2.42","192.0.2.43"]'* &&
       $1 == *"a.usename IN ('kaname_runtime','kaname_role_writer') AND s.ssl"* ]] || return 1
  fi
  printf '%s\n' "$database_result"
}

assert_api_deployment() {
  jq -e --arg image "$1" --argjson replicas "$2" '
    .metadata.generation==.status.observedGeneration and .status.availableReplicas==$replicas and
    any(.spec.template.spec.containers[]; .name=="kaname" and .image==$image)' <<< "$3" >/dev/null
}

api_pods_for_current_revision() { printf '%s\n' "$fixture_pods"; }
assert_api_pods() {
  jq -e --argjson replicas "$2" --arg image "$4" '(.items|length)==$replicas and all(.items[];
    any(.status.containerStatuses[]; .name=="kaname" and .ready and .imageID==$image))' <<< "$3" >/dev/null
}

test "$(external_cold_database)" = "$database_identity"
database_result=''
expect_failure external_cold_database
database_result=$database_identity

rm -f -- "$temp/patch"
initial_installation=$fixture_installation
initial_deployment=$fixture_deployment
initial_pods=$fixture_pods
for mutation in \
  '.metadata.uid="other"' '.metadata.generation=2' '.status.observedGeneration=0' \
  '.status.conditions[2].status="False"' '.status.phase="Migrations"' '.status.databaseEndpoint="other:5432"' \
  '.spec.postgres.credentials.roleWriter.source.secretsStoreCSI.name="other"' \
  '.metadata.annotations["install.kaname.cloud/postgres-lineage"]="restored"'; do
  fixture_installation=$(jq -c "$mutation" <<< "$initial_installation")
  expect_failure external_confirm_operation_isolation "$fixture_uid" 1 "$endpoint" "$database_identity" "$expected_pods"
done
fixture_installation=$initial_installation
fixture_deployment=$(jq -c '.metadata.ownerReferences[0].uid="other"' <<< "$initial_deployment")
expect_failure external_confirm_operation_isolation "$fixture_uid" 1 "$endpoint" "$database_identity" "$expected_pods"
fixture_deployment=$initial_deployment
for mutation in \
  '.items[0].metadata.uid="unverified-replacement"' '.items[0].metadata.deletionTimestamp="deleting"' \
  '.items[0].metadata.annotations["install.kaname.cloud/revision"]="prior"' \
  '.items[0].status.initContainerStatuses[0].state.terminated.exitCode=1' \
  '.items[0].status.initContainerStatuses[1].state.terminated.message="{}"' \
  '.items[0].status.containerStatuses[0].imageID="other-digest"'; do
  fixture_pods=$(jq -c "$mutation" <<< "$initial_pods")
  expect_failure external_confirm_operation_isolation "$fixture_uid" 1 "$endpoint" "$database_identity" "$expected_pods"
done
fixture_pods=$initial_pods
for database_result in '' '812346789:16400:16401:1797000001.123456' '912346789:16400:16401:1797000000.123456'; do
  expect_failure external_confirm_operation_isolation "$fixture_uid" 1 "$endpoint" "$database_identity" "$expected_pods"
done
database_result=$database_identity
patch_allowed=false
expect_failure external_confirm_operation_isolation "$fixture_uid" 1 "$endpoint" "$database_identity" "$expected_pods"
test ! -e "$temp/patch"
patch_allowed=true
current_versions="$operation_versions"$'\n'"$pg_invitation_provider_replacement"
expect_failure external_confirm_operation_isolation "$fixture_uid" 1 "$endpoint" "$database_identity" "$expected_pods"
current_versions=$operation_versions
expect_failure external_confirm_operation_isolation "$fixture_uid" 1 "$endpoint" "$database_identity" "$expected_pods"
expected_ledger=$(paste -sd, <<< "$current_versions")
external_confirm_operation_isolation "$fixture_uid" 1 "$endpoint" "$database_identity" "$expected_pods" >/dev/null
current_versions="$operation_versions"$'\n'"$pg_invitation_registration_siem"$'\n'"$pg_invitation_provider_replacement"
expected_ledger=$(paste -sd, <<< "$current_versions")
source=$(external_confirm_operation_isolation "$fixture_uid" 1 "$endpoint" "$database_identity" "$expected_pods")
test "$(cat "$temp/patch")" = "$patch"
test "$(jq -c '.pods' <<< "$source")" = '["source-a","source-b"]'

fixture_installation=$(jq -c --arg challenge "$challenge" '
  del(.status.previousProcessesChallenge) | .status.phase="Ready" | .status.image="fixture-digest" |
  .status.deliveryReceipt="receipt" | .status.conditions[0] |= (.status="True" | .reason="Ready") |
  .metadata.annotations["install.kaname.cloud/previous-processes-isolated"]=$challenge' <<< "$fixture_installation")
fixture_deployment=$(jq -c --arg uid "$fixture_uid" --argjson source "$source" '
  .metadata.generation=6 | .status.observedGeneration=6 |
  .spec.template.metadata.annotations += {"install.kaname.cloud/revision":"approved",
    "install.kaname.cloud/delivery-base-revision":"source"} |
  .spec.template.spec.initContainers[0].env += [
    {name:"KANAME_DELIVERY_GENERATION",value:$source.delivery.generation},
    {name:"KANAME_DELIVERY_DATABASE",value:$source.delivery.database},
    {name:"KANAME_DELIVERY_BINDING",value:({installationUID:$uid,installationGeneration:1,
      deploymentUID:$source.uid,deploymentGeneration:$source.generation,sourceRevision:$source.revision,
      baseRevision:$source.base,previousProcessesChallenge:$source.challenge,revision:"approved"}|tojson)}]' <<< "$fixture_deployment")
fixture_pods=$(jq -c '.items |= map(.metadata.uid += "-approved" |
  .metadata.annotations["install.kaname.cloud/revision"]="approved")' <<< "$fixture_pods")
external_operation_rollout "$fixture_uid" 1 "$endpoint" "$source"
approved_deployment=$fixture_deployment
for mutation in \
  '.metadata.uid="other"' '.metadata.generation=5 | .status.observedGeneration=5' \
  '.spec.template.metadata.annotations["install.kaname.cloud/revision"]="source"' \
  '.spec.template.spec.initContainers[0].env[1].value="other"' \
  '.spec.template.spec.initContainers[0].env[3].value |= (fromjson | .previousProcessesChallenge="prior" | tojson)'; do
  fixture_deployment=$(jq -c "$mutation" <<< "$approved_deployment")
  expect_failure external_operation_rollout "$fixture_uid" 1 "$endpoint" "$source"
done
fixture_deployment=$approved_deployment
approved_pods=$fixture_pods
fixture_pods=$(jq -c '.items[0].metadata.uid="source-a"' <<< "$approved_pods")
expect_failure external_operation_rollout "$fixture_uid" 1 "$endpoint" "$source"
fixture_pods=$(jq -c '.items[0].status.containerStatuses[0].ready=false' <<< "$approved_pods")
expect_failure external_operation_rollout "$fixture_uid" 1 "$endpoint" "$source"

profile=external
endpoint="$pg_host:6432"
fixture_installation=$(jq -c --arg endpoint "$endpoint" '
  .metadata.generation=8 | .status.observedGeneration=8 | .status.databaseEndpoint=$endpoint |
  .status.conditions[].observedGeneration=8 | .spec.postgres.endpoint.port=6432 |
  .spec.postgres.credentials |= map_values(.source={secret:.source.secretsStoreCSI})' <<< "$initial_installation")
fixture_deployment=$initial_deployment
fixture_pods=$initial_pods
external_confirm_operation_isolation "$fixture_uid" 8 "$endpoint" "$database_identity" null >/dev/null
expect_failure external_confirm_operation_isolation "$fixture_uid" 1 "$endpoint" "$database_identity" null
printf 'External handoff verifies the original database, exact migration ledger, current source cohort, and the approved rollout\n'

(
  # Exercise the actual predicates with controlled Pod and PostgreSQL lock snapshots.
  # shellcheck source=operator/test/kind/pg-lock.sh
  source "$fixtures/pg-lock.sh"
  profile=external-csi
  work=$temp
  pg_lock_app=kaname-ci-init-lock-0123456789abcdef
  interrupted='{"pod":"z-interrupted","uid":"old-a","client":"192.0.2.42","pid":10}'
  surviving='{"pod":"a-survivor","uid":"source-b","client":"192.0.2.43","pid":11}'
  replacement='{"pod":"m-replacement","uid":"source-a","client":"192.0.2.44","pid":12}'
  blocked=$(jq -cn --argjson first "$interrupted" --argjson second "$surviving" '[$first, $second]')
  replaced=$(jq -cn --argjson first "$surviving" --argjson second "$replacement" '[$first, $second]')

  migration_pods() {
    jq -cn --argjson waiters "$1" '{items: [$waiters[] |
      {metadata:{name:.pod,uid},status:{podIP:.client,initContainerStatuses:[
        {name:"db-check",state:{terminated:{exitCode:0}}}, {name:"initialize-db",state:{running:{}}}],
        containerStatuses:[{name:"kaname",state:{waiting:{reason:"PodInitializing"}},restartCount:0}]}}]}'
  }
  migration_locks() {
    jq -cn --arg name "$pg_lock_app" --argjson head "$1" --argjson queued "$2" '
      def lock($pod; $key; $granted):
        {pid:$pod.pid,client:$pod.client,user:"kaname_migrator",name:"initialize",
         mode:"ExclusiveLock",key:$key,granted:$granted,advisory_wait:true};
      [{pid:9,client:null,user:"postgres",name:$name,mode:"ExclusiveLock",key:"INIT",granted:true,advisory_wait:false},
       lock($head;"MIGR";true), lock($head;"INIT";false), lock($queued;"MIGR";false)]'
  }
  blocked_pods=$(migration_pods "$blocked")
  replacement_pods=$(migration_pods "$replaced")
  blocked_locks=$(migration_locks "$interrupted" "$surviving")
  replacement_locks=$(migration_locks "$surviving" "$replacement")
  lock_pods=$blocked_pods
  lock_rows=$blocked_locks

  pg_wait() { shift 2; "$@"; }
  assert_kind_context() { return 0; }
  assert_no_installation_jobs() { [[ $1 = "$fixture_uid" ]]; }
  stamp() { return 0; }
  kn() {
    [[ $1 = get && $2 = kanameinstallation/kaname ]] || return 1
    printf '%s\n' "$fixture_uid"
  }
  k() {
    [[ $* = '--request-timeout=15s delete --raw /api/v1/namespaces/kaname/pods/z-interrupted -f -' ]] || return 1
    jq -e --argjson pod "$interrupted" '
      . == {apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$pod.uid}}' >/dev/null || return
    lock_pods=$replacement_pods
    lock_rows=$replacement_locks
    printf '%s\n' interrupt >> "$temp/lock-events"
  }
  api_pods_for_current_revision() {
    [[ $1 = "$fixture_uid" ]] || return
    printf '%s\n' "$lock_pods"
  }
  pg_admin() {
    case "$1" in
      *'FROM pg_locks l LEFT JOIN pg_stat_activity a USING (pid)'*)
        [[ $1 == *"l.classid = $pg_lock_namespace::oid AND l.objsubid = 2"* ]] || return 1
        if [[ $1 == *"l.objid IN ($pg_lock_key::oid, $pg_lock_migration_key::oid)"* ]]; then
          [[ $1 == *"'key', CASE l.objid WHEN $pg_lock_key::oid THEN 'INIT' WHEN $pg_lock_migration_key::oid THEN 'MIGR' END"* ]] || return 1
          printf '%s\n' 'snapshot both' >> "$temp/lock-events"
          printf '%s\n' "$lock_rows"
        else
          [[ $1 == *"l.objid = $pg_lock_key::oid"* && $1 != *"'key'"* ]] || return 1
          printf '%s\n' 'snapshot init' >> "$temp/lock-events"
          jq -c '[.[] | select(.key == "INIT") | del(.key)]' <<< "$lock_rows"
        fi ;;
      *'count(DISTINCT version_id)'*) printf '%s\n' t ;;
      *) return 1 ;;
    esac
  }
  pg_lock_cold() { printf '%s\n' cold >> "$temp/lock-events"; }
  pg_lock_release() {
    lock_rows='[]'
    printf '%s\n' release >> "$temp/lock-events"
  }
  prepare_external_operation() {
    [[ $1 = "$fixture_uid" && $2 = 1 && $3 = "$database_identity" && $4 = "$replaced" ]] || return 1
    printf '%s\n' owner >> "$temp/lock-events"
  }

  : > "$temp/lock-events"
  test "$(pg_lock_waiters "$fixture_uid" both)" = "$blocked"
  test "$(cat "$temp/lock-events")" = 'snapshot both'
  lock_rows=$(jq -c 'del(.[1]) | .[2].key="INIT"' <<< "$blocked_locks")
  test "$(pg_lock_waiters "$fixture_uid")" = "$(jq -c 'sort_by(.pod)' <<< "$blocked")"
  test "$(pg_lock_snapshot)" = "$(jq -c 'map(del(.key))' <<< "$lock_rows")"
  expect_failure pg_lock_waiters "$fixture_uid" both

  for mutation in \
    'del(.[1])' '. += [.[3]]' '.[0].name="other-fixture"' '.[0].key="MIGR"' \
    '.[1].mode="ShareLock"' '.[1].pid=20' '.[1].client="192.0.2.44"' \
    '.[2].advisory_wait=false' '.[2].user="postgres"' '.[2].granted="false"' \
    '.[3].key="INIT"' '.[3].client=.[2].client' '.[3].pid=.[2].pid'; do
    lock_rows=$(jq -c "$mutation" <<< "$blocked_locks")
    expect_failure pg_lock_waiters "$fixture_uid" both
  done
  lock_rows=$blocked_locks
  for mutation in \
    '.items[0].metadata.uid=.items[1].metadata.uid' '.items[0].status.podIP=.items[1].status.podIP' \
    '.items[0].status.initContainerStatuses[0].state.terminated.exitCode=1' \
    '.items[0].status.initContainerStatuses[1].state={waiting:{}}' \
    '.items[0].status.containerStatuses[0].state={running:{}}'; do
    lock_pods=$(jq -c "$mutation" <<< "$blocked_pods")
    expect_failure pg_lock_waiters "$fixture_uid" both
  done

  lock_pods=$replacement_pods
  lock_rows=$replacement_locks
  test "$(pg_lock_replacement_waiters "$fixture_uid" "$interrupted" "$surviving" both)" = "$replaced"
  lock_rows=$(migration_locks "$replacement" "$surviving")
  expect_failure pg_lock_replacement_waiters "$fixture_uid" "$interrupted" "$surviving" both
  lock_rows=$(jq -c '.[1].pid=21 | .[2].pid=21' <<< "$replacement_locks")
  expect_failure pg_lock_replacement_waiters "$fixture_uid" "$interrupted" "$surviving" both
  lock_rows=$(jq -c --argjson old "$interrupted" '.[3].pid=$old.pid' <<< "$replacement_locks")
  expect_failure pg_lock_replacement_waiters "$fixture_uid" "$interrupted" "$surviving" both
  lock_rows=$replacement_locks
  for mutation in '.items[0].metadata.uid="different-survivor"' '.items[1].metadata.uid="old-a"'; do
    lock_pods=$(jq -c "$mutation" <<< "$replacement_pods")
    expect_failure pg_lock_replacement_waiters "$fixture_uid" "$interrupted" "$surviving" both
  done
  lock_rows=$(jq -c '[.[3]]' <<< "$replacement_locks")
  pg_lock_no_waiters
  expect_failure pg_lock_no_waiters both

  lock_pods=$blocked_pods
  lock_rows=$blocked_locks
  : > "$temp/lock-events"
  pg_lock_verify "$database_identity" "$fixture_uid" 1
  test "$(cat "$temp/lock-events")" = $'snapshot both\ncold\ninterrupt\nsnapshot both\ncold\nrelease\nowner\nsnapshot both'
)
printf 'CSI lock fixture checks MIGR and INIT, advances the same surviving backend, and preserves the cohort for owner confirmation\n'

bash "$fixtures/pg-ref-test.sh"
