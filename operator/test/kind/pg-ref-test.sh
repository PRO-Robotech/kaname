#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=operator/test/kind/pg-ref.sh
source "$fixtures/pg-ref.sh"
# shellcheck source=operator/test/kind/own-identities.sh
source "$fixtures/own-identities.sh"

temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
trace=$temp/trace
name=fixture db_cluster=cluster database=tenant primary=primary
cluster=kind-fixture config=/unused/kubeconfig
runtime=requester migrator=owner role_writer=writer
product_image=kaname:fixture revision=fixture
uid="installation-id"
challenge=$(printf '%096d' 1)
writer=$(printf '%064d' 2)
database_proof=$(printf '%064d' 3)
generation=00000000-0000-4000-8000-000000000004
source_installation=$(jq -cn --arg name "$name" --arg uid "$uid" --arg challenge "$challenge" '
  {metadata:{name:$name,uid:$uid,generation:1,resourceVersion:"7"},
   spec:{replicas:1,postgres:{provider:"CloudNativePG",cloudNativePG:{clusterRef:{name:"cluster",namespace:"kaname"}},
      database:"tenant",tls:{sslMode:"verify-full"},roles:{runtime:"requester",migrator:"owner",roleWriter:"writer"}}},
   status:{phase:"Delivery",databaseEndpoint:"cluster-rw.kaname.svc:5432",observedGeneration:1,
      previousProcessesChallenge:$challenge,
      conditions:(["DatabaseReady","MigrationsReady","DeliveryReady"] |
        map({type:.,status:"True",observedGeneration:1}) +
        [{type:"Ready",status:"False",reason:"PreviousProcessesUnconfirmed",observedGeneration:1}])}}')
ready_installation=$(jq -c --arg challenge "$challenge" '
  .metadata.annotations["install.kaname.cloud/previous-processes-isolated"]=$challenge |
  del(.status.previousProcessesChallenge) | .status.deliveryReceipt="verified" |
  .status.conditions[-1]|=. + {status:"True",reason:"Ready"}' <<< "$source_installation")
source_pod=$(jq -cn --arg writer "$writer" --arg generation "$generation" --arg proof "$database_proof" '
  {uid:"00000000-0000-4000-8000-000000000005",name:"source",ip:"192.0.2.1",writer:$writer,deployment:"deployment",generation:4,
   revision:"old",delivery:$generation,databaseProof:$proof}')
active_pod=$(jq -c --arg uid "$uid" --arg challenge "$challenge" '
  .uid="00000000-0000-4000-8000-000000000006" | .generation=5 | .revision="new" |
  .approvedGeneration=.delivery | .approvedDatabase=.databaseProof |
  .approval={installationUID:$uid,installationGeneration:1,deploymentUID:.deployment,deploymentGeneration:4,
    sourceRevision:"old",previousProcessesChallenge:$challenge,revision:"new"}' <<< "$source_pod")

pg_ref_cluster_state() { printf '%s\n' "${observed_cluster:-original}"; }
pg_wait() { shift 2; "$@"; }
pg_ref_assert_workload() {
  case "$6" in
    pending) printf '%s\n' "${observed_source:-$source_pod}" ;;
    active) printf '%s\n' "${observed_active:-$active_pod}" ;;
    *) return 1 ;;
  esac
}
pg_ref_operation_state() {
  if [[ $7 == true ]]; then
    [[ ${source_sessions:-verified} == verified && $6 == "$source_pod" ]] || return 1
    printf '%s\n' exact-database-epoch
  else
    printf '%s\n' "${final_state:-exact-database-epoch}"
  fi
}
stamp() {
  case "$*" in
    'clusterRef owner review reached elapsed_seconds='*) printf '%s\n' review-observed >> "$trace" ;;
    'clusterRef owner confirmation submitted elapsed_seconds='*) printf '%s\n' confirmation-submitted >> "$trace" ;;
    'clusterRef Ready observed elapsed_seconds='*) printf '%s\n' ready-observed >> "$trace" ;;
    'clusterRef owner confirmation consumed by the replacement cohort') printf '%s\n' approval-consumed >> "$trace" ;;
    *) printf '%s\n' "$*" ;;
  esac
}
timeout() {
  [[ $1 =~ ^[1-9][0-9]*s$ && ${1%s} -le 600 &&
    $2 == kubectl && $3 == --context && $4 == "kind-$cluster" && $5 == --kubeconfig &&
    $6 == "$config" && $7 == -n && $8 == kaname ]] || return 1
  shift 8
  kn "$@"
}
kn() {
  case "$*" in
    "wait --for=jsonpath="*"PreviousProcessesUnconfirmed kanameinstallation/$name --timeout=600s")
      printf '%s\n' 'owner-review' >> "$trace" ;;
    "get kanameinstallation/$name -o json")
      if test -e "$temp/patched"; then
        printf '%s\n' "${observed_ready:-$ready_installation}"
      else
        printf '%s\n' "${observed_installation:-$source_installation}"
      fi ;;
    "patch kanameinstallation/$name --type=json --patch-file=/dev/stdin")
      [[ ! -e $temp/patched ]] || return 1
      jq -e --arg uid "$uid" --arg challenge "$challenge" '
        .[0] == {op:"test",path:"/metadata/uid",value:$uid} and
        .[1] == {op:"test",path:"/metadata/generation",value:1} and
        .[2] == {op:"test",path:"/metadata/resourceVersion",value:"7"} and
        .[3] == {op:"test",path:"/status/previousProcessesChallenge",value:$challenge} and
        .[4].value["install.kaname.cloud/previous-processes-isolated"]==$challenge' > "$temp/patched" || return
      printf '%s\n' approval >> "$trace" ;;
    "wait --for=condition=Ready kanameinstallation/$name --timeout="*"s")
      [[ -s $temp/patched ]] || return 1
      printf '%s\n' ready >> "$trace" ;;
    "wait --for=delete pod/source --timeout="*"s")
      printf '%s\n' source-deleted >> "$trace"
      if [[ ${expire_after_delete:-false} == true ]]; then SECONDS=600; fi ;;
    "--request-timeout=5s get --ignore-not-found -o json "*) cat "$temp/diagnostic-resources" ;;
    "--request-timeout=5s get pod "*) cat "$temp/diagnostic-pods" ;;
    *) return 1 ;;
  esac
}

run_handoff() {
  local SECONDS=0
  : > "$trace"
  rm -f -- "$temp/patched"
  pg_ref_operation_ready "$name" "$uid" "$db_cluster" "$primary" "$database" "$runtime" "$migrator" "$role_writer" original
}

expect_failure() {
  if "$@" >/dev/null 2>&1; then
    printf '%s\n' 'Unexpected clusterRef confirmation or readiness' >&2
    exit 1
  fi
}

run_handoff
expected=$'owner-review\nreview-observed\napproval\nconfirmation-submitted\nready\nready-observed\nsource-deleted\napproval-consumed'
[[ $(cat "$trace") == "$expected" ]]

source_sessions=foreign expect_failure run_handoff
[[ ! -e $temp/patched ]]
observed_cluster=changed expect_failure run_handoff
[[ ! -e $temp/patched ]]
for mutation in '.metadata.uid="replacement"' '.metadata.generation=2' \
  '.status.conditions[0].observedGeneration=0' '.status.conditions[-1].reason="RolloutPending"' \
  '.spec.postgres.roles.migrator="other-owner"' '.spec.postgres.tls.sslMode="disable"'; do
  observed_installation=$(jq -c "$mutation" <<< "$source_installation") expect_failure run_handoff
  [[ ! -e $temp/patched ]]
done
observed_ready=$(jq -c 'del(.status.deliveryReceipt)' <<< "$ready_installation") expect_failure run_handoff
[[ $(cat "$trace") != *approval-consumed* ]]
observed_active=$(jq -c '.approval.deploymentGeneration+=1' <<< "$active_pod") expect_failure run_handoff
[[ $(cat "$trace") != *approval-consumed* ]]
observed_active=$(jq -c '.generation+=1' <<< "$active_pod") expect_failure run_handoff
[[ $(cat "$trace") != *approval-consumed* ]]
final_state=restored-epoch expect_failure run_handoff
[[ $(cat "$trace") != *approval-consumed* ]]
expire_after_delete=true expect_failure run_handoff
[[ $(cat "$trace") == *source-deleted && $(cat "$trace") != *approval-consumed* ]]
(
  pg_ref_deadline=$SECONDS
  expect_failure pg_ref_kn get 'private-object'
  expect_failure pg_ref_remaining
)

pg_ref_sql() {
  [[ $1 == "$primary" && $2 == workspace && $3 == "--set=tenant=$database" ]] || return 1
  [[ $(cat) == "SELECT NOT EXISTS (SELECT FROM pg_catalog.pg_database WHERE datname=:'tenant');" ]] || return 1
  printf '%s\n' "${target_absent:-t}"
}
pg_ref_target_absent "$primary" workspace "$database"
target_absent=f expect_failure pg_ref_target_absent "$primary" workspace "$database"

cat > "$temp/diagnostic-resources" <<'JSON'
{"kind":"List","items":[
  {"kind":"KanameInstallation","metadata":{"name":"private-name","generation":1},
   "status":{"phase":"Delivery","observedGeneration":1,"previousProcessesChallenge":"private-challenge",
   "conditions":[{"type":"Ready","status":"False","reason":"PreviousProcessesUnconfirmed","observedGeneration":1,"message":"private-message"},
   {"type":"DeliveryReady","status":"True","reason":"private-reason","observedGeneration":1}]}},
  {"kind":"Deployment","metadata":{"generation":2},"status":{"observedGeneration":2,"readyReplicas":1,"availableReplicas":1}},
  {"kind":"Database","metadata":{"generation":2},"status":{"applied":true,"observedGeneration":2}},
  {"kind":"DatabaseRole","metadata":{"generation":2},"status":{"applied":true,"observedGeneration":1}}]}
JSON
printf '%s\n' '{"items":[{"metadata":{"name":"private-pod"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}]}' > "$temp/diagnostic-pods"
diagnostic=$(pg_ref_ready_failure "$name" "$uid" "$db_cluster" "$SECONDS")
[[ $diagnostic != *private-* && $diagnostic == *'"reason":"PreviousProcessesUnconfirmed"'* &&
  $diagnostic == *'"reason":"Other"'* && $diagnostic == *'"database_applied":1'* &&
  $diagnostic == *'"roles_applied":0'* && $diagnostic == *'"running_pods":1'* && $diagnostic == *'"ready_pods":1'* ]]

(
  # Exercise the real workload parser with mock Kubernetes responses.
  # shellcheck source=operator/test/kind/pg-ref.sh
  source "$fixtures/pg-ref.sh"
  workload_deployment='{"metadata":{"uid":"deployment","generation":4,
    "ownerReferences":[{"controller":true,"kind":"KanameInstallation","uid":"installation-id"}]},
    "spec":{"template":{"metadata":{"annotations":{"install.kaname.cloud/revision":"old"}}}}}'
  workload_pods=$(jq -cn --arg image "$product_image" --arg writer "$writer" --arg generation "$generation" --arg proof "$database_proof" '
    {items:[{
      metadata:{name:"source",uid:"00000000-0000-4000-8000-000000000005",annotations:{"install.kaname.cloud/revision":"old"}},
      spec:{serviceAccountName:"fixture-api",
        containers:[{name:"kaname",image:$image,env:[{name:"KANAME_PG_HOST",value:"cluster-rw.kaname.svc"},
          {name:"KANAME_PG_DATABASE",value:"tenant"}]}],
        volumes:[{name:"database",secret:{secretName:"fixture-pg-runtime-password"}},
          {name:"migration-database",secret:{secretName:"fixture-pg-migrator-password"}},
          {name:"role-writer",secret:{secretName:"fixture-pg-role-writer-password"}}],
        initContainers:[{name:"install-launcher"},{name:"db-check"},
          {name:"initialize-db",env:[{name:"KANAME_OPERATION_WRITER_BINDING",value:$writer}]}]},
      status:{podIP:"192.0.2.1",conditions:[{type:"Ready",status:"True"}],
        containerStatuses:[{name:"kaname",imageID:"digest",ready:true}],
        initContainerStatuses:[
          {name:"db-check",imageID:"digest",state:{terminated:{exitCode:0,message:({user:"requester",hasSchema:false}|tojson)}}},
          {name:"initialize-db",imageID:"digest",state:{terminated:{exitCode:0,
            message:({deliveryState:"leased",responseReviewPending:true,deliveryGeneration:$generation,deliveryDatabase:$proof}|tojson)}}}
        ]}}]}')
  assert_api_deployment() { [[ $1 == "$product_image" && $2 == 1 ]]; }
  kn() {
    case "$1 $2" in
      'get deploy/fixture-api') printf '%s\n' "$workload_deployment" ;;
      'get pod') printf '%s\n' "$workload_pods" ;;
      'exec source') printf '%s\n' "$revision" ;;
      *) return 1 ;;
    esac
  }
  check_workload() { pg_ref_assert_workload "$name" "$uid" "$db_cluster" "$database" "$runtime" "$1"; }
  cmp -s <(check_workload pending | jq -cS .) <(jq -cS . <<< "$source_pod")
  # The original instance of db-check can be lost after committing migrations.
  # The replacement still needs fresh login and init evidence for this cohort.
  workload_pods=$(jq -c '.items[0].status.initContainerStatuses[0].state.terminated.message |=
    (fromjson | .hasSchema=true | tojson)' <<< "$workload_pods") check_workload pending >/dev/null
  for mutation in '.items += .items' '.items[0].metadata.deletionTimestamp="deleting"' \
      '.items[0].spec.initContainers[-1].env[0].value="wrong-binding"' \
      '.items[0].status.initContainerStatuses[0].state.terminated.message |= (fromjson | .hasSchema="invalid" | tojson)' \
      '.items[0].status.initContainerStatuses[1].state.terminated.message |= (fromjson | .responseReviewPending=false | tojson)'; do
    workload_pods=$(jq -c "$mutation" <<< "$workload_pods") expect_failure check_workload pending
  done
)
(
  # shellcheck source=operator/test/kind/pg-ref.sh
  source "$fixtures/pg-ref.sh"
  cluster='{"metadata":{"uid":"cluster-id","generation":1},"spec":{"instances":1},
    "status":{"readyInstances":1,"currentPrimary":"primary","certificates":{"serverCASecret":"ca"}}}'
  claims='{"items":[{"metadata":{"name":"claim","uid":"claim-id"},"status":{"phase":"Bound"},"spec":{"volumeName":"volume"}}]}'
  kn() {
    case "$1 $2" in
      'get clusters.postgresql.cnpg.io/cluster') printf '%s\n' "$cluster" ;;
      'get pvc') printf '%s\n' "$claims" ;;
      *) return 1 ;;
    esac
  }
  marker=$(pg_ref_cluster_state "$db_cluster")
  jq -se 'length==2 and .[0].primary=="primary" and .[1][0].uid=="claim-id"' <<< "$marker" >/dev/null
  claims=$(jq -c '.items[0].status.phase="Pending"' <<< "$claims") expect_failure pg_ref_cluster_state "$db_cluster"
  claims=$(jq -c '.items += .items' <<< "$claims") expect_failure pg_ref_cluster_state "$db_cluster"
)
(
  # shellcheck source=operator/test/kind/pg-ref.sh
  source "$fixtures/pg-ref.sh"
  pg_invitation_versions() { printf '%s\n' 20261228044326 20261228044329 20261228044332; }
  pg_invitation_verify_versions() { [[ $1 == $'20261228044326\n20261228044329\n20261228044332' ]]; }
  pg_ref_sql() {
    local statement
    statement=$(cat)
    [[ $1 == "$primary" && $2 == "$database" &&
      $* == *"--set=application=$session_application"* && $* == *'--set=ip=192.0.2.1'* &&
      $* == *'--set=ledger=20261228044326,20261228044329,20261228044332'* &&
      $statement == *"NOT coalesce(a.usename IN (:'runtime', :'writer_role') AND s.ssl AND a.client_addr=:'ip'::inet"* &&
      $statement == *"AND a.application_name=:'application',false)"* &&
      $statement == *"count(DISTINCT a.usename)=2"* &&
      $statement == *"AND a.application_name=:'application' AND a.usename IN (:'runtime', :'writer_role')"* ]] || return 1
    printf '%s\n' '{"database":18,"epoch":"same-epoch"}'
  }
  session_application=kaname-review:00000000-0000-4000-8000-000000000005
  pg_ref_operation_state "$primary" "$database" "$runtime" "$migrator" "$role_writer" "$source_pod" true >/dev/null
  # The same client IP on a replacement Pod cannot authorize the old cohort.
  session_application=kaname-review:00000000-0000-4000-8000-000000000006 \
    expect_failure pg_ref_operation_state "$primary" "$database" "$runtime" "$migrator" "$role_writer" "$source_pod" true
  session_application=kaname-review:00000000-0000-4000-8000-000000000006 \
    pg_ref_operation_state "$primary" "$database" "$runtime" "$migrator" "$role_writer" "$active_pod" false >/dev/null
)
printf '%s\n' 'ClusterRef handoff verifies the original writer and exact owner approval, then requires a new Ready cohort'
