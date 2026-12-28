#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=operator/test/kind/pg-operation-owner.sh
source "$fixtures/pg-operation-owner.sh"

temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
revision=0123456789abcdef0123456789abcdef01234567
product_image="kaname:$revision"
pg_host=postgres.kaname-external-db.svc.cluster.local
cluster=kaname-owner-fixture
fixture_cr_uid=00000000-0000-4000-8000-000000000001
fixture_deploy_uid=00000000-0000-4000-8000-000000000002
fixture_pod_uid=00000000-0000-4000-8000-000000000003
foreign_pod_uid=00000000-0000-4000-8000-000000000004
context_ok=true reported_revision=$revision delete_race=false fixture_exec_status=0
fixture_exec_stderr=''
fixture_secret='synthetic-secret-probe'

expect_failure() {
  if "$@" >/dev/null 2>&1; then
    printf 'Expected failure from %s\n' "$1" >&2
    exit 1
  fi
}

assert_kind_context() { [[ $context_ok = true ]]; }
pg_wait() { shift 2; "$@"; }

create_fixture() {
  local fixture_name=$1 fixture_database=$2 fixture_port=$3 fixture_owner=$4 fixture_host=$pg_host
  if [[ $profile = cnpg-ha ]]; then fixture_host="$fixture_name-pg-rw.kaname.svc"; fi
  jq -n --arg profile "$profile" --arg name "$fixture_name" --arg database "$fixture_database" \
    --arg host "$fixture_host" --argjson port "$fixture_port" --arg owner "$fixture_owner" --arg uid "$fixture_cr_uid" '
    {metadata:{name:$name,namespace:"kaname",uid:$uid,generation:2},
     spec:{postgres:({database:$database,tls:{sslMode:"verify-full"}} +
       if $profile=="external" then {provider:"External",endpoint:{host:$host,port:$port},
         credentials:{migrator:{source:{secret:{name:$owner}}}}}
       else {provider:"CloudNativePG",roles:{migrator:"kaname_migrator"},cloudNativePG:{cluster:{instances:3}}} end)},
     status:{observedGeneration:2,databaseEndpoint:($host+":"+($port|tostring))}}' > "$temp/current.json"
  jq -n --arg name "$fixture_name" --arg owner "$fixture_owner" --arg host "$fixture_host" --arg port "$fixture_port" \
    --arg database "$fixture_database" --arg image "$product_image" --arg uid "$fixture_cr_uid" --arg deployment "$fixture_deploy_uid" '
    {metadata:{name:($name+"-api"),namespace:"kaname",uid:$deployment,
       ownerReferences:[{apiVersion:"install.kaname.cloud/v1alpha1",kind:"KanameInstallation",name:$name,controller:true,uid:$uid}]},
     spec:{template:{metadata:{annotations:{"install.kaname.cloud/revision":"current"}},
       spec:{securityContext:{runAsNonRoot:true},automountServiceAccountToken:false,
         volumes:[{name:"migration-database",secret:{secretName:$owner,items:[{key:"username",path:"username"},{key:"password",path:"password"}]}},
           {name:"trust",secret:{secretName:($name+"-trust-bundle"),items:[{key:"ca.crt",path:"ca.crt"}]}},
           {name:"role-writer",secret:{secretName:"unrelated-role-writer"}}],
         initContainers:[{name:"initialize-db",image:$image,imagePullPolicy:"IfNotPresent",
           command:["/run/kaname/tools/kaname-launch","initialize"],
           securityContext:{allowPrivilegeEscalation:false,readOnlyRootFilesystem:true,capabilities:{drop:["ALL"]}},
           env:[{name:"KANAME_PG_HOST",value:$host},{name:"KANAME_PG_PORT",value:$port},
             {name:"KANAME_PG_DATABASE",value:$database},{name:"KANAME_PG_ROOT_CA",value:"/run/kaname/trust/ca.crt"},
             {name:"KANAME_INSTALLATION_UID",value:$uid},
             {name:"KANAME_OPERATION_WRITER_BINDING",value:"not passed to the invoker"}],
           volumeMounts:[{name:"migration-database",mountPath:"/run/kaname/postgres",readOnly:true},
             {name:"trust",mountPath:"/run/kaname/trust",readOnly:true},
             {name:"role-writer",mountPath:"/run/kaname/role-writer",readOnly:true}]}]}}}}' > "$temp/deploy.json"
}

kn() {
  if [[ $1 = --request-timeout=* ]]; then shift; fi
  case "$1 $2" in
    'get kanameinstallation/'*) cat "$temp/current.json" ;;
    'get deploy/'*) cat "$temp/deploy.json" ;;
    'get pod/'*)
      if [[ -f $temp/pod.json ]]; then cat "$temp/pod.json"
      else [[ $* = *--ignore-not-found* ]]; fi
      ;;
    'create -f')
      [[ ! -f $temp/pod.json ]] || return 1
      cat > "$temp/manifest.json"
      jq -c --arg uid "$fixture_pod_uid" '
        .metadata.uid=$uid | .status.conditions=[{type:"Ready",status:"True"}]' "$temp/manifest.json" > "$temp/pod.json"
      cat "$temp/pod.json"
      ;;
    'wait --for=condition=Ready') [[ -f $temp/pod.json ]] ;;
    'exec '*)
      [[ $3 = -c && $4 = migrator && $5 = -- ]] || return 1
      shift 5
      if [[ $* = 'cat /etc/kacho/image-revision' ]]; then printf '%s\n' "$reported_revision"; return; fi
      # Compare literal parts of the script passed to the synthetic exec.
      # shellcheck disable=SC2016
      [[ $1 = sh && $2 = -ec && $4 = sh && $5 = "$fixture_pod_uid" && $6 = "$revision" &&
        $3 = *'KANAME_KIND_OPERATION_OWNER_UID" = "$1"'* && $3 = *'cat /etc/kacho/image-revision'* &&
        $3 = *'sslmode=verify-full sslrootcert=$KANAME_PG_ROOT_CA'* &&
        $3 = *'exec timeout 45 /usr/local/bin/kaname-migrator operation-writer "$@"'* ]] || return 1
      sh -n <<< "$3" || return
      shift 6
      if [[ $2 != live ]]; then jq -cn --args '$ARGS.positional' -- "$@" > "$temp/exec.json" || return; fi
      if [[ -n $fixture_exec_stderr ]]; then printf '%s\n' "$fixture_exec_stderr" >&2; fi
      if ((fixture_exec_status != 0)); then
        printf '%s\n' "$fixture_secret"
        return "$fixture_exec_status"
      fi
      printf '%s\n' fixture-result
      ;;
    *) return 1 ;;
  esac
}

assert_live_owner_failure() {
  local report rc=0
  fixture_exec_status=$1 fixture_exec_stderr=$2
  report=$(pg_operation_owner_run owner-source transfer live status --binding "$fixture_secret" 2>&1) || rc=$?
  [[ $rc = "$1" && $report = "$3" ]]
}

k() {
  [[ $1 = --request-timeout=15s && $2 = delete && $3 = --raw &&
    $4 = /api/v1/namespaces/kaname/pods/* && $5 = -f && $6 = - ]] || return 1
  jq -e --arg uid "$fixture_pod_uid" '
    .=={apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$uid}}' > /dev/null || return
  if [[ $delete_race = true ]]; then
    jq -c --arg uid "$foreign_pod_uid" '.metadata.uid=$uid' "$temp/pod.json" > "$temp/replacement.json"
    mv -- "$temp/replacement.json" "$temp/pod.json"
    return 1
  fi
  printf '%s\n' "$4" >> "$temp/deletions"
  rm -f -- "$temp/pod.json"
}

assert_manifest() {
  local owner=$1 database=$2 port=$3
  jq -e --arg owner "$owner" --arg database "$database" --arg port "$port" --arg image "$product_image" '
    .kind=="Pod" and .metadata.ownerReferences==null and
    .spec.restartPolicy=="Never" and .spec.activeDeadlineSeconds==900 and
    .spec.automountServiceAccountToken==false and .spec.enableServiceLinks==false and .spec.initContainers==null and
    ([.spec.volumes[].name]|sort)==["migration-database","trust"] and
    any(.spec.volumes[]; .name=="migration-database" and .secret.secretName==$owner) and
    (.spec.containers | length==1 and .[0].image==$image and .[0].command==["sleep","900"] and
      .[0].securityContext.readOnlyRootFilesystem==true and
      any(.[0].env[]; .name=="KANAME_PG_PORT" and .value==$port) and
      any(.[0].env[]; .name=="KANAME_PG_DATABASE" and .value==$database) and
      any(.[0].env[]; .name=="KANAME_KIND_OPERATION_OWNER_UID" and .valueFrom.fieldRef.fieldPath=="metadata.uid") and
      ([.[0].env[] | select(.valueFrom!=null) | .name]==["KANAME_KIND_OPERATION_OWNER_UID"]) and
      any(.[0].volumeMounts[]; .name=="trust" and .mountPath=="/run/kaname/trust/ca.crt" and
        .subPath=="ca.crt" and .readOnly==true))' "$temp/manifest.json" >/dev/null
}

profile=external
create_fixture kaname kaname 6432 kaname-migrator
cp -- "$temp/deploy.json" "$temp/valid.json"
for mutation in \
  '.metadata.ownerReferences[0].uid="another"' \
  '.spec.template.spec.initContainers[0].image="wrong"' \
  '.spec.template.spec.initContainers[0].env[0].value="unrelated.example.test"' \
  '.spec.template.spec.initContainers[0].env[4].value="another"' \
  '.spec.template.spec.volumes[0].secret.secretName="another"' \
  '.spec.template.spec.initContainers[0].volumeMounts[0].readOnly=false' \
  '.spec.template.spec.initContainers[0].securityContext.privileged=true'; do
  jq -c "$mutation" "$temp/valid.json" > "$temp/deploy.json"
  expect_failure pg_operation_owner_start kaname owner-source
  test ! -e "$temp/pod.json"
done
cp -- "$temp/valid.json" "$temp/deploy.json"
context_ok=false
expect_failure pg_operation_owner_start kaname owner-source
context_ok=true
expect_failure pg_operation_owner_start kaname '--other'
profile=external-csi
expect_failure pg_operation_owner_start kaname owner-source
profile=external

pg_operation_owner_start kaname owner-source
assert_manifest kaname-migrator kaname 6432
expect_failure pg_operation_owner_start kaname owner-source
rm -- "$temp/current.json" "$temp/deploy.json"
test "$(pg_operation_owner_run owner-source transfer inspect-source --seal fixture-seal)" = fixture-result
jq -e '.==["transfer","inspect-source","--seal","fixture-seal"]' "$temp/exec.json" >/dev/null
fixture_exec_status=42
if pg_operation_owner_run owner-source transfer status >/dev/null; then exit 1; else test "$?" = 42; fi
assert_live_owner_failure 42 "$fixture_secret" ''
busy_error='Error: initialization, authority or operation writes are busy'
boundary_busy='Error: record source WAL flush boundary: ERROR: canceling statement due to lock timeout (SQLSTATE 55P03)'
assert_live_owner_failure 1 "$boundary_busy" 'CNPG live owner reason=boundary-lock-timeout'
assert_live_owner_failure 1 "$boundary_busy: $fixture_secret" ''
assert_live_owner_failure 1 'Error: lock migration ledger and operation authority: ERROR: could not obtain lock on relation "operations" (SQLSTATE 55P03)' 'CNPG live owner reason=operations-busy'
assert_live_owner_failure 1 'Error: lock migration ledger and operation authority: ERROR: could not obtain lock on relation "delivery_protocol" (SQLSTATE 55P03)' 'CNPG live owner reason=delivery-busy'
assert_live_owner_failure 1 "$busy_error" 'CNPG live owner reason=busy'
assert_live_owner_failure 1 "$busy_error"$'\ncommand terminated with exit code 1' 'CNPG live owner reason=busy'
assert_live_owner_failure 1 "$fixture_secret: $busy_error" ''
assert_live_owner_failure 1 "$busy_error: $fixture_secret" ''
assert_live_owner_failure 1 "$busy_error"$'\n'"$fixture_secret" ''
assert_live_owner_failure 1 "$fixture_secret"$'\n'"$busy_error" ''
fixture_exec_status=0
fixture_exec_stderr=$busy_error
test "$(pg_operation_owner_run owner-source transfer live status 2>&1)" = fixture-result
fixture_exec_stderr=''
rm -- "$temp/exec.json"
expect_failure pg_operation_owner_run owner-source transfer status --dsn=other
expect_failure pg_operation_owner_run owner-source transfer status --dsn other
expect_failure pg_operation_owner_run owner-source attach
context_ok=false
expect_failure pg_operation_owner_run owner-source transfer status
expect_failure pg_operation_owner_stop owner-source
context_ok=true
cp -- "$temp/pod.json" "$temp/original-pod.json"
jq -c '.spec.containers[0].image="other"' "$temp/original-pod.json" > "$temp/pod.json"
expect_failure pg_operation_owner_run owner-source transfer status
jq -c --arg uid "$foreign_pod_uid" '.metadata.uid=$uid' "$temp/original-pod.json" > "$temp/pod.json"
expect_failure pg_operation_owner_run owner-source transfer status
expect_failure pg_operation_owner_stop owner-source
test ! -e "$temp/deletions"
test ! -e "$temp/exec.json"
cp -- "$temp/original-pod.json" "$temp/pod.json"
pg_operation_owner_stop owner-source
pg_operation_owner_stop owner-source
test "$(cat "$temp/deletions")" = /api/v1/namespaces/kaname/pods/owner-source

fixture_cr_uid=00000000-0000-4000-8000-000000000005
create_fixture kaname-restored kaname_copy 6433 restored-owner
pg_operation_owner_start kaname-restored owner-copy
assert_manifest restored-owner kaname_copy 6433
test "$(pg_operation_owner_run owner-copy restore inspect)" = fixture-result
jq -e '.==["restore","inspect"]' "$temp/exec.json" >/dev/null
pg_operation_owner_stop owner-copy

profile=cnpg-ha
create_fixture kaname kaname 5432 kaname-pg-app
reported_revision=other
expect_failure pg_operation_owner_start kaname owner-primary
pg_operation_owner_stop owner-primary
reported_revision=$revision
pg_operation_owner_start kaname owner-primary
assert_manifest kaname-pg-app kaname 5432
delete_race=true
pg_operation_owner_stop owner-primary
jq -e --arg uid "$foreign_pod_uid" '.metadata.uid==$uid' "$temp/pod.json" >/dev/null
pg_operation_owner_stop owner-primary
printf 'Owner Pod fixtures preserve release, installation, endpoint, and deletion provenance\n'
