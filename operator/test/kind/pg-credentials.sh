#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154

pg_mount_failed() {
  local name=$1 reference=$2 uid pods
  uid=$(kn get "kanameinstallation/$name" -o json | jq -er '
    .metadata.generation as $g |
    select(any(.status.conditions[]?; .type=="DatabaseReady" and .status=="False" and
      .reason=="DatabaseCheckPending" and .observedGeneration==$g)) | .metadata.uid') || return
  pods=$(kn get pod -l "install.kaname.cloud/instance=$uid,install.kaname.cloud/workload=api" -o json | jq -ce '
    .items | select(length>0 and all(.[]; .status.phase=="Pending" and
      all(.status.initContainerStatuses[]?,.status.containerStatuses[]?;
        .state.running==null and .state.terminated==null and (.restartCount // 0)==0))) |
    map(.metadata.uid)') || return
  kn get events --field-selector reason=FailedMount -o json | jq -e --argjson pods "$pods" --arg ref "$reference" '
    any(.items[]; .involvedObject.uid as $uid | ($pods|index($uid))!=null and
      (.message|contains($ref)) and (.message|ascii_downcase|contains("not found")))' >/dev/null
}

pg_expect_missing_mount() {
  local absent
  pg_wait 120 "unavailable PostgreSQL volume $2" pg_mount_failed "$1" "$2"
  absent=$(kn get "secret/$1-authn" --ignore-not-found -o name)
  [[ -z $absent ]]
  test "$(pg_admin "SELECT to_regnamespace('kaname') IS NULL")" = t
  stamp "Missing $2 prevented database initialization and application startup"
}

# Seed alternate Secret sources only after the CSI-only installation passed.
# No connection string or credential is printed or placed on a command line.
pg_secret_alternatives() {
  k -n kaname-external-db get secret/postgres-passwords -o json |
    jq '{apiVersion:"v1",kind:"List",items:[
      .data as $source | ("runtime","migrator","role-writer") as $key |
      {apiVersion:"v1",kind:"Secret",metadata:{name:("kaname-alternate-"+$key)},type:"Opaque",
        data:{username:(("kaname_"+($key|gsub("-";"_")))|@base64),password:$source[$key]}}
    ]}' | kn create -f -
}

pg_credential_claims() {
  kn get secret/kaname-alternate-{runtime,migrator,role-writer} \
    secretproviderclass/kaname-{runtime,migrator,role-writer} -o json |
    jq -ec '[.items[] | [.kind,.metadata.name,.metadata.uid,.metadata.resourceVersion]] | sort | select(length==6)'
}

pg_verify_credential_switches() {
  [[ $profile = external-csi ]]
  assert_kind_context
  local uid matrix refs before original observed
  uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')
  original=$(kn get kanameinstallation/kaname -o json | jq -cS '.spec.postgres.credentials')
  pg_secret_alternatives
  before=$(pg_credential_claims)
  # One role changes on each rollout. 1 = Secret, 0 = Secrets Store CSI.
  # The initial topology is all CSI. Return to it with unchanged user objects.
  for matrix in 001 011 010 110 111 101 100 000; do
    refs=$(jq -cn --arg mask "$matrix" '
      def source($index; $role):
        if $mask[$index:$index+1]=="1" then {source:{secret:{name:("kaname-alternate-"+$role)}}}
        else {source:{secretsStoreCSI:{name:("kaname-"+$role)}}} end;
      {runtime:source(0;"runtime"),migrator:source(1;"migrator"),roleWriter:source(2;"role-writer")}')
    jq -cn --argjson refs "$refs" '[
      {op:"replace",path:"/spec/postgres/credentials",value:$refs},
      {op:"replace",path:"/spec/tls/certificates/login-lane/duration",value:"24h"},
      {op:"replace",path:"/spec/tls/certificates/login-lane/renewBefore",value:"8h"}]' |
      kn patch kanameinstallation/kaname --type=json --patch-file=/dev/stdin
    wait_current_installation "$uid"
    assert_provenance
    observed=$(kn get kanameinstallation/kaname -o json | jq -cS '.spec.postgres.credentials')
    test "$observed" = "$(jq -cS . <<< "$refs")"
    test "$(pg_credential_claims)" = "$before"
    stamp "Verified PostgreSQL sources runtime/migrator/roleWriter $(jq -r '[.runtime,.migrator,.roleWriter]|map(.source|keys[0])|join("/")' <<< "$observed")"
  done
  test "$observed" = "$original"
  pg_verify_migrations
  product_tests edge-only
}

# The user updates the passwords and their existing references. The documented
# restartToken subsequently rolls the pods so each login is exercised again.
pg_rotate_passwords() (
  local uid before role inputs
  [[ $profile = external ]]
  assert_kind_context
  uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')
  before=$(api_pods_for_current_revision "$uid" | jq -c '[.items[].metadata.uid]')
  inputs=$(mktemp -d "$work/pg-rotation.XXXXXXXX")
  trap 'rm -rf -- "$inputs"' EXIT
  for role in runtime migrator role-writer; do
    openssl rand -hex 32 | tr -d '\n' > "$inputs/$role"
    jq -cn --rawfile password "$inputs/$role" '{data:{password:($password|@base64)}}' |
      kn patch "secret/kaname-$role" --type=merge --patch-file=/dev/stdin
  done
  {
    for role in runtime migrator role-writer; do cat "$inputs/$role"; printf '\n'; done
    cat <<'SQL'
\getenv runtime PG_RUNTIME_NEW
\getenv migrator PG_MIGRATOR_NEW
\getenv writer PG_WRITER_NEW
BEGIN;
ALTER ROLE kaname_runtime PASSWORD :'runtime';
ALTER ROLE kaname_migrator PASSWORD :'migrator';
ALTER ROLE kaname_role_writer PASSWORD :'writer';
COMMIT;
SQL
  } | k -n kaname-external-db exec -i deploy/postgres -c postgres -- sh -ec '
    IFS= read -r PG_RUNTIME_NEW
    IFS= read -r PG_MIGRATOR_NEW
    IFS= read -r PG_WRITER_NEW
    export PG_RUNTIME_NEW PG_MIGRATOR_NEW PG_WRITER_NEW
    exec psql -XqAtw -v ON_ERROR_STOP=1 -U postgres -d kaname
  '
  kn patch kanameinstallation/kaname --type=merge -p '{"spec":{"restartToken":"pg-password-rotation"}}'
  wait_current_installation "$uid"
  assert_provenance
  api_pods_for_current_revision "$uid" | jq -e --argjson old "$before" '
    all(.items[]; .metadata.uid as $uid | ($old|index($uid))==null)' >/dev/null
  pg_verify_migrations
  stamp 'Verified a restartToken rollout with three rotated PostgreSQL passwords and unchanged migration history'
)
