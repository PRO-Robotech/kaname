#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # The mixed-version scenario supplies the Kind context.

# shellcheck source=operator/test/kind/pg-recovery-account-create.sh
source "$fixtures/pg-recovery-account-create.sh"

pg_mixed_account_create_boundary() {
  local schema=$1 count projection_acl='' target_project_acl=''
  case "$schema" in
    20261228044323) count=207 ;;
    20261228044326) count=208 ;;
    20261228044329) count=209 ;;
    20261228044332) count=210 ;;
    20261228044335) count=211 ;;
    20261228044338|20261229001342)
      count=212
      if [[ $schema == 20261229001342 ]]; then
        count=213
        target_project_acl="AND bool_or(version_id=20261228044338)"
      fi
      projection_acl="AND has_function_privilege('kaname_runtime',to_regprocedure(
        'kaname.authority_binding_stage_rebase_publication_v5(text,text[],jsonb,bigint,uuid,integer,integer)'), 'EXECUTE')"
      ;;
    *) return 1 ;;
  esac
  if [[ $schema == 20261229001342 ]]; then
    pg_invitation_target_project_catalog "$schema" pg_admin >/dev/null || return
  fi
  pg_admin "SELECT pg_current_snapshot()::text
    WHERE (SELECT is_applied FROM public.goose_db_version WHERE version_id=20261228044317 ORDER BY id DESC LIMIT 1)
      AND (SELECT count(*)=$count AND max(version_id)=$schema
           AND bool_or(version_id=20261228044320) AND bool_or(version_id=20261228044323)
           $target_project_acl
           FROM public.goose_db_version WHERE is_applied AND version_id>0)
      AND has_function_privilege('kaname_runtime',to_regprocedure(
        'kaname.authority_binding_stage_rebase_publication_v2(text,text[],jsonb,bigint,uuid,integer,integer)'), 'EXECUTE')
      AND has_function_privilege('kaname_runtime',to_regprocedure(
        'kaname.authority_binding_stage_rebase_publication_v3(text,text[],jsonb,bigint,uuid,integer,integer)'), 'EXECUTE')
      AND has_function_privilege('kaname_runtime',to_regprocedure(
        'kaname.authority_binding_stage_rebase_publication_v4(text,text[],jsonb,bigint,uuid,integer,integer)'), 'EXECUTE')
      $projection_acl;" |
    awk '/^[0-9]+:[0-9]+:([0-9]+(,[0-9]+)*)?$/ { snapshot=$0; n++ }
      END { if (n != 1) exit 1; print snapshot }'
}

pg_mixed_account_create_snapshot() {
  local run=$1 email=$2 previous=$3 current=$4
  [[ $run =~ ^[0-9a-f]{12}$ && $email =~ ^kind-[0-9a-f]{16}@kaname\.example\.test$ &&
    $previous =~ ^acc[a-z0-9]{17}$ && $current =~ ^acc[a-z0-9]{17}$ && $previous != "$current" ]] || return 1
  # Compare durable identities and owner grants. Reconciliation can legitimately
  # advance an account's revision without replacing its generation or grant.
  pg_admin "
    SELECT jsonb_object_agg(f.lane,jsonb_build_object(
      'generation',e.generation,'keys',ARRAY[u.id,a.id,p.id,b.id,u.account_id]))
    FROM (VALUES ('previous','$previous','aa-$run-source'),('current','$current','aa-$run-restored')) f(lane,id,name)
    JOIN ONLY kaname.accounts a ON a.id=f.id AND a.name=f.name
    JOIN ONLY kaname.users u ON u.id=a.owner_user_id AND u.email='$email' AND u.invite_status='ACTIVE'
    JOIN ONLY kaname.projects p ON p.account_id=a.id AND p.name='default'
    JOIN ONLY kaname.authority_binding_epoch e ON e.scope=a.id
    JOIN ONLY kaname.access_bindings b ON b.resource_type='account' AND b.resource_id=a.id
      AND b.subject_type='user' AND b.subject_id=u.id AND b.status='ACTIVE' AND b.deletion_protection
      AND b.role_id='rol72122ce96bfec66e2' AND b.expires_at IS NULL
      AND b.target=jsonb_build_object('allInScope',true)
    WHERE (SELECT count(*)=1 AND bool_and(s.subject_type='user' AND s.subject_id=u.id)
      FROM ONLY kaname.access_binding_subjects s WHERE s.binding_id=b.id)
      AND (SELECT count(*)=1 AND bool_and(r.subject='user:'||u.id AND r.condition_name='')
        FROM ONLY kaname.relation_fact r WHERE r.object_type='account' AND r.object_id=a.id AND r.relation='owner')
    HAVING count(*)=2 AND count(DISTINCT f.lane)=2;" |
    jq -cSe 'select(type=="object" and keys==["current","previous"])'
}

pg_mixed_account_create_witness() {
  local account=$1 boundary=$2
  pg_recovery_account_create_evidence "$account" "$boundary" pg_admin |
    jq -ce 'select(.native and .inInterval and .createdTogether) | {keys:.delta.keys,generation:.delta.event_xid}'
}

pg_mixed_account_create_pair() {
  local previous_pod=$1 current_pod=$2 run=$3 schema=$4 email boundary previous current prior next snapshot
  [[ $previous_pod != "$current_pod" ]] || return 1
  pg_mixed_endpoint "$previous_pod" && pg_mixed_endpoint "$current_pod" || return
  email=$(jq -er '.values[] | select(.key=="loginLaneEmail") | .value' "$work/edge-environment.json") || return
  boundary=$(pg_mixed_account_create_boundary "$schema") || return
  # The signing probe already seeded this run's public OAuth client. Keep
  # both bounded RPCs direct to the pods used by that probe.
  previous=$(pg_recovery_account_create_rpc "$previous_pod" "$work/pki" "$run" source) || return
  prior=$(pg_mixed_account_create_witness "$previous" "$boundary") || return
  current=$(pg_recovery_account_create_rpc "$current_pod" "$work/pki" "$run" restored) || return
  next=$(pg_mixed_account_create_witness "$current" "$boundary") || return
  pg_mixed_endpoint "$previous_pod" && pg_mixed_endpoint "$current_pod" || return
  snapshot=$(pg_mixed_account_create_snapshot "$run" "$email" "$previous" "$current") || return
  jq -ce --argjson prior "$prior" --argjson next "$next" --arg email "$email" --arg run "$run" '
    select(.previous==$prior and .current==$next and .previous.generation!=.current.generation) |
    {run:$run,email:$email,accounts:.}
  ' <<< "$snapshot"
}

pg_mixed_account_create_preserved() {
  local receipt=$1 run email previous current expected actual
  run=$(jq -er '.run' <<< "$receipt") &&
    email=$(jq -er '.email' <<< "$receipt") &&
    previous=$(jq -er '.accounts.previous.keys[1]' <<< "$receipt") &&
    current=$(jq -er '.accounts.current.keys[1]' <<< "$receipt") &&
    expected=$(jq -cSe '.accounts' <<< "$receipt") || return
  actual=$(pg_mixed_account_create_snapshot "$run" "$email" "$previous" "$current") || return
  [[ $actual == "$expected" ]]
}
