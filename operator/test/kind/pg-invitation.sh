#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # Sourced by product.sh with the isolated Kind context.

readonly pg_invitation_previous=a9a4d54432392167bc4f2625f182bfb67928bbe0
readonly pg_invitation_before=20261228044256 pg_invitation_after=20261228044259
readonly pg_invitation_registration=20261228044302 pg_invitation_carrier=20261228044305
readonly pg_invitation_retention=20261228044308 pg_invitation_role_output=20261228044311
readonly pg_invitation_binding_full=20261228044314 pg_invitation_binding_account=20261228044317
readonly pg_invitation_binding_confirmation=20261228044320 pg_invitation_binding_certificate=20261228044323
readonly pg_invitation_operation=20261228044326
readonly pg_invitation_registration_siem=20261228044329 pg_invitation_provider_replacement=20261228044332
readonly pg_invitation_empty_account=20261228044335
readonly pg_invitation_projection=20261228044338
readonly pg_invitation_target_project=20261229001342
readonly pg_invitation_projection_capture_body=00afeabddea32dfcaa470d836d015a875c8a434aea99653c378e08b2bb6baf17
readonly pg_invitation_projection_rebase_body=ac3fc4bff58677fb7901fb078634d50ff703b03daa32b891d0115d5435c5b8f5
readonly pg_invitation_projection_proof_body=a58fee558a4f52a5b355fa38fae6aee59224eb16a25f7292ebea73b0d6ee3090
readonly pg_invitation_empty_account_verify_signature='kaname.authority_binding_verify_empty_account_v1(text,text[],jsonb,bigint,uuid,boolean,integer,integer)'
readonly pg_invitation_empty_account_finalize_signature='kaname.authority_binding_finalize_empty_account_v1(text,text[],jsonb,bigint,uuid,integer,integer)'
readonly pg_invitation_empty_account_verify_body=dde8c16252d47e1f2ef822256bdaaf8937c1b7a976ee38b900eaa5aa49bf74a9
readonly pg_invitation_empty_account_finalize_body=2d27dc79a3464258561f05843ec1cb988beca8a0139828b67afc864fdaaed11b
readonly pg_invitation_guard_body=3ef69533eb05d64b2b0b0d2ecdadda77c10ae04fba2575a25fedfbc727db7d7c
readonly pg_invitation_siem_guard_body=85e56df8fd1d36ce3288a36df4bd12fcb647c4dde108244b810e5c5ce4006b9c
readonly pg_invitation_siem_epoch_body=a2d1717e3c63a2e4e9addfc9449cfc02931f9294024996df2b3bdfb1722452c2
readonly pg_operation_previous=55dafcca1a18c479a860c0d2fa57b46316733ff0
readonly pg_invitation_authority=$((0x4b414743))
readonly pg_invitation_commit_key=$((0x49303455))

pg_invitation_installation_name() {
  [[ $1 =~ ^[0-9a-f]{12}$ ]] || return 1
  # 30 characters leave room for the operator's suffixes and controller-generated names.
  printf 'kaname-invitation-%s\n' "$1"
}

pg_invitation_remaining_timeout() {
  local deadline=$1 now=${EPOCHREALTIME//[.,]/}
  local remaining=$((deadline - now))
  ((remaining > 0)) || return 1
  printf '%d.%06ds\n' "$((remaining / 1000000))" "$((remaining % 1000000))"
}

pg_invitation_admin() {
  local budget=${invitation_sql_timeout:-25s}
  if [[ -n ${invitation_sql_deadline:-} ]]; then
    budget=$(pg_invitation_remaining_timeout "$invitation_sql_deadline") || return
  fi
  timeout "$budget" kubectl --context "kind-$cluster" --kubeconfig "$config" -n kaname exec "$invitation_primary" -c postgres -- \
    env PGOPTIONS='-c statement_timeout=15000' psql -XqAtw -v ON_ERROR_STOP=1 -U postgres -d kaname -c "$1"
}

pg_invitation_versions() {
  git -C "$repo" ls-tree --name-only "$1:internal/migrations" |
    awk -F_ '/^[0-9]+_.*\.sql$/ {printf "%.0f\n", $1+0}' | sort -n
}

pg_invitation_verify_versions() {
  local versions=$1 tail expected
  tail=$(sed -n '198,$p' <<< "$versions") || return
  printf -v expected '%s\n%s\n%s\n%s' "$pg_invitation_before" "$pg_invitation_after" \
    "$pg_invitation_registration" "$pg_invitation_carrier"
  local retained="$expected"$'\n'"$pg_invitation_retention"
  local role_outputs="$retained"$'\n'"$pg_invitation_role_output"
  local binding_full="$role_outputs"$'\n'"$pg_invitation_binding_full"
  local binding_account="$binding_full"$'\n'"$pg_invitation_binding_account"
  local binding_confirmation="$binding_account"$'\n'"$pg_invitation_binding_confirmation"
  local binding_certificate="$binding_confirmation"$'\n'"$pg_invitation_binding_certificate"
  local operation="$binding_certificate"$'\n'"$pg_invitation_operation"
  local registration_siem="$operation"$'\n'"$pg_invitation_registration_siem"
  local provider_replacement="$registration_siem"$'\n'"$pg_invitation_provider_replacement"
  local empty_account="$provider_replacement"$'\n'"$pg_invitation_empty_account"
  local projection="$empty_account"$'\n'"$pg_invitation_projection"
  [[ $tail == "$expected" || $tail == "$retained" || $tail == "$role_outputs" ||
    $tail == "$binding_full" || $tail == "$binding_account" ||
    $tail == "$binding_confirmation" || $tail == "$binding_certificate" ||
    $tail == "$operation" || $tail == "$registration_siem" ||
    $tail == "$provider_replacement" || $tail == "$empty_account" ||
    $tail == "$projection" || $tail == "$projection"$'\n'"$pg_invitation_target_project" ]] || return
  [[ $versions =~ ^[1-9][0-9]*($'\n'[1-9][0-9]*)*$ &&
     $(sort -nu <<< "$versions") == "$versions" &&
     $(sed -n '167p' <<< "$versions") == 20261228044050 ]]
}

# C07 and C08 run only on the complete, checked-out common schema.
pg_invitation_shared_schema() {
  local versions head
  versions=$(pg_invitation_versions "$revision") || return
  pg_invitation_verify_versions "$versions" || return
  head=${versions##*$'\n'}
  case "$head" in
    "$pg_invitation_binding_certificate"|"$pg_invitation_operation"|"$pg_invitation_registration_siem"|\
    "$pg_invitation_provider_replacement"|"$pg_invitation_empty_account"|"$pg_invitation_projection"|"$pg_invitation_target_project") printf '%s\n' "$head" ;;
    *) return 1 ;;
  esac
}

pg_invitation_history() {
  pg_invitation_admin 'SELECT jsonb_agg(to_jsonb(v) ORDER BY id) FROM public.goose_db_version AS v;' | jq -ce 'select(type == "array" and length > 0)'
}

pg_invitation_applied() {
  local history versions
  history=$(pg_invitation_history) || return
  # This isolated ledger starts with Goose's version 0 record. Down removes
  # applied rows and must preserve the full ordered prefix including that record.
  versions=$(jq -er '
    select(.[0].version_id == 0 and all(.[]; .is_applied == true)) |
    .[1:][] | .version_id' <<< "$history") || return
  test "$versions" = "$1"
}

pg_invitation_catalog() {
  pg_invitation_routine_catalog "p.oid IN (
      'kaname._authority_personal_bootstrap_frontier_v1(jsonb)'::regprocedure,
      'kaname.authority_personal_bootstrap_ready_v1()'::regprocedure,
      'kaname._authority_project_create_gen1_dependencies_v1(oid)'::regprocedure,
      'kaname.authority_project_create_gen1_ready_v1(oid,text)'::regprocedure)" "$@"
}

pg_invitation_registration_catalog() {
  pg_invitation_routine_catalog "p.proname IN (
      '_authority_parallel_registration_protocol_v1', '_authority_parallel_registration_protocol_v2',
      '_authority_parallel_registration_consumer_v1', '_authority_parallel_registration_consumer_v2',
      'authority_parallel_registration_enter_v1', 'authority_parallel_registration_enter_v2')" "$@"
}

pg_invitation_carrier_catalog() {
  pg_invitation_routine_catalog "p.proname IN (
      '_authority_parallel_registration_state_v1', '_authority_parallel_personal_state_v2',
      'authority_policy_carrier_flush', '_authority_parallel_registration_epoch_flush_v1')" "$@"
}

# The SIEM migration changes only these bodies in the previously recorded
# registration and carrier catalogs. Keep the OIDs, routines and ACLs in the
# comparison. Fresh installations and repeated registration Up can have new OIDs.
pg_invitation_registration_snapshot_matches() {
  local catalog=$1 version=$2 expected=$3 runner=$4 ignore_oids=${5:-false} observed
  observed=$("pg_invitation_${catalog}_catalog" "$runner") || return
  if (( version < pg_invitation_registration_siem )) && [[ $ignore_oids == false ]]; then
    test "$observed" = "$expected"
    return
  fi
  jq -e --argjson siem "$((version >= pg_invitation_registration_siem))" --arg catalog "$catalog" \
    --arg epoch "$pg_invitation_siem_epoch_body" --argjson ignore_oids "$ignore_oids" --argjson expected "$expected" '
      def normalize: if $ignore_oids then map_values(del(.oid)) else . end;
      ($expected | if $siem == 0 then .
      elif $catalog == "carrier" then
        ._authority_parallel_registration_epoch_flush_v1.body = $epoch
      else
        .authority_parallel_registration_enter_v1.body = "992b5dffec63c64dab3c68b79080913cea58cfd31184706edaa5423c9ef0d1c5" |
        .authority_parallel_registration_enter_v2.body = "062eab9bee3305703c84e9f1786620120c15861159cff6aad577cd50839ac6a2"
      end | normalize) == normalize' <<< "$observed" >/dev/null
}

# 209 and 210 replace bodies in place. Capture the first verified catalog
# in the scenario's local suffix_reference. Even a refused Down must retain
# the same routine and type OIDs. On a different cluster resolve the one
# user-defined result type locally before comparing the two definitions.
pg_invitation_operation_suffix_catalog_matches() {
  local version=$1 runner=$2 mode=${3:-same} prewait execute ready snapshot
  case "$mode" in
    capture) [[ -z $suffix_reference ]] || return 1 ;;
    same|fresh|reapply) [[ -n $suffix_reference ]] || return 1 ;;
    *) return 1 ;;
  esac
  local callback=78b6d9f3b3aea201cfb8899c3915d65c486e0efe3d61ffd387061625ca02ff1a
  local receipt=e14096cbbc416f977d7fb4fafc9638f0b5014763b63c5e03512a328709522326
  local retention=87df9333734cc55e562d7bdb32f8047b2f3a92460096d3322e1efc15afde5db9
  local helper=''
  if (( version >= pg_invitation_registration_siem )); then
    callback=fc3837bf7e1f13c4fb968ce411262c7e34b668c51d85a6c531ef96f4936667e6
    receipt=9c0db9768cc1f67bf07dbc602a3431e9ae0d8460da718c94a167fec687422670
    retention=31de318b3b5a2f97e91776ec3038d7cfa88475128c4854d4e3f7a58d56694032
    helper=51c7084035c82486310b8a14e850f8d0c0b07d0d7e96604383e43ddcc120814f
  fi
  if (( version >= pg_invitation_provider_replacement )); then
    prewait=b9b2bd364e7280821fd8eb4717aa0708f67ed4dd46ce7bda9d76909009bde0f7
    execute=ab6642c7336572374ad1ad57adba2bf7f3322333844fef2b6b804fc5751d6adf
    ready=f191a979652588e8576de1744c900346eeab1722fd6e10293dfe6ef31cdd60d2
  else
    prewait=451e938979631e3d43d84c1205af4917d474b613d50b717540eb209075066bad
    execute=7380045512e2c49f9fbacf7960d2dba6c8ee104e4d63c837197be0f46bf84a70
    ready=cc8811def1f89d40e6f4d3652fd27f15a8f3b802d78ec786a0893707083942ad
  fi
  snapshot=$(pg_invitation_routine_catalog "(p.proname = '_authority_registration_siem_take_v1' OR p.oid IN (
      'kaname.authority_sa_key_issue_prewait_v1(jsonb,jsonb,text,text,text,oid,text,text,text,text,bigint,text)'::regprocedure,
      'kaname.authority_sa_key_issue_execute_v1(timestamptz)'::regprocedure,
      'kaname.authority_sa_key_issue_ready_v1(oid,text,text,text,text,bigint,text)'::regprocedure,
      'kaname.workload_siem_account_receipt()'::regprocedure,
      'kaname.workload_siem_after_retention()'::regprocedure,
      'kaname.workload_siem_account_event()'::regprocedure))
      AND (p.proname <> 'authority_sa_key_issue_execute_v1' OR
           p.prorettype = 'kaname.service_account_oauth_clients'::regtype)" "$runner") || return
  jq -e --arg prewait "$prewait" --arg execute "$execute" --arg ready "$ready" --arg callback "$callback" \
    --arg receipt "$receipt" --arg retention "$retention" --arg helper "$helper" \
    --arg mode "$mode" --argjson original "${suffix_reference:-null}" '
      def attributes:
        map_values(del(.body)) |
        if $helper == "" then del(._authority_registration_siem_take_v1)
        elif $mode == "reapply" then del(._authority_registration_siem_take_v1.oid)
        else . end |
        if $mode == "fresh" then
          map_values(del(.oid)) | del(.authority_sa_key_issue_execute_v1.shape.prorettype)
        else . end;
      all(.[]; .owner == "kaname_migrator" and (.shape | type) == "object" and
        (.acl | type) == "array" and (.oid | tostring | test("^[1-9][0-9]*$"))) and
      (.authority_sa_key_issue_execute_v1.shape.prorettype | tostring | test("^[1-9][0-9]*$")) and
      map_values(.body) == ({authority_sa_key_issue_prewait_v1:$prewait,authority_sa_key_issue_execute_v1:$execute,
                             authority_sa_key_issue_ready_v1:$ready,workload_siem_account_event:$callback,
                             workload_siem_account_receipt:$receipt,workload_siem_after_retention:$retention}
                            + if $helper == "" then {} else {_authority_registration_siem_take_v1:$helper} end) and
      ($helper == "" or (._authority_registration_siem_take_v1 |
        .acl == [[.owner,.owner,"EXECUTE",false]] and .shape.proargtypes == [] and
        .shape.prorettype == "20" and .shape.prosecdef == false and
        .shape.proconfig == ["search_path=pg_catalog, pg_temp"])) and
      ($mode == "capture" or (attributes == ($original | attributes)))
    ' <<< "$snapshot" >/dev/null || return
  if [[ $mode == capture || $mode == reapply ]]; then suffix_reference=$snapshot; fi
}

# Resolve both local routines and roles by name before returning the two
# OIDs in verify/finalize order. A fresh cluster verifies its own identities.
pg_invitation_empty_account_catalog() {
  local version=$1 runner=$2 observed
  shift 2
  if (( version < pg_invitation_empty_account )); then
    observed=$("$runner" "$@" "
      SELECT count(*)=0 FROM pg_proc
      WHERE pronamespace='kaname'::regnamespace
        AND proname IN ('authority_binding_verify_empty_account_v1','authority_binding_finalize_empty_account_v1');") || return
    [[ $observed == t ]]
    return
  fi
  observed=$("$runner" "$@" "
    WITH expected(signature,body,definer) AS (VALUES
      ('$pg_invitation_empty_account_verify_signature','$pg_invitation_empty_account_verify_body',true),
      ('$pg_invitation_empty_account_finalize_signature','$pg_invitation_empty_account_finalize_body',false)
    )
    SELECT string_agg(p.oid::text,',' ORDER BY expected.definer DESC)
    FROM expected JOIN pg_proc p ON p.oid=to_regprocedure(expected.signature)
    JOIN pg_roles owner ON owner.oid=p.proowner AND owner.rolname='kaname_migrator'
    JOIN pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
    WHERE (SELECT count(*)=1 FROM pg_proc q
           WHERE q.pronamespace=p.pronamespace AND q.proname=p.proname)
      AND p.prokind='f' AND p.provolatile='v' AND p.prosecdef=expected.definer AND NOT p.proisstrict
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND pg_get_function_result(p.oid)='TABLE(decision_at timestamp with time zone, logical_rows integer, logical_reads integer)'
      AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=expected.body
      AND (SELECT count(*)=2 AND count(*) FILTER (WHERE a.grantee=0)=1
               AND bool_and(a.grantor=owner.oid AND a.grantee IN (0,owner.oid)
                 AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)
           FROM aclexplode(coalesce(p.proacl,acldefault('f',owner.oid))) AS a)
      AND has_function_privilege(owner.rolname,p.oid,'EXECUTE')
      AND (SELECT count(*)=2 AND bool_and(has_function_privilege(r.rolname,p.oid,'EXECUTE')
               AND NOT has_function_privilege(r.rolname,p.oid,'EXECUTE WITH GRANT OPTION'))
           FROM pg_roles r WHERE r.rolname IN ('kaname_runtime','kaname_role_writer'))
    HAVING count(*)=2;") || return
  [[ $observed =~ ^[1-9][0-9]*,[1-9][0-9]*$ && ${observed%,*} != "${observed#*,}" ]] || return 1
  printf '%s\n' "$observed"
}

# Compare pairs returned by pg_invitation_empty_account_catalog on one cluster.
pg_invitation_empty_account_recreated() {
  local before=$1 after=$2
  [[ ${before%,*} != "${after%,*}" && ${before#*,} != "${after#*,}" ]]
}

# Resolve each signature locally. Restore changes role and function OIDs.
# Only the two outer readers have a public entry, the proof is owner-only.
pg_invitation_projection_catalog() {
  local version=$1 runner=$2 observed capture rebase proof
  shift 2
  if (( version < pg_invitation_projection )); then
    observed=$("$runner" "$@" "
      SELECT count(*)=0 FROM pg_proc
      WHERE pronamespace='kaname'::regnamespace
        AND proname IN ('authority_binding_stage_capture_scoped_delta_v2',
                        'authority_binding_stage_rebase_publication_v5','_authority_binding_confirm_projection_v1');") || return
    [[ $observed == t ]]
    return
  fi
  observed=$("$runner" "$@" "
    WITH expected(pos,signature,body,ret) AS (VALUES
      (1,'kaname.authority_binding_stage_capture_scoped_delta_v2(jsonb,text[],jsonb,integer,integer)',
       '$pg_invitation_projection_capture_body','TABLE(logical_rows integer, logical_reads integer, delta_ready boolean, projection_ready boolean)'),
      (2,'kaname.authority_binding_stage_rebase_publication_v5(text,text[],jsonb,bigint,uuid,integer,integer)',
       '$pg_invitation_projection_rebase_body','TABLE(epochs jsonb, logical_rows integer, logical_reads integer)'),
      (3,'kaname._authority_binding_confirm_projection_v1(text,jsonb,integer,integer)',
       '$pg_invitation_projection_proof_body','TABLE(logical_rows integer, logical_reads integer)')
    )
    SELECT string_agg(p.oid::text,',' ORDER BY e.pos)
    FROM expected e JOIN pg_proc p ON p.oid=to_regprocedure(e.signature)
    JOIN pg_roles owner ON owner.oid=p.proowner AND owner.rolname='kaname_migrator'
    JOIN pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
    WHERE (SELECT count(*)=1 FROM pg_proc q
           WHERE q.pronamespace=p.pronamespace AND q.proname=p.proname)
      AND p.prokind='f' AND p.provolatile::text=CASE WHEN e.pos=3 THEN 's' ELSE 'v' END
      AND p.prosecdef=(e.pos<>3) AND NOT (p.proisstrict OR p.proleakproof) AND p.proparallel='u'
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND pg_get_function_result(p.oid)=e.ret
      AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.body
      AND (SELECT count(*) FILTER (WHERE a.grantee=0)=CASE WHEN e.pos=3 THEN 0 ELSE 1 END
               AND count(*) FILTER (WHERE a.grantee=owner.oid)=1
               AND bool_and(a.grantor=owner.oid AND a.grantee IN (0,owner.oid)
                 AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)
           FROM aclexplode(coalesce(p.proacl,acldefault('f',owner.oid))) AS a)
      AND has_function_privilege(owner.rolname,p.oid,'EXECUTE')
      AND (SELECT count(*)=2 AND bool_and(has_function_privilege(r.rolname,p.oid,'EXECUTE')=(e.pos<>3)
               AND NOT has_function_privilege(r.rolname,p.oid,'EXECUTE WITH GRANT OPTION'))
           FROM pg_roles r WHERE r.rolname IN ('kaname_runtime','kaname_role_writer'))
    HAVING count(*)=3;") || return
  [[ $observed =~ ^[1-9][0-9]*,[1-9][0-9]*,[1-9][0-9]*$ ]] || return 1
  IFS=, read -r capture rebase proof <<< "$observed"
  [[ $capture != "$rebase" && $capture != "$proof" && $rebase != "$proof" ]] || return 1
  printf '%s\n' "$observed"
}

pg_invitation_projection_recreated() {
  local before=$1 after=$2 oid
  [[ $before =~ ^[1-9][0-9]*,[1-9][0-9]*,[1-9][0-9]*$ &&
     $after =~ ^[1-9][0-9]*,[1-9][0-9]*,[1-9][0-9]*$ ]] || return 1
  local -a new_oids
  IFS=, read -ra new_oids <<< "$after"
  for oid in "${new_oids[@]}"; do
    [[ ,$before, != *",$oid,"* ]] || return 1
  done
}

# Resolve the two names under local role OIDs, including a fresh logical restore.
pg_invitation_target_project_catalog() {
  local version=$1 runner=$2 observed
  shift 2
  if (( version < pg_invitation_target_project )); then
    observed=$("$runner" "$@" "
      SELECT count(*)=0 FROM pg_proc
      WHERE pronamespace='kaname'::regnamespace
        AND proname IN ('authority_binding_stage_capture_target_project_v1',
                        '_authority_binding_stage_target_project_coordinates_v1');") || return
    [[ $observed == t ]]
    return
  fi
  observed=$("$runner" "$@" "
    WITH expected(pos,signature,body,ret) AS (VALUES
      (1,'kaname.authority_binding_stage_capture_target_project_v1(jsonb,text[],jsonb,integer,integer)',
       'b8ef6ba9d79ca504774bd85b23776db7c749c166639526d3bad734d4c96d4efb','TABLE(logical_rows integer, logical_reads integer)'),
      (2,'kaname._authority_binding_stage_target_project_coordinates_v1(jsonb,jsonb,jsonb,integer)',
       '4e0944994bf4fbfbfbcc7d7cb3473201d5ea5d22bddbe3fbaf2807e16ea5651b','jsonb')
    )
    SELECT string_agg(p.oid::text,',' ORDER BY e.pos)
    FROM expected e JOIN pg_proc p ON p.oid=to_regprocedure(e.signature)
    JOIN pg_roles owner ON owner.oid=p.proowner AND owner.rolname='kaname_migrator'
    JOIN pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
    WHERE (SELECT count(*)=1 FROM pg_proc q
           WHERE q.pronamespace=p.pronamespace AND q.proname=p.proname)
      AND p.prokind='f' AND p.provolatile::text=CASE WHEN e.pos=1 THEN 'v' ELSE 'i' END
      AND p.prosecdef=(e.pos=1) AND p.proretset=(e.pos=1)
      AND NOT (p.proisstrict OR p.proleakproof) AND p.proparallel='u'
      AND p.pronargdefaults=0 AND p.provariadic=0
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND pg_get_function_result(p.oid)=e.ret
      AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.body
      AND (SELECT count(*) FILTER (WHERE a.grantee=0)=CASE WHEN e.pos=1 THEN 1 ELSE 0 END
               AND count(*) FILTER (WHERE a.grantee=owner.oid)=1
               AND bool_and(a.grantor=owner.oid AND a.grantee IN (0,owner.oid)
                 AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)
           FROM aclexplode(coalesce(p.proacl,acldefault('f',owner.oid))) AS a)
      AND has_function_privilege(owner.rolname,p.oid,'EXECUTE')
      AND (SELECT count(*)=2 AND bool_and(has_function_privilege(r.rolname,p.oid,'EXECUTE')=(e.pos=1)
               AND NOT has_function_privilege(r.rolname,p.oid,'EXECUTE WITH GRANT OPTION'))
           FROM pg_roles r WHERE r.rolname IN ('kaname_runtime','kaname_role_writer'))
    HAVING count(*)=2;") || return
  [[ $observed =~ ^[1-9][0-9]*,[1-9][0-9]*$ && ${observed%,*} != "${observed#*,}" ]] || return
  printf '%s\n' "$observed"
}

pg_invitation_role_output_catalog() {
  pg_invitation_routine_catalog "p.proname IN ('_authority_role_gen1_outputs_v1','_authority_output_guards_v1')" "$@"
}

pg_invitation_binding_catalog() {
  local version=$1 runner=$2 fingerprint producer objects
  [[ $version =~ ^[1-9][0-9]{13}$ ]] || return 1
  # These are the producer bodies attested by the publication Down migration.
  producer=ffbfdc1b65bb191ffc12242ca98aa35a69765e5b497eb905c32e39be6760426d
  if (( version >= pg_invitation_binding_full )); then
    producer=51be21134ae3495c5f5ceb4697fc5eb82f58b8bac8e5678c4d5ce498444274c5
  fi
  objects=1
  if (( version >= pg_invitation_binding_account )); then
    objects=9
  fi
  # Catalog metadata is stable across writes to the account journal. Return
  # one digest and omit relation sizes, vacuum counters and all journal rows.
  fingerprint=$("$runner" "BEGIN READ ONLY;
    SET LOCAL search_path=pg_catalog,pg_temp;
    WITH evidence(name,shape,valid) AS (
      SELECT e.name,to_jsonb(p),p.proowner='kaname_migrator'::regrole
        AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.body
      FROM (VALUES
        ('producer','kaname._authority_binding_record_publication_delta_v1(text,text[],jsonb,jsonb)','$producer'),
        ('recorder','kaname._authority_binding_record_account_create_v1()','361b43bf39d689a60f7a1ed460637eaac363d26243ac81bec613455253bd7d6d'),
        ('verifier','kaname.authority_binding_stage_rebase_publication_v3(text,text[],jsonb,bigint,uuid,integer,integer)',
                    'c451a12ad4b65ba9a9470a8c922ae65a802fb3ee03a1f9822c61118e65dd7ab9')
      ) e(name,signature,body) JOIN pg_proc p ON p.oid=to_regprocedure(e.signature)
      UNION ALL
      SELECT e.name,jsonb_build_array(c.oid,c.relkind,c.relowner,c.relacl,c.relpersistence,c.reloptions,
        to_jsonb(i),pg_get_indexdef(i.indexrelid),
        (SELECT jsonb_agg(jsonb_build_array(a.attname,a.atttypid,a.atttypmod,a.attnotnull,a.attisdropped)
                          ORDER BY a.attnum) FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0),
        (SELECT jsonb_agg(jsonb_build_array(k.conname,pg_get_constraintdef(k.oid),k.convalidated) ORDER BY k.conname)
          FROM pg_constraint k WHERE k.conrelid=c.oid)),
        c.relowner='kaname_migrator'::regrole AND
        CASE WHEN e.parent IS NULL THEN c.relkind='r'
          ELSE c.relkind='i' AND i.indrelid=to_regclass(e.parent) AND i.indisvalid AND i.indisready AND i.indislive
            AND i.indisprimary=(e.keys=ARRAY['slot']) AND i.indisunique=i.indisprimary
            AND i.indpred IS NULL AND i.indexprs IS NULL AND
            e.keys=ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY AS k(attnum,n)
              JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum ORDER BY k.n)
        END
      FROM (VALUES
        ('kaname_reconcile.binding_account_create_delta',NULL,NULL::text[]),
        ('kaname_reconcile.binding_account_create_delta_pkey','kaname_reconcile.binding_account_create_delta',ARRAY['slot']),
        ('kaname_reconcile.binding_account_create_delta_xid','kaname_reconcile.binding_account_create_delta',ARRAY['generation','event_xid']),
        ('kaname.binding_account_create_pointer_subject','kaname.resource_registration_pointer',ARRAY['subject']),
        ('kaname.binding_account_create_mirror_parent','kaname.resource_mirror',ARRAY['parent_account_id'])
      ) e(name,parent,keys) JOIN pg_class c ON c.oid=to_regclass(e.name)
      LEFT JOIN pg_index i ON i.indexrelid=c.oid
      UNION ALL
      SELECT 'trigger',to_jsonb(t),
        t.tgrelid=to_regclass('kaname.authority_binding_epoch')
        AND t.tgfoid=to_regprocedure('kaname._authority_binding_record_account_create_v1()')
        AND t.tgtype=5 AND t.tgenabled='A' AND t.tgdeferrable AND t.tginitdeferred AND NOT t.tgisinternal
      FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
      WHERE c.relnamespace='kaname'::regnamespace AND t.tgname='binding_account_create_delta'
    )
    SELECT encode(sha256(convert_to(jsonb_object_agg(name,shape)::text,'UTF8')),'hex')
    FROM evidence HAVING count(*)=$objects AND count(DISTINCT name)=$objects
      AND bool_and(valid IS TRUE) AND count(*) FILTER (WHERE name='producer')=1;
    ROLLBACK;" 2>/dev/null) || return
  [[ $fingerprint =~ ^[0-9a-f]{64}$ ]] || return 1
  printf '%s\n' "$fingerprint"
}

pg_invitation_confirmation_catalog() {
  local version=$1 runner=$2 ready=false catalog
  # The owner-only readiness check validates the producer helpers, table and
  # indexes, and both triggers on their expected relations.
  if (( version >= pg_invitation_binding_confirmation )); then
    ready='kaname._authority_binding_invite_confirmation_reader_ready_v1(false)'
  fi
  # pg_dump omits default function ACLs. Expand only NULL, never an
  # explicit REVOKE, when comparing the actual grants after pg_restore.
  catalog=$("$runner" "BEGIN READ ONLY;
    SET LOCAL ROLE kaname_migrator;
    SET LOCAL search_path=pg_catalog,pg_temp;
    SELECT jsonb_build_object(
      'ready',$ready,
      'relations',coalesce((SELECT jsonb_object_agg(c.relname,to_jsonb(c.relkind))
        FROM pg_class c WHERE c.relnamespace='kaname_reconcile'::regnamespace
          AND c.relname IN ('binding_invite_confirmation_delta','binding_invite_confirmation_delta_pkey',
                            'binding_invite_confirmation_delta_range')), '{}'),
      'triggers',(SELECT CASE WHEN count(*)=count(DISTINCT t.tgname)
          THEN coalesce(jsonb_object_agg(t.tgname,pg_get_triggerdef(t.oid)), '{}') END
        FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE c.relnamespace='kaname'::regnamespace
          AND t.tgname IN ('binding_epoch_invite_capture','binding_invite_confirmation_delta')),
      'routines',(SELECT jsonb_object_agg(p.proname,jsonb_build_object(
        'oid',p.oid,'body',encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),
        'shape',to_jsonb(p)-ARRAY['oid','pronamespace','proname','proowner','proacl','prosrc','prolang'],
        'language',l.lanname,'owner',p.proowner::regrole::text,
        'acl',(SELECT jsonb_agg(jsonb_build_array(
          CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END,
          a.grantor::regrole::text,a.privilege_type,a.is_grantable)
          ORDER BY a.grantee::regrole::text,a.grantor::regrole::text,a.privilege_type)
          FROM aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) AS a)))
        FROM pg_proc p JOIN pg_language l ON l.oid=p.prolang WHERE p.pronamespace='kaname'::regnamespace
          AND p.proname IN ('authority_binding_stage_rebase_publication_v3',
                            'authority_binding_stage_rebase_publication_v4',
                            '_authority_binding_invite_confirmation_stage_v1',
                            '_authority_binding_invite_confirmation_capture_v1',
                            '_authority_binding_invite_confirmation_history_v1',
                            '_authority_binding_invite_confirmation_sources_v1',
                            '_authority_binding_record_invite_confirmation_v1',
                            '_authority_binding_invite_confirmation_reader_ready_v1')
        HAVING count(*)=count(DISTINCT p.proname))
    ); ROLLBACK;") || return
  pg_invitation_confirmation_catalog_matches "$version" <<< "$catalog"
}

pg_invitation_confirmation_catalog_matches() {
  jq -ceS --argjson installed "$(($1 >= pg_invitation_binding_confirmation))" '
    .routines.authority_binding_stage_rebase_publication_v3 as $v3 |
    .routines.authority_binding_stage_rebase_publication_v4 as $v4 |
    select(($v3.body | strings | test("^[0-9a-f]{64}$")) and
      $v3.owner == "kaname_migrator" and
      $v3.acl == [["PUBLIC","kaname_migrator","EXECUTE",false],
                  ["kaname_migrator","kaname_migrator","EXECUTE",false]]) |
    select(if $installed == 1 then
      .ready == true and
      .relations == {binding_invite_confirmation_delta:"r", binding_invite_confirmation_delta_pkey:"i",
                     binding_invite_confirmation_delta_range:"i"} and
      (.triggers | keys) == ["binding_epoch_invite_capture","binding_invite_confirmation_delta"] and
      (.routines | keys) == [
        "_authority_binding_invite_confirmation_capture_v1",
        "_authority_binding_invite_confirmation_history_v1",
        "_authority_binding_invite_confirmation_reader_ready_v1",
        "_authority_binding_invite_confirmation_sources_v1",
        "_authority_binding_invite_confirmation_stage_v1",
        "_authority_binding_record_invite_confirmation_v1",
        "authority_binding_stage_rebase_publication_v3",
        "authority_binding_stage_rebase_publication_v4"] and
      ($v4.body | strings | test("^[0-9a-f]{64}$")) and $v3.body != $v4.body and
      ($v3 | del(.oid,.body)) == ($v4 | del(.oid,.body))
    else
      .ready == false and .relations == {} and .triggers == {} and
      (.routines | keys) == ["authority_binding_stage_rebase_publication_v3"]
    end)'
}

pg_invitation_confirmation_catalog_reapplied() {
  local installed original
  installed=$(jq -ceS '.routines |= map_values(del(.oid))' <<< "$1") || return
  original=$(jq -ceS '.routines |= map_values(del(.oid))' <<< "$2") || return
  test "$installed" = "$original"
}

pg_invitation_certificate_catalog() {
  local version=$1 catalog
  shift
  catalog=$(pg_invitation_routine_catalog "p.proname IN (
      'authority_binding_stage_sequence_capture_v3', '_authority_crud_storage_v3',
      '_authority_full_contract_storage_v3', 'authority_metadata_service_account_access_label_ready_v1',
      '_authority_metadata_user_exports_v1', 'authority_metadata_user_install_v1')" "$@") || return
  pg_invitation_certificate_catalog_matches "$version" <<< "$catalog"
}

pg_invitation_certificate_catalog_matches() {
  local phase=$1
  case "$phase" in
    "$pg_invitation_binding_confirmation") phase=206 ;;
    "$pg_invitation_binding_certificate") phase=207 ;;
    "$pg_invitation_operation"|"$pg_invitation_registration_siem"|"$pg_invitation_provider_replacement"|"$pg_invitation_empty_account"|"$pg_invitation_projection"|"$pg_invitation_target_project") phase=208 ;;
    *) return 1 ;;
  esac
  jq -ceS --argjson phase "$phase" '
    def bodies($capture; $crud; $storage; $ready; $exports; $install):
      {authority_binding_stage_sequence_capture_v3:$capture, _authority_crud_storage_v3:$crud,
       _authority_full_contract_storage_v3:$storage, authority_metadata_service_account_access_label_ready_v1:$ready,
       _authority_metadata_user_exports_v1:$exports, authority_metadata_user_install_v1:$install};
    select(all(.[]; .owner == "kaname_migrator") and
      map_values(.body) == (if $phase >= 207 then
        bodies("7979b44c22e4afcafa81cf1e54c3c9a743259585212cb41f817c2e7ee8ab7907";
               "8a61ce8b075171071c8774b4b159330e003c2056880d049492aa4456daa5c408";
               "43452bca65d884dcc05995e6c2b2769993b71a90e94df52e442652ba3834d770";
               "ab57966338954ec88192cd3b0944768a922d82184e90e54b682e1533492b9871";
               (if $phase == 208 then "7703eb57d32d8f62b689d88692b907bfe41dfd2d1b8e029de781ba66997c226a"
                else "977f1ebf892c4d79e450a1f8fdd52b792e17c1589cc6d84c96d1ea6f66346d0b" end);
               (if $phase == 208 then "d66204529e8137143346e900827d51143acb81f448bb9496b4ad42fc84b8acf4"
                else "71dabc959e6248712f0b11427555df024fa52c2b1c4b40db5a8cff42128938bb" end))
      else
        bodies("d2fc9a65325a3c540c83333dafd9065120d668cf10b908b2e8e68f718437c2ee";
               "32a7e27df24bbe9660b4951c6caab7b46bb22ce1517ca8b4174a73a3a6bdb6f8";
               "8906313f49b66750a797df74f08676f2b0c3307f8494902182f508300f055c7f";
               "2b94e1b2c9d42e089c9106c867ff89d7e4d57268b604940856c99d912f2320f4";
               "47f5860eaac817fdae9cde190c33f680d4239ac170109957833b5dac67d2e96a";
               "bd9492ca918e9e00bf79ef8576150ee96776b0c0b42740e6297d77f79d68e78f")
      end))
  '
}

pg_invitation_certificate_catalog_replaced() {
  local installed prior
  installed=$(jq -ceS 'map_values(del(.body))' <<< "$1") || return
  prior=$(jq -ceS 'map_values(del(.body))' <<< "$2") || return
  test "$installed" = "$prior"
}

# Operation execution and any following migrations are applied by the
# managed initializer after the targeted Up through 207. Compare their
# certificate catalog with the last snapshot under INIT.
pg_invitation_certificate_catalog_at_head() {
  local version=$1 certificate=$2 observed
  observed=$(pg_invitation_certificate_catalog "$version" "$3") || return
  if (( version >= pg_invitation_operation )); then
    pg_invitation_certificate_catalog_replaced "$observed" "$certificate" || return
  else
    test "$observed" = "$certificate" || return
  fi
  printf '%s\n' "$observed"
}

pg_invitation_role_output_catalog_matches() {
  local version=$1 guard=$pg_invitation_guard_body
  case "$version" in
    "$pg_invitation_retention")
      jq -e 'keys == ["_authority_role_gen1_outputs_v1"] and
        ._authority_role_gen1_outputs_v1.body == "f50577f0f351a25f3d536b985f4d70eadd77bdbdda293d8646f955e2a3127529"' >/dev/null
      return ;;
    "$pg_invitation_role_output"|"$pg_invitation_binding_full"|"$pg_invitation_binding_account"|\
    "$pg_invitation_binding_confirmation"|"$pg_invitation_binding_certificate"|"$pg_invitation_operation") ;;
    "$pg_invitation_registration_siem"|"$pg_invitation_provider_replacement"|"$pg_invitation_empty_account"|"$pg_invitation_projection"|"$pg_invitation_target_project") guard=$pg_invitation_siem_guard_body ;;
    *) return 1 ;;
  esac
  jq -e --arg guard "$guard" 'keys == ["_authority_output_guards_v1","_authority_role_gen1_outputs_v1"] and
        ._authority_role_gen1_outputs_v1.body == "a0cfea3aae85be5492c9f48a3c99fd24229cdf9fc3a77aae1ef0132c7724a3ee" and
        ._authority_output_guards_v1.body == $guard and
        ._authority_output_guards_v1.shape.proargnames == ["p_audit","p_reconcile"] and
        ._authority_output_guards_v1.shape.proargtypes == ["16","16"] and
        ._authority_output_guards_v1.shape.proconfig == ["search_path=pg_catalog, pg_temp"] and
        ._authority_output_guards_v1.shape.prokind == "f" and
        ._authority_output_guards_v1.shape.prosecdef == false and
        ._authority_output_guards_v1.shape.provolatile == "v" and
        all(.[]; .owner == "kaname_migrator" and .acl == [[.owner,.owner,"EXECUTE",false]])' >/dev/null
}

# The recorded catalog is from the role-output cut (203). The SIEM Up
# replaces only the guard body, retaining the original OID and grants.
# Across installations only the two routine OIDs may differ.
pg_invitation_role_output_snapshot_matches() {
  local version=$1 expected=$2 runner=$3 fresh=${4:-false} observed
  observed=$(pg_invitation_role_output_catalog "$runner") || return
  pg_invitation_role_output_catalog_matches "$version" <<< "$observed" || return
  if [[ $fresh == false ]] && (( version < pg_invitation_registration_siem )); then
    [[ $observed == "$expected" ]]
    return
  fi
  pg_invitation_role_output_catalog_matches "$pg_invitation_role_output" <<< "$expected" || return
  jq -e --argjson expected "$expected" --argjson fresh "$fresh" --arg old "$pg_invitation_guard_body" '
    def normalize: if $fresh then map_values(del(.oid)) else . end;
    (._authority_output_guards_v1.body = $old | normalize) == ($expected | normalize)
  ' <<< "$observed" >/dev/null
}

# A logical restore starts and ends on the same schema. Only routine
# identities may change. Compare both definitions including pg_proc metadata.
pg_invitation_role_output_restored() {
  local version=$1 source=$2 runner=$3 restored
  restored=$(pg_invitation_role_output_catalog "$runner") || return
  pg_invitation_role_output_catalog_matches "$version" <<< "$source" || return
  pg_invitation_role_output_catalog_matches "$version" <<< "$restored" || return
  jq -e --argjson source "$source" '
    def definition: map_values(del(.oid));
    def valid_oids: all(.[]; .oid | tostring | test("^[1-9][0-9]*$")) and
                    (map(.oid | tostring) | unique | length) == length;
    valid_oids and ($source | valid_oids) and (definition == ($source | definition))
  ' <<< "$restored" >/dev/null
}

pg_invitation_role_output_reapplied() {
  local current=$1 original=$2
  # Up recreates the private guard, while the installed role command keeps its OID.
  test "$(jq -cS '._authority_output_guards_v1 |= del(.oid)' <<< "$current")" = \
    "$(jq -cS '._authority_output_guards_v1 |= del(.oid)' <<< "$original")"
}

pg_invitation_retention_catalog_matches() {
  local state=$1 expected result
  shift
  case "$state" in
    absent) expected='' ;;
    current) expected=bearer_letter_retention ;;
    legacy) expected=bearer_letter_retention_legacy ;;
    *) return 1 ;;
  esac
  result=$("$@" "WITH routines AS (
    SELECT count(*) AS total,
      count(*) FILTER (WHERE (p.oid=to_regprocedure('kaname.bearer_letter_deadline_v1(text,jsonb,text,timestamptz)')
                               AND p.prorettype='timestamptz'::regtype)
                           OR (p.oid=to_regprocedure('kaname.guard_bearer_letter_retention_v1()')
                               AND p.prorettype='trigger'::regtype)) AS exact
    FROM pg_proc p WHERE p.pronamespace='kaname'::regnamespace
      AND p.proname IN ('bearer_letter_deadline_v1','guard_bearer_letter_retention_v1')
  ), triggers AS (
    SELECT t.tgname, t.tgfoid, t.tgtype, t.tgenabled, t.tgnargs, t.tgqual, t.tgisinternal
    FROM pg_trigger t
    WHERE t.tgrelid='kaname.invite_mail_outbox'::regclass
      AND t.tgname IN ('bearer_letter_retention','bearer_letter_retention_legacy')
  )
  SELECT CASE WHEN '$expected'='' THEN
    total=0 AND NOT EXISTS (SELECT FROM triggers)
  ELSE
    total=2 AND exact=2 AND (SELECT count(*) FROM triggers)=1 AND
    EXISTS (SELECT FROM triggers WHERE tgname='$expected'
      AND tgfoid=to_regprocedure('kaname.guard_bearer_letter_retention_v1()')
      AND tgtype=11 AND tgenabled='O' AND tgnargs=0 AND tgqual IS NULL AND NOT tgisinternal)
  END FROM routines;") || return
  test "$result" = t
}

pg_invitation_routine_catalog() {
  local routines=$1 runner=$2
  shift 2
  "$runner" "$@" "SELECT jsonb_object_agg(p.proname,jsonb_build_object(
     'oid',p.oid,'body',encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),
     'shape',to_jsonb(p)-ARRAY['oid','pronamespace','proowner','proacl','prosrc'],
     'owner',p.proowner::regrole::text,
     'acl',(SELECT jsonb_agg(jsonb_build_array(
       CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END,
       a.grantor::regrole::text,a.privilege_type,a.is_grantable)
       ORDER BY a.grantee::regrole::text,a.grantor::regrole::text,a.privilege_type)
       FROM aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) AS a)))
    FROM pg_proc p WHERE p.pronamespace='kaname'::regnamespace AND $routines
    HAVING count(*)=count(DISTINCT p.proname);"
}

pg_invitation_catalog_matches() {
  local version=$1 frontier personal dependencies project
  case "$version" in
    "$pg_invitation_before")
      frontier=94642272750d2587b19d1a019128aa657f79eff3535fece237a051f497aca377
      personal=4586070d6a0442f8cddf943e7a39038f4bcb3137dd325bcde59b67a0ede53f09
      dependencies=ca80415f2c75e958b4de887c8bae37713c011d6a222668fb2885a93ba2b56061
      project=f7746b5cae1316ed78f7adeb34d9d25bc65c47bcb2570b883715af9d289cefb4 ;;
    "$pg_invitation_after")
      frontier=c6105da179be622c7156cd4dc729c5263faf06e86dae7fbcdcff9e1d188a4f9e
      personal=17adaa5e4f17c204ff071b1cc6e2d34296911f53d0c7f432a5a9478dc4b3a015
      dependencies=d6b5243743798d9cd545801b82244941a98f49a8bd16c0491fc83ddcada5875c
      project=21623349e73a8b08f0672b1849c9769f5167abff1ffdf18d5eda098e33a13598 ;;
    *) return 1 ;;
  esac
  jq -e --arg frontier "$frontier" --arg personal "$personal" --arg dependencies "$dependencies" --arg project "$project" '
    (map_values(.body)) == {
      _authority_personal_bootstrap_frontier_v1:$frontier, authority_personal_bootstrap_ready_v1:$personal,
      _authority_project_create_gen1_dependencies_v1:$dependencies, authority_project_create_gen1_ready_v1:$project
    }' >/dev/null
}

pg_invitation_carrier_catalog_matches() {
  local version=$1 carrier epoch
  case "$version" in
    "$pg_invitation_before")
      carrier=a7c37c306eab607cb0946ec362223ac2e7a3aef89eab24adec452287a84c546c
      epoch=11ebf68f1e3cee2036ea688d39a01892c30e75d3251e185474cfb47846d3eced ;;
    "$pg_invitation_carrier")
      carrier=44d505666892219f81e6982694215597ff8c69b38a251cf8cb7cb0436785b22a
      epoch=6975f9aba07c3d38dd39eca032208b5ab2916093282eb6da8e73b20db24166f1 ;;
    *) return 1 ;;
  esac
  jq -e --arg carrier "$carrier" --arg epoch "$epoch" '
    (map_values(.body)) == {
      _authority_parallel_registration_state_v1:"173fee1f46d8bd2b3d790733ebb3f5e61c1cd64356945ee18c4118fe7d86129a",
      _authority_parallel_personal_state_v2:"4fe8a08e4b26b380058b8bdc5b0e4df4d46de80c66872d5ceaa4964490555c1e",
      authority_policy_carrier_flush:$carrier, _authority_parallel_registration_epoch_flush_v1:$epoch
    }' >/dev/null
}

pg_invitation_identity() {
  kn get "clusters.postgresql.cnpg.io/$pg_invitation_name-pg" "secret/$pg_invitation_name-authn" -o json |
    jq -ce '[.items | sort_by(.kind) | .[].metadata.uid] | select(length == 2 and all(.[]; length > 0))' || return
  pg_invitation_admin "SELECT jsonb_build_object(
    'db',(SELECT oid FROM pg_database WHERE datname=current_database()),
    'roles',(SELECT jsonb_object_agg(rolname,oid::bigint) FROM pg_roles
      WHERE rolname IN ('kaname_runtime','kaname_migrator','kaname_role_writer')));"
}

pg_invitation_seed_debt() {
  pg_invitation_admin "BEGIN;
    SET LOCAL ROLE kaname_migrator;
    SELECT kaname.mark_delivery_fence_generation_v1(generation,'audit') FROM kaname.delivery_protocol;
    INSERT INTO kaname.audit_outbox(id,event_type,event_payload,status,next_attempt_at,sent_at)
    VALUES ('evt_${invitation_run}000000000001','iam.kind.invitation','{}','pending','infinity',NULL),
           ('evt_${invitation_run}000000000002','iam.kind.invitation','{}','sent','infinity',clock_timestamp());
    INSERT INTO kaname.audit_delivery(event_id,generation,lease_token,lease_until)
    SELECT 'evt_${invitation_run}000000000001',generation,gen_random_uuid(),clock_timestamp()+interval '1 hour'
    FROM kaname.delivery_protocol WHERE singleton AND leased AND NOT pending;
    WITH debt AS (
      INSERT INTO kaname.invite_mail_outbox(event_type,payload,resource_kind,resource_id,sent_at)
      VALUES ('mail.invite.send','{\"to\":\"unused@example.invalid\"}','user','kind-${invitation_run}-pending',NULL),
             ('mail.invite.send','{\"to\":\"unused@example.invalid\"}','user','kind-${invitation_run}-sent',clock_timestamp())
      RETURNING id,sent_at
    )
    INSERT INTO kaname.invite_mail_delivery(mail_id,lease_token,lease_until,available_at)
    SELECT id,gen_random_uuid(),clock_timestamp()+interval '1 hour','infinity'
    FROM debt WHERE sent_at IS NULL;
    COMMIT;" >/dev/null
}

pg_invitation_debt() {
  local scope=${1:-full} protocol="'protocol',(SELECT to_jsonb(p) FROM kaname.delivery_protocol p WHERE singleton AND leased AND NOT pending),"
  # The 208 transition holds ACCESS EXCLUSIVE on delivery_protocol until
  # COMMIT. Observe all four transport records during the pause, then the
  # full protocol and transport again as soon as the rollback is complete.
  case "$scope" in
    full) ;;
    transport) protocol='' ;;
    *) return 1 ;;
  esac
  pg_invitation_admin "SELECT jsonb_build_object(
    $protocol
    'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM kaname.audit_outbox a
      WHERE id IN ('evt_${invitation_run}000000000001','evt_${invitation_run}000000000002')),
    'auditAttempt',(SELECT to_jsonb(d) FROM kaname.audit_delivery d WHERE event_id='evt_${invitation_run}000000000001'),
    'mail',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.id) FROM kaname.invite_mail_outbox m
      WHERE resource_id IN ('kind-${invitation_run}-pending','kind-${invitation_run}-sent')),
    'mailAttempt',(SELECT to_jsonb(d) FROM kaname.invite_mail_delivery d
      JOIN kaname.invite_mail_outbox m ON m.id=d.mail_id WHERE m.resource_id='kind-${invitation_run}-pending'));" |
    jq -ce --arg scope "$scope" 'select(($scope=="transport" or
      (.protocol.generation == .auditAttempt.generation and .protocol.leased)) and
      (.audit | length == 2 and .[0].sent_at == null and .[1].sent_at != null) and
      (.mail | length == 2 and .[0].sent_at == null and .[1].sent_at != null) and
      .auditAttempt.lease_token != null and .mailAttempt.lease_token != null and .mailAttempt.message_key != null)'
}

pg_invitation_debt_matches() {
  local review=${1:-} observed
  observed=$(pg_invitation_debt) || return
  if [[ -n $review ]]; then
    # The migration opens response review while preserving the leased delivery
    # generation and its debt. Approval closes it for the new operation epoch.
    observed=$(jq -ceS --argjson review "$review" '
      select(.protocol.response_review_pending == $review) |
      .protocol |= (del(.operation_instance, .operation_timeline, .operation_epoch,
                        .operation_attachment, .operation_seal, .operation_approved_epoch) |
                    .response_review_pending=false)' <<< "$observed") || return
    test "$observed" = "$(jq -ceS . <<< "$debt")"
  else
    test "$observed" = "$debt"
  fi
}

pg_invitation_operation_protocol() {
  local review=$1
  [[ $review == true || $review == false ]] || return 1
  pg_invitation_admin "SELECT jsonb_build_object('instance',p.operation_instance,'timeline',p.operation_timeline,
      'epoch',p.operation_epoch,'attachment',p.operation_attachment)
    FROM ONLY kaname.delivery_protocol p WHERE p.singleton AND p.leased AND NOT p.pending
      AND p.operation_seal IS NULL AND p.response_review_pending=$review
      AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
      AND p.operation_epoch<>'00000000-0000-0000-0000-000000000000'::uuid
      AND p.operation_attachment COLLATE \"C\" ~ '^[0-9a-f]{64}$'
      AND CASE WHEN $review THEN p.operation_approved_epoch IS NULL ELSE p.operation_approved_epoch=p.operation_epoch END;" |
    jq -ce 'select(type=="object")'
}

pg_invitation_operation_owner_patch() {
  kn get "kanameinstallation/$pg_invitation_name" -o json |
    jq -ce --arg uid "$invitation_uid" --arg image "$product_image" '
      .metadata.generation as $generation |
      .metadata.resourceVersion as $resource_version |
      .status.previousProcessesChallenge as $challenge |
      select(.metadata.uid==$uid and .metadata.deletionTimestamp==null and .spec.image==$image) |
      select(.status.deliveryHandoff==null and (.status.deliveryGeneration // "")=="") |
      select(any(.status.conditions[]?; .type=="Ready" and .observedGeneration==$generation and
        .status=="False" and .reason=="PreviousProcessesUnconfirmed")) |
      select($resource_version | strings | length>0) |
      select($challenge | strings | test("^[a-f0-9]{96}$")) |
      select(.metadata.annotations["install.kaname.cloud/previous-processes-isolated"]!=$challenge) |
      [{op:"test",path:"/metadata/uid",value:$uid},
       {op:"test",path:"/metadata/generation",value:$generation},
       {op:"test",path:"/metadata/resourceVersion",value:$resource_version},
       {op:"test",path:"/status/previousProcessesChallenge",value:$challenge},
       {op:"add",path:"/metadata/annotations",value:((.metadata.annotations // {})+
         {"install.kaname.cloud/previous-processes-isolated":$challenge})}]'
}

pg_invitation_confirm_operation() {
  local previous_image=$1 protocol=$2 patch deployment pods ips
  pg_wait 150 'the current owner challenge after previous executors exit' pg_invitation_operation_owner_patch >/dev/null || return
  patch=$(pg_invitation_operation_owner_patch) || return
  pg_mixed_image_retired "$invitation_uid" "$previous_image" || return
  deployment=$(kn get "deploy/$pg_invitation_name-api" -o json) || return
  pods=$(api_pods_for_current_revision "$invitation_uid" "$deployment") || return
  ips=$(jq -ce --arg image "$product_image" '.items | select(length==2) | [.[] |
    select(any(.spec.containers[]; .name=="kaname" and .image==$image) and
      any(.status.containerStatuses[]?; .name=="kaname" and .ready)) |
    .status.podIP | strings | select(test("^[0-9a-fA-F:.]+$"))] |
    select(length==2 and (unique | length)==2)' <<< "$pods") || return
  test "$(kn get "clusters.postgresql.cnpg.io/$pg_invitation_name-pg" -o 'jsonpath={.status.currentPrimary}')" = "$invitation_primary" || return
  test "$(pg_invitation_operation_protocol true)" = "$protocol" || return
  # The fixture owns every API pod and has no external executors. Confirm
  # there are no old or unknown writer sessions before answering the operator.
  test "$(pg_invitation_admin "SELECT NOT EXISTS (SELECT FROM ONLY kaname.operations WHERE NOT done)
    AND NOT EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database()
      AND pid<>pg_backend_pid() AND backend_type='client backend' AND NOT coalesce(
        usename IN ('kaname_runtime','kaname_role_writer') AND host(client_addr) IN (SELECT jsonb_array_elements_text('$ips'::jsonb)),false));")" = t || return
  printf '%s\n' "$patch" | kn patch "kanameinstallation/$pg_invitation_name" --type=json --patch-file=/dev/stdin >/dev/null
}

pg_invitation_lock_start() {
  local stage=$1 key=$2 namespace_id=$3
  kn exec "$invitation_primary" -c postgres -- env "PGAPPNAME=kind-invite-$invitation_run-$stage" \
    PGOPTIONS='-c statement_timeout=600000' psql -XqAtw -v ON_ERROR_STOP=1 -U postgres -d kaname \
    -c "SELECT pg_advisory_lock($namespace_id,$key);" -c 'SELECT pg_sleep(590);' >/dev/null 2>&1 &
  invitation_lock_pids+=("$!")
}

pg_invitation_lock_state() {
  local stage=$1 key=$2 namespace_id=$3 granted=$4
  test "$(pg_invitation_admin "SELECT EXISTS (SELECT FROM pg_locks l JOIN pg_stat_activity a USING(pid)
    WHERE a.application_name='kind-invite-$invitation_run-$stage' AND a.usename='postgres' AND a.client_addr IS NULL
      AND l.locktype='advisory' AND l.database=a.datid AND l.classid=$namespace_id::oid
      AND l.objid=$key::oid AND l.objsubid=2 AND l.granted=$granted);")" = t
}

pg_invitation_release() {
  local stage=$1 released
  released=$(pg_invitation_admin "SELECT pg_terminate_backend(pid,5000) FROM pg_stat_activity WHERE datname=current_database()
    AND usename='postgres' AND client_addr IS NULL AND application_name='kind-invite-$invitation_run-$stage';") || return
  test "$released" = t
}

pg_invitation_initializer() {
  local image=$1 key=$2 granted=$3 pods
  pods=$(pg_mixed_image_pods "$invitation_uid" "$image" |
    jq -ce '[.items[] | select(.metadata.deletionTimestamp == null and
      any(.status.initContainerStatuses[]?; .name == "initialize-db" and .state.running != null)) |
      .status.podIP | select(type == "string" and test("^[0-9.]+$"))] | select(length > 0)') || return
  test "$(pg_invitation_admin "SELECT EXISTS (SELECT FROM pg_locks l JOIN pg_stat_activity a USING(pid)
    WHERE a.usename='kaname_migrator' AND host(a.client_addr) IN (SELECT jsonb_array_elements_text('$pods'))
      AND l.locktype='advisory' AND l.database=a.datid AND l.classid=$pg_lock_namespace::oid
      AND l.objid=$key::oid AND l.objsubid=2 AND l.granted=$granted);")" = t
}

pg_invitation_endpoint() {
  local uid=$1 expected=$2
  kn get endpointslices.discovery.k8s.io -l "kubernetes.io/service-name=$pg_invitation_name-internal" -o json |
    jq -e --arg uid "$uid" --argjson expected "$expected" '
      (.items | length > 0) and
      (any(.items[].endpoints[]?; .targetRef.uid == $uid and
          .conditions.ready == true and .conditions.terminating != true) == $expected)' >/dev/null
}

pg_invitation_process() {
  local pod=$1
  kn get "pod/$pod" -o json | jq -cer '
    select(.metadata.deletionTimestamp == null) |
    {uid:.metadata.uid, process:(.status.containerStatuses[] | select(.name=="kaname" and .state.running != null) |
       {containerID,restartCount,started:.state.running.startedAt})} |
    select(.uid and .process.containerID and .process.started)'
}

pg_invitation_probe() {
  local pod=$1 process=$2 port=$3 ready=$4 expected=false
  if [[ $ready == 200 ]]; then expected=true; fi
  test "$(pg_invitation_process "$pod")" = "$process" &&
    pg_legacy_livez "$port" "$pg_invitation_name" "$invitation_dir" &&
    pg_legacy_readyz "$port" "$ready" "$pg_invitation_name" "$invitation_dir" "${5:-schema-version}" &&
    pg_invitation_endpoint "$(jq -er '.uid' <<< "$process")" "$expected" &&
    test "$(pg_invitation_process "$pod")" = "$process"
}

pg_invitation_probe_old() {
  local ready=$1 index
  for index in 0 1; do
    pg_invitation_probe "${invitation_old_pods[index]}" "${invitation_old_processes[index]}" \
      "${invitation_old_ports[index]}" "$ready" "${2:-schema-version}" || return
  done
}

pg_invitation_capture_old() {
  local image=$1 names index
  names=$(pg_mixed_image_pods "$invitation_uid" "$image" | jq -er '[.items[] |
    select(.metadata.deletionTimestamp == null and
      any(.status.conditions[]?; .type == "Ready" and .status == "True")) | .metadata.name] |
    select(length == 2 and (unique | length) == 2) | sort | .[]') || return
  mapfile -t invitation_old_pods <<< "$names"
  for index in "${!invitation_old_pods[@]}"; do
    invitation_old_processes[index]=$(pg_invitation_process "${invitation_old_pods[index]}") || return
    forward "pod/${invitation_old_pods[index]}" 9095 || return
    invitation_old_ports[index]=$forward_port
  done
}

pg_invitation_rollout() {
  local image=$1 sha=$2 deployment pods reported
  wait_current_installation "$invitation_uid" "$pg_invitation_name" || return
  kn rollout status "deploy/$pg_invitation_name-api" --timeout=120s >/dev/null || return
  deployment=$(kn get "deploy/$pg_invitation_name-api" -o json) || return
  assert_api_deployment "$image" 2 "$deployment" || return
  pods=$(api_pods_for_current_revision "$invitation_uid" "$deployment") || return
  reported=$(kn get "kanameinstallation/$pg_invitation_name" -o 'jsonpath={.status.image}') || return
  assert_api_pods "$image" 2 "$pods" "$reported" "$sha" "$pg_invitation_name"
}

pg_invitation_create_installation() {
  local image=$1 sha=$2
  installation | jq --arg name "$pg_invitation_name" --arg image "$image" '
    .metadata.name=$name | .spec.image=$image | .spec.replicas=2' | kn create -f - >/dev/null || return
  kn wait --for=condition=Ready "kanameinstallation/$pg_invitation_name" --timeout=6m >/dev/null || return
  invitation_uid=$(kn get "kanameinstallation/$pg_invitation_name" -o 'jsonpath={.metadata.uid}') || return
  invitation_primary=$(kn get "clusters.postgresql.cnpg.io/$pg_invitation_name-pg" -o 'jsonpath={.status.currentPrimary}') || return
  [[ $invitation_primary == "$pg_invitation_name-pg-"* && ${invitation_primary##*-} =~ ^[0-9]+$ ]] || return
  pg_invitation_rollout "$image" "$sha"
}

pg_invitation_patch_image() {
  kn patch "kanameinstallation/$pg_invitation_name" --type=merge -p \
    "$(jq -cn --arg image "$1" '{spec:{image:$image}}')" >/dev/null
}

pg_invitation_migrator_pod() {
  # Use the normal TLS trust and owner credential mounts, without starting an
  # automatic initializer or projecting any authn or role-writer credentials.
  kn get "deploy/$pg_invitation_name-api" -o json |
    jq -ce --arg name "$invitation_tool_pod" --arg image "$product_image" '
      .spec.template.spec as $s |
      ($s.initContainers[] | select(.name=="initialize-db")) as $i |
      {apiVersion:"v1",kind:"Pod",metadata:{name:$name,namespace:"kaname"},
        spec:{restartPolicy:"Never",activeDeadlineSeconds:900,terminationGracePeriodSeconds:5,automountServiceAccountToken:false,
          enableServiceLinks:false,
          securityContext:$s.securityContext,
          volumes:[$s.volumes[] | select(.name=="migration-database" or .name=="trust")],
          containers:[$i | .name="migrator" | .image=$image | .command=["sleep","900"] | del(.args) |
            .env |= map(select(.name | startswith("KANAME_PG_"))) |
            .volumeMounts |= map(select(.name=="migration-database" or .name=="trust"))]}}' |
    kn create -f - >/dev/null || return
  kn wait --for=condition=Ready "pod/$invitation_tool_pod" --timeout=90s >/dev/null || return
  test "$(kn exec "$invitation_tool_pod" -c migrator -- cat /etc/kacho/image-revision)" = "$revision"
}

pg_invitation_migrate() {
  local action=$1 target=$2 budget=$3
  # The mounted generated password stays inside the Pod. libpq keyword
  # quoting accounts for apostrophes and backslashes in either credential.
  # shellcheck disable=SC2016 # This script runs inside the migration Pod.
  timeout "$budget" kubectl --context "kind-$cluster" --kubeconfig "$config" -n kaname exec \
    "$invitation_tool_pod" -c migrator -- sh -ec '
      quote() { sed "s/[\\\\$delimiter]/\\\\&/g"; }
      delimiter=$(printf "\047")
      user=$(quote < /run/kaname/postgres/username)
      password=$(quote < /run/kaname/postgres/password)
      [ "$user" = kaname_migrator ]
      export MIGRATOR_DSN="host=$KANAME_PG_HOST port=$KANAME_PG_PORT dbname=$KANAME_PG_DATABASE user=$user password=${delimiter}${password}${delimiter} sslmode=verify-full sslrootcert=$KANAME_PG_ROOT_CA search_path=kaname,public connect_timeout=5 application_name=$3"
      exec /usr/local/bin/kaname-migrator "$1" --target "$2"
    ' sh "$action" "$target" "kind-invite-$invitation_run-$action" > "$invitation_dir/$action.log" 2>&1
}

pg_invitation_down_busy() {
  # Goose quotes the failed statement before the actual pgx error. Match the
  # preflight and the error suffix so embedded RAISE text cannot pass.
  local migration=${2:-${pg_invitation_after}_invitation_delivery}
  local prefix="^Error: ERROR ${migration}[.]sql: failed to run SQL migration: "
  local statement='failed to execute SQL query "DO '
  local statement_end='\\n([^"\\]|\\.)*": ERROR: '
  local failure="[$]delivery_authority[$]${statement_end}rollback authority protocol is busy"
  # Only the root-barrier refusal can satisfy the forced witness.
  if [[ $migration == "${pg_invitation_target_project}_binding_target_project" ||
        $migration == "${pg_invitation_empty_account}_binding_empty_account" ||
        $migration == "${pg_invitation_projection}_binding_project_projection" ]]; then
    # These catalog-only Down migrations take AUTH without draining the dependency tables.
    # After the forced witness, a ledger or an operation lock can still race.
    local diagnostic
    diagnostic=$(grep '^Error: ' "$1") || return 1
    [[ $diagnostic != *$'\n'* ]] || return 1
    if [[ ${3:-} == released && $diagnostic == *'failed to execute SQL query "LOCK TABLE '* ]]; then
      pg_operation_nowait_refusal /dev/stdin down "$migration" <<< "$diagnostic"
      return
    fi
    grep -Eq "$prefix$statement($failure) \(SQLSTATE 55P03\)$" <<< "$diagnostic"
    return
  fi
  if [[ ${3:-} == released ]]; then
    case "$migration" in
      "${pg_invitation_operation}_operation_execution")
        pg_operation_nowait_refusal "$1" down
        return ;;
      "${pg_invitation_provider_replacement}_provider_replacement_order")
        pg_operation_nowait_refusal "$1" down "$migration"
        return ;;
      "${pg_invitation_registration_siem}_registration_siem")
        pg_operation_nowait_refusal "$1" down "$migration" && return 0
        failure+="|[$]delivery_authority[$]${statement_end}rollback authority dependencies are busy"
        failure+="|[$]registration_siem_queue[$]${statement_end}registration SIEM entry queue is busy" ;;
      "${pg_invitation_registration}_registration_order")
        # The order guard also sees registrations queued before they take the root.
        failure+="|[$]registration_order_down[$]${statement_end}registration authority is busy" ;;
      "${pg_invitation_binding_full}_binding_publication_full"|"${pg_invitation_binding_account}_binding_account_create_delta"|\
      "${pg_invitation_binding_confirmation}_binding_invite_confirmation_delta"|"${pg_invitation_binding_certificate}_binding_account_certificate")
        # These cuts acquire the full drain before any Down DDL.
        local block tag block_body='\\n([^"\\]|\\.)*\\n' block_end=';(\\n)?": ERROR: rollback authority dependencies are busy'
        for block in delivery_authority delivery_dependencies; do
          tag="[$]${block}[$]"
          failure+="|${tag}${block_body}${tag}${block_end}"
        done
        ;;
    esac
  fi
  grep -Eq "$prefix$statement($failure) \(SQLSTATE 55P03\)$" "$1"
}

pg_invitation_preserved() {
  local history=$1 catalog=$2 registration=$3 carrier=$4 retention_state=${5:-absent} role_outputs=${6:-}
  local version
  version=$(jq -er '.[-1].version_id' <<< "$history") || return
  test "$(pg_invitation_history)" = "$history" &&
    test "$(pg_invitation_catalog pg_invitation_admin)" = "$catalog" &&
    pg_invitation_registration_snapshot_matches registration "$version" "$registration" pg_invitation_admin &&
    pg_invitation_registration_snapshot_matches carrier "$version" "$carrier" pg_invitation_admin &&
    pg_invitation_retention_catalog_matches "$retention_state" pg_invitation_admin &&
    pg_invitation_debt_matches "${7:-}" &&
    { [[ -z $role_outputs ]] || pg_invitation_role_output_snapshot_matches "$version" "$role_outputs" pg_invitation_admin; }
}

pg_invitation_report_down_failure() {
  local from=$1 to=$2 stage=$3 status=$4 attempts=${5:-0} expired=${6:-false}
  local version code category details='' lock_context
  for version in "$from" "$to"; do
    case "$version" in
      "$pg_invitation_before"|"$pg_invitation_after"|"$pg_invitation_registration"|"$pg_invitation_carrier"|"$pg_invitation_retention"|"$pg_invitation_role_output"|\
      "$pg_invitation_binding_full"|"$pg_invitation_binding_account"|"$pg_invitation_binding_confirmation"|\
      "$pg_invitation_binding_certificate"|"$pg_invitation_operation"|"$pg_invitation_registration_siem"|\
      "$pg_invitation_provider_replacement"|"$pg_invitation_empty_account"|"$pg_invitation_projection"|"$pg_invitation_target_project") ;;
      *) return 1 ;;
    esac
  done
  case "$stage" in
    forced|released) ;;
    *) return 1 ;;
  esac
  case "$status" in
    0) category=unexpected_success ;;
    binding_state_unverified|retry_state_unverified|retry_deadline_before_attempt) category=$status ;;
    124|137) category=timeout_or_killed ;;
    125|126|127) category=launcher ;;
    *)
      code=$(sed -nE 's/^Error: .+ \(SQLSTATE ([0-9A-Z]{5})\)$/\1/p' "$invitation_dir/down.log" 2>/dev/null) || code=''
      case "$code" in
        55P03)
          category=sqlstate_55P03
          if grep -Eq ': ERROR: (rollback authority protocol|registration carrier writer|registration authority) is busy \(SQLSTATE 55P03\)$' "$invitation_dir/down.log"; then
            category=sqlstate_55P03_authority
          elif grep -Eq ': ERROR: rollback authority dependencies are busy \(SQLSTATE 55P03\)$' "$invitation_dir/down.log"; then
            category=sqlstate_55P03_authority_dependencies
          elif grep -Eq ': could not obtain lock on relation .+ \(SQLSTATE 55P03\)$' "$invitation_dir/down.log"; then
            category=sqlstate_55P03_relation
          elif grep -Eq ': canceling statement due to lock timeout \(SQLSTATE 55P03\)$' "$invitation_dir/down.log"; then
            category=sqlstate_55P03_lock_timeout
          fi
          ;;
        55000|57014|40001|40P01|42P01|42883) category="sqlstate_$code" ;;
        08???) category=connection ;;
        *)
          if grep -Eq '^(error: (unable to upgrade connection|Internal error occurred):|Unable to connect to the server:)' \
            "$invitation_dir/down.log" 2>/dev/null; then
            category=kubectl_transport
          elif grep -Eq '^command terminated with exit code [0-9]+$' "$invitation_dir/down.log" 2>/dev/null; then
            category=remote_process
          else
            category=cli_or_transport
          fi
          ;;
      esac
      ;;
  esac
  if [[ $stage == released && $from == "$pg_invitation_operation" ]]; then
    details=" attempts=$attempts"
    if [[ $category == sqlstate_55P03_relation || $category == retry_state_unverified ]] &&
      lock_context=$(pg_operation_down_lock_context "$invitation_dir/down.log"); then
      details+=" $lock_context"
    fi
  fi
  if [[ $expired == true ]]; then details+=" retry_deadline=exhausted"; fi
  printf 'Invitation Down from=%s to=%s stage=%s failure=%s%s\n' "${from: -6}" "${to: -6}" "$stage" "$category" "$details" >&2
}

pg_invitation_down_step() {
  local migration=$1 target=$2 history=$3 registration=$4 carrier=$5
  local busy_target=${6:-$2} retention_state=${7:-absent} role_outputs=${8:-} binding_confirmation=${9:-}
  local certificate=${10:-} combined_target=${11:-} status version=${migration%%_*} review=''
  local binding_catalog='' empty_account_oids='' projection_oids='' target_project_oids='' forced_deadline observed budget
  if (( version == pg_invitation_target_project )); then
    target_project_oids=$(pg_invitation_target_project_catalog "$version" pg_invitation_admin) || return
  fi
  if (( version >= pg_invitation_projection )); then
    projection_oids=$(pg_invitation_projection_catalog "$version" pg_invitation_admin) || return
  fi
  if (( version >= pg_invitation_empty_account )); then
    empty_account_oids=$(pg_invitation_empty_account_catalog "$version" pg_invitation_admin) || return
  fi
  if (( version >= pg_invitation_operation )); then
    [[ -n ${operation_protocol:-} ]] || return 1
    review=false
  fi
  pg_invitation_lock_start busy 0 "$pg_invitation_authority" || return
  pg_wait 20 "the occupied invitation authority barrier for $migration" \
    pg_invitation_lock_state busy 0 "$pg_invitation_authority" true || return
  if (( version >= pg_invitation_binding_full )); then
    forced_deadline=$((${EPOCHREALTIME//[.,]/} + 20000000))
    if ! binding_catalog=$(invitation_sql_deadline=$forced_deadline pg_invitation_binding_catalog "$version" pg_invitation_admin); then
      pg_invitation_report_down_failure "$version" "$busy_target" forced binding_state_unverified
      return 1
    fi
  fi
  if pg_invitation_migrate down "$busy_target" 20s; then
    pg_invitation_report_down_failure "$version" "$busy_target" forced 0
    return 1
  else
    status=$?
  fi
  if [[ $status != 1 ]] || ! pg_invitation_down_busy "$invitation_dir/down.log" "$migration" forced; then
    pg_invitation_report_down_failure "$version" "$busy_target" forced "$status"
    return 1
  fi
  if [[ -n $combined_target ]]; then
    # Also start the combined Down from this head while the same ROOT
    # barrier is held. Keep both refusals within the original deadline.
    budget=$(pg_invitation_remaining_timeout "$forced_deadline") || return
    if pg_invitation_migrate down "$combined_target" "$budget"; then
      pg_invitation_report_down_failure "$version" "$combined_target" forced 0
      return 1
    else
      status=$?
    fi
    if [[ $status != 1 ]] || ! pg_invitation_down_busy "$invitation_dir/down.log" "$migration" forced; then
      pg_invitation_report_down_failure "$version" "$combined_target" forced "$status"
      return 1
    fi
  fi
  pg_invitation_lock_state busy 0 "$pg_invitation_authority" true || return
  pg_invitation_preserved "$history" "$current_catalog" "$registration" "$carrier" "$retention_state" "$role_outputs" "$review" || return
  if [[ -n $review ]]; then
    test "$(pg_invitation_operation_protocol false)" = "$operation_protocol" || return
  fi
  if [[ -n $binding_confirmation ]]; then
    test "$(pg_invitation_confirmation_catalog "$version" pg_invitation_admin)" = "$binding_confirmation" || return
  fi
  if [[ -n $certificate ]]; then
    test "$(pg_invitation_certificate_catalog "$version" pg_invitation_admin)" = "$certificate" || return
  fi
  if (( version >= pg_invitation_operation )); then
    pg_invitation_operation_suffix_catalog_matches "$version" pg_invitation_admin || return
  fi
  if [[ -n $binding_catalog ]] &&
    { ! observed=$(invitation_sql_deadline=$forced_deadline pg_invitation_binding_catalog "$version" pg_invitation_admin) ||
      [[ $observed != "$binding_catalog" ]]; }; then
    pg_invitation_report_down_failure "$version" "$busy_target" forced binding_state_unverified
    return 1
  fi
  if [[ -n $target_project_oids ]]; then
    test "$(invitation_sql_deadline=$forced_deadline pg_invitation_target_project_catalog "$version" pg_invitation_admin)" = "$target_project_oids" || return
  fi
  if [[ -n $projection_oids ]]; then
    test "$(invitation_sql_deadline=$forced_deadline pg_invitation_projection_catalog "$version" pg_invitation_admin)" = "$projection_oids" || return
  fi
  if [[ -n $empty_account_oids ]]; then
    test "$(invitation_sql_deadline=$forced_deadline pg_invitation_empty_account_catalog "$version" pg_invitation_admin)" = "$empty_account_oids" || return
  fi
  pg_invitation_release busy || return

  # INIT holds the initializer while existing processes can still enter
  # authority. Use one 20-second deadline for Down and all retry observations.
  local deadline=$((${EPOCHREALTIME//[.,]/} + 20000000)) attempts=0
  status=retry_deadline_before_attempt
  while budget=$(pg_invitation_remaining_timeout "$deadline"); do
    attempts=$((attempts + 1))
    if pg_invitation_migrate down "$target" "$budget"; then
      if [[ -n $binding_catalog ]] &&
        ! invitation_sql_deadline=$deadline pg_invitation_binding_catalog "$target" pg_invitation_admin >/dev/null; then
        pg_invitation_report_down_failure "$version" "$target" released binding_state_unverified "$attempts"
        return 1
      fi
      if [[ -n $target_project_oids ]]; then
        invitation_sql_deadline=$deadline pg_invitation_target_project_catalog "$target" pg_invitation_admin >/dev/null || return
        test "$(invitation_sql_deadline=$deadline pg_invitation_projection_catalog "$target" pg_invitation_admin)" = "$projection_oids" || return
      fi
      if [[ -n $projection_oids ]]; then
        invitation_sql_deadline=$deadline pg_invitation_projection_catalog "$target" pg_invitation_admin >/dev/null || return
        test "$(invitation_sql_deadline=$deadline pg_invitation_empty_account_catalog "$target" pg_invitation_admin)" = "$empty_account_oids" || return
      elif [[ -n $empty_account_oids ]]; then
        invitation_sql_deadline=$deadline pg_invitation_empty_account_catalog "$target" pg_invitation_admin >/dev/null || return
      fi
      pg_invitation_initializer "${rollback_image:-$product_image}" "$pg_lock_key" false &&
        pg_invitation_lock_state init "$pg_lock_key" "$pg_lock_namespace" true
      return
    else
      status=$?
    fi
    if [[ $status != 1 ]] || ! pg_invitation_down_busy "$invitation_dir/down.log" "$migration" released; then
      pg_invitation_report_down_failure "$version" "$target" released "$status" "$attempts"
      return "$status"
    fi
    if ! invitation_sql_deadline=$deadline pg_invitation_preserved \
      "$history" "$current_catalog" "$registration" "$carrier" "$retention_state" "$role_outputs" "$review" ||
      { [[ -n $review ]] &&
        ! test "$(invitation_sql_deadline=$deadline pg_invitation_operation_protocol false)" = "$operation_protocol"; } ||
      { [[ -n $binding_confirmation ]] &&
        ! test "$(invitation_sql_deadline=$deadline pg_invitation_confirmation_catalog "$version" pg_invitation_admin)" = "$binding_confirmation"; } ||
      { [[ -n $certificate ]] &&
        ! test "$(invitation_sql_deadline=$deadline pg_invitation_certificate_catalog "$version" pg_invitation_admin)" = "$certificate"; } ||
      { (( version >= pg_invitation_operation )) &&
        ! invitation_sql_deadline=$deadline pg_invitation_operation_suffix_catalog_matches "$version" pg_invitation_admin; } ||
      { [[ -n $binding_catalog ]] &&
        { ! observed=$(invitation_sql_deadline=$deadline pg_invitation_binding_catalog "$version" pg_invitation_admin) ||
          [[ $observed != "$binding_catalog" ]]; }; } ||
      { [[ -n $target_project_oids ]] &&
        ! test "$(invitation_sql_deadline=$deadline pg_invitation_target_project_catalog "$version" pg_invitation_admin)" = "$target_project_oids"; } ||
      { [[ -n $projection_oids ]] &&
        ! test "$(invitation_sql_deadline=$deadline pg_invitation_projection_catalog "$version" pg_invitation_admin)" = "$projection_oids"; } ||
      { [[ -n $empty_account_oids ]] &&
        ! test "$(invitation_sql_deadline=$deadline pg_invitation_empty_account_catalog "$version" pg_invitation_admin)" = "$empty_account_oids"; } ||
      ! invitation_sql_deadline=$deadline pg_invitation_lock_state init "$pg_lock_key" "$pg_lock_namespace" true; then
      pg_invitation_report_down_failure "$version" "$target" released retry_state_unverified "$attempts"
      return 1
    fi
  done
  pg_invitation_report_down_failure "$version" "$target" released "$status" "$attempts" true
  return 1
}

# Return through every applied boundary above role output. Each transition
# keeps the exact prefix from the original ledger, including row IDs and stamps.
pg_invitation_down_suffix() {
  local versions=$1 original_history=$2 registration=$3 carrier=$4 role_outputs=$5 operation_busy_target=$6
  local history=$original_history binding_confirmation=${7:-} certificate_207=${8:-} certificate_206=${9:-}
  local operation_certificate=${10:-} certificate=$certificate_206 version target migration busy_target combined_target review
  if (( ${versions##*$'\n'} >= pg_invitation_binding_confirmation )); then
    [[ -n $binding_confirmation && -n $certificate_206 ]] || return 1
  fi
  if (( ${versions##*$'\n'} >= pg_invitation_binding_certificate )); then
    [[ -n $certificate_207 ]] || return 1
    certificate=$certificate_207
  fi
  if (( ${versions##*$'\n'} >= pg_invitation_operation )); then
    [[ -n $operation_certificate ]] || return 1
    certificate=$operation_certificate
  fi
  while (( ${versions##*$'\n'} > pg_invitation_role_output )); do
    version=${versions##*$'\n'}
    versions=${versions%$'\n'*}
    target=${versions##*$'\n'}
    busy_target=$target
    combined_target=''
    case "$version" in
      "$pg_invitation_target_project") migration=binding_target_project ;;
      "$pg_invitation_projection")
        migration=binding_project_projection
        combined_target=$operation_busy_target ;;
      "$pg_invitation_empty_account")
        migration=binding_empty_account
        combined_target=$operation_busy_target ;;
      "$pg_invitation_provider_replacement")
        migration=provider_replacement_order
        combined_target=$operation_busy_target ;;
      "$pg_invitation_registration_siem") migration=registration_siem ;;
      "$pg_invitation_operation")
        migration=operation_execution
        busy_target=$operation_busy_target ;;
      "$pg_invitation_binding_certificate") migration=binding_account_certificate ;;
      "$pg_invitation_binding_confirmation") migration=binding_invite_confirmation_delta ;;
      "$pg_invitation_binding_account") migration=binding_account_create_delta ;;
      "$pg_invitation_binding_full") migration=binding_publication_full ;;
      *) return 1 ;;
    esac
    pg_invitation_down_step "${version}_$migration" "$target" "$history" \
      "$registration" "$carrier" "$busy_target" current "$role_outputs" "$binding_confirmation" "$certificate" "$combined_target" || return
    pg_invitation_applied "$versions" || return
    history=$(jq -ce --argjson version "$target" 'map(select(.version_id <= $version))' <<< "$original_history") || return
    review=''
    if (( target >= pg_invitation_operation )); then
      review=false
      test "$(pg_invitation_operation_protocol false)" = "$operation_protocol" || return
    fi
    pg_invitation_preserved "$history" "$current_catalog" "$registration" "$carrier" current "$role_outputs" "$review" || return
    if (( version >= pg_invitation_registration_siem )); then
      pg_invitation_operation_suffix_catalog_matches "$target" pg_invitation_admin || return
    fi
    if [[ $version == "$pg_invitation_registration_siem" ]]; then
      pg_wait 35 'both original operation processes ready at the 208 boundary' pg_invitation_probe_old 200 || return
    fi
    test "$(pg_invitation_identity)" = "$identity" || return
    case "$version" in
      "$pg_invitation_operation")
        pg_operation_return_previous "$versions" || return
        test "$(pg_invitation_history)" = "$history" || return
        certificate=$certificate_207 ;;
      "$pg_invitation_binding_certificate") certificate=$certificate_206 ;;
    esac
    if (( target >= pg_invitation_binding_confirmation )) &&
      [[ -n $certificate ]]; then
      test "$(pg_invitation_certificate_catalog "$target" pg_invitation_admin)" = "$certificate" || return
    fi
    if [[ -n $binding_confirmation && $version != "$pg_invitation_binding_confirmation" ]]; then
      test "$(pg_invitation_confirmation_catalog "$target" pg_invitation_admin)" = "$binding_confirmation" || return
    fi
    if [[ $version == "$pg_invitation_binding_confirmation" ]]; then
      local rolled_back
      rolled_back=$(pg_invitation_confirmation_catalog "$target" pg_invitation_admin) || return
      test "$(jq -cS '.routines.authority_binding_stage_rebase_publication_v3' <<< "$rolled_back")" = \
        "$(jq -cS '.routines.authority_binding_stage_rebase_publication_v3' <<< "$binding_confirmation")" || return
      binding_confirmation=''
      certificate=''
    fi
  done
}

# Visit the binding boundaries while INIT still excludes the automatic
# initializer. A later migration cannot hide a missing intermediate state.
pg_invitation_up_binding_suffix() {
  local versions=$1 history=$2 registration=$3 carrier=$4 role_outputs=$5
  local version from target_versions target_history prior_confirmation
  transition_history=$history
  transition_confirmation='' transition_certificate_previous='' transition_certificate=''
  for version in "$pg_invitation_binding_full" "$pg_invitation_binding_account" \
      "$pg_invitation_binding_confirmation" "$pg_invitation_binding_certificate"; do
    (( version <= ${versions##*$'\n'} )) || break
    from=$(jq -er '.[-1].version_id' <<< "$transition_history") || return
    target_versions=$(awk -v version="$version" '$0 <= version' <<< "$versions") || return
    pg_invitation_migrate up "$version" 120s || return
    pg_invitation_applied "$target_versions" || return
    target_history=$(pg_invitation_history) || return
    test "$(jq -ce --argjson version "$from" 'map(select(.version_id <= $version))' <<< "$target_history")" = \
      "$transition_history" || return
    transition_history=$target_history
    pg_invitation_preserved "$transition_history" "$current_catalog" "$registration" "$carrier" current "$role_outputs" || return

    case "$version" in
      "$pg_invitation_binding_account")
        prior_confirmation=$(pg_invitation_confirmation_catalog "$version" pg_invitation_admin) || return ;;
      "$pg_invitation_binding_confirmation")
        transition_confirmation=$(pg_invitation_confirmation_catalog "$version" pg_invitation_admin) || return
        test "$(jq -cS '.routines.authority_binding_stage_rebase_publication_v3' <<< "$transition_confirmation")" = \
          "$(jq -cS '.routines.authority_binding_stage_rebase_publication_v3' <<< "$prior_confirmation")" || return
        transition_certificate_previous=$(pg_invitation_certificate_catalog "$version" pg_invitation_admin) || return
        ;;
      "$pg_invitation_binding_certificate")
        transition_certificate=$(pg_invitation_certificate_catalog "$version" pg_invitation_admin) || return
        pg_invitation_certificate_catalog_replaced "$transition_certificate" "$transition_certificate_previous" || return
        test "$(pg_invitation_confirmation_catalog "$version" pg_invitation_admin)" = "$transition_confirmation" || return
        ;;
    esac
  done
}

pg_invitation_up_canceled() {
  local migration="^Error: ERROR ${2:-${pg_invitation_after}_invitation_delivery}[.]sql: failed to run SQL migration: "
  local cause='failed to commit transaction: ERROR: canceling statement due to user request \(SQLSTATE 57014\)$'
  grep -Eq "$migration$cause" "$1"
}

pg_invitation_commit_barrier_install() {
  local version=${1:-$pg_invitation_after}
  # The deferred trigger runs only during COMMIT after Goose inserts the
  # actual version row. Releasing the lock alone must never commit this Up.
  pg_invitation_admin "BEGIN;
    SET LOCAL ROLE kaname_migrator;
    CREATE SCHEMA kind_invitation_fixture;
    CREATE FUNCTION kind_invitation_fixture.hold_commit() RETURNS trigger
      LANGUAGE plpgsql SET search_path TO pg_catalog SET lock_timeout TO '100s' AS \$\$
    BEGIN
      PERFORM pg_advisory_xact_lock($pg_lock_namespace,$pg_invitation_commit_key);
      RAISE EXCEPTION 'I04 commit barrier released without cancellation';
    END;
    \$\$;
    CREATE CONSTRAINT TRIGGER kind_invitation_hold_commit
      AFTER INSERT ON public.goose_db_version DEFERRABLE INITIALLY DEFERRED
      FOR EACH ROW WHEN (NEW.version_id = $version AND NEW.is_applied)
      EXECUTE FUNCTION kind_invitation_fixture.hold_commit();
    COMMIT;" >/dev/null
}

pg_invitation_commit_barrier_remove() {
  pg_invitation_admin 'BEGIN;
    SET LOCAL ROLE kaname_migrator;
    DROP TRIGGER IF EXISTS kind_invitation_hold_commit ON public.goose_db_version;
    DROP FUNCTION IF EXISTS kind_invitation_fixture.hold_commit();
    DROP SCHEMA IF EXISTS kind_invitation_fixture;
    COMMIT;' >/dev/null
}

pg_invitation_commit_waiter() {
  local projection=$1
  pg_invitation_admin "SELECT $projection FROM pg_stat_activity a
    JOIN pg_locks l USING (pid)
    JOIN pg_stat_activity holder ON holder.pid=ANY(pg_blocking_pids(a.pid))
    WHERE a.datname=current_database() AND a.usename='kaname_migrator' AND a.client_addr IS NOT NULL
      AND a.application_name='kind-invite-$invitation_run-up'
      AND a.state='active' AND lower(a.query)='commit'
      AND l.locktype='advisory' AND l.database=a.datid AND l.classid=$pg_lock_namespace::oid
      AND l.objid=$pg_invitation_commit_key::oid AND l.objsubid=2 AND l.mode='ExclusiveLock' AND NOT l.granted
      AND holder.usename='postgres' AND holder.client_addr IS NULL
      AND holder.application_name='kind-invite-$invitation_run-commit';"
}

pg_invitation_commit_waiting() {
  [[ $(pg_invitation_commit_waiter 'a.pid') =~ ^[0-9]+$ ]]
}

# Budget within the 100s COMMIT lock timeout and the 120s migrator timeout.
# Detection takes at most 20s plus one poll and a 5s query. The three SQL
# checks overlap the two probes (six 3s reads and four 8s HTTP calls).
# Cancellation gets its own 5s query, even after an observation fails.
pg_invitation_observe_commit() (
  local invitation_sql_timeout=5s reader failed=0 observed cancelled
  local version=${1:-$pg_invitation_after} catalog_reader=${2:-pg_invitation_catalog}
  kn() {
    timeout 3s kubectl --context "kind-$cluster" --kubeconfig "$config" -n kaname "$@"
  }
  if [[ ${3:-} == observed ]]; then
    pg_invitation_commit_waiting || return
  else
    pg_wait 20 "the $version migrator blocked in COMMIT after its ledger insert" pg_invitation_commit_waiting || return
  fi
  {
    observed=$(pg_invitation_history) && [[ $observed == "$previous_history" ]] &&
      observed=$("$catalog_reader" pg_invitation_admin) && [[ $observed == "$previous_catalog" ]] &&
      if [[ $version == "$pg_invitation_operation" ]]; then
        observed=$(pg_invitation_debt transport) &&
          [[ $observed == "$(jq -ce 'del(.protocol)' <<< "$debt")" ]]
      else
        observed=$(pg_invitation_debt) && [[ $observed == "$debt" ]]
      fi
  } &
  reader=$!
  pg_invitation_probe_old 200 || failed=1
  wait "$reader" || failed=1
  cancelled=$(pg_invitation_commit_waiter 'pg_cancel_backend(a.pid)') || return
  [[ $cancelled == t && $failed == 0 ]]
)

pg_invitation_prepare_tls() {
  local installation_name=$1 pki=$2
  mkdir -p "$pki"
  kn get "secret/$installation_name-trust-bundle" -o 'jsonpath={.data.ca\.crt}' | base64 -d > "$pki/ca.crt" || return
  kn get secret/kaname-ci-edge-client -o 'jsonpath={.data.tls\.crt}' | base64 -d > "$pki/edge.crt" || return
  kn get secret/kaname-ci-edge-client -o 'jsonpath={.data.tls\.key}' | base64 -d > "$pki/edge.key"
}

pg_invitation_verification_acknowledged() {
  local runner=$1 run=$2 result
  [[ $run =~ ^[0-9a-f]{12}$ ]] || return
  result=$("$runner" "SELECT count(DISTINCT m.payload->>'to')=2
        AND coalesce(bool_and(m.sent_at IS NOT NULL AND d.mail_id IS NULL), false)
    FROM kaname.invite_mail_outbox m
    LEFT JOIN kaname.invite_mail_delivery d ON d.mail_id=m.id
    WHERE m.event_type='mail.verification.send' AND m.payload->>'to' IN (
      'kind-invite-$run-owner@kaname.example.test','kind-invite-$run-join@kaname.example.test');") || return
  test "$result" = t
}

pg_invitation_legacy_retention_witness() {
  local runner=$1 run=$2 result
  [[ $run =~ ^[0-9a-f]{12}$ ]] || return
  # Both letters are inserted and checked as the application role. Their
  # negative IDs avoid consuming the live outbox sequence. Nothing reaches
  # the SMTP worker because this transaction rolls back its rows and NOTIFY.
  result=$("$runner" "BEGIN;
    SET LOCAL ROLE kaname_runtime;
    DO \$legacy_retention\$
    DECLARE
      recipient_id text;
      recipient_account text;
      recipient_email text := 'kind-invite-$run-owner@kaname.example.test';
      code text := upper(substr(replace(gen_random_uuid()::text,'-',''),1,10));
      issued timestamptz := now()-interval '1 second';
      expires timestamptz := issued+interval '5 minutes';
      deadline text := to_char(expires AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"');
      retired bigint;
    BEGIN
      SELECT id,account_id INTO STRICT recipient_id,recipient_account FROM kaname.users
      WHERE email=recipient_email;
      INSERT INTO kaname.recovery_codes(id,user_id,code_digest,issued_at,expires_at,created_at)
      VALUES ('kind-legacy-$run',recipient_id,encode(sha256(convert_to(code,'UTF8')),'hex'),issued,expires,issued);
      INSERT INTO kaname.invite_mail_outbox(id,event_type,payload,resource_kind,resource_id,created_at)
      VALUES
        (-1,'mail.recovery.send',jsonb_build_object(
          'to',recipient_email,'account_id',recipient_account,'user_id',recipient_id,
          'code',code,'code_expires_at',deadline),'RecoveryMail',recipient_id,issued),
        (-2,'mail.recovery.send',jsonb_build_object(
          'to',recipient_email,'account_id',recipient_account,'user_id',recipient_id,
          'code','DEADBEEF01','code_expires_at',
          to_char((issued-interval '1 minute') AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')),
          'RecoveryMail',recipient_id,issued-interval '6 minutes');

      -- The 198 sweeper uses zero grace and interprets a missing relative
      -- duration as zero. Limit its selection to these two test letters.
      DELETE FROM kaname.invite_mail_outbox WHERE ctid IN (
        SELECT ctid FROM kaname.invite_mail_outbox
        WHERE id IN (-1,-2)
          AND event_type IN ('mail.recovery.send','mail.verification.send','mail.email-change.send')
          AND created_at + make_interval(mins => COALESCE((payload->>'code_valid_minutes')::int,0)) <= now()
        LIMIT 2)
      RETURNING id INTO retired;
      IF retired IS DISTINCT FROM -2 OR NOT EXISTS (
        SELECT FROM kaname.invite_mail_outbox m JOIN kaname.recovery_codes c ON c.user_id=m.resource_id
        WHERE m.id=-1 AND m.payload->>'code'=code
          AND (m.payload->>'code_expires_at')::timestamptz=c.expires_at
          AND m.sent_at IS NULL AND c.id='kind-legacy-$run'
          AND c.expires_at>clock_timestamp() AND c.consumed_at IS NULL
      ) THEN
        RAISE EXCEPTION 'legacy bearer letter retention did not preserve the live letter';
      END IF;
    END
    \$legacy_retention\$;
    ROLLBACK;
    SELECT NOT EXISTS (SELECT FROM kaname.invite_mail_outbox WHERE id IN (-1,-2))
      AND NOT EXISTS (SELECT FROM kaname.recovery_codes WHERE id='kind-legacy-$run');" 2>/dev/null) || result=''
  if [[ $result != t ]]; then
    printf 'The 198 sweeper failed the rollback-only live recovery letter check\n' >&2
    return 1
  fi
}

pg_invitation_journey() (
  local owner_pod=$1 invitee_pod=$2 pki=$3 sql=$4 retention_state=${5:-absent} journey=${6:-invitation}
  local restored_home=${7:-} restored_owner=${8:-}
  local run owner_lane lane issuance rest mailbox deadline owner_rest
  if [[ $journey == restored-account ]]; then
    [[ $owner_pod == "$invitee_pod" && $retention_state == absent &&
      $restored_home =~ ^acc[a-z0-9]{17}$ && $restored_owner =~ ^usr[a-z0-9]{17}$ ]] || return 1
  fi
  # shellcheck disable=SC2034 # forward uses this local array.
  local -a forwards=()
  trap cleanup_forwards EXIT
  run=$(openssl rand -hex 6) || return
  pg_signing_seed_client "$sql" "$run" || return
  forward "pod/$owner_pod" 9100 || return
  owner_lane=$forward_port
  if [[ $journey == restored-account ]]; then
    lane=$owner_lane
  else
    forward "pod/$invitee_pod" 9100 || return
    lane=$forward_port
  fi
  forward "pod/$invitee_pod" 9096 || return
  issuance=$forward_port
  forward "pod/$invitee_pod" 9098 || return
  rest=$forward_port
  owner_rest=$rest
  if [[ $journey == role-output ]]; then
    forward "pod/$owner_pod" 9098 || return
    owner_rest=$forward_port
  fi
  forward kaname-ci-mail 8025 || return
  mailbox="http://127.0.0.1:$forward_port"
  deadline=$((SECONDS + 125))
  timeout 125s python3 -B - "$fixtures" "$pki" "$run" "$owner_lane" "$lane" "$issuance" "$rest" \
    "$mailbox" "$journey" "$owner_rest" "$work/edge-environment.json" "$restored_home" "$restored_owner" <<'PYTHON' || return
import base64
import hashlib
from http.client import HTTPException
from importlib import import_module
import json
from pathlib import Path
import re
import runpy
import secrets
import ssl
import sys
import time
from urllib.parse import parse_qs, urlencode

(fixtures, pki, run, owner_port, lane_port, issuance_port, rest_port, mailbox_url, journey, owner_rest,
 environment, restored_home, restored_owner) = sys.argv[1:]
pki = Path(pki)
runpy.run_path(str(Path(fixtures) / "owner-session.py"))
import seed_ceremony as ceremony
import seed_login_lane as login_lane

EdgeConnection = runpy.run_path(str(Path(fixtures) / "binding-registrations.py"))["EdgeConnection"]
host = "kaname.example.test"
tls = ssl.create_default_context(cafile=str(pki / "ca.crt"))
mailbox = login_lane.Mailbox(mailbox_url)


class Failed(Exception):
    pass


def require(value, stage):
    if not value:
        raise Failed(stage)


def request(port, method, path, bearer=None, document=None, form=None, session=None):
    headers = {"Accept": "application/json"}
    body = None
    if document is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(document)
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = urlencode(form)
    if bearer is not None:
        headers["Authorization"] = "Bearer " + bearer
    if session is not None:
        headers["Cookie"] = login_lane.SESSION_COOKIE + "=" + session
    connection = EdgeConnection(host, int(port), "127.0.0.1", tls, 10)
    try:
        connection.request(method, path, body, headers)
        with connection.getresponse() as response:
            return response.status, response.headers, response.read(128 * 1024)
    finally:
        connection.close()


def rest(method, path, bearer, stage, document=None, port=rest_port):
    status, _, body = request(port, method, path, bearer=bearer, document=document)
    if status != 200:
        try:
            error = json.loads(body)
        except (ValueError, UnicodeError):
            error = None
        code = error.get("code") if isinstance(error, dict) else None
        suffix = f", RPC {code}" if type(code) is int else ""
        raise Failed(f"{stage} ({method}, HTTP {status}{suffix})")
    result = json.loads(body)
    require(isinstance(result, dict), f"{stage} response shape")
    return result


def operation(path, bearer, document, stage, *, method="POST"):
    started = rest(method, path, bearer, stage, document)
    operation_id = started.get("id", "")
    require(isinstance(operation_id, str) and re.fullmatch(r"iop[a-z0-9]+", operation_id), f"{stage} operation ID")
    end = time.monotonic() + 20
    while time.monotonic() < end:
        result = rest("GET", "/operations/" + operation_id, bearer, stage)
        require(result.get("id") == operation_id and type(result.get("done")) is bool, f"{stage} operation receipt")
        if result.get("done") is True:
            error = result.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            suffix = f" (RPC {code})" if type(code) is int else ""
            require(error is None and isinstance(result.get("response"), dict), f"{stage} terminal result{suffix}")
            return
        time.sleep(0.25)
    raise Failed(f"{stage} completion timeout")


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def access_token(session):
    redirect = f"https://{host}/k07/callback"
    client = f"kind-k07-{run}"
    verifier, state = b64(secrets.token_bytes(32)), b64(secrets.token_bytes(32))
    query = urlencode({"response_type": "code", "client_id": client, "redirect_uri": redirect,
                       "scope": "openid", "state": state, "code_challenge_method": "S256",
                       "code_challenge": b64(hashlib.sha256(verifier.encode()).digest())})
    status, headers, _ = request(issuance_port, "GET", "/iam/v1/authorize?" + query, session=session)
    url, _, args = headers.get("Location", "").partition("?")
    fields = parse_qs(args, keep_blank_values=True)
    codes = fields.get("code", [])
    require(status == 302 and url == redirect and fields.get("state") == [state] and
            not fields.get("error") and len(codes) == 1 and codes[0], "OAuth authorization")
    status, _, body = request(issuance_port, "POST", "/iam/v1/token", form={
        "grant_type": "authorization_code", "client_id": client, "code": codes[0],
        "code_verifier": verifier, "redirect_uri": redirect,
    })
    require(status == 200, "OAuth token exchange")
    token = json.loads(body).get("access_token")
    require(isinstance(token, str) and token, "OAuth bearer")
    return token


def user_bearer(session, user, level):
    bearer = access_token(session)
    claims = ceremony.token_claims(bearer)
    require(claims.get("sub") == user and str(claims.get("acr")) == level, "OAuth identity and assurance")
    if journey == "restored-account":
        require(claims.get("kaname_principal_type") == "user", "restored OAuth user principal")
    return bearer


def sign_up(port, email, expected_user=None, *, inviter=False):
    lane = login_lane.LaneHttp(f"https://localhost:{port}", pki)
    password = "A1!" + secrets.token_urlsafe(24)
    token, ctx = login_lane.form_token(lane, "register")
    status, cookies, body = lane.ask("POST", login_lane.REGISTER,
                                     {"email": email, "password": password, "csrfToken": token},
                                     {login_lane.FORM_COOKIE: ctx})
    require(status == 200, "password registration")
    identity = json.loads(body)
    user = identity.get("user", {}).get("id", "")
    require(re.fullmatch(r"usr[a-z0-9]{17}", user) and (expected_user is None or user == expected_user)
            and identity.get("session", {}).get("emailVerified") is False, "registration identity")
    carrier = login_lane.cookie_value(cookies, login_lane.SESSION_COOKIE)
    require(carrier, "registration session")
    deadline = time.monotonic() + 32
    while time.monotonic() < deadline:
        for letter in reversed(mailbox.letters(email)):
            code = login_lane.code_of(letter)
            if code:
                login_lane.confirm(lane, carrier, code)
                session = login_lane.login(lane, email, password)
                require(session and session["verified"], "verified password login")
                # Membership.Create requires ACR 2. Keep the invitee at the
                # ordinary verified level for the independent Project.Create.
                identity = session["bearer"]
                if inviter:
                    identity = ceremony.level2_session(lane, identity)
                return user, user_bearer(identity, user, "2" if inviter else "1")
        time.sleep(1)
    raise Failed("verification mail acceptance")


def personal_account(bearer, user, inviter=None):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        identity = rest("GET", "/iam/v1/me", bearer, "authenticated identity")
        require(identity.get("userId") == user, "OAuth subject")
        accounts = identity.get("accounts", [])
        owned = [row["accountId"] for row in accounts if "owner" in row.get("roles", [])]
        joined = [row for row in accounts if row.get("accountId") == inviter]
        if len(owned) == 1 and (inviter is None or len(joined) == 1 and owned[0] != inviter):
            require(re.fullmatch(r"acc[a-z0-9]{17}", owned[0]), "personal account")
            return owned[0]
        time.sleep(0.25)
    raise Failed("personal and invited memberships")


def restored_account_owner():
    # This is the password fixture used by C07 both before and after restore.
    values = json.loads(Path(environment).read_text(encoding="utf-8"))["values"]
    emails = [item["value"] for item in values if item["key"] == "loginLaneEmail"]
    passwords = [item["value"] for item in values if item["key"] == "loginLanePassword"]
    require(len(emails) == len(passwords) == 1 and isinstance(emails[0], str)
            and re.fullmatch(r"kind-[0-9a-f]{16}@kaname\.example\.test", emails[0])
            and isinstance(passwords[0], str) and passwords[0], "synthetic C07 login fixture")
    lane = login_lane.LaneHttp(f"https://localhost:{owner_port}", pki)
    session, user = ceremony.human_session(lane, emails[0], passwords[0])
    require(user == restored_owner, "restored C07 fixture login")
    # The password fixture has no enrolled factor. Enroll on the restored copy
    # after the password-only C07 checks, then use the upgraded OAuth session.
    bearer = user_bearer(ceremony.level2_session(lane, session), user, "2")
    identity = rest("GET", "/iam/v1/me", bearer, "restored C07 owner identity")
    owned = [row for row in identity.get("accounts", []) if row.get("accountId") == restored_home]
    require(identity.get("userId") == user and identity.get("subject") == f"user:{user}"
            and identity.get("email") == emails[0] and identity.get("systemAdmin", False) is False
            and len(owned) == 1 and "owner" in owned[0].get("roles", []), "restored C07 ownership")
    account = rest("GET", f"/iam/v1/accounts/{restored_home}", bearer, "restored C07 Account.Get")
    require(account.get("id") == restored_home and account.get("ownerUserId") == user,
            "exact restored C07 account")
    return user, bearer


def restored_project(invitee_bearer, author_bearer, personal):
    front = recovery.PodFront(pki, rest_port, issuance_port)
    rights = recovery.rights
    url = "/iam/v1/projects?" + urlencode({"accountId": personal, "filter": 'name="default"'})
    listing = rest("GET", url, invitee_bearer, "personal default project")
    projects = listing.get("projects", [])
    require(len(projects) == 1 and not listing.get("nextPageToken")
            and projects[0].get("accountId") == personal and projects[0].get("name") == "default"
            and re.fullmatch(r"prj[a-z0-9]{17}", projects[0].get("id", "")), "personal default project")
    project = projects[0]
    path = f"/iam/v1/projects/{project['id']}"
    try:
        require(rights.project_allowed(front, path, invitee_bearer, project), "invitee Project.Get")
        require(not rights.project_allowed(front, path, author_bearer, project), "C07 owner Project.Get denial")
    except rights.CheckFailed:
        raise Failed("personal Project.Get authorization") from None
    return project["id"]


def role_output_journey(bearer, account):
    role_name = "kind_role_" + run
    rules = [{"module": "iam", "resources": ["project"], "verbs": ["get"]}]
    operation("/iam/v1/roles", bearer, {
        "name": role_name, "definitionTier": {"tierType": "iam.account", "tierId": account}, "rules": rules,
    }, "Role.Create")
    query = urlencode({"accountId": account, "filter": f'name="{role_name}"'})
    roles = rest("GET", "/iam/v1/roles?" + query, bearer, "read created role", port=owner_rest).get("roles", [])
    require(len(roles) == 1 and roles[0].get("name") == role_name and roles[0].get("accountId") == account
            and re.fullmatch(r"rol[a-z0-9]{17}", roles[0].get("id", "")), "created role identity")
    role_id = roles[0]["id"]
    path = "/iam/v1/roles/" + role_id
    labels = {"kind-role-output": "updated"}
    operation(path, bearer, {"labels": labels, "updateMask": "labels"}, "Role.Update", method="PATCH")
    updated = rest("GET", path, bearer, "read updated role", port=owner_rest)
    require(updated.get("id") == role_id and updated.get("accountId") == account
            and updated.get("labels") == labels, "updated role labels")


try:
    owner_email = f"kind-invite-{run}-owner@kaname.example.test"
    invitee_email = f"kind-invite-{run}-join@kaname.example.test"
    restored = journey == "restored-account"
    # Distinct synthetic IPs also exercise the two ordinary registration paths.
    login_lane.SOURCE = "203.0.113.73" if restored else "203.0.113.71"
    if restored:
        sys.path.insert(0, fixtures)
        recovery = import_module("pg-recovery-account-create")
        owner, author_bearer = restored_account_owner()
        account = restored_home
    else:
        owner, author_bearer = sign_up(owner_port, owner_email, inviter=True)
        account = personal_account(author_bearer, owner)
    if journey == "role-output":
        role_output_journey(author_bearer, account)
        sys.exit(0)
    operation("/iam/v1/memberships", author_bearer, {"accountId": account, "email": invitee_email}, "membership invitation")

    query = urlencode({"accountId": account, "filter": f'email="{invitee_email}"'})
    invited = rest("GET", "/iam/v1/users?" + query, author_bearer, "pending invitee").get("users", [])
    require(len(invited) == 1 and invited[0].get("email") == invitee_email
            and invited[0].get("inviteStatus") == "PENDING", "pending invitee")
    user = invited[0]["id"]
    require(re.fullmatch(r"usr[a-z0-9]{17}", user), "invited identity")
    membership_url = f"/iam/v1/accounts/{account}/memberships?" + urlencode({"filter": f'userId="{user}"'})
    before = rest("GET", membership_url, author_bearer, "pending membership").get("memberships", [])
    require(len(before) == 1 and before[0].get("state") == "PENDING" and before[0].get("userId") == user
            and before[0].get("accountId") == account and before[0].get("id"), "pending membership")
    if restored:
        require(recovery.restored_invitation_matches(invited[0], before[0], owner),
                "restored pending membership identity")

    login_lane.SOURCE = "203.0.113.74" if restored else "203.0.113.72"
    _, invitee_bearer = sign_up(lane_port, invitee_email, user)
    personal = personal_account(invitee_bearer, user, account)
    after = rest("GET", membership_url, author_bearer, "active membership").get("memberships", [])
    require(len(after) == 1 and after[0].get("id") == before[0]["id"] and after[0].get("state") == "ACTIVE"
            and after[0].get("userId") == user and after[0].get("accountId") == account, "active membership")
    if restored:
        active = rest("GET", "/iam/v1/users?" + query, author_bearer, "active invitee").get("users", [])
        require(len(active) == 1 and active[0].get("id") == user and active[0].get("email") == invitee_email
                and recovery.restored_invitation_matches(active[0], after[0], owner, before[0]),
                "restored active invitation identity")
        project = restored_project(invitee_bearer, author_bearer, personal)
        print(json.dumps([user, personal, project, after[0]["id"]]))
        sys.exit(0)

    project = "kind-invitation-" + run
    operation("/iam/v1/projects", invitee_bearer, {"accountId": personal, "name": project}, "Project.Create")
    url = "/iam/v1/projects?" + urlencode({"accountId": personal, "filter": f'name="{project}"'})
    projects = rest("GET", url, invitee_bearer, "created project").get("projects", [])
    require(len(projects) == 1 and projects[0].get("accountId") == personal and projects[0].get("name") == project
            and re.fullmatch(r"prj[a-z0-9]{17}", projects[0].get("id", "")), "created project")
except Failed as error:
    raise SystemExit(f"Invitation journey failed at {error}") from None
except ceremony.FINDINGS + (AttributeError, KeyError, TypeError, ValueError, OSError, HTTPException, login_lane.Unmet):
    raise SystemExit("Invitation journey failed to obtain an authenticated product response") from None
PYTHON
  if [[ $journey == role-output ]]; then return 0; fi
  case "$retention_state" in
    current)
      # Mailbox acceptance can precede the transaction that acknowledges delivery.
      # Drain only the verification letters sent by this journey before Down.
      ((SECONDS < deadline)) || return 1
      pg_wait "$((deadline - SECONDS))" 'both verification receipts committed by the worker' \
        pg_invitation_verification_acknowledged "$sql" "$run"
      ;;
    legacy)
      ((SECONDS < deadline)) || return 1
      invitation_sql_timeout="$((deadline - SECONDS))s" pg_invitation_legacy_retention_witness "$sql" "$run"
      ;;
    absent) ;;
    *) return 1 ;;
  esac
)


pg_invitation_restored_witness() {
  local sql=$1 home=$2 owner=$3 home_generation=$4 held=$5 witness=$6
  local coordinates user personal project member result
  [[ $home =~ ^acc[a-z0-9]{17}$ && $owner =~ ^usr[a-z0-9]{17}$ &&
    $home_generation =~ ^[1-9][0-9]{0,19}$ && $held =~ ^[0-9]+:[0-9]+:([0-9]+(,[0-9]+)*)?$ ]] || return 1
  coordinates=$(jq -ser 'select(length == 1) | .[0] |
    select(type == "array" and length == 4 and all(.[]; type == "string")) | @tsv' <<< "$witness") || return
  IFS=$'\t' read -r user personal project member <<< "$coordinates"
  [[ $user =~ ^usr[a-z0-9]{17}$ && $user != "$owner" &&
    $personal =~ ^acc[a-z0-9]{17}$ && $personal != "$home" &&
    $project =~ ^prj[a-z0-9]{17}$ && $member =~ ^mbr-[0-9a-z]{17}$ ]] || return 1
  # Match the seven journal keys to the observed resources. The home token
  # came from the backup. Compare it as text, with no local visibility test.
  # Only the confirmation's xid8 belongs between these two local snapshots.
  result=$("$sql" "
    WITH snapshots AS MATERIALIZED (
      SELECT '$held'::pg_snapshot AS held,pg_current_snapshot() AS observed
    )
    SELECT count(*)=1
    FROM ONLY kaname_reconcile.binding_invite_confirmation_delta d
    JOIN ONLY kaname.authority_binding_epoch root ON root.scope='' AND root.generation=d.generation
      AND root.revision>=d.revision
    JOIN ONLY kaname.authority_binding_epoch home ON home.scope='$home' AND home.generation=d.home_generation
      AND home.revision>=d.home_revision
    JOIN ONLY kaname.authority_binding_epoch birth ON birth.scope='$personal' AND birth.generation=d.event_xid::text
      AND birth.revision>=d.account_revision
    JOIN ONLY kaname.accounts a ON a.id=birth.scope AND a.owner_user_id='$user'
    JOIN ONLY kaname.projects p ON p.id='$project' AND p.account_id=a.id AND p.name='default'
    JOIN ONLY kaname.users u ON u.id='$user' AND u.account_id=home.scope
      AND u.invite_status='ACTIVE' AND u.invited_by='$owner' AND isfinite(u.email_verified_at)
    JOIN ONLY kaname.memberships m ON m.id='$member' AND m.account_id=home.scope AND m.user_id=u.id
      AND m.state='ACTIVE' AND m.invited_by='$owner'
    JOIN ONLY kaname.access_bindings own ON own.id=d.keys[4] AND own.subject_type='user'
      AND own.subject_id=u.id AND own.resource_type='account' AND own.resource_id=a.id
      AND own.role_id='rol72122ce96bfec66e2' AND own.status='ACTIVE' AND own.deletion_protection
    JOIN ONLY kaname.access_bindings admin ON admin.id=d.keys[5] AND admin.subject_type='user'
      AND admin.subject_id=u.id AND admin.resource_type='project' AND admin.resource_id=p.id
      AND admin.role_id='rol21232f297a57a5a74' AND admin.status='ACTIVE'
    CROSS JOIN snapshots s
    WHERE d.keys=ARRAY[u.id,a.id,p.id,own.id,admin.id,home.scope,m.id]
      AND d.home_generation='$home_generation'
      AND d.revision-d.previous_revision=2 AND d.home_revision-d.home_previous_revision=1
      AND d.account_revision=10 AND d.slot=mod(d.event_xid::text::numeric,4096)::integer
      AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid
      AND d.event_xid>=pg_snapshot_xmin(s.held) AND d.event_xid<pg_snapshot_xmax(s.observed)
      AND NOT pg_visible_in_snapshot(d.event_xid,s.held)
      AND pg_visible_in_snapshot(d.event_xid,s.observed);") || return
  test "$result" = t
}


pg_invitation_restored_account() {
  local pod=$1 pki=$2 sql=$3 original home owner home_generation held witness
  original=$(jq -ser 'select(length == 1) | .[0] |
    [.keys[1], .keys[0], .event_xid] | select(all(.[]; type == "string")) | @tsv' \
    "$work/pg-external-account-create") || return
  IFS=$'\t' read -r home owner home_generation <<< "$original"
  held=$("$sql" 'SELECT pg_current_snapshot()::text;') || return
  witness=$(pg_invitation_journey "$pod" "$pod" "$pki" "$sql" absent restored-account "$home" "$owner") || return
  pg_invitation_restored_witness "$sql" "$home" "$owner" "$home_generation" "$held" "$witness" || {
    printf 'Fresh logical restore did not contain the exact locally committed invitation confirmation\n' >&2
    return 1
  }
}


pg_invitation_cleanup() {
  local stage pid tool_deleted=false
  if [[ -n $invitation_primary ]]; then
    for stage in commit up-init upgrade busy init return-auth next-init; do
      pg_invitation_release "$stage" 2>/dev/null || true
    done
  fi
  if [[ -n $invitation_up_pid ]]; then
    wait "$invitation_up_pid" 2>/dev/null || true
  fi
  for pid in "${invitation_lock_pids[@]}"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  if [[ -n $invitation_tool_pod ]] &&
    kn delete "pod/$invitation_tool_pod" --ignore-not-found --timeout=20s >/dev/null 2>&1; then
    tool_deleted=true
  fi
  if [[ $invitation_barrier_active == true && $tool_deleted == true ]]; then
    pg_invitation_commit_barrier_remove 2>/dev/null || true
  fi
  cleanup_forwards
  if [[ -n $invitation_dir ]]; then rm -rf -- "$invitation_dir"; fi
}

pg_invitation_return_waiting() {
  pg_invitation_initializer "$1" "$pg_lock_key" false || return
  # No superseded current initializer, including a terminating Pod, can acquire
  # INIT once the guard is lifted.
  pg_mixed_image_pods "$invitation_uid" "${rollback_image:-$product_image}" | jq -e '
    (.items | length > 0) and all(.items[];
      any(.status.initContainerStatuses[]?;
        .name == "initialize-db" and .state.terminated.exitCode == 0))' >/dev/null
}

pg_verify_invitation_upgrade() (
  [[ $scenario == cnpg ]]
  assert_kind_context
  local old_image=${KANAME_INVITATION_PRODUCT_IMAGE:?} old_sha=${KANAME_INVITATION_PRODUCT_SHA:?}
  [[ $old_sha == "$pg_invitation_previous" && $old_sha != "$revision" && $old_image == "kaname:$old_sha" ]]
  local current_versions previous_versions invitation_versions registration_versions carrier_versions retention_versions role_output_versions
  local previous_history invitation_history registration_history carrier_history retention_history role_output_history current_history
  local previous_catalog current_catalog
  local previous_registration current_registration previous_carrier current_carrier
  local previous_role_outputs='' current_role_outputs=''
  local binding_confirmation='' fresh_binding_confirmation repeat_binding_confirmation
  local binding_confirmation_version_field='' binding_confirmation_restored_field=''
  local binding_certificate_version_field='' binding_certificate_restored_field=''
  local binding_certificate='' prior_certificate='' head_certificate='' fresh_certificate
  local transition_history transition_confirmation transition_certificate_previous transition_certificate
  local current_schema current_count suite_count retention_before_down=absent retention_after_down=absent
  local rollback_counts down_counts
  local operation_protocol='' operation_review='' repeat_operation_protocol suffix_reference=''
  local retention_version_field='' retention_restored_field='' role_output_version_field='' role_output_restored_field=''
  local new_pod old_peer peer_process peer_port new_process new_port debt identity
  local first_image_id second_image_id fresh_catalog pg_invitation_name
  local rollback_image=$product_image rollback_sha=$revision rollback_image_id up_image=$product_image
  local operation_up_fields='' operation_down_fields=''
  local empty_account_oids='' empty_account_up_fields='' empty_account_down_fields=''
  local -a invitation_old_pods invitation_old_processes invitation_old_ports
  # Keep cleanup state in the subshell so the EXIT trap also has it on failure.
  # shellcheck disable=SC2034 # forward and cleanup_forwards use this array.
  forwards=()
  invitation_lock_pids=()
  invitation_run=$(openssl rand -hex 6)
  pg_invitation_name=$(pg_invitation_installation_name "$invitation_run")
  invitation_primary='' invitation_dir='' invitation_tool_pod=''
  invitation_up_pid='' invitation_barrier_active=false
  trap pg_invitation_cleanup EXIT
  trap 'printf "Invitation transition failed at line %d after %ds\n" "$LINENO" "$SECONDS" >&2' ERR
  umask 077
  invitation_dir=$(mktemp -d "$work/pg-invitation.XXXXXXXX")
  current_versions=$(pg_invitation_versions "$revision")
  pg_invitation_verify_versions "$current_versions"
  previous_versions=$(head -n 198 <<< "$current_versions")
  invitation_versions=$(head -n 199 <<< "$current_versions")
  registration_versions=$(head -n 200 <<< "$current_versions")
  carrier_versions=$(head -n 201 <<< "$current_versions")
  current_schema=${current_versions##*$'\n'}
  if (( current_schema >= pg_invitation_operation )); then
    up_image=$(pg_operation_previous_image)
  fi
  current_count=$(wc -l <<< "$current_versions")
  suite_count=$((current_count - 166))
  rollback_counts=$(seq -s, 198 "$current_count")
  down_counts=$(seq -s, "$current_count" -1 198)
  if (( current_schema >= pg_invitation_retention )); then
    retention_versions=$(head -n 202 <<< "$current_versions")
    retention_before_down=current
    retention_after_down=legacy
    retention_version_field=" retention_version=$pg_invitation_retention"
  fi
  if (( current_schema >= pg_invitation_role_output )); then
    role_output_versions=$(head -n 203 <<< "$current_versions")
    role_output_version_field=" role_output_version=$pg_invitation_role_output"
  fi
  pg_invitation_create_installation "$old_image" "$old_sha"
  first_image_id=$(kn get "kanameinstallation/$pg_invitation_name" -o 'jsonpath={.status.image}')
  pg_invitation_applied "$previous_versions"
  previous_history=$(pg_invitation_history)
  previous_catalog=$(pg_invitation_catalog pg_invitation_admin)
  pg_invitation_catalog_matches "$pg_invitation_before" <<< "$previous_catalog"
  previous_registration=$(pg_invitation_registration_catalog pg_invitation_admin)
  jq -e 'keys | length==3 and all(.[]; endswith("_v1"))' <<< "$previous_registration" >/dev/null
  previous_carrier=$(pg_invitation_carrier_catalog pg_invitation_admin)
  pg_invitation_carrier_catalog_matches "$pg_invitation_before" <<< "$previous_carrier"
  pg_invitation_retention_catalog_matches absent pg_invitation_admin
  identity=$(pg_invitation_identity)
  pg_invitation_seed_debt
  debt=$(pg_invitation_debt)
  pg_invitation_prepare_tls "$pg_invitation_name" "$invitation_dir/pki"
  pg_invitation_capture_old "$old_image"
  pg_wait 25 "both original 198 replicas ready on $pg_invitation_before" pg_invitation_probe_old 200

  invitation_tool_pod="$pg_invitation_name-migrator"
  pg_invitation_migrator_pod
  pg_invitation_lock_start up-init "$pg_lock_key" "$pg_lock_namespace"
  pg_wait 20 'the INIT barrier for targeted Up' pg_invitation_lock_state up-init "$pg_lock_key" "$pg_lock_namespace" true
  invitation_barrier_active=true
  pg_invitation_commit_barrier_install
  pg_invitation_lock_start commit "$pg_invitation_commit_key" "$pg_lock_namespace"
  pg_wait 20 'the I04 commit barrier' pg_invitation_lock_state commit "$pg_invitation_commit_key" "$pg_lock_namespace" true
  pg_invitation_migrate up "$pg_invitation_after" 120s &
  invitation_up_pid=$!
  pg_invitation_observe_commit
  if wait "$invitation_up_pid"; then
    printf 'Invitation Up succeeded after its COMMIT was canceled\n' >&2
    return 1
  fi
  invitation_up_pid=''
  if ! pg_invitation_up_canceled "$invitation_dir/up.log"; then
    printf 'Invitation Up did not return the expected 57014 COMMIT cancellation\n' >&2
    return 1
  fi
  pg_invitation_lock_state commit "$pg_invitation_commit_key" "$pg_lock_namespace" true
  pg_invitation_probe_old 200
  pg_invitation_preserved "$previous_history" "$previous_catalog" "$previous_registration" "$previous_carrier"
  pg_invitation_release commit
  pg_invitation_commit_barrier_remove
  invitation_barrier_active=false
  stamp "I04 Kind cnpg invitation rollback revision=$revision previous=$old_sha migrations=198 canceled_version=$pg_invitation_after pre_commit_ready=200 canceled_ready=200 live=200 same_process=true catalog_ledger_debt_unchanged=true"

  # Commit and observe the original invitation boundary with both original
  # processes still running, before the initializer can apply registration DDL.
  pg_invitation_migrate up "$pg_invitation_after" 120s
  pg_invitation_lock_state up-init "$pg_lock_key" "$pg_lock_namespace" true
  pg_invitation_applied "$invitation_versions"
  invitation_history=$(pg_invitation_history)
  test "$(jq -c --argjson version "$pg_invitation_before" 'map(select(.version_id <= $version))' <<< "$invitation_history")" = "$previous_history"
  pg_wait 35 "both original replicas refusing $pg_invitation_after and leaving ready endpoints" pg_invitation_probe_old 503
  current_catalog=$(pg_invitation_catalog pg_invitation_admin)
  pg_invitation_catalog_matches "$pg_invitation_after" <<< "$current_catalog"
  test "$(jq -cS 'map_values(del(.body))' <<< "$current_catalog")" = "$(jq -cS 'map_values(del(.body))' <<< "$previous_catalog")"
  pg_invitation_preserved "$invitation_history" "$current_catalog" "$previous_registration" "$previous_carrier"

  pg_invitation_lock_start upgrade "$pg_mixed_authority_key" "$pg_lock_namespace"
  pg_wait 20 'the post-migration AUTH barrier' pg_invitation_lock_state upgrade "$pg_mixed_authority_key" "$pg_lock_namespace" true
  pg_invitation_patch_image "$up_image"
  pg_wait 90 'the initializer waiting for targeted Up to finish' pg_invitation_initializer "$up_image" "$pg_lock_key" false
  pg_invitation_preserved "$invitation_history" "$current_catalog" "$previous_registration" "$previous_carrier"
  # Observe the published registration boundary while INIT is still held.
  # Release it only when the initializer can apply the candidate head alone.
  pg_invitation_migrate up "$pg_invitation_registration" 120s
  pg_invitation_applied "$registration_versions"
  registration_history=$(pg_invitation_history)
  test "$(jq -c --argjson version "$pg_invitation_after" 'map(select(.version_id <= $version))' <<< "$registration_history")" = "$invitation_history"
  current_registration=$(pg_invitation_registration_catalog pg_invitation_admin)
  jq -e --argjson previous "$previous_registration" '
    (length==6) and (with_entries(select(.key | endswith("_v1"))) == $previous)
  ' <<< "$current_registration" >/dev/null
  pg_invitation_preserved "$registration_history" "$current_catalog" "$current_registration" "$previous_carrier"

  if [[ $retention_before_down == current ]]; then
    pg_invitation_migrate up "$pg_invitation_carrier" 120s
    pg_invitation_applied "$carrier_versions"
    carrier_history=$(pg_invitation_history)
    current_carrier=$(pg_invitation_carrier_catalog pg_invitation_admin)
    pg_invitation_preserved "$carrier_history" "$current_catalog" "$current_registration" "$current_carrier"
  fi
  if (( current_schema >= pg_invitation_role_output )); then
    pg_invitation_migrate up "$pg_invitation_retention" 120s
    pg_invitation_applied "$retention_versions"
    retention_history=$(pg_invitation_history)
    previous_role_outputs=$(pg_invitation_role_output_catalog pg_invitation_admin)
    pg_invitation_role_output_catalog_matches "$pg_invitation_retention" <<< "$previous_role_outputs"
    pg_invitation_preserved "$retention_history" "$current_catalog" "$current_registration" "$current_carrier" current "$previous_role_outputs"

    pg_invitation_migrate up "$pg_invitation_role_output" 120s
    pg_invitation_applied "$role_output_versions"
    role_output_history=$(pg_invitation_history)
    test "$(jq -c --argjson version "$pg_invitation_retention" 'map(select(.version_id <= $version))' <<< "$role_output_history")" = "$retention_history"
    current_role_outputs=$(pg_invitation_role_output_catalog pg_invitation_admin)
    pg_invitation_role_output_catalog_matches "$pg_invitation_role_output" <<< "$current_role_outputs"
    test "$(jq -cS '._authority_role_gen1_outputs_v1 | del(.body)' <<< "$current_role_outputs")" = \
      "$(jq -cS '._authority_role_gen1_outputs_v1 | del(.body)' <<< "$previous_role_outputs")"
    pg_invitation_preserved "$role_output_history" "$current_catalog" "$current_registration" "$current_carrier" current "$current_role_outputs"
    pg_invitation_up_binding_suffix "$current_versions" "$role_output_history" "$current_registration" "$current_carrier" "$current_role_outputs"
  fi
  if (( current_schema >= pg_invitation_operation )); then
    pg_operation_start_upgrade "$up_image"
  fi
  pg_invitation_release up-init
  pg_wait 130 "the committed $current_schema migration and waiting initializer" pg_invitation_initializer "$product_image" "$pg_mixed_authority_key" false
  pg_invitation_applied "$current_versions"
  current_history=$(pg_invitation_history)
  if (( current_schema >= pg_invitation_operation )); then
    operation_protocol=$(pg_invitation_operation_protocol true)
    pg_wait 35 'both original 207 processes withdrawn after operation execution is installed' pg_invitation_probe_old 503
    operation_up_fields=" operation_previous=$pg_operation_previous operation_canceled=57014 operation_same_process=2 operation_ready=200,200,503 operation_live=200 operation_endpoints=0"
    operation_review=true
  fi
  if [[ $current_schema == "$pg_invitation_carrier" ]]; then
    carrier_history=$current_history
    current_carrier=$(pg_invitation_carrier_catalog pg_invitation_admin)
  elif [[ $current_schema == "$pg_invitation_retention" ]]; then
    retention_history=$current_history
  fi
  test "$(jq -c --argjson version "$pg_invitation_registration" 'map(select(.version_id <= $version))' <<< "$carrier_history")" = "$registration_history"
  test "$(jq -c --argjson version "$pg_invitation_carrier" 'map(select(.version_id <= $version))' <<< "$current_history")" = "$carrier_history"
  if [[ $retention_before_down == current ]]; then
    test "$(jq -c --argjson version "$pg_invitation_retention" 'map(select(.version_id <= $version))' <<< "$current_history")" = "$retention_history"
  fi
  if (( current_schema >= pg_invitation_role_output )); then
    test "$(jq -c --argjson version "$pg_invitation_role_output" 'map(select(.version_id <= $version))' <<< "$current_history")" = "$role_output_history"
    test "$(jq -c --argjson version "$(jq -er '.[-1].version_id' <<< "$transition_history")" \
      'map(select(.version_id <= $version))' <<< "$current_history")" = "$transition_history"
    pg_invitation_role_output_snapshot_matches "$current_schema" "$current_role_outputs" pg_admin true
  fi
  pg_invitation_carrier_catalog_matches "$pg_invitation_carrier" <<< "$current_carrier"
  test "$(jq -cS 'map_values(del(.body))' <<< "$current_carrier")" = "$(jq -cS 'map_values(del(.body))' <<< "$previous_carrier")"
  fresh_catalog=$(pg_invitation_catalog pg_admin)
  test "$(jq -cS 'map_values(del(.oid))' <<< "$current_catalog")" = "$(jq -cS 'map_values(del(.oid))' <<< "$fresh_catalog")"
  pg_invitation_registration_snapshot_matches registration "$current_schema" "$current_registration" pg_admin true
  pg_invitation_retention_catalog_matches "$retention_before_down" pg_admin
  pg_invitation_registration_snapshot_matches carrier "$current_schema" "$current_carrier" pg_admin true
  if (( current_schema >= pg_invitation_operation )); then
    pg_invitation_operation_suffix_catalog_matches "$current_schema" pg_invitation_admin capture
    pg_invitation_operation_suffix_catalog_matches "$current_schema" pg_admin fresh
  fi
  pg_invitation_preserved "$current_history" "$current_catalog" "$current_registration" "$current_carrier" "$retention_before_down" "$current_role_outputs" "$operation_review"
  if (( current_schema >= pg_invitation_binding_confirmation )); then
    binding_confirmation=$(pg_invitation_confirmation_catalog "$current_schema" pg_invitation_admin)
    test "$binding_confirmation" = "$transition_confirmation"
    fresh_binding_confirmation=$(pg_invitation_confirmation_catalog "$current_schema" pg_admin)
    pg_invitation_confirmation_catalog_reapplied "$binding_confirmation" "$fresh_binding_confirmation"
    binding_certificate=$transition_certificate
    prior_certificate=$transition_certificate_previous
    head_certificate=$(pg_invitation_certificate_catalog_at_head "$current_schema" "${binding_certificate:-$prior_certificate}" pg_invitation_admin)
    fresh_certificate=$(pg_invitation_certificate_catalog "$current_schema" pg_admin)
    test "$(jq -cS 'map_values(del(.oid))' <<< "$head_certificate")" = \
      "$(jq -cS 'map_values(del(.oid))' <<< "$fresh_certificate")"
    binding_confirmation_version_field=" binding_confirmation_version=$pg_invitation_binding_confirmation"
  fi
  if (( current_schema >= pg_invitation_binding_certificate )); then
    binding_certificate_version_field=" binding_certificate_version=$pg_invitation_binding_certificate"
  fi
  pg_invitation_lock_state upgrade "$pg_mixed_authority_key" "$pg_lock_namespace" true
  pg_invitation_release upgrade
  if (( current_schema >= pg_invitation_operation )); then
    pg_invitation_confirm_operation "$up_image" "$operation_protocol"
  fi
  pg_invitation_rollout "$product_image" "$revision"
  if (( current_schema >= pg_invitation_operation )); then
    test "$(pg_invitation_operation_protocol false)" = "$operation_protocol"
    operation_review=false
  fi
  second_image_id=$(kn get "kanameinstallation/$pg_invitation_name" -o 'jsonpath={.status.image}')
  [[ -n $first_image_id && -n $second_image_id && $first_image_id != "$second_image_id" ]]
  rollback_image_id=$second_image_id
  pg_wait 75 'the old image to retire after Up' pg_mixed_image_retired "$invitation_uid" "$old_image"
  new_pod=$(pg_mixed_ready_pod "$invitation_uid" "$product_image" | jq -er '.items[0].metadata.name')
  new_process=$(pg_invitation_process "$new_pod")
  forward "pod/$new_pod" 9095
  new_port=$forward_port
  pg_wait 25 'the current process serving after full Up' pg_invitation_probe "$new_pod" "$new_process" "$new_port" 200
  pg_invitation_journey "$new_pod" "$new_pod" "$invitation_dir/pki" pg_invitation_admin "$retention_before_down"
  pg_invitation_preserved "$current_history" "$current_catalog" "$current_registration" "$current_carrier" "$retention_before_down" "$current_role_outputs" "$operation_review"
  if (( current_schema >= pg_invitation_empty_account )); then
    empty_account_oids=$(pg_invitation_empty_account_catalog "$current_schema" pg_invitation_admin)
    pg_invitation_empty_account_catalog "$current_schema" pg_admin >/dev/null
    empty_account_up_fields=" binding_empty_account_version=$pg_invitation_empty_account binding_empty_account_acl=true"
  fi
  local projection_oids='' projection_up_fields='' projection_down_fields=''
  if (( current_schema >= pg_invitation_projection )); then
    projection_oids=$(pg_invitation_projection_catalog "$current_schema" pg_invitation_admin)
    pg_invitation_projection_catalog "$current_schema" pg_admin >/dev/null
    projection_up_fields=" binding_projection_version=$pg_invitation_projection binding_projection_acl=true"
  fi
  local target_project_oids='' target_project_up_fields='' target_project_down_fields=''
  if (( current_schema == pg_invitation_target_project )); then
    target_project_oids=$(pg_invitation_target_project_catalog "$current_schema" pg_invitation_admin)
    pg_invitation_target_project_catalog "$current_schema" pg_admin >/dev/null
    target_project_up_fields=" binding_target_project_version=$current_schema binding_target_project_acl=true"
  fi
  stamp "I04 Kind cnpg invitation rollout revision=$revision previous=$old_sha migrations=$current_count suite_migrations=$suite_count invitation_version=$pg_invitation_after registration_version=$pg_invitation_registration carrier_version=$pg_invitation_carrier$retention_version_field$role_output_version_field$binding_confirmation_version_field$binding_certificate_version_field schema_version=$current_schema old_ready=503 old_live=200 old_endpoint=false new_ready=200 activation=true project_create=true$operation_up_fields$empty_account_up_fields$projection_up_fields$target_project_up_fields"

  pg_invitation_lock_start init "$pg_lock_key" "$pg_lock_namespace"
  pg_wait 20 'the INIT barrier for Down' pg_invitation_lock_state init "$pg_lock_key" "$pg_lock_namespace" true
  if (( current_schema >= pg_invitation_operation )); then
    pg_operation_begin_down
  else
    kn patch "kanameinstallation/$pg_invitation_name" --type=merge -p '{"spec":{"restartToken":"invitation-before-down"}}' >/dev/null
    pg_wait 90 'the current initializer attempting to take INIT' pg_invitation_initializer "$product_image" "$pg_lock_key" false
  fi

  if (( current_schema >= pg_invitation_role_output )); then
    pg_invitation_down_suffix "$current_versions" "$current_history" "$current_registration" \
      "$current_carrier" "$current_role_outputs" "$pg_invitation_before" "$binding_confirmation" \
      "$binding_certificate" "$prior_certificate" "$head_certificate"
    if (( current_schema >= pg_invitation_operation )); then
      test "$rollback_image" = "$up_image"
      new_pod=${invitation_old_pods[0]}
      new_process=${invitation_old_processes[0]}
      new_port=${invitation_old_ports[0]}
      operation_down_fields=" operation_previous=$rollback_sha operation_down_ready=503 operation_down_live=200 operation_down_worker=down operation_down_endpoints=0 operation_return_ready=2"
    fi
    pg_invitation_down_step "${pg_invitation_role_output}_role_output_reservation" "$pg_invitation_retention" \
      "$role_output_history" "$current_registration" "$current_carrier" "$pg_invitation_retention" current "$current_role_outputs"
    pg_invitation_applied "$retention_versions"
    pg_invitation_preserved "$retention_history" "$current_catalog" "$current_registration" "$current_carrier" current "$previous_role_outputs"
    pg_wait 25 "the same compatible process serving after Down to $pg_invitation_retention" \
      pg_invitation_probe "$new_pod" "$new_process" "$new_port" 200
  fi
  if [[ $retention_before_down == current ]]; then
    pg_invitation_down_step "${pg_invitation_retention}_bearer_letter_retention" "$pg_invitation_carrier" \
      "$retention_history" "$current_registration" "$current_carrier" "$pg_invitation_before" current
    pg_invitation_applied "$carrier_versions"
    pg_invitation_preserved "$carrier_history" "$current_catalog" "$current_registration" "$current_carrier" "$retention_after_down"
    pg_wait 25 "the same compatible process serving after Down to $pg_invitation_carrier" \
      pg_invitation_probe "$new_pod" "$new_process" "$new_port" 200
    pg_invitation_lock_state init "$pg_lock_key" "$pg_lock_namespace" true
  fi
  pg_invitation_down_step "${pg_invitation_carrier}_registration_carrier" "$pg_invitation_registration" \
    "$carrier_history" "$current_registration" "$current_carrier" "$pg_invitation_registration" "$retention_after_down"
  pg_invitation_applied "$registration_versions"
  pg_invitation_preserved "$registration_history" "$current_catalog" "$current_registration" "$previous_carrier" "$retention_after_down"
  pg_wait 25 "the same compatible process serving after Down to $pg_invitation_registration" \
    pg_invitation_probe "$new_pod" "$new_process" "$new_port" 200
  pg_invitation_lock_state init "$pg_lock_key" "$pg_lock_namespace" true

  pg_invitation_down_step "${pg_invitation_registration}_registration_order" "$pg_invitation_after" \
    "$registration_history" "$current_registration" "$previous_carrier" "$pg_invitation_before" "$retention_after_down"
  pg_invitation_applied "$invitation_versions"
  pg_invitation_preserved "$invitation_history" "$current_catalog" "$previous_registration" "$previous_carrier" "$retention_after_down"
  pg_wait 25 "the same compatible process serving after Down to $pg_invitation_after" \
    pg_invitation_probe "$new_pod" "$new_process" "$new_port" 200

  pg_invitation_down_step "${pg_invitation_after}_invitation_delivery" "$pg_invitation_before" \
    "$invitation_history" "$previous_registration" "$previous_carrier" "$pg_invitation_before" "$retention_after_down"
  pg_invitation_applied "$previous_versions"
  pg_invitation_preserved "$previous_history" "$previous_catalog" "$previous_registration" "$previous_carrier" "$retention_after_down"

  # Replace the waiting current initializer before releasing INIT. Queue a second
  # INIT holder after the first 198 initializer takes the advisory lock
  # and reaches AUTH. This holds the Deployment in the ready mixed pair.
  pg_invitation_lock_start return-auth "$pg_mixed_authority_key" "$pg_lock_namespace"
  pg_wait 20 "the AUTH barrier for return on $pg_invitation_before" pg_invitation_lock_state return-auth "$pg_mixed_authority_key" "$pg_lock_namespace" true
  pg_invitation_patch_image "$old_image"
  pg_wait 90 'the compatible 198 initializer alone waiting for INIT' pg_invitation_return_waiting "$old_image"
  pg_invitation_release init
  pg_wait 90 "the first 198 initializer past migration on $pg_invitation_before" pg_invitation_initializer "$old_image" "$pg_mixed_authority_key" false
  pg_invitation_applied "$previous_versions"
  pg_invitation_retention_catalog_matches "$retention_after_down" pg_invitation_admin
  pg_invitation_lock_start next-init "$pg_lock_key" "$pg_lock_namespace"
  pg_wait 20 'the second INIT barrier queued behind the 198 initializer' pg_invitation_lock_state next-init "$pg_lock_key" "$pg_lock_namespace" false
  pg_invitation_release return-auth
  pg_wait 90 "both product images ready together on $pg_invitation_before" pg_mixed_ready_pair "$invitation_uid" "$old_image" "$rollback_image"
  pg_wait 90 'the second 198 initializer held after db-check' pg_invitation_initializer "$old_image" "$pg_lock_key" false
  old_peer=$(pg_mixed_ready_pod "$invitation_uid" "$old_image")
  new_pod=$(pg_mixed_ready_pod "$invitation_uid" "$rollback_image")
  pg_mixed_assert_pods "$old_image" 1 "$old_peer" "$first_image_id" "$old_sha" "$pg_invitation_name"
  pg_mixed_assert_pods "$rollback_image" 1 "$new_pod" "$rollback_image_id" "$rollback_sha" "$pg_invitation_name"
  old_peer=$(jq -er '.items[0].metadata.name' <<< "$old_peer")
  new_pod=$(jq -er '.items[0].metadata.name' <<< "$new_pod")
  peer_process=$(pg_invitation_process "$old_peer")
  new_process=$(pg_invitation_process "$new_pod")
  forward "pod/$old_peer" 9095; peer_port=$forward_port
  forward "pod/$new_pod" 9095; new_port=$forward_port
  pg_wait 25 'the ready 198 endpoints after Down' pg_invitation_probe "$old_peer" "$peer_process" "$peer_port" 200
  pg_invitation_probe "$new_pod" "$new_process" "$new_port" 200
  pg_invitation_journey "$old_peer" "$new_pod" "$invitation_dir/pki" pg_invitation_admin "$retention_after_down"
  pg_invitation_probe "$old_peer" "$peer_process" "$peer_port" 200
  pg_invitation_probe "$new_pod" "$new_process" "$new_port" 200
  pg_invitation_lock_state next-init "$pg_lock_key" "$pg_lock_namespace" true
  pg_invitation_applied "$previous_versions"
  pg_invitation_preserved "$previous_history" "$previous_catalog" "$previous_registration" "$previous_carrier" "$retention_after_down"
  pg_invitation_release next-init
  pg_invitation_rollout "$old_image" "$old_sha"
  pg_wait 75 "the current API pods to retire on $pg_invitation_before" pg_mixed_image_retired "$invitation_uid" "$rollback_image"

  if (( current_schema >= pg_invitation_role_output )); then
    pg_invitation_lock_start up-init "$pg_lock_key" "$pg_lock_namespace"
    pg_wait 20 'the INIT barrier for repeat Up' pg_invitation_lock_state up-init "$pg_lock_key" "$pg_lock_namespace" true
  fi
  pg_invitation_patch_image "$product_image"
  if (( current_schema >= pg_invitation_role_output )); then
    pg_wait 90 'the returning current initializer waiting for repeat Up' \
      pg_invitation_initializer "$product_image" "$pg_lock_key" false
    pg_invitation_migrate up "$pg_invitation_retention" 120s
    pg_invitation_applied "$retention_versions"
    local repeat_retention_history repeat_registration
    repeat_retention_history=$(pg_invitation_history)
    repeat_registration=$(pg_invitation_registration_catalog pg_invitation_admin)
    test "$(jq -c --argjson version "$pg_invitation_before" 'map(select(.version_id <= $version))' <<< "$repeat_retention_history")" = "$previous_history"
    test "$(jq -cS 'map_values(del(.oid))' <<< "$repeat_registration")" = \
      "$(jq -cS 'map_values(del(.oid))' <<< "$current_registration")"
    pg_invitation_preserved "$repeat_retention_history" "$current_catalog" "$repeat_registration" \
      "$current_carrier" current "$previous_role_outputs"

    pg_invitation_migrate up "$pg_invitation_role_output" 120s
    pg_invitation_applied "$role_output_versions"
    local repeat_role_output_history repeat_role_outputs
    repeat_role_output_history=$(pg_invitation_history)
    test "$(jq -c --argjson version "$pg_invitation_retention" 'map(select(.version_id <= $version))' <<< "$repeat_role_output_history")" = "$repeat_retention_history"
    repeat_role_outputs=$(pg_invitation_role_output_catalog pg_invitation_admin)
    pg_invitation_role_output_reapplied "$repeat_role_outputs" "$current_role_outputs"
    pg_invitation_preserved "$repeat_role_output_history" "$current_catalog" "$repeat_registration" \
      "$current_carrier" current "$repeat_role_outputs"
    pg_invitation_up_binding_suffix "$current_versions" "$repeat_role_output_history" "$repeat_registration" "$current_carrier" "$repeat_role_outputs"
    if (( current_schema >= pg_invitation_operation )); then
      pg_invitation_lock_start upgrade "$pg_mixed_authority_key" "$pg_lock_namespace"
      pg_wait 20 'the AUTH barrier for repeat Up' pg_invitation_lock_state upgrade "$pg_mixed_authority_key" "$pg_lock_namespace" true
    fi
    pg_invitation_release up-init
  fi
  if (( current_schema >= pg_invitation_operation )); then
    pg_wait 130 'the committed operation migration and waiting initializer on repeat Up' \
      pg_invitation_initializer "$product_image" "$pg_mixed_authority_key" false
    pg_invitation_applied "$current_versions"
    test "$(pg_invitation_certificate_catalog_at_head "$current_schema" "$transition_certificate" pg_invitation_admin)" = "$head_certificate"
    repeat_operation_protocol=$(pg_invitation_operation_protocol true)
    jq -e --argjson original "$operation_protocol" '.epoch!=$original.epoch and .instance!=$original.instance' \
      <<< "$repeat_operation_protocol" >/dev/null
    pg_invitation_debt_matches true
    pg_invitation_release upgrade
    pg_invitation_confirm_operation "$old_image" "$repeat_operation_protocol"
  fi
  pg_invitation_rollout "$product_image" "$revision"
  if (( current_schema >= pg_invitation_operation )); then
    test "$(pg_invitation_operation_protocol false)" = "$repeat_operation_protocol"
  fi
  pg_wait 75 'the returning old image to retire after repeat Up' pg_mixed_image_retired "$invitation_uid" "$old_image"
  pg_invitation_applied "$current_versions"
  current_history=$(pg_invitation_history)
  test "$(jq -c --argjson version "$pg_invitation_before" 'map(select(.version_id <= $version))' <<< "$current_history")" = "$previous_history"
  test "$(pg_invitation_catalog pg_invitation_admin)" = "$current_catalog"
  pg_invitation_registration_snapshot_matches registration "$current_schema" "$current_registration" pg_invitation_admin true
  pg_invitation_registration_snapshot_matches carrier "$current_schema" "$current_carrier" pg_invitation_admin
  if (( current_schema >= pg_invitation_operation )); then
    pg_invitation_operation_suffix_catalog_matches "$current_schema" pg_invitation_admin reapply
  fi
  pg_invitation_retention_catalog_matches "$retention_before_down" pg_invitation_admin
  if (( current_schema >= pg_invitation_role_output )); then
    test "$(jq -c --argjson version "$pg_invitation_role_output" 'map(select(.version_id <= $version))' <<< "$current_history")" = "$repeat_role_output_history"
    test "$(jq -c --argjson version "$(jq -er '.[-1].version_id' <<< "$transition_history")" \
      'map(select(.version_id <= $version))' <<< "$current_history")" = "$transition_history"
    pg_invitation_role_output_snapshot_matches "$current_schema" "$repeat_role_outputs" pg_invitation_admin
    role_output_restored_field=' role_output_restored=true'
  fi
  if (( current_schema >= pg_invitation_binding_confirmation )); then
    repeat_binding_confirmation=$(pg_invitation_confirmation_catalog "$current_schema" pg_invitation_admin)
    test "$repeat_binding_confirmation" = "$transition_confirmation"
    pg_invitation_confirmation_catalog_reapplied "$repeat_binding_confirmation" "$binding_confirmation"
    test "$transition_certificate_previous" = "$prior_certificate"
    test "$transition_certificate" = "$binding_certificate"
    test "$(pg_invitation_certificate_catalog_at_head "$current_schema" "${transition_certificate:-$transition_certificate_previous}" pg_invitation_admin)" = "$head_certificate"
    binding_confirmation_restored_field=' binding_confirmation_removed=true binding_confirmation_restored=true'
  fi
  if (( current_schema >= pg_invitation_binding_certificate )); then
    binding_certificate_restored_field=' binding_certificate_reverted=true binding_certificate_restored=true'
  fi
  if (( current_schema >= pg_invitation_empty_account )); then
    local reapplied_empty_account_oids
    reapplied_empty_account_oids=$(pg_invitation_empty_account_catalog "$current_schema" pg_invitation_admin)
    pg_invitation_empty_account_recreated "$empty_account_oids" "$reapplied_empty_account_oids"
    empty_account_down_fields=' binding_empty_account_removed=true binding_empty_account_restored=true'
  fi
  if [[ $retention_before_down == current ]]; then retention_restored_field=' retention_restored=true legacy_retention_live_recovery=preserved'; fi
  pg_invitation_debt_matches "$operation_review"
  test "$(pg_invitation_identity)" = "$identity"
  assert_no_installation_jobs "$invitation_uid"
  kn delete "kanameinstallation/$pg_invitation_name" --timeout=2m >/dev/null
  if (( current_schema >= pg_invitation_projection )); then
    local reapplied_projection_oids
    reapplied_projection_oids=$(pg_invitation_projection_catalog "$current_schema" pg_invitation_admin)
    pg_invitation_projection_recreated "$projection_oids" "$reapplied_projection_oids"
    projection_down_fields=' binding_projection_removed=true binding_projection_restored=true'
  fi
  if [[ -n $target_project_oids ]]; then
    local reapplied_target_project_oids
    reapplied_target_project_oids=$(pg_invitation_target_project_catalog "$current_schema" pg_invitation_admin)
    pg_invitation_empty_account_recreated "$target_project_oids" "$reapplied_target_project_oids"
    target_project_down_fields=' binding_target_project_removed=true binding_target_project_restored=true'
  fi
  stamp "I04 Kind cnpg invitation down-up revision=$revision previous=$old_sha migrations=$rollback_counts down_migrations=$down_counts schema_version=$current_schema registration_removed=true carrier_restored=true$retention_restored_field$role_output_restored_field$binding_confirmation_restored_field$binding_certificate_restored_field intermediate_ready=200 busy=55P03 guarded_init=true old_ready=200 old_live=200 new_ready=200 mixed_activation=true project_create=true catalog_ledger_debt_preserved=true$operation_down_fields$empty_account_down_fields$projection_down_fields$target_project_down_fields"
)
