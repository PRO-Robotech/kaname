#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

pg_mixed_account_binding_grants() {
  local run=$1
  [[ $run =~ ^[0-9a-f]{12}$ ]] || return 1
  # Wait for real registration work to materialize the owner grant. The
  # first sweep can write; the later probes use the same settled binding.
  pg_admin "
    SELECT jsonb_build_object('binding',b.id,'account',a.id,'owner',u.id,
      'emitted',(SELECT jsonb_agg(to_jsonb(t) ORDER BY t.fga_user,t.relation,t.object,t.source,
                                               t.member_object_type,t.member_object_id)
                 FROM ONLY kaname.access_binding_emitted_tuples t WHERE t.binding_id=b.id),
      'members',(SELECT jsonb_agg(to_jsonb(m)-'created_at'-'updated_at' ORDER BY m.object_type,m.object_id,m.rule_fp)
                 FROM ONLY kaname.access_binding_target_members m WHERE m.binding_id=b.id))
    FROM ONLY kaname.users u
    JOIN ONLY kaname.accounts a ON a.id=u.account_id AND a.owner_user_id=u.id
    JOIN ONLY kaname.access_bindings b ON b.resource_type='account' AND b.resource_id=a.id
      AND b.subject_type='user' AND b.subject_id=u.id AND b.role_id='rol72122ce96bfec66e2'
      AND b.status='ACTIVE' AND b.expires_at IS NULL AND b.deletion_protection
      AND b.target='{\"allInScope\":true}'::jsonb
    JOIN ONLY kaname.binding_reconcile_work w ON w.binding_id=b.id AND w.completed>0
      AND (w.applied_generation>w.completed OR (w.applied_generation=w.completed AND w.applied_result='converged'))
    WHERE u.email='aa-$run-queue@kaname.example.test' AND u.invite_status='ACTIVE'
      AND (SELECT count(*)=1 AND bool_and((s.subject_type,s.subject_id,s.resource_type,s.resource_id)=('user',u.id,'account',a.id))
           FROM ONLY kaname.access_binding_subjects s WHERE s.binding_id=b.id)
      AND EXISTS (SELECT FROM ONLY kaname.access_binding_emitted_tuples t WHERE t.binding_id=b.id AND t.source='binding'
                  AND (t.fga_user,t.relation,t.object)=('user:'||u.id,'owner','account:'||a.id))
      AND (SELECT count(*)=1 AND bool_and(r.subject='user:'||u.id AND r.condition_name='')
           FROM ONLY kaname.relation_fact r WHERE (r.object_type,r.object_id,r.relation)=('account',a.id,'owner'));" 2>/dev/null |
    jq -cse 'select(length==1) | .[0] |
      select((.binding | test("\\Aacb[a-z0-9]{17}\\z")) and (.emitted | length>0) and (.members | length>0))'
}

pg_mixed_account_binding_request() {
  local binding=$1 prior=$2
  [[ $binding =~ ^acb[a-z0-9]{17}$ && $prior =~ ^(0|[1-9][0-9]{0,18})$ ]] || return 1
  # Publish only a generation. Keep the normal lease and backoff semantics.
  pg_admin "
    UPDATE ONLY kaname.binding_reconcile_work w SET requested=w.requested+1,
      queued_at=CASE WHEN w.completed=w.requested THEN statement_timestamp() ELSE w.queued_at END,
      available_at=CASE WHEN w.completed=w.requested THEN statement_timestamp()
        WHEN w.failures>0 THEN w.available_at ELSE least(w.available_at,statement_timestamp()) END
    WHERE w.binding_id='$binding' AND w.completed>=$prior::bigint
    RETURNING requested;" |
    jq -Rser 'split("\n") | map(select(length>0)) | select(length==1) | .[0] | select(test("\\A[1-9][0-9]{0,18}\\z"))'
}

pg_mixed_account_binding_receipt() {
  local binding=$1 requested=$2
  [[ $binding =~ ^acb[a-z0-9]{17}$ && $requested =~ ^[1-9][0-9]{0,18}$ ]] || return 1
  # A full pass may coalesce the request. Preserve both the submitted ticket
  # and the exact generation and worker of its one committed ACK.
  pg_admin "
    SELECT CASE WHEN count(*)=0 THEN '{\"status\":\"pending\"}'::jsonb
                WHEN count(*)<>1 OR NOT bool_and((c.xmin=o.xmin AND c.outcome='converged'
                  AND o.outcome=c.outcome AND NOT o.recovered AND o.queued_at<=c.claimed_at
                  AND c.completed_at>=c.claimed_at AND o.finished_at>=c.claimed_at
                  AND w.completed>=c.generation
                  AND (w.applied_generation>c.generation OR
                       (w.applied_generation=c.generation AND w.applied_result='converged'))
                  AND a->>'path'='accounts' AND NOT (a ?| ARRAY['conflict','failure','skipped_apply'])) IS TRUE)
                  THEN '{\"status\":\"invalid\"}'::jsonb
                ELSE jsonb_agg(jsonb_build_object(
                  'status','converged','requested','$requested','first_generation',c.first_generation::text,
                  'generation',c.generation::text,'worker',c.worker,'claimed_at',c.claimed_at,'completed_at',c.completed_at,
                  'elapsed_ns',a->'elapsed_ns','epoch_guard_ns',a->'staged'->'epoch_guard_ns',
                  'receipt_ns',a->'apply_phases'->'receipt_ns','commit_ns',a->'apply_phases'->'commit_ns',
                  'empty_account',CASE WHEN NOT (a ? 'empty_account') THEN 'legacy'
                    WHEN a->'empty_account'='true'::jsonb AND NOT ((a->'staged') ? 'rr_command_spool_ns')
                      AND a->'apply_phases'->'execute_commands_ns'='0'::jsonb THEN 'fast'
                    ELSE 'invalid' END))->0 END
    FROM ONLY kaname.binding_reconcile_completion c
    LEFT JOIN ONLY kaname.binding_reconcile_observation o
      ON (c.binding_id,c.generation,c.claimed_at,c.worker)=(o.binding_id,o.generation,o.claimed_at,o.worker)
    LEFT JOIN ONLY kaname.binding_reconcile_work w ON w.binding_id=c.binding_id
    CROSS JOIN LATERAL (SELECT o.attempts->-1 AS a) terminal
    WHERE c.binding_id='$binding' AND $requested::bigint BETWEEN c.first_generation AND c.generation;" |
    jq -csSe 'select(length==1) | .[0] | select(type=="object")'
}

pg_mixed_account_binding_workers() {
  local uid=$1 image=$2 sha=$3 image_id=$4 pod_evidence workers worker
  pod_evidence=$(pg_mixed_image_pods "$uid" "$image") && pg_mixed_assert_pods "$image" 2 "$pod_evidence" "$image_id" "$sha" || return
  workers=$(jq -cSe '
    [.items[] | select(.metadata.deletionTimestamp==null) |
      {key:.metadata.name,value:.metadata.uid}] | from_entries |
    select(length==2 and all(keys[]; test("\\A[a-z0-9-]+\\z")) and
      all(.[]; type=="string" and length>0) and ([.[]] | unique | length==2))
  ' <<< "$pod_evidence") || return
  while IFS= read -r worker; do pg_mixed_endpoint "$worker" || return; done < <(jq -r 'keys[]' <<< "$workers")
  printf '%s\n' "$workers"
}

pg_mixed_account_binding_read() {
  local uid=$1 image=$2 sha=$3 image_id=$4 binding=$5 prior=$6 phase=$7 previous_path=${8:-legacy}
  local path workers requested receipt started submitted deadline confirmed
  case "$phase" in
    previous_only|rollback) path=$previous_path ;;
    upgrade|restored) path=fast ;;
    *) return 1 ;;
  esac
  [[ $path == legacy || $path == fast ]] || return 1
  workers=$(pg_mixed_account_binding_workers "$uid" "$image" "$sha" "$image_id") || return
  started=$(pg_project_clock_ns) || return
  deadline=$((started+75000000000))
  requested=$(pg_mixed_account_binding_request "$binding" "$prior" 2>/dev/null) || return
  submitted=$(pg_project_clock_ns) || return
  confirmed=$submitted
  while (( confirmed <= deadline )); do
    receipt=$(pg_mixed_account_binding_receipt "$binding" "$requested" 2>/dev/null) || return
    [[ $receipt != '{"status":"pending"}' ]] && break
    sleep 0.5 || return
    confirmed=$(pg_project_clock_ns) || return
  done
  (( confirmed <= deadline )) || return 1
  jq -e --argjson workers "$workers" --arg path "$path" --arg requested "$requested" --arg prior "$prior" '
    def generation: type=="string" and test("\\A[1-9][0-9]{0,18}\\z");
    def order: [length,.];
    .status=="converged" and .empty_account==$path and .requested==$requested and
    ($requested | order)>($prior | order) and
    ([.first_generation,.generation] | all(.[]; generation)) and
    (.first_generation | order)<=($requested | order) and ($requested | order)<=(.generation | order) and
    (.worker | type=="string" and $workers[.]!=null) and
    ([.claimed_at,.completed_at] | all(.[]; type=="string" and length>0)) and
    ([.elapsed_ns,.epoch_guard_ns,.receipt_ns,.commit_ns] | all(.[]; type=="number" and .>=0))
  ' <<< "$receipt" >/dev/null || return
  [[ $(pg_mixed_account_binding_workers "$uid" "$image" "$sha" "$image_id") == "$workers" ]] || return 1
  confirmed=$(pg_project_clock_ns) || return
  (( confirmed <= deadline )) || return 1
  printf 'Account binding ACK phase=%s requested=%s generation=%s path=%s submitted_elapsed_ns=%s confirmed_elapsed_ns=%s\n' \
    "$phase" "$requested" "$(jq -r .generation <<< "$receipt")" "$path" \
    "$((submitted-started))" "$((confirmed-started))" >&2
  printf '%s\n' "$receipt"
}

pg_mixed_account_binding_preserved() {
  local run=$1 grants=$2 binding receipt requested actual
  shift 2
  [[ $grants == "$(pg_mixed_account_binding_grants "$run" 2>/dev/null)" ]] || return 1
  binding=$(jq -er '.binding' <<< "$grants") || return
  for receipt; do
    requested=$(jq -er '.requested' <<< "$receipt") || return
    actual=$(pg_mixed_account_binding_receipt "$binding" "$requested" 2>/dev/null) || return
    [[ $actual == "$receipt" ]] || return 1
  done
}
