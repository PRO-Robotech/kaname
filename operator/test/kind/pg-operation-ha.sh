#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # Local variables belong to pg_verify_ha.
# Used only in the synchronous, three-instance Kind installation.

pg_live_members() {
  jq -ce '
    [.items[] | {name:.metadata.name,uid:.metadata.uid,ip:.status.podIP,
      role:.metadata.labels["cnpg.io/instanceRole"],
      claim:([.spec.volumes[]? | .persistentVolumeClaim.claimName // empty] | select(length==1) | .[0]),
      process:([.status.containerStatuses[] | select(.name=="postgres") |
        .containerID] | select(length==1) | .[0])}] | sort_by(.name) |
    select(length==3 and ([.[]|select(.role=="primary")]|length)==1 and
      ([.[]|select(.role=="replica")]|length)==2 and
      all(.[]; (.name|test("^kaname-pg-[0-9]+$")) and .claim==.name and (.uid|strings|length>0) and
        (.ip|strings|test("^[0-9a-fA-F.:]+$")) and (.process|strings|length>0)) and
      ([.[].name]|unique|length)==3 and ([.[].uid]|unique|length)==3 and
      ([.[].ip]|unique|length)==3 and ([.[].process]|unique|length)==3)'
}

pg_live_ip() {
  jq -er --arg name "$1" 'map(select(.name==$name))|select(length==1)|.[0].ip' <<< "$live_members"
}

pg_live_owner() {
  local member=$1 step=$2 address
  shift 2
  address=$(pg_live_ip "$member" 2>/dev/null) || return
  pg_operation_owner_run "$live_owner" transfer live "$step" --binding "$live_binding" \
    --seal "$live_seal" --endpoint-address "$address" "$@"
}

pg_live_failure() {
  printf 'CNPG live transfer stage=%s rc=%d\n' "$1" "$2" >&2
  return "$2"
}

# Run only on a failed preparation, before cleanup changes the delivery
# state. This observation never provides a proof or permits promotion.
pg_live_seal_diagnostics() {
  local summary
  [[ ${primary:-} =~ ^kaname-pg-[0-9]+$ && ${live_seal:-} =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] || return 1
  pg_live_same_process "$primary" 2>/dev/null || return
  summary=$(pg_admin "BEGIN READ ONLY;
    SET LOCAL statement_timeout='1s';
    SET LOCAL lock_timeout='250ms';
    SELECT coalesce((SELECT CASE WHEN flush_lsn IS NULL THEN 'awaiting-wal' ELSE 'recorded' END
      FROM ONLY kaname_reconcile.operation_transfer_receipt WHERE seal='$live_seal' AND live_switchover), 'absent'),
      (SELECT count(*) FROM ONLY kaname.audit_delivery),
      (SELECT count(*) FROM ONLY kaname.audit_delivery WHERE lease_until<=statement_timestamp()),
      (SELECT count(*) FROM ONLY kaname.invite_mail_delivery WHERE lease_token IS NOT NULL),
      (SELECT count(*) FROM ONLY kaname.invite_mail_delivery WHERE lease_token IS NOT NULL AND lease_until<=statement_timestamp()),
      (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event='SyncRep'),
      (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock');
    COMMIT;" "$primary" 2>/dev/null) || return
  [[ $summary =~ ^(absent|awaiting-wal|recorded)(\|[0-9]+){6}$ ]] || return 1
  pg_live_same_process "$primary" 2>/dev/null || return
  local receipt audit audit_expired mail mail_expired sync_wait lock_wait
  IFS='|' read -r receipt audit audit_expired mail mail_expired sync_wait lock_wait <<< "$summary"
  printf 'CNPG live snapshot receipt=%s audit=%d audit_expired=%d mail=%d mail_expired=%d sync_wait=%d lock_wait=%d\n' \
    "$receipt" "$audit" "$audit_expired" "$mail" "$mail_expired" "$sync_wait" "$lock_wait" >&2
}

# Recheck the original, UID-bound topology on each attempt. A lost reply
# after either source commit must reuse this exact seal and writer.
pg_live_original() {
  local current observed
  current=$(pg_ha_cluster_ready "$cluster_uid" "$workers" '' 2>/dev/null) ||
    pg_live_failure original/topology "$?" || return
  { observed=$(pg_live_members 2>/dev/null <<< "$current") && [[ $observed = "$live_members" ]]; } ||
    pg_live_failure members/process "$?" || return
  { observed=$(pg_restore_binding kaname "$uid" 2>/dev/null) && [[ $observed = "$live_binding" ]]; } ||
    pg_live_failure binding "$?" || return
  { observed=$(pg_ha_storage "$cluster_uid" 2>/dev/null) && [[ $observed = "$volumes" ]]; } ||
    pg_live_failure pvc "$?" || return
}

pg_live_seal() {
  local review result
  pg_live_original || return
  review=$(pg_live_owner "$primary" inspect-source) || pg_live_failure inspect "$?" || return
  [[ $review =~ ^[0-9]+\.[0-9a-f]{64}$ ]] || pg_live_failure inspect 1 || return
  result=$(pg_live_owner "$primary" seal --review "$review" --confirm-planned-switchover) || {
    pg_live_failure seal "$?" || :
    result=$(pg_live_owner "$primary" status) || pg_live_failure status "$?" || return
    [[ $result != 'sealed awaiting-wal-boundary' ]] || pg_live_failure awaiting-wal-boundary 1 || return
  }
  [[ $result =~ ^sealed\ ([0-9A-F]{1,8}/[0-9A-F]{1,8})\.[0-9a-f]{64}$ ]] || pg_live_failure reply 1 || return
  live_boundary=${BASH_REMATCH[1]}
  live_source=${result#sealed }
}

pg_live_replay() {
  local member=$1 result
  result=$(pg_live_owner "$member" verify-standby --source-proof "$live_source") || return
  [[ $result =~ ^replayed\ [0-9A-F]{1,8}/[0-9A-F]{1,8}\ ([0-9a-zA-Z_-]+\.[0-9a-f]{64})$ ]] || return 1
  # shellcheck disable=SC2004 # Associative map keyed by original standby name.
  live_replays[$member]=${BASH_REMATCH[1]}
}

pg_live_replicated() {
  local result expected
  expected=$(pg_live_replica_names "$live_members") || return
  result=$(pg_admin "
    SELECT application_name FROM pg_stat_replication JOIN pg_stat_ssl USING(pid)
    WHERE state='streaming' AND sync_state='quorum' AND ssl AND usename='streaming_replica'
      AND replay_lsn>='$live_boundary'::pg_lsn ORDER BY application_name" "$primary") || return
  [[ $result = "$expected" ]]
}

# The primary provides a flushed position after the activation commit and
# the exact receipt. A standby must see that row and have applied that position.
pg_live_receipt() {
  local member=$1 state=$2 phase receipt='to_jsonb(r)::text'
  case $state in
    sealed) phase="p.operation_seal=r.seal AND NOT p.leased AND p.response_review_pending
      AND p.operation_approved_epoch IS NULL AND p.operation_timeline=r.source_timeline
      AND r.target_timeline IS NULL AND r.target_started_at IS NULL" ;;
    active|replayed)
      phase="p.operation_seal IS NULL AND p.leased AND NOT p.response_review_pending
        AND p.operation_approved_epoch=p.operation_epoch AND p.operation_timeline=r.target_timeline
        AND r.target_timeline>r.source_timeline AND r.target_started_at IS NOT NULL"
      if [[ $state = active ]]; then
        phase+=" AND NOT pg_is_in_recovery() AND NOT current_setting('transaction_read_only')::boolean
          AND r.target_started_at=pg_postmaster_start_time() AND r.target_timeline=i.primary_timeline
          AND pg_current_wal_flush_lsn()>'$live_boundary'::pg_lsn"
        receipt="jsonb_build_object('receipt', to_jsonb(r), 'boundary', pg_current_wal_flush_lsn())::text"
      else
        phase+=" AND pg_is_in_recovery() AND current_setting('transaction_read_only')::boolean
          AND pg_last_wal_replay_lsn()>='$live_active_boundary'::pg_lsn AND EXISTS (
          SELECT FROM pg_stat_wal_receiver WHERE status='streaming'
            AND upper(lpad(to_hex(received_tli),8,'0'))=r.target_timeline)"
      fi ;;
    *) return 2 ;;
  esac
  pg_admin "SELECT $receipt
    FROM ONLY kaname.delivery_protocol p CROSS JOIN ONLY kaname_reconcile.operation_transfer_receipt r
    CROSS JOIN kaname.operation_execution_instance i
    WHERE p.singleton AND NOT p.pending AND r.seal='$live_seal' AND r.live_switchover AND r.restore_kind IS NULL
      AND r.flush_lsn < '$live_boundary'::pg_lsn AND r.attachment='$live_binding'
      AND r.boundary_started_at=r.source_started_at
      AND (r.instance_id,r.operation_epoch,r.generation,r.attachment)=
          (p.operation_instance,p.operation_epoch,p.generation,p.operation_attachment)
      AND r.instance_id=i.instance_id AND r.operation_epoch='$live_epoch' AND $phase" "$member"
}

pg_live_capture_activation() {
  local result source
  result=$(pg_live_receipt "$new_primary" active) || return
  live_active_boundary=$(jq -er '.boundary | strings | select(test("^[0-9A-F]{1,8}/[0-9A-F]{1,8}$"))' <<< "$result") || return
  live_active_receipt=$(jq -ceS '.receipt | objects' <<< "$result") || return
  source=$(jq -ceS 'del(.target_timeline,.target_started_at)' <<< "$live_active_receipt") || return
  [[ $source = "$live_sealed_receipt" ]]
}

pg_live_replica_names() {
  jq -er '[.[] | select(.role=="replica") | .name] | select(length==2 and (unique|length)==2) | .[]' <<< "$1"
}

pg_live_start() {
  live_members=$(pg_live_members <<< "$pods") || return
  jq -e --argjson storage "$volumes" '[.[].claim] == [$storage[].name]' <<< "$live_members" >/dev/null || return
  live_owner="kaname-live-$run"
  live_binding=$(pg_restore_binding kaname "$uid") || return
  live_seal=$(cat /proc/sys/kernel/random/uuid) || return
  [[ $live_binding =~ ^[a-f0-9]{64}$ && $live_seal =~ ^[a-f0-9]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] || return 1
  pg_operation_owner_start kaname "$live_owner"
}

pg_live_prepare() {
  local member names receipt
  local -a replicas
  live_epoch=$(pg_admin "SELECT operation_epoch::text FROM ONLY kaname.delivery_protocol
    WHERE singleton AND leased AND NOT pending AND NOT response_review_pending AND operation_seal IS NULL
      AND operation_epoch=operation_approved_epoch AND operation_attachment='$live_binding'" "$primary") || return
  [[ $live_epoch =~ ^[a-f0-9]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] || return 1
  pg_wait 40 'the operation seal and its post-commit WAL boundary' pg_live_seal || return
  receipt=$(pg_live_receipt "$primary" sealed) || return
  live_sealed_receipt=$(jq -ceS 'objects | select(.target_started_at == null and .target_timeline == null) |
    del(.target_timeline,.target_started_at)' <<< "$receipt") || return
  pg_wait 25 'both streaming replicas to replay the seal' pg_live_replicated || return
  names=$(pg_live_replica_names "$live_members") || return
  mapfile -t replicas <<< "$names"
  ((${#replicas[@]} == 2)) || return 1
  for member in "${replicas[@]}"; do
    pg_wait 12 'the live transfer receipt on the same standby' pg_live_replay "$member" || return
  done
  ((${#live_replays[@]} == 2)) || return 1
  [[ -n ${live_replays[${replicas[0]}]:-} && -n ${live_replays[${replicas[1]}]:-} &&
    ${live_replays[${replicas[0]}]} != "${live_replays[${replicas[1]}]}" ]] || return 1
  pg_live_original || return
  pg_live_replicated
}

pg_live_successor() {
  local phase=$1 current members member names receipt
  local -a replicas
  current=$(pg_ha_cluster_ready "$cluster_uid" "$workers" "$primary") || return
  members=$(pg_live_members <<< "$current") || return
  [[ -z $live_successor_members || $members = "$live_successor_members" ]] || return 1
  jq -e --argjson before "$live_members" --arg old "$primary" --arg next "$new_primary" --arg addr "$new_endpoint" '
    ([.[]|select(.name!=$old)|del(.role)] == [$before[]|select(.name!=$old)|del(.role)]) and
    any(.[]; .role=="primary" and .name==$next and .ip==$addr) and
    any(.[]; .name==$old and .role=="replica" and
        (. as $pod | any($before[]; .name==$old and .role=="primary" and
           .uid!=$pod.uid and .process!=$pod.process)))' <<< "$members" >/dev/null || return
  test "$(pg_ha_storage "$cluster_uid")" = "$volumes" || return
  test "$(pg_restore_binding kaname "$uid")" = "$live_binding" || return
  names=$(pg_live_replica_names "$members") || return
  mapfile -t replicas <<< "$names"
  ((${#replicas[@]} == 2)) || return 1
  for member in "${replicas[@]}"; do
    if [[ $phase = active ]]; then
      receipt=$(pg_live_receipt "$member" replayed) || return
      receipt=$(jq -ceS 'objects' <<< "$receipt") || return
      [[ $receipt = "$live_active_receipt" ]] || return 1
    else
      test "$(pg_admin "SELECT pg_is_in_recovery() AND current_setting('transaction_read_only')='on'
        AND pg_last_wal_replay_lsn() >= '$live_boundary'::pg_lsn AND EXISTS (
        SELECT FROM pg_stat_wal_receiver WHERE status='streaming')" "$member")" = t || return
    fi
  done
  # Bind both sets of direct SQL observations to the same topology.
  current=$(kn --request-timeout=10s get pods -l cnpg.io/cluster=kaname-pg -o json) || return
  test "$(pg_live_members <<< "$current")" = "$members" || return
  live_successor_members=$members
}

pg_live_activate() {
  local other review result
  local -a flags
  pg_live_successor sealed || return
  other=$(jq -er --arg selected "$new_primary" '
    [.[]|select(.role=="replica" and .name!=$selected)] | select(length==1)|.[0].name' <<< "$live_members") || return
  flags=(--source-proof "$live_source" --selected-standby-proof "${live_replays[$new_primary]}"
    --other-standby-proof "${live_replays[$other]}")
  review=$(pg_live_owner "$new_primary" inspect-target "${flags[@]}") || return
  [[ $review =~ ^[0-9]+\.[0-9a-f]{64}$ ]] || return 1
  result=$(pg_live_owner "$new_primary" activate "${flags[@]}" --review "$review" \
    --confirm-source-fenced-and-rejoined --confirm-sole-successor) ||
    result=$(pg_live_owner "$new_primary" status) || return
  [[ $result = activated ]] && test "$(pg_live_owner "$new_primary" status)" = activated
}

pg_live_api() {
  local current expected
  current=$(api_pods_for_current_revision "$uid") || return
  expected=$(jq -ce --argjson before "$api" '
    [.items[] | {kind:"Pod", name:.metadata.name, uid:.metadata.uid}] | sort_by(.name) |
    select(length==2 and ([.[].uid]|unique|length)==2 and
      all(.[]; (.uid|strings|length>0) and (.name|strings|length>0)) and
      .==([$before.items[] | {kind:"Pod",name:.metadata.name,uid:.metadata.uid}]|sort_by(.name)))
  ' <<< "$current") || return
  jq -e 'all(.items[];
    any(.status.conditions[]?; .type=="Ready" and .status=="True") and
    any(.status.containerStatuses[]?; .name=="kaname" and .ready==true))' <<< "$current" >/dev/null || return
  kn --request-timeout=10s get endpointslices.discovery.k8s.io -l kubernetes.io/service-name=kaname-internal -o json |
    jq -e --argjson expected "$expected" '
      [.items[].endpoints[]? | select(.conditions.ready==true and .conditions.terminating!=true) |
        .targetRef | {kind,name,uid}] | sort_by(.name) | . == $expected
    ' >/dev/null
}

pg_live_product_ready() {
  pg_live_successor active && pg_live_api
}

pg_live_resume() {
  local receipt
  pg_live_stop_witness || return
  pg_live_receiver_witness || return
  pg_live_successor sealed || return
  receipt=$(pg_live_receipt "$new_primary" sealed) || return
  receipt=$(jq -ceS 'objects | del(.target_timeline,.target_started_at)' <<< "$receipt") || return
  [[ $receipt = "$live_sealed_receipt" ]] || return 1
  pg_wait 45 'the selected operation writer to activate after the original rejoined' pg_live_activate || return
  pg_live_capture_activation || return
  pg_wait 45 'both standbys to apply activation and both original API Pods to rejoin their Service' pg_live_product_ready || return
  # The registration lanes count success and reject transients after this boundary.
  date +%s%N > "$work/pg-ha-recovered.tmp" || return
  mv -- "$work/pg-ha-recovered.tmp" "$work/pg-ha-recovered" || return
  pg_operation_owner_stop "$live_owner" || return
  live_owner=''
  stamp "L06 Kind cnpg-ha writer transfer revision=$revision replayed=2 prior_stopped=true rejoined=true endpoints=1 epoch_preserved=true active=true api_ready=2"
}

# Kind workers share the test runner's clock. Keep only timestamps from
# the exact PostgreSQL records used by this witness.
pg_live_event() {
  local -a run_jq=(jq)
  if [[ ${3:-} = exec ]]; then run_jq=(exec jq); fi
  # shellcheck disable=SC2016 # These variables belong to jq.
  "${run_jq[@]}" -Rr --unbuffered --arg message "$1" --arg marker "${2:-}" '
    fromjson? | select(.logger=="postgres") | .record |
    select(.message==$message or ($marker!="" and .message==$marker)) |
    . as $record | .log_time | strings |
    select(test("^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3} UTC$")) |
    if $record.message==$marker then "opened" else . end'
}

pg_live_same_process() {
  local member=$1 current
  current=$(kn --request-timeout=10s get "pod/$member" -o json) || return
  jq -e --arg name "$member" --argjson expected "$live_members" '
    .metadata.deletionTimestamp==null and
    ({name:.metadata.name,uid:.metadata.uid,ip:.status.podIP,
      process:([.status.containerStatuses[] | select(.name=="postgres") | .containerID] |
        select(length==1) | .[0])} as $pod |
      any($expected[]; .name==$name and del(.role,.claim)==$pod))
  ' <<< "$current" >/dev/null
}

pg_live_follow() {
  # The saved PID belongs to kubectl, including when cleanup interrupts
  # the stream before the origin is deleted.
  exec kubectl --context "kind-$cluster" --kubeconfig "$config" -n kaname \
    --request-timeout=150s logs "$primary" -c postgres --since-time="$live_since" --follow
}

pg_live_witness_open() {
  local evidence
  kill -0 "$live_follow_pid" "$live_parse_pid" 2>/dev/null || return
  [[ -s $live_dir/source ]] || return 1
  evidence=$(cat "$live_dir/source") || return
  [[ $evidence = opened ]]
}

pg_live_start_witness() {
  local marker="kind-live-transfer-$live_seal"
  pg_live_same_process "$primary" || return
  live_since=$(date -u +%Y-%m-%dT%H:%M:%SZ) || return
  live_dir=$(mktemp -d "$work/live-transfer.XXXXXXXX") || return
  mkfifo "$live_dir/log" || return
  pg_live_follow > "$live_dir/log" &
  live_follow_pid=$!
  pg_live_event 'database system is shut down' "$marker" exec < "$live_dir/log" > "$live_dir/source" &
  live_parse_pid=$!

  # Require this stream to observe a record from the sealed postmaster.
  pg_admin "DO \$witness\$ BEGIN
    IF pg_is_in_recovery() OR NOT EXISTS (
      SELECT FROM ONLY kaname_reconcile.operation_transfer_receipt
      WHERE seal='$live_seal' AND source_started_at=pg_postmaster_start_time()
        AND live_switchover AND target_timeline IS NULL
    ) THEN
      RAISE EXCEPTION 'the sealed postmaster is no longer running';
    END IF;
    RAISE LOG '$marker';
  END; \$witness\$;" "$primary" >/dev/null || return
  pg_wait 15 'the original PostgreSQL log stream to observe its marker' pg_live_witness_open || return
  pg_live_same_process "$primary"
}

pg_live_stop_witness() {
  local follow_status=0 parse_status=0 opened stopped
  [[ -n $live_follow_pid && -n $live_parse_pid ]] || return 1
  wait "$live_follow_pid" || follow_status=$?
  wait "$live_parse_pid" || parse_status=$?
  live_follow_pid=''
  live_parse_pid=''
  ((follow_status == 0 && parse_status == 0)) || return 1
  [[ $(wc -l < "$live_dir/source") == 2 ]] || return 1
  { read -r opened; read -r stopped; } < "$live_dir/source" || return
  [[ $opened = opened && -n $stopped ]] || return 1
  live_stopped=$(date -u -d "$stopped" +%s%N) || return
}

pg_live_receiver_witness() {
  local started promoted
  pg_live_same_process "$new_primary" || return
  started=$(kn --request-timeout=15s logs "$new_primary" -c postgres --since-time="$live_since" |
    pg_live_event 'received promote request') || return
  pg_live_same_process "$new_primary" || return
  [[ -n $started && $started != *$'\n'* ]] || return 1
  promoted=$(date -u -d "$started" +%s%N) || return
  [[ $deleting_at =~ ^[0-9]{19}$ && $live_stopped =~ ^[0-9]{19}$ &&
    $promoted =~ ^[0-9]{19}$ && $promoted_at =~ ^[0-9]{19}$ ]] || return 1
  ((deleting_at <= live_stopped && live_stopped < promoted && promoted <= promoted_at))
}

pg_live_cleanup() {
  local pid
  for pid in "$live_follow_pid" "$live_parse_pid"; do
    if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; fi
  done
  for pid in "$live_follow_pid" "$live_parse_pid"; do
    if [[ -n $pid ]]; then wait "$pid" 2>/dev/null || true; fi
  done
  live_follow_pid=''
  live_parse_pid=''
  if [[ -n $live_owner ]]; then pg_operation_owner_stop "$live_owner" || return 1; fi
}
