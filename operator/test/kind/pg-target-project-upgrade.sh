#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # The Kind product and invitation helpers supply this context.
# shellcheck disable=SC2034 # The invitation helpers share this scenario's state.

readonly pg_target_project_predecessor=dd99a629f8881626591606336994cb9747c866d6

pg_target_project_report_failure() {
  local status=$1 stage=$2
  if ((status != 0)); then
    printf 'Target project upgrade failed stage=%s status=%d\n' "$stage" "$status" >&2 || :
  fi
}

pg_target_project_up_busy() {
  local diagnostic
  diagnostic=$(grep '^Error: ' "$1") || return 1
  [[ $diagnostic != *$'\n'* ]] || return 1
  local prefix='Error: ERROR 20261229001342_binding_target_project.sql: failed to run SQL migration: failed to execute SQL query "'
  local suffix='": ERROR: canceling statement due to lock timeout (SQLSTATE 55P03)'
  [[ $diagnostic == "$prefix"*"$suffix" ]] || return 1
  diagnostic=${diagnostic#"$prefix"}
  diagnostic=${diagnostic%"$suffix"}
  [[ ${diagnostic%'\n'} == 'SELECT pg_catalog.pg_advisory_xact_lock(1262569283,0);' ]]
}

pg_target_project_reader_ready() {
  local expected_record=$1 reader_log=$2
  [[ -s $reader_log && $(wc -l < "$reader_log") == "$expected_record" ]] || return 1
  tail -n 1 "$reader_log" | grep -Eq '^[0-9]+:[0-9]+:([0-9]+(,[0-9]+)*)?[|][a-f0-9]{64}$'
}

pg_target_project_writer_account() {
  local account
  account=$(pg_invitation_admin "
    SELECT a.id FROM ONLY kaname.accounts a
    JOIN ONLY kaname.projects p ON p.account_id=a.id
    WHERE p.name ~ '^kind-invitation-[0-9a-f]{12}$';") || return
  [[ $account =~ ^acc[a-z0-9]{17}$ ]] || {
    printf 'Target project transition requires exactly one invitation journey project account\n' >&2
    return 1
  }
  printf '%s\n' "$account"
}

pg_target_project_run_writer() {
  local account=$1
  [[ $account =~ ^acc[a-z0-9]{17}$ ]] || return 1
  # Use the same Gen1 runtime entry point as the installed predecessor. The
  # next command can wait for release only after the admission query returns.
  kn exec -i "$invitation_primary" -c postgres -- env "PGAPPNAME=kind-invite-$invitation_run-writer" \
    LC_ALL=C PGOPTIONS='-c statement_timeout=90000' psql -XqAtw -v ON_ERROR_STOP=1 \
    -v VERBOSITY=sqlstate -v "writer_account=$account" -U postgres -d kaname \
    -c 'BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL ROLE kaname_runtime;' \
    -f - -c "SELECT pg_advisory_xact_lock($pg_lock_namespace,$pg_invitation_commit_key);" \
    -c 'COMMIT;' <"$fixtures/pg-target-project-writer.sql"
}

pg_target_project_writer_admitted() {
  local wait_for_migrator=$1
  [[ $wait_for_migrator == true || $wait_for_migrator == false ]] || return 1
  test "$(pg_invitation_admin "
    SELECT count(*)=1 FROM pg_stat_activity a JOIN pg_locks l USING(pid)
    WHERE a.application_name='kind-invite-$invitation_run-writer' AND a.usename='postgres'
      AND a.xact_start IS NOT NULL AND a.datname=current_database() AND a.client_addr IS NULL AND a.state='active'
      AND l.locktype='advisory' AND l.database=a.datid AND l.classid=$pg_invitation_authority::oid
      AND l.objid=0 AND l.objsubid=2 AND l.mode='ShareLock' AND l.granted
      AND EXISTS (
        SELECT FROM pg_locks waiting JOIN pg_locks held
          USING (locktype,database,classid,objid,objsubid,mode)
        JOIN pg_stat_activity control ON control.pid=held.pid
        WHERE waiting.pid=a.pid AND waiting.locktype='advisory' AND waiting.database=l.database
          AND waiting.classid=$pg_lock_namespace::oid AND waiting.objid=$pg_invitation_commit_key::oid
          AND waiting.objsubid=2 AND waiting.mode='ExclusiveLock' AND NOT waiting.granted AND held.granted
          AND control.application_name='kind-invite-$invitation_run-commit' AND control.usename='postgres'
          AND control.client_addr IS NULL AND control.datid=a.datid
          AND held.pid=ANY(pg_blocking_pids(a.pid)))
      AND (NOT $wait_for_migrator OR EXISTS (
        SELECT FROM pg_locks w JOIN pg_stat_activity m USING(pid)
        WHERE m.application_name='kind-invite-$invitation_run-up' AND m.usename='kaname_migrator'
          AND m.datid=a.datid AND m.client_addr IS NOT NULL AND m.xact_start IS NOT NULL
          AND w.locktype='advisory' AND w.database=l.database AND w.classid=l.classid
          AND w.objid=l.objid AND w.objsubid=l.objsubid AND w.mode='ExclusiveLock' AND NOT w.granted
          AND a.pid=ANY(pg_blocking_pids(w.pid))));" 2>/dev/null)" = t
}

pg_target_project_writer_finished() {
  local action=$1 phase=$2 writer_pid=$3 writer_log=$4 status=0 sqlstate
  wait "$writer_pid" || status=$?
  if [[ $phase == commit && $status == 0 ]]; then return 0; fi
  # psql -f prefixes server errors with its input location. Publish only the
  # validated SQLSTATE and exit code, including on kubectl transport failures.
  sqlstate=$(sed -nE 's/^(psql:[^:]+:[0-9]+: )?ERROR:[[:blank:]]+([0-9A-Z]{5})[[:blank:]]*$/\2/p' "$writer_log")
  [[ $sqlstate =~ ^[0-9A-Z]{5}$ ]] || sqlstate=unavailable
  printf 'Target project %s runtime writer exited during %s (status=%d SQLSTATE=%s)\n' \
    "$action" "$phase" "$status" "$sqlstate" >&2
  return 1
}

pg_target_project_writer_poll() {
  ! kill -0 "$1" 2>/dev/null || pg_target_project_writer_admitted "$2"
}

pg_target_project_wait_writer() {
  local seconds=$1 phase=$2 action=$3 writer_pid=$4 writer_log=$5 wait_for_migrator=$6
  local invitation_sql_deadline=$(( ${EPOCHREALTIME//[.,]/} + seconds * 1000000 ))
  if pg_wait "$seconds" "$phase ($action)" pg_target_project_writer_poll "$writer_pid" "$wait_for_migrator" &&
     kill -0 "$writer_pid" 2>/dev/null; then
    return 0
  fi
  if ! kill -0 "$writer_pid" 2>/dev/null; then
    pg_target_project_writer_finished "$action" "$phase" "$writer_pid" "$writer_log"
  fi
  return 1
}

pg_target_project_find_ack() {
  pg_invitation_admin "
    SELECT c.binding_id,c.generation
    FROM ONLY kaname.binding_reconcile_completion c
    JOIN ONLY kaname.binding_reconcile_observation o
      ON (c.binding_id,c.generation,c.claimed_at,c.worker)=(o.binding_id,o.generation,o.claimed_at,o.worker)
      AND c.xmin=o.xmin AND c.outcome='converged' AND o.outcome=c.outcome
    ORDER BY c.completed_at,c.binding_id,c.generation LIMIT 1;" 2>/dev/null |
    grep -E '^acb[a-z0-9]{17}[|][1-9][0-9]{0,18}$'
}

pg_target_project_ack() {
  local binding=$1 generation=$2
  [[ $binding =~ ^acb[a-z0-9]{17}$ && $generation =~ ^[1-9][0-9]{0,18}$ ]] || return 1
  pg_invitation_admin "
    SELECT encode(sha256(convert_to(jsonb_build_array(c.xmin::text,to_jsonb(c),to_jsonb(o))::text,'UTF8')),'hex')
    FROM ONLY kaname.binding_reconcile_completion c
    JOIN ONLY kaname.binding_reconcile_observation o
      ON (c.binding_id,c.generation,c.claimed_at,c.worker)=(o.binding_id,o.generation,o.claimed_at,o.worker)
      AND c.xmin=o.xmin AND c.outcome='converged' AND o.outcome=c.outcome
    WHERE c.binding_id='$binding' AND c.generation=$generation::bigint;" 2>/dev/null |
    grep -E '^[a-f0-9]{64}$'
}

pg_target_project_auth_transition() (
  local action=$1 from=$2 to=$3 before_history=$4 ack_binding=$5 ack_generation=$6 ack=$7 writer_account=$8
  local reader_pid='' writer_pid='' control_pid='' retry_pid='' reader_input
  local input="$invitation_dir/$action-reader.sql" reader_log="$invitation_dir/$action-reader.witness"
  local writer_log="$invitation_dir/$action-writer.stderr"
  local projection target before_dependencies after_dependencies before_binding status=0
  local target_project_stage=auth-before-catalog
  local first_read="SELECT pg_current_snapshot(),encode(sha256(convert_to(jsonb_build_array(
      kaname.authority_binding_epoch_read(NULL::text[]),
      (SELECT jsonb_agg(jsonb_build_array(m.xmin::text,to_jsonb(m)) ORDER BY to_jsonb(m)::text)
       FROM ONLY kaname.access_binding_target_members m),
      (SELECT jsonb_agg(jsonb_build_array(j.xmin::text,to_jsonb(j)) ORDER BY j.slot)
       FROM ONLY kaname_reconcile.binding_invite_confirmation_delta j)
    )::text,'UTF8')),'hex');"
  local second_read="SELECT pg_current_snapshot(),encode(sha256(convert_to(coalesce((
      SELECT jsonb_agg(jsonb_build_array(b.xmin::text,to_jsonb(b)) ORDER BY b.id)
      FROM ONLY kaname.access_bindings b),'[]')::text,'UTF8')),'hex');"
  trap 'pg_target_project_report_failure "$?" "$target_project_stage"
    pg_invitation_release writer 2>/dev/null || true
    pg_invitation_release commit 2>/dev/null || true
    for pid in "$reader_pid" "$writer_pid" "$control_pid" "$retry_pid"; do
      if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    done' EXIT
  projection=$(pg_invitation_projection_catalog "$from" pg_invitation_admin) || return
  target=$(pg_invitation_target_project_catalog "$from" pg_invitation_admin) || return
  before_binding=$(pg_invitation_admin "$second_read") || return

  target_project_stage=auth-reader-open
  mkfifo -- "$input" || return
  exec {reader_input}<>"$input"
  kn exec -i "$invitation_primary" -c postgres -- env "PGAPPNAME=kind-invite-$invitation_run-reader"     PGOPTIONS='-c statement_timeout=12000 -c idle_in_transaction_session_timeout=180000'     psql -XqAtw -v ON_ERROR_STOP=1 -U postgres -d kaname <&"$reader_input" >"$reader_log" 2>/dev/null &
  reader_pid=$!
  printf 'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\n%s\n' "$first_read" >&"$reader_input"
  pg_wait 20 'a reader between its two dependency queries' pg_target_project_reader_ready 1 "$reader_log"
  before_dependencies=$(head -n 1 "$reader_log")
  test "$(pg_invitation_admin "
    SELECT count(*)=1 FROM pg_stat_activity a
    WHERE a.application_name='kind-invite-$invitation_run-reader' AND a.usename='postgres'
      AND a.datname=current_database() AND a.backend_xmin IS NOT NULL AND a.state='idle in transaction'
      AND EXISTS (SELECT FROM pg_locks l WHERE l.pid=a.pid AND l.granted
        AND l.relation='kaname.access_binding_target_members'::regclass AND l.mode='AccessShareLock')
      AND NOT EXISTS (SELECT FROM pg_locks l WHERE l.pid=a.pid AND l.locktype='advisory');")" = t

  target_project_stage=auth-writer-admission
  pg_invitation_lock_start commit "$pg_invitation_commit_key" "$pg_lock_namespace"
  control_pid=${invitation_lock_pids[-1]}
  pg_wait 20 'the writer release control' pg_invitation_lock_state commit "$pg_invitation_commit_key" "$pg_lock_namespace" true
  pg_target_project_run_writer "$writer_account" >/dev/null 2>"$writer_log" &
  writer_pid=$!
  pg_target_project_wait_writer 20 'shared AUTH admission and release-control wait' \
    "$action" "$writer_pid" "$writer_log" false || return

  # Up must first be observed queued on AUTH behind this writer. Down fails
  # immediately in the transactional range preflight.
  target_project_stage=auth-migration-busy
  pg_invitation_migrate "$action" "$to" 25s &
  retry_pid=$!
  if [[ $action == up ]]; then
    pg_target_project_wait_writer 8 'migration waiting behind the admitted writer' \
      "$action" "$writer_pid" "$writer_log" true || return
  fi
  wait "$retry_pid" || status=$?
  retry_pid=''
  [[ $status == 1 ]]
  case "$action" in
    up) pg_target_project_up_busy "$invitation_dir/up.log" ;;
    down) pg_invitation_down_busy "$invitation_dir/down.log" "${pg_invitation_target_project}_binding_target_project" ;;
    *) return 1 ;;
  esac
  target_project_stage=auth-busy-state
  pg_target_project_writer_admitted false
  test "$(pg_invitation_history)" = "$before_history"
  test "$(pg_target_project_ack "$ack_binding" "$ack_generation")" = "$ack"
  test "$(pg_invitation_projection_catalog "$from" pg_invitation_admin)" = "$projection"
  test "$(pg_invitation_target_project_catalog "$from" pg_invitation_admin)" = "$target"

  target_project_stage=auth-writer-commit
  pg_invitation_release commit
  pg_target_project_writer_finished "$action" commit "$writer_pid" "$writer_log" || return
  writer_pid=''
  # Keep the reader's original RR transaction open through the real DDL.
  target_project_stage=auth-migration-retry
  pg_invitation_migrate "$action" "$to" 25s
  test "$(pg_invitation_projection_catalog "$to" pg_invitation_admin)" = "$projection"
  pg_invitation_target_project_catalog "$to" pg_invitation_admin >/dev/null
  target_project_stage=auth-reader-recheck
  printf '%s\n%s\nCOMMIT;\n\\q\n' "$second_read" "$first_read" >&"$reader_input"
  wait "$reader_pid"
  reader_pid=''
  exec {reader_input}>&-
  pg_target_project_reader_ready 3 "$reader_log"
  after_dependencies=$(tail -n 1 "$reader_log")
  [[ $before_dependencies == "$after_dependencies" &&
    $(sed -n '2p' "$reader_log") == "${before_dependencies%|*}|${before_binding#*|}" ]]
  test "$(pg_target_project_ack "$ack_binding" "$ack_generation")" = "$ack"
)

pg_verify_target_project_upgrade() (
  local target_project_stage=kind-context failure_status cleanup_status
  # EXIT also observes failures inside helpers without inheriting ERR.
  trap 'pg_target_project_report_failure "$?" "$target_project_stage"' EXIT
  [[ $scenario == cnpg ]] && assert_kind_context
  target_project_stage=predecessor-image
  local artifact="${RUNNER_TEMP:?}/kaname-target-project-predecessor"
  local old_image="kaname:$pg_target_project_predecessor" versions before_versions before_history history
  local pg_invitation_name invitation_uid='' invitation_primary='' invitation_dir='' invitation_tool_pod=''
  local invitation_up_pid='' invitation_barrier_active=false identity original_projection original_target recovered_target
  local ack_pair ack_binding ack_generation ack writer_account
  local -a pair forwards=() invitation_lock_pids=() invitation_old_pods invitation_old_processes invitation_old_ports
  mapfile -t pair < "$artifact/pair.txt"
  [[ ${#pair[@]} == 3 && ${pair[0]} == "$revision" && ${pair[1]} == "$pg_target_project_predecessor" &&
    ${pair[2]} =~ ^sha256:[a-f0-9]{64}$ && ${KANAME_TARGET_PROJECT_PREDECESSOR_SHA:-} == "${pair[1]}" ]]
  test "$(docker image inspect --format '{{.Id}}' "$old_image")" = "${pair[2]}"
  kind load docker-image --name "$cluster" "$old_image"

  target_project_stage=fixture-setup
  invitation_run=$(openssl rand -hex 6)
  pg_invitation_name=$(pg_invitation_installation_name "$invitation_run")
  trap 'failure_status=$?
    pg_target_project_report_failure "$failure_status" "$target_project_stage"
    pg_invitation_cleanup || {
      cleanup_status=$?
      pg_target_project_report_failure "$cleanup_status" cleanup
      if ((failure_status == 0)); then failure_status=$cleanup_status; fi
    }
    exit "$failure_status"' EXIT
  umask 077
  invitation_dir=$(mktemp -d "$work/pg-target-project.XXXXXXXX")
  versions=$(pg_invitation_versions "$revision")
  pg_invitation_verify_versions "$versions"
  [[ ${versions##*$'\n'} == "$pg_invitation_target_project" ]]
  before_versions=${versions%$'\n'*}
  [[ ${before_versions##*$'\n'} == "$pg_invitation_projection" ]]

  target_project_stage=predecessor-installation
  pg_invitation_create_installation "$old_image" "$pg_target_project_predecessor"

  target_project_stage=predecessor-state
  pg_invitation_applied "$before_versions"
  before_history=$(pg_invitation_history)
  identity=$(pg_invitation_identity)
  original_projection=$(pg_invitation_projection_catalog "$pg_invitation_projection" pg_invitation_admin)
  pg_invitation_target_project_catalog "$pg_invitation_projection" pg_invitation_admin
  pg_invitation_prepare_tls "$pg_invitation_name" "$invitation_dir/pki"
  pg_invitation_capture_old "$old_image"
  pg_wait 25 'both original 212 replicas ready' pg_invitation_probe_old 200

  target_project_stage=invitation-journey
  pg_invitation_journey "${invitation_old_pods[0]}" "${invitation_old_pods[1]}" "$invitation_dir/pki" pg_invitation_admin current

  target_project_stage=invitation-ack
  writer_account=$(pg_target_project_writer_account) || return
  ack_pair=$(pg_wait 60 'a committed binding acknowledgement from the ordinary invitation journey' pg_target_project_find_ack)
  IFS='|' read -r ack_binding ack_generation <<< "$ack_pair"
  ack=$(pg_target_project_ack "$ack_binding" "$ack_generation")
  target_project_stage=migrator-pod
  invitation_tool_pod="$pg_invitation_name-migrator"
  pg_invitation_migrator_pod
  # The two 212 processes stay up so this observes their public transition.
  # No automatic initializer can start a migration during these CLI calls.
  target_project_stage=up-auth-transition
  pg_target_project_auth_transition up "$pg_invitation_projection" "$pg_invitation_target_project" \
    "$before_history" "$ack_binding" "$ack_generation" "$ack" "$writer_account"

  target_project_stage=up-state
  pg_invitation_applied "$versions"
  history=$(pg_invitation_history)
  test "$(jq -ce --argjson version "$pg_invitation_projection" 'map(select(.version_id <= $version))' <<< "$history")" = "$before_history"
  original_target=$(pg_invitation_target_project_catalog "$pg_invitation_target_project" pg_invitation_admin)
  pg_wait 35 'both original replicas refusing 213 and leaving ready endpoints' pg_invitation_probe_old 503
  test "$(pg_invitation_projection_catalog "$pg_invitation_target_project" pg_invitation_admin)" = "$original_projection"

  target_project_stage=down-auth-transition
  pg_target_project_auth_transition down "$pg_invitation_target_project" "$pg_invitation_projection" \
    "$history" "$ack_binding" "$ack_generation" "$ack" "$writer_account"

  target_project_stage=down-state
  pg_invitation_applied "$before_versions"
  test "$(pg_invitation_history)" = "$before_history"
  test "$(pg_invitation_projection_catalog "$pg_invitation_projection" pg_invitation_admin)" = "$original_projection"
  pg_invitation_target_project_catalog "$pg_invitation_projection" pg_invitation_admin
  pg_wait 35 'the same 212 processes regaining readiness after Down' pg_invitation_probe_old 200

  target_project_stage=predecessor-restart
  kn patch "kanameinstallation/$pg_invitation_name" --type=merge -p '{"spec":{"restartToken":"target-project-down-212"}}' >/dev/null
  pg_invitation_rollout "$old_image" "$pg_target_project_predecessor"
  pg_invitation_capture_old "$old_image"
  pg_wait 25 'two fresh 212 processes starting after Down' pg_invitation_probe_old 200
  test "$(pg_invitation_history)" = "$before_history"

  target_project_stage=up-reapply
  pg_invitation_migrate up "$pg_invitation_target_project" 45s
  pg_invitation_applied "$versions"
  history=$(pg_invitation_history)
  test "$(jq -ce --argjson version "$pg_invitation_projection" 'map(select(.version_id <= $version))' <<< "$history")" = "$before_history"
  recovered_target=$(pg_invitation_target_project_catalog "$pg_invitation_target_project" pg_invitation_admin)
  pg_invitation_empty_account_recreated "$original_target" "$recovered_target"
  pg_wait 35 'the new 212 processes refusing the reapplied 213' pg_invitation_probe_old 503
  target_project_stage=up-repeat
  pg_invitation_migrate up "$pg_invitation_target_project" 45s
  test "$(pg_invitation_history)" = "$history"
  test "$(pg_invitation_target_project_catalog "$pg_invitation_target_project" pg_invitation_admin)" = "$recovered_target"

  target_project_stage=current-rollout
  pg_invitation_patch_image "$product_image"
  pg_invitation_rollout "$product_image" "$revision"

  target_project_stage=current-state
  test "$(pg_invitation_history)" = "$history"
  test "$(pg_invitation_identity)" = "$identity"
  test "$(pg_invitation_projection_catalog "$pg_invitation_target_project" pg_invitation_admin)" = "$original_projection"
  assert_no_installation_jobs "$invitation_uid"

  target_project_stage=installation-deletion
  kn delete "kanameinstallation/$pg_invitation_name" --timeout=2m >/dev/null
  target_project_stage=completion
  stamp "S20b Kind cnpg target project transition revision=$revision previous=$pg_target_project_predecessor schema_version=$pg_invitation_target_project transition=212,213,212,213 unknown_ready=503 unknown_live=200 unknown_endpoint=false returned_ready=2 current_ready=2 catalog_recreated=true history_preserved=true repeated_up=true up_busy=55P03 down_busy=55P03 rr_snapshots=2 committed_ack_preserved=true"
)
