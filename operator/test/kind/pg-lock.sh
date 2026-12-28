#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# Sourced by product.sh.
# shellcheck disable=SC2154

# The namespace and keys match the launcher in main.go and managed_up.go.
readonly pg_lock_namespace=$((0x4b414e41)) pg_lock_key=$((0x494e4954))
readonly pg_lock_migration_key=$((0x4d494752))
readonly pg_lock_scope="l.locktype = 'advisory' AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
  AND l.classid = $pg_lock_namespace::oid AND l.objsubid = 2"
readonly pg_lock_match="$pg_lock_scope AND l.objid = $pg_lock_key::oid"

pg_lock_snapshot() {
  local match=$pg_lock_match key=''
  case "${1:-init}" in
    init) ;;
    both)
      match="$pg_lock_scope AND l.objid IN ($pg_lock_key::oid, $pg_lock_migration_key::oid)"
      key=", 'key', CASE l.objid WHEN $pg_lock_key::oid THEN 'INIT' WHEN $pg_lock_migration_key::oid THEN 'MIGR' END"
      ;;
    *) return 2 ;;
  esac
  pg_admin "SELECT coalesce(json_agg(json_build_object(
      'pid', l.pid, 'client', host(a.client_addr), 'user', a.usename, 'name', a.application_name,
      'mode', l.mode, 'granted', l.granted, 'advisory_wait', a.wait_event_type = 'Lock' AND a.wait_event = 'advisory'$key
    ) ORDER BY l.pid, l.objid), '[]')
    FROM pg_locks l LEFT JOIN pg_stat_activity a USING (pid) WHERE $match;"
}

pg_lock_holding() {
  pg_lock_snapshot | jq -e --arg name "$pg_lock_app" '
    length == 1 and (.[0] | .granted and .mode == "ExclusiveLock" and
      .user == "postgres" and .name == $name and .client == null)
  ' >/dev/null
}

pg_lock_cold() {
  test "$(pg_admin "SELECT to_regnamespace('kaname') IS NULL AND to_regclass('public.goose_db_version') IS NULL;")" = t
}

pg_lock_release() {
  local released
  [[ ${pg_lock_app:-} =~ ^kaname-ci-init-lock-[[:xdigit:]]{16}$ ]] || return 1
  released=$(pg_admin "SELECT pg_terminate_backend(a.pid, 5000)
    FROM pg_locks l JOIN pg_stat_activity a USING (pid)
    WHERE $pg_lock_match AND l.granted AND l.mode = 'ExclusiveLock'
      AND a.usename = 'postgres' AND a.application_name = '$pg_lock_app' AND a.client_addr IS NULL;") || return
  test "$released" = t
}

pg_lock_start() {
  [[ ${profile:-} = external-csi ]] || return 2
  assert_kind_context
  pg_lock_cold
  pg_lock_app=kaname-ci-init-lock-$(openssl rand -hex 8)
  pg_lock_log=$(mktemp "$work/pg-initialization-lock.XXXXXXXX")
  k -n kaname-external-db exec deployment/postgres -c postgres -- env "PGAPPNAME=$pg_lock_app" \
    PGOPTIONS='-c lock_timeout=8000 -c statement_timeout=610000' PGCONNECT_TIMEOUT=5 \
    psql -XqAtw -v ON_ERROR_STOP=1 -U postgres -d kaname \
    -c "SELECT pg_advisory_lock($pg_lock_namespace, $pg_lock_key);" \
    -c 'SELECT pg_sleep(600);' > "$pg_lock_log" 2>&1 &
  if ! pg_wait 40 'the fixture holding the initialization lock' pg_lock_holding; then
    pg_lock_release || true
    printf 'PostgreSQL initialization lock log is in %s\n' "$pg_lock_log" >&2
    return 1
  fi
  stamp 'Held the PostgreSQL initialization lock before creating the installation'
}

pg_lock_waiters() {
  local uid=$1 scope=${2:-init} pods locks
  pods=$(api_pods_for_current_revision "$uid") || return
  pods=$(jq -ce '
    def done($name): any(.status.initContainerStatuses[]?; .name == $name and .state.terminated.exitCode == 0);
    .items |
    select(length == 2 and ([.[].status.podIP] | unique | length) == 2 and
      ([.[].metadata.uid] | unique | length) == 2 and ([.[].metadata.name] | unique | length) == 2 and all(.[];
      (.metadata.name | type == "string" and length > 0) and (.metadata.uid | type == "string" and length > 0) and
      (.status.podIP | type == "string" and length > 0) and done("db-check") and
      any(.status.initContainerStatuses[]?; .name == "initialize-db" and .state.running != null) and
      all(.status.containerStatuses[]?; .name != "kaname" or
        (.state.running == null and .state.terminated == null and (.restartCount // 0) == 0)))) |
    map({pod: .metadata.name, uid: .metadata.uid, client: .status.podIP})
  ' <<< "$pods") || return
  locks=$(pg_lock_snapshot "$scope") || return
  jq -ce --arg name "$pg_lock_app" --arg scope "$scope" --argjson pods "$pods" '
    def fixture: .granted == true and .user == "postgres" and .name == $name and .client == null;
    def migrator: .user == "kaname_migrator" and .advisory_wait == true;
    def waiting: migrator and .granted == false;
    def one(f): map(select(f)) | select(length == 1) | .[0];
    select(all(.[]; .mode == "ExclusiveLock" and (.pid | type == "number" and . > 0 and . == floor))) |
    (if $scope == "both" then
      select(length == 4 and ([.[].pid] | unique | length) == 3 and
        (map(select(.key == "INIT" and fixture)) | length) == 1) |
      one(.key == "MIGR" and migrator and .granted == true) as $turnstile |
      one(.key == "INIT" and waiting and .pid == $turnstile.pid and .client == $turnstile.client) as $first |
      one(.key == "MIGR" and waiting) as $second |
      [$first, $second]
    else
      select(length == 3 and (map(select(fixture)) | length) == 1) | map(select(waiting))
    end) as $waiters |
    select(($waiters | map(.client) | sort) == ($pods | map(.client) | sort)) |
    [$waiters[] as $waiter | $pods[] | select(.client == $waiter.client) | . + {pid: $waiter.pid}] |
    if $scope == "both" then . else sort_by(.pod) end
  ' <<< "$locks"
}

pg_lock_replacement_waiters() {
  local uid=$1 interrupted=$2 surviving=$3 scope=${4:-init} waiters
  waiters=$(pg_lock_waiters "$uid" "$scope") || return
  jq -ce --argjson interrupted "$interrupted" --argjson surviving "$surviving" --arg scope "$scope" '
    select((if $scope == "both" then .[0] == $surviving else index($surviving) != null end) and
      all(.[]; .uid != $interrupted.uid and .pid != $interrupted.pid))
  ' <<< "$waiters"
}

pg_lock_no_waiters() {
  test "$(pg_lock_snapshot "${1:-init}")" = '[]'
}

pg_lock_verify() (
  local original_database=${1:-} initial_uid=${2:-} generation=${3:-}
  [[ ${profile:-} = external-csi && -n ${pg_lock_app:-} ]] || exit 2
  assert_kind_context
  local uid blocked interrupted surviving target target_uid deletion replacement current scope=init release_done=false
  if [[ -n $original_database ]]; then scope=both; fi
  # Keep the lock state for failures and immediately release this fixture's session.
  trap 'if (($? != 0)); then
    pg_lock_snapshot "$scope" > "$work/pg-initialization-lock-failure.json" || true
    if [[ $release_done = false ]]; then pg_lock_release || true; fi
  fi' EXIT

  uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')
  [[ -z $original_database || ($uid = "$initial_uid" && $generation = 1) ]] || exit 1
  blocked=$(pg_wait 150 'both Kaname migration sessions waiting for initialization' pg_lock_waiters "$uid" "$scope") || exit 1
  pg_lock_cold
  assert_no_installation_jobs "$uid"
  stamp 'Observed both current init containers blocked in PostgreSQL with the database still empty'

  # On the managed path, the first backend owns MIGR and is waiting for INIT.
  interrupted=$(jq -ce '.[0]' <<< "$blocked") || exit 1
  surviving=$(jq -ce '.[1]' <<< "$blocked") || exit 1
  target=$(jq -er '.pod' <<< "$interrupted") || exit 1
  target_uid=$(jq -er '.uid' <<< "$interrupted") || exit 1
  deletion=$(jq -cn --arg uid "$target_uid" '{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$uid}}') || exit 1
  k --request-timeout=15s delete --raw "/api/v1/namespaces/kaname/pods/$target" -f - <<< "$deletion" >/dev/null || exit 1
  replacement=$(pg_wait 150 'the surviving migration session to advance and the replacement to queue' \
    pg_lock_replacement_waiters "$uid" "$interrupted" "$surviving" "$scope") || exit 1
  pg_lock_cold
  assert_no_installation_jobs "$uid"
  stamp 'Observed the interrupted migration session leave and the replacement wait alongside the surviving session'

  pg_lock_release
  release_done=true
  if [[ -n $original_database ]]; then
    # Confirm only after the same replacement and surviving Pods finish init.
    # The operator's approved revision then rolls both of them.
    prepare_external_operation "$uid" "$generation" "$original_database" "$replacement"
  else
    kn wait --for=condition=Ready kanameinstallation/kaname --timeout=12m
    current=$(api_pods_for_current_revision "$uid")
    jq -e --argjson replacement "$replacement" '
      (.items | map(.metadata.uid) | sort) == ($replacement | map(.uid) | sort) and
      all(.items[]; any(.status.initContainerStatuses[]?; .name == "initialize-db" and .state.terminated.exitCode == 0))
    ' <<< "$current" >/dev/null
  fi
  pg_wait 30 'all initialization lock holders and waiters to exit' pg_lock_no_waiters "$scope"
  test "$(pg_admin "SET search_path = kaname, public;
    SELECT count(*) > 0 AND count(*) = count(DISTINCT version_id) AND bool_and(is_applied)
    FROM goose_db_version WHERE version_id > 0;")" = t
  assert_no_installation_jobs "$uid"
  stamp 'Verified cold migrations completed without duplicates and both replicas became ready with the initialization lock released'
)
