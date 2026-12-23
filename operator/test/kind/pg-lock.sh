#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# Sourced by product.sh.
# shellcheck disable=SC2154

# The two int32 keys match operator/cmd/kaname-launch/main.go.
readonly pg_lock_namespace=$((0x4b414e41)) pg_lock_key=$((0x494e4954))
readonly pg_lock_match="l.locktype = 'advisory' AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
  AND l.classid = $pg_lock_namespace::oid AND l.objid = $pg_lock_key::oid AND l.objsubid = 2"

pg_lock_snapshot() {
  pg_admin "SELECT coalesce(json_agg(json_build_object(
      'pid', l.pid, 'client', host(a.client_addr), 'user', a.usename, 'name', a.application_name,
      'mode', l.mode, 'granted', l.granted, 'advisory_wait', a.wait_event_type = 'Lock' AND a.wait_event = 'advisory'
    ) ORDER BY l.pid), '[]')
    FROM pg_locks l LEFT JOIN pg_stat_activity a USING (pid) WHERE $pg_lock_match;"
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
  pg_admin "ALTER ROLE kaname_migrator IN DATABASE kaname RESET client_connection_check_interval;" || return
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
  # A blocked backend can otherwise outlive its Pod until the next socket I/O.
  # This setting is scoped to the fixture's migration role in this database.
  pg_admin "ALTER ROLE kaname_migrator IN DATABASE kaname SET client_connection_check_interval = '1s';"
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
  local uid=$1 pods locks
  pods=$(api_pods_for_current_revision "$uid") || return
  pods=$(jq -ce '
    def done($name): any(.status.initContainerStatuses[]?; .name == $name and .state.terminated.exitCode == 0);
    .items |
    select(length == 2 and ([.[].status.podIP] | unique | length) == 2 and all(.[];
      (.status.podIP | type == "string" and length > 0) and done("db-check") and
      any(.status.initContainerStatuses[]?; .name == "initialize-db" and .state.running != null) and
      all(.status.containerStatuses[]?; .name != "kaname" or
        (.state.running == null and .state.terminated == null and (.restartCount // 0) == 0)))) |
    map({pod: .metadata.name, uid: .metadata.uid, client: .status.podIP})
  ' <<< "$pods") || return
  locks=$(pg_lock_snapshot) || return
  jq -ce --arg name "$pg_lock_app" --argjson pods "$pods" '
    select(length == 3 and all(.[]; .mode == "ExclusiveLock") and
      (map(select(.granted and .user == "postgres" and .name == $name and .client == null)) | length) == 1) |
    map(select(.granted == false and .user == "kaname_migrator" and .advisory_wait)) as $waiters |
    select(($waiters | map(.client) | sort) == ($pods | map(.client) | sort)) |
    [$pods[] as $pod | $waiters[] | select(.client == $pod.client) | $pod + {pid}] | sort_by(.pod)
  ' <<< "$locks"
}

pg_lock_replacement_waiters() {
  local uid=$1 interrupted=$2 surviving=$3 waiters
  waiters=$(pg_lock_waiters "$uid") || return
  jq -ce --argjson interrupted "$interrupted" --argjson surviving "$surviving" '
    select(index($surviving) != null and
      all(.[]; .uid != $interrupted.uid and .pid != $interrupted.pid))
  ' <<< "$waiters"
}

pg_lock_no_waiters() {
  test "$(pg_lock_snapshot)" = '[]'
}

pg_lock_verify() (
  [[ ${profile:-} = external-csi && -n ${pg_lock_app:-} ]] || exit 2
  assert_kind_context
  local uid blocked interrupted surviving target replacement current release_done=false
  # Keep the lock state for failures and immediately release this fixture's session.
  trap 'if (($? != 0)); then
    pg_lock_snapshot > "$work/pg-initialization-lock-failure.json" || true
    if [[ $release_done = false ]]; then pg_lock_release || true; fi
  fi' EXIT

  uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')
  blocked=$(pg_wait 150 'both Kaname migration sessions waiting for the lock' pg_lock_waiters "$uid")
  pg_lock_cold
  assert_no_installation_jobs "$uid"
  stamp 'Observed both current init containers blocked in PostgreSQL with the database still empty'

  interrupted=$(jq -ce '.[0]' <<< "$blocked")
  surviving=$(jq -ce '.[1]' <<< "$blocked")
  target=$(jq -er '.pod' <<< "$interrupted")
  test "$(kn --request-timeout=10s get "pod/$target" -o 'jsonpath={.metadata.uid}')" = "$(jq -er '.uid' <<< "$interrupted")"
  kn --request-timeout=15s delete "pod/$target" --wait=false
  replacement=$(pg_wait 150 'the replacement and surviving migration sessions waiting for the lock' \
    pg_lock_replacement_waiters "$uid" "$interrupted" "$surviving")
  pg_lock_cold
  assert_no_installation_jobs "$uid"
  stamp 'Observed the interrupted migration session leave and the replacement wait alongside the surviving session'

  pg_lock_release
  release_done=true
  kn wait --for=condition=Ready kanameinstallation/kaname --timeout=12m
  current=$(api_pods_for_current_revision "$uid")
  jq -e --argjson replacement "$replacement" '
    (.items | map(.metadata.uid) | sort) == ($replacement | map(.uid) | sort) and
    all(.items[]; any(.status.initContainerStatuses[]?; .name == "initialize-db" and .state.terminated.exitCode == 0))
  ' <<< "$current" >/dev/null
  pg_wait 30 'all initialization lock holders and waiters to exit' pg_lock_no_waiters
  test "$(pg_admin "SET search_path = kaname, public;
    SELECT count(*) > 0 AND count(*) = count(DISTINCT version_id) AND bool_and(is_applied)
    FROM goose_db_version WHERE version_id > 0;")" = t
  assert_no_installation_jobs "$uid"
  stamp 'Verified cold migrations completed without duplicates and both replicas became ready with the initialization lock released'
)
