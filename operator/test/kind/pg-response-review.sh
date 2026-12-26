#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# shellcheck disable=SC2154 # Sourced by the isolated Kind scenarios.

if declare -F pg_response_triple_seed >/dev/null; then return; fi

readonly pg_response_type='type.googleapis.com/kaname.cloud.iam.v1.IssueSAKeyResponse'
# IssueSAKeyResponse client_id (field 2), plus an unknown field (123).
readonly pg_response_open='12067075626c6963da070178'
# Add the literal synthetic value "fixture" in private_key_pem (field 4).
readonly pg_response_staged='12067075626c6963220766697874757265da070178'
readonly pg_response_unreadable='1205ff'

pg_response_triple_seed() {
  local sql=$1 run=$2
  shift 2
  [[ $run =~ ^[a-f0-9]{12}$ ]] || return 1
  "$sql" "$@" "INSERT INTO kaname.operations
    (id,description,created_at,modified_at,done,response_type,response_data)
    SELECT 'op_kind_review_${run}_'||fixture.name, 'synthetic kind response',
      statement_timestamp()-interval '26 hours', statement_timestamp()+fixture.age,
      true, '$pg_response_type', decode(fixture.body,'hex')
    FROM (VALUES ('checked',interval '-25 hours','$pg_response_staged'),
                 ('review',interval '-25 hours','$pg_response_unreadable'),
                 ('pending',interval '1 day','$pg_response_staged')) fixture(name,age,body);" 2>/dev/null
}

pg_response_triple_snapshot() {
  local sql=$1 run=$2
  shift 2
  [[ $run =~ ^[a-f0-9]{12}$ ]] || return 1
  "$sql" "$@" "SELECT jsonb_object_agg(fixture.name, jsonb_build_object(
    'type',o.response_type,'done',o.done,'data',encode(o.response_data,'hex'),
    'created',extract(epoch FROM o.created_at), 'modified',extract(epoch FROM o.modified_at),
    'state',o.secret_response_state,
    'bound',o.secret_response_id IS NOT DISTINCT FROM o.id
      AND o.secret_response_type IS NOT DISTINCT FROM o.response_type
      AND o.secret_response_at IS NOT DISTINCT FROM o.modified_at
      AND o.secret_response_hash IS NOT DISTINCT FROM sha256(o.response_data),
    'unmarked', ROW(o.secret_response_state,o.secret_response_id,o.secret_response_type,
                   o.secret_response_at,o.secret_response_hash) IS NULL))
    FROM (VALUES ('checked'),('review'),('pending')) fixture(name)
    JOIN kaname.operations o ON o.id='op_kind_review_${run}_'||fixture.name;" 2>/dev/null
}

pg_response_triple_matches() {
  local finished=$1
  jq -e --arg type "$pg_response_type" --arg open "$pg_response_open" \
    --arg staged "$pg_response_staged" --arg unreadable "$pg_response_unreadable" --argjson finished "$finished" '
      def observed($body; $state):
        .type == $type and .done == true and .data == $body and
        (.created | type) == "number" and (.modified | type) == "number" and
        .state == $state and .bound == ($state != null) and .unmarked == ($state == null);
      keys == ["checked", "pending", "review"] and
      (.checked | observed($open; 1)) and (.review | observed($unreadable; 2)) and
      (.pending | if $finished then observed($open; 1) else observed($staged; null) end)
    ' >/dev/null
}

pg_response_triple_ready() {
  local snapshot
  snapshot=$(pg_response_triple_snapshot "$@") || return
  pg_response_triple_matches false <<< "$snapshot" || return
  printf '%s\n' "$snapshot"
}

pg_response_triple_release() {
  local sql=$1 run=$2 modified
  shift 2
  [[ $run =~ ^[a-f0-9]{12}$ ]] || return 1
  modified=$("$sql" "$@" "UPDATE kaname.operations SET modified_at=statement_timestamp()-interval '25 hours'
    WHERE id='op_kind_review_${run}_pending' AND secret_response_state IS NULL
      AND response_data=decode('$pg_response_staged','hex') RETURNING extract(epoch FROM modified_at);" 2>/dev/null) || return
  [[ $modified =~ ^[0-9]+([.][0-9]+)?$ ]] || return 1
  printf '%s\n' "$modified"
}

pg_response_triple_recovered() {
  local expected=$1 modified=$2 snapshot
  shift 2
  snapshot=$(pg_response_triple_snapshot "$@") || return
  pg_response_triple_matches true <<< "$snapshot" || return
  jq -e --argjson expected "$expected" --argjson modified "$modified" '
    .checked == $expected.checked and .review == $expected.review and
    .pending.created == $expected.pending.created and .pending.modified == $modified
  ' <<< "$snapshot" >/dev/null
}

pg_response_triple_xmins() {
  local sql=$1 run=$2
  shift 2
  [[ $run =~ ^[a-f0-9]{12}$ ]] || return 1
  "$sql" "$@" "SELECT string_agg(xmin::text, ',' ORDER BY id) FROM kaname.operations
    WHERE id IN ('op_kind_review_${run}_checked','op_kind_review_${run}_review') HAVING count(*)=2;"
}

pg_response_permissions() {
  local sql=$1
  shift
  test "$("$sql" "$@" "SELECT
    (SELECT relowner::regrole::text='kaname_migrator' FROM pg_class
      WHERE oid='kaname.operations'::regclass) AND
    (SELECT relowner::regrole::text='kaname_migrator' FROM pg_class
      WHERE oid='kaname.delivery_protocol'::regclass) AND
    has_column_privilege('kaname_runtime','kaname.operations','secret_response_hash','SELECT') AND
    has_column_privilege('kaname_runtime','kaname.operations','secret_response_hash','UPDATE') AND
    has_column_privilege('kaname_runtime','kaname.delivery_protocol','response_review_pending','SELECT');")" = t || return
  "$sql" "$@" "$(cat <<'SQL'
BEGIN;
SET LOCAL SESSION AUTHORIZATION kaname_runtime;
DO $fixture$ BEGIN
  BEGIN
    UPDATE kaname.delivery_protocol SET response_review_pending = NOT response_review_pending WHERE singleton;
    RAISE EXCEPTION 'runtime changed the response review gate';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END $fixture$;
ROLLBACK;
SQL
  )" >/dev/null
}

pg_response_hold_start() {
  local pod=$1 app=$2 statement=$3 seed=${4:-}
  local -a setup=()
  if [[ -n $seed ]]; then setup=(-c "$seed"); fi
  # The sleep bounds an independently released transaction. The caller
  # proceeds only once PostgreSQL proves possession of its relation lock.
  kn exec "$pod" -c postgres -- env "PGAPPNAME=$app" PGOPTIONS='-c statement_timeout=75000' \
    psql -XqAtw -v ON_ERROR_STOP=1 -U postgres -d kaname \
    "${setup[@]}" -c "BEGIN; $statement; SELECT pg_sleep(75); ROLLBACK;" >/dev/null 2>&1 &
  # shellcheck disable=SC2034 # The caller releases and waits for this process.
  response_hold_pid=$!
}

pg_response_hold_release() {
  local sql=$1 app=$2
  shift 2
  [[ $app =~ ^kaname-ci-(review-[a-f0-9]{12}-(pre|post|ha)|signing-[a-f0-9]{12}-(pod|writer))$ ]] || return 1
  "$sql" "$@" "SELECT pg_terminate_backend(pid,5000) FROM pg_stat_activity
    WHERE datname=current_database() AND application_name='$app'
      AND usename='postgres' AND client_addr IS NULL;" >/dev/null
}
