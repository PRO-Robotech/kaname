#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # The isolated Kind scenario supplies the context.

pg_recovery_http() (
  local mode=$1 run=$2 endpoint=$3
  # shellcheck disable=SC2034 # forward and cleanup_forwards use this array.
  local -a forwards=()
  trap cleanup_forwards EXIT
  forward "$endpoint" 9100 || return
  python3 -B "$fixtures/pg-ha-load.py" "$mode" "$work" "$run" --port "$forward_port"
)

pg_recovery_disarm() {
  local runner=$1
  shift
  "$runner" "$@" "BEGIN;
    SET LOCAL lock_timeout='3s';
    SET LOCAL ROLE kaname_migrator;
    DROP TRIGGER kind_recovery_capture ON kaname.recovery_dispatch;
    DROP FUNCTION kind_recovery_fixture.capture();
    COMMIT;"
}

# Accept the same Service name or pod/NAME as forward. The SQL runner receives
# its arguments followed by the query, so this also works on a rebound database.
pg_recovery_stage() (
  local run=$1 endpoint=$2 runner=$3 armed=false schema
  shift 3
  [[ $run =~ ^[0-9a-f]{12}$ ]] || return 1
  trap 'if $armed; then pg_recovery_disarm "$runner" "$@" || true; fi' EXIT
  schema=$(cat "$fixtures/pg-recovery-stage.sql") || return
  "$runner" "$@" "BEGIN;
    SET LOCAL lock_timeout='3s';
    SET LOCAL kind_aa.run='$run';
    $schema
    COMMIT;" || return
  armed=true
  pg_recovery_http recovery-pair "$run" "$endpoint" || return
  pg_recovery_disarm "$runner" "$@" || return
  armed=false
  pg_recovery_snapshot "$runner" "$@" >/dev/null
)

pg_recovery_snapshot() {
  local runner=$1 fingerprint
  shift
  fingerprint=$("$runner" "$@" "
    SET TIME ZONE 'UTC';
    SELECT encode(sha256(convert_to(jsonb_agg(to_jsonb(q) ORDER BY i.recipient)::text,'UTF8')),'hex')
    FROM kind_recovery_fixture.item i JOIN kaname.recovery_dispatch q USING(id)
    CROSS JOIN kind_recovery_fixture.target t
    HAVING count(*)=2 AND bool_and(q.user_id IS NOT DISTINCT FROM
        CASE WHEN i.recipient='known' THEN t.user_id ELSE NULL END)
      AND bool_and(octet_length(q.salt)=16 AND octet_length(q.address_witness)=32
        AND q.requested_at=i.requested_at AND q.expires_at=i.expires_at
        AND q.expires_at=q.requested_at+interval '5 minutes'
        AND q.available_at='infinity'::timestamptz AND q.failures=0
        AND strpos(to_jsonb(q)::text,t.address)=0 AND strpos(to_jsonb(q)::text,t.unknown_address)=0
        AND NOT (to_jsonb(q) ?| ARRAY['email','address','code','code_digest']))
      AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid='kaname.recovery_dispatch'::regclass
        AND tgname='kind_recovery_capture')
      AND to_regprocedure('kind_recovery_fixture.capture()') IS NULL
      AND (SELECT NOT drained AND codes=0 AND letters=0 AND charged=0 AND no_unknown_effect
        FROM kind_recovery_fixture.effects);") || return
  [[ $fingerprint =~ ^[0-9a-f]{64}$ ]] || {
    printf 'S28 fixture did not retain two untouched requests or had an unexpected effect\n' >&2
    return 1
  }
  printf '%s\n' "$fingerprint"
}

pg_recovery_completed() {
  local mode=$1 runner=$2
  shift 2
  case "$mode" in
    live) local effect='codes=1 AND original_codes=1 AND letters=1 AND addressed_letters=1 AND charged=1' ;;
    expired) local effect='codes=0 AND letters=0 AND charged=0' ;;
    fresh) local effect='codes=1 AND fresh_codes=1 AND letters=1 AND addressed_letters=1 AND charged=1' ;;
    *) return 1 ;;
  esac
  test "$("$runner" "$@" "SELECT drained AND no_known_pending AND no_unknown_effect AND $effect
    FROM kind_recovery_fixture.effects;")" = t
}

pg_recovery_release() {
  local require_expired=$1 runner=$2 mode
  shift 2
  mode=$("$runner" "$@" "
    SET lock_timeout='3s';
    WITH choice AS MATERIALIZED (
      SELECT CASE WHEN expires_at<=statement_timestamp() THEN 'expired'
        WHEN NOT $require_expired AND expires_at>statement_timestamp()+interval '35 seconds' THEN 'live'
        ELSE 'waiting' END AS mode
      FROM kind_recovery_fixture.item WHERE recipient='known'
    ), released AS (
      UPDATE kaname.recovery_dispatch q SET available_at=q.requested_at
      FROM kind_recovery_fixture.item i, choice c
      WHERE q.id=i.id AND c.mode<>'waiting' AND q.available_at='infinity'::timestamptz
      RETURNING q.id
    )
    SELECT mode FROM choice WHERE mode<>'waiting' AND (SELECT count(*) FROM released)=2;") || return
  [[ $mode = live || $mode = expired ]] || return 1
  printf '%s\n' "$mode"
}

pg_recovery_resume() {
  local run=$1 endpoint=$2 runner=$3 mode snapshot wait_seconds=40
  local require_expired=${PG_RECOVERY_REQUIRE_EXPIRED:-false} expected=${PG_RECOVERY_EXPECTED_FINGERPRINT:-}
  shift 3
  [[ $run =~ ^[0-9a-f]{12}$ && $require_expired =~ ^(true|false)$ ]] || return 1
  snapshot=$(pg_recovery_snapshot "$runner" "$@") || return
  if [[ -n $expected && $snapshot != "$expected" ]]; then
    printf 'S28 pending requests changed before worker release\n' >&2
    return 1
  fi
  # If the remaining time cannot cover the consumption probe, observe natural
  # expiry instead. Never extend requested_at or expires_at to fit the test.
  if [[ $require_expired = true ]]; then wait_seconds=310; fi
  mode=$(pg_wait "$wait_seconds" 'S28 safe release under the original deadline' \
    pg_recovery_release "$require_expired" "$runner" "$@") || return
  pg_wait 30 "S28 consumption of both restored requests ($mode)" pg_recovery_completed "$mode" "$runner" "$@" || return
  if [[ $mode = live ]]; then
    stamp 'S28 consumed both requests and issued one code, letter obligation and recipient charge with the original deadline'
  else
    stamp 'S28 consumed the expired and empty requests without a code, letter obligation or recipient charge'
    "$runner" "$@" 'UPDATE kind_recovery_fixture.target SET fresh_after=clock_timestamp();' || return
    pg_recovery_http recovery-fresh "$run" "$endpoint" || return
    pg_wait 30 'S28 fresh HTTP recovery positive control' pg_recovery_completed fresh "$runner" "$@" || return
    stamp 'S28 fresh HTTP recovery produced one code, letter obligation and recipient charge on the restored database'
  fi
}

pg_recovery_ready_issued() {
  local run=$1 started=$2 runner=$3
  shift 3
  [[ $run =~ ^[0-9a-f]{12}$ && $started =~ ^[0-9]{16}$ ]] || return 1
  test "$("$runner" "$@" "
    SELECT NOT EXISTS (SELECT FROM kaname.recovery_dispatch q WHERE q.user_id=u.id)
      AND (SELECT count(*)=1 AND bool_and(c.issued_at>=to_timestamp($started::double precision/1e6)
          AND c.expires_at=c.issued_at+interval '5 minutes' AND c.consumed_at IS NULL)
        FROM kaname.recovery_codes c WHERE c.user_id=u.id)
      AND (SELECT count(*)=1 AND bool_and(m.resource_id=u.id AND m.resource_kind='RecoveryMail'
          AND m.payload->>'user_id'=u.id AND m.payload->>'to'=u.email AND coalesce(m.payload->>'code','')<>'')
        FROM kaname.invite_mail_outbox m WHERE m.event_type='mail.recovery.send'
          AND (m.resource_id=u.id OR m.payload->>'user_id'=u.id OR m.payload->>'to'=u.email))
      AND (SELECT sent=1 FROM kaname.invite_mail_windows WHERE kind='recovery' AND recipient=u.email)
    FROM kaname.users u WHERE email='aa-$run-expiry@kaname.example.test';")" = t
}

pg_recovery_ready_control() {
  local run=$1 endpoint=$2 runner=$3 started
  shift 3
  started=$("$runner" "$@" "
    SELECT (extract(epoch FROM statement_timestamp())*1000000)::bigint
    FROM kind_recovery_fixture.item WHERE recipient='known' AND expires_at>statement_timestamp();") || return
  # A separate eligible user can progress while the retained request waits
  # for its original deadline. The ordinary expired branch covers later Ready.
  [[ -n $started ]] || return 0
  pg_recovery_http recovery-ready "$run" "$endpoint" || return
  pg_wait 30 'S28 HTTP recovery while the original restored request is still held' \
    pg_recovery_ready_issued "$run" "$started" "$runner" "$@" || return
  stamp 'S28 recorded one code, letter obligation and recipient charge for the independent user while the original request remained held'
}

pg_recovery_cleanup() {
  local runner=$1
  shift
  "$runner" "$@" 'BEGIN;
    SET LOCAL ROLE kaname_migrator;
    DROP VIEW kind_recovery_fixture.effects;
    DROP TABLE kind_recovery_fixture.item, kind_recovery_fixture.target;
    DROP SCHEMA kind_recovery_fixture;
    COMMIT;'
}

pg_recovery_verify_external_logins() {
  local database=$1 port=$2 role
  for role in runtime role-writer; do
    # Credentials travel on stdin, outside command arguments and logs.
    # shellcheck disable=SC2016 # The PostgreSQL container expands this script.
    if ! {
      kn get "secret/kaname-$role" -o json |
        jq -er --arg user "kaname_${role//-/_}" '
          (.data.username | @base64d) as $name |
          (.data.password | @base64d) as $password |
          select($name == $user and ($password | test("^[0-9a-f]{64}$"))) |
          $name, $password
        ' || exit 1
      cat "$fixtures/pg-recovery-grants.sql"
    } | k -n kaname-external-db exec -i deployment/postgres -c postgres -- timeout 25 sh -ec '
      IFS= read -r PGUSER
      IFS= read -r PGPASSWORD
      PGHOST=$1 PGHOSTADDR=$POD_IP PGPORT=$2 PGDATABASE=$3
      export PGUSER PGPASSWORD PGHOST PGHOSTADDR PGPORT PGDATABASE
      export PGSSLMODE=verify-full PGSSLROOTCERT=/pg-tls/ca.crt PGCONNECT_TIMEOUT=5
      exec psql -Xqw -v ON_ERROR_STOP=1
    ' sh "$pg_host" "$port" "$database" >/dev/null 2>&1; then
      printf 'S28 worker queue grant probe failed for %s\n' "$role" >&2
      return 1
    fi
  done
  stamp 'S28 verified the worker queue grants and TRUNCATE refusals through two authenticated limited PostgreSQL logins'
}
