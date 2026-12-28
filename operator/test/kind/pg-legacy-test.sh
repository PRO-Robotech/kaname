#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=operator/test/kind/previous-image.sh
source "$fixtures/previous-image.sh"
# shellcheck source=operator/test/kind/pg-legacy.sh
source "$fixtures/pg-legacy.sh"

expect_failure() {
  if "$@" >/dev/null 2>&1; then
    printf 'Expected failure from %s\n' "$1" >&2
    exit 1
  fi
}

temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
legacy_dir=$temp
mode=legacy
annotation='-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md'
predecessor=20261228044111_native_batch_registration_points.sql
successor=20261228044112_delivery_protocol.sql
printf '%s\n' '-- example migration' '-- +goose Up' 'SELECT true;' > "$temp/original"
original=$(git hash-object "$temp/original")
{
  awk 'BEGIN {for (i=1; i<=186; i++) printf "100644 blob %040d\t%014d_fixture.sql\n", i, i}'
  printf '100644 blob %s\t20261228044110_startup_sweep_work.sql\n' "$original"
  printf '100644 blob 14bbfcf21c11e7f8263a2f8699aea7831610bd31\t%s\n' "$predecessor"
} > "$temp/old"
cp "$temp/old" "$temp/current"
printf '100644 blob d7002f8c4035d10645aaf1b4b53d450b6664cb90\t%s\n' "$successor" >> "$temp/current"
compare_migrations "$temp/old" "$temp/current"

reject_legacy_sql_change() {
  local edited
  printf '%s\n' "$@" > "$temp/edited"
  edited=$(git hash-object "$temp/edited")
  sed "187s/$original/$edited/" "$temp/current" > "$temp/edited-current"
  expect_failure compare_migrations "$temp/old" "$temp/edited-current"
}

# The canonical pair requires the same SQL blobs, including their headers.
reject_legacy_sql_change '-- example migration' "$annotation" '-- +goose Up' 'SELECT true;'
reject_legacy_sql_change '-- example migration' "$annotation" '-- +goose Up' 'SELECT false;'
reject_legacy_sql_change '-- example migration' '-- +goose Up' "$annotation" 'SELECT true;'
reject_legacy_sql_change '-- example migration' "$annotation" "$annotation" '-- +goose Up' 'SELECT true;'
reject_legacy_sql_change '-- example migration' "${annotation/acceptance/architecture}" '-- +goose Up' 'SELECT true;'
sed '166s/100644/100755/' "$temp/old" > "$temp/inherited-old"
expect_failure compare_migrations "$temp/inherited-old" "$temp/current"
sed '166s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' "$temp/old" > "$temp/inherited-old"
expect_failure compare_migrations "$temp/inherited-old" "$temp/current"
mode=compatible
expect_failure compare_migrations "$temp/old" "$temp/current"
mode=legacy
expect_failure compare_migrations "$temp/current" "$temp/current"
head -n 180 "$temp/old" > "$temp/short-old"
expect_failure compare_migrations "$temp/short-old" "$temp/current"
sed '188s/native_batch_registration_points/other/' "$temp/current" > "$temp/wrong-predecessor"
head -n 188 "$temp/wrong-predecessor" > "$temp/wrong-old"
expect_failure compare_migrations "$temp/wrong-old" "$temp/wrong-predecessor"
sed '189s/delivery_protocol/other/' "$temp/current" > "$temp/wrong-successor"
expect_failure compare_migrations "$temp/old" "$temp/wrong-successor"
sed '2d' "$temp/old" > "$temp/missing"
expect_failure compare_migrations "$temp/missing" "$temp/current"
{
  head -n 1 "$temp/old"
  sed '2d' "$temp/old"
} > "$temp/duplicate"
expect_failure compare_migrations "$temp/duplicate" "$temp/current"
expect_failure compare_migrations "$temp/old" "$temp/old"

curl() {
  if [[ $* == *'/readyz' ]]; then
    printf '%s\n' "$probe_body" > "$legacy_dir/readiness.json"
    printf '%s' "$probe_code"
  elif [[ $* == *'/healthz' ]]; then
    printf '%s' "$live_code"
  else
    printf '%s\n' "$messages"
  fi
}
probe_code=200
probe_body='{"status":"ready"}'
pg_legacy_readyz 15443 200
probe_code=503
live_code=200
pg_legacy_livez 15443
probe_body='{"status":"not_ready","dependencies":[{"name":"schema-version","status":"down"}]}'
pg_legacy_readyz 15443 503
expect_failure pg_legacy_readyz 15443 200
expect_failure pg_legacy_readyz 15443 503 "$pg_legacy_name" "$legacy_dir" lro-worker
probe_body='{"status":"not_ready","dependencies":[{"name":"lro-worker","status":"down"}]}'
pg_legacy_readyz 15443 503 "$pg_legacy_name" "$legacy_dir" lro-worker
expect_failure pg_legacy_readyz 15443 503
probe_body='{"status":"not_ready","dependencies":[{"name":"lro-worker","status":"down"},{"name":"database","status":"down"}]}'
expect_failure pg_legacy_readyz 15443 503 "$pg_legacy_name" "$legacy_dir" lro-worker
probe_body='{"status":"shutting_down"}'
expect_failure pg_legacy_readyz 15443 503
probe_body='{"status":"not_ready","dependencies":[{"name":"schema-version","status":"down"},{"name":"database","status":"down"}]}'
expect_failure pg_legacy_readyz 15443 503
live_code=503
expect_failure pg_legacy_livez 15443

legacy_mailbox=http://127.0.0.1:18025
messages='{"messages":[{"data":"Date: Fri, 26 Dec 2026 10:00:00 +0000\r\nMessage-ID: <fixture@example.test>\r\n\r\n"}]}'
pg_legacy_mail_received fixture@example.test 1 '<fixture@example.test>'
expect_failure pg_legacy_mail_received fixture@example.test 0
expect_failure pg_legacy_mail_received fixture@example.test 1 '<replacement@example.test>'
messages=$(jq -c '.messages += .messages' <<< "$messages")
expect_failure pg_legacy_mail_received fixture@example.test 1 '<fixture@example.test>'

uncertain='aa-legacy-000000000000-uncertain@kaname.example.test'
messages=$(jq -cn --arg to "$uncertain" '{messages:[{to:[$to],receivedAt:"2026-12-26T10:00:01.123456Z"}]}')
test "$(pg_legacy_verified_receipt)" = '2026-12-26T10:00:01.123456Z'
messages=$(jq -c '.messages += .messages' <<< "$messages")
expect_failure pg_legacy_verified_receipt
messages=$(jq -c '.messages = [.messages[0]] | .messages[0].to = ["other@example.test"]' <<< "$messages")
expect_failure pg_legacy_verified_receipt
messages=$(jq -c --arg to "$uncertain" '.messages[0] |= (.to=[$to] | .receivedAt=null)' <<< "$messages")
expect_failure pg_legacy_verified_receipt
messages='{"messages":[]}'
expect_failure pg_legacy_verified_receipt
lost_before=2
messages='{"armed":false,"waiting":true,"dropped":2}'
pg_legacy_waiting_ack
expect_failure pg_legacy_reply_lost
messages='{"armed":false,"waiting":false,"dropped":3}'
pg_legacy_reply_lost
expect_failure pg_legacy_waiting_ack
messages='{"armed":false,"waiting":false,"dropped":4}'
expect_failure pg_legacy_reply_lost

legacy_uid=fixture
pg_mixed_image_pods() { printf '%s\n' '{"items":[{"metadata":{"name":"api"}}]}'; }
kn() { printf '%s\n' "$audit_log"; }
audit_log='{"stream":"audit","audit":{"event_type":"iam.user.registered","id":"evt_test"}}'
pg_legacy_audit_received evt_test kaname:test
expect_failure pg_legacy_audit_received evt_other kaname:test
audit_log='{"stream":"worker","audit":{"event_type":"iam.user.registered","id":"evt_test"}}'
expect_failure pg_legacy_audit_received evt_test kaname:test

owner_challenge=$(printf '%096d' 7)
owner_candidate=$(jq -cn --arg value "$owner_challenge" '
  {metadata:{uid:"fixture",generation:2},status:{previousProcessesChallenge:$value,
   conditions:[{type:"Ready",status:"False",observedGeneration:2,reason:"PreviousProcessesUnconfirmed"}]}}')
audit_log=$owner_candidate
test "$(pg_legacy_owner_challenge)" = "$owner_challenge"
for change in '.metadata.uid="other"' '.metadata.generation+=1' '.status.deliveryHandoff={}' \
    '.status.previousProcessesChallenge=""' '.status.conditions[0].status="True"' '.status.conditions[0].reason="DeliveryPaused"'; do
  audit_log=$(jq -c "$change" <<< "$owner_candidate")
  expect_failure pg_legacy_owner_challenge
done
# Exact states, bytes and binding all have to agree. A false success with
# a remaining secret, a changed review row or a missing row must be rejected.
review_run=123456789abc
(
  run=$review_run
  fail=false
  pg_legacy_admin() {
    [[ $fail == false && $1 == *"WHERE singleton AND response_review_pending"* &&
       $1 == *"INSERT INTO kaname.operations"* && $1 == *"op_kind_review_${run}_closed"* &&
       $1 == *"now(),now(),true,"* && $1 == *"EXCEPTION WHEN SQLSTATE '55000'"* &&
       $1 == *"IS DISTINCT FROM 'operation_admission_closed' THEN RAISE;"* &&
       $1 == *"IF EXISTS (SELECT FROM ONLY kaname.operations WHERE id="* ]]
  }
  pg_legacy_check_closed_admission
  fail=true
  expect_failure pg_legacy_check_closed_admission
  fail=false run=invalid
  expect_failure pg_legacy_check_closed_admission
)
(
  run=$review_run
  legacy_primary=kaname-legacy-pg-1
  pg_legacy_admin() {
    [[ $1 == *"INSERT INTO kaname.operations"* && $1 == *"('post'),('neighbor')"* &&
       $1 == *"statement_timestamp()+interval '1 day'"* && $1 != *"secret_response_"* ]]
  }
  pg_response_hold_start() {
    [[ $1 == "$legacy_primary" && $2 == "kaname-ci-review-$run-post" &&
       $3 == *"op_kind_review_${run}_post' FOR NO KEY UPDATE"* &&
       $4 != *"INSERT"* && $4 == *"UPDATE ONLY kaname.operations SET modified_at="* &&
       $4 == *"interval '-235 seconds'"* && $4 == *"interval '-25 hours'"* &&
       $4 == *"op_kind_review_${run}_neighbor"* && $4 == *"modified_at>statement_timestamp()"* &&
       $4 == *"response_data=decode('$pg_response_staged','hex')"* &&
       $4 == *"secret_response_hash) IS NULL"* && $4 == *"IF moved<>2"* ]]
  }
  pg_legacy_stage_responses
  pg_legacy_review_lock post
  expect_failure pg_legacy_review_lock neighbor
  run=invalid
  expect_failure pg_legacy_stage_responses
)
review_before=$(jq -cn --arg type "$pg_response_type" --arg open "$pg_response_open" \
  --arg staged "$pg_response_staged" --arg unreadable "$pg_response_unreadable" '
  def row($data; $state; $modified):
    {type:$type,done:true,data:$data,created:0,modified:$modified,state:$state,bound:($state!=null),unmarked:($state==null)};
  {checked:row($open;1;1),review:row($unreadable;2;2),pending:row($staged;null;9)}')
review_after=$(jq -c '.pending = (.checked | .modified=3)' <<< "$review_before")
pg_response_triple_matches false <<< "$review_before"
pg_response_triple_matches true <<< "$review_after"
expect_failure pg_response_triple_matches true <<< "$review_before"
expect_failure pg_response_triple_matches false <<< "$review_after"
expect_failure pg_response_triple_matches true <<< "$(jq -c --arg staged "$pg_response_staged" '.pending.data=$staged' <<< "$review_after")"
expect_failure pg_response_triple_matches true <<< "$(jq -c '.pending.bound=false' <<< "$review_after")"
expect_failure pg_response_triple_matches false <<< "$(jq -c '.pending.unmarked=false' <<< "$review_before")"
expect_failure pg_response_triple_matches false <<< "$(jq -c 'del(.review)' <<< "$review_before")"
expect_failure pg_response_triple_matches false <<< '{}'

review_sql() {
  [[ $1 == test-database && $2 == *"op_kind_review_${review_run}_"* ]] || return
  printf '%s\n' "$review_snapshot"
}
review_snapshot=$review_after
pg_response_triple_recovered "$review_before" 3 review_sql "$review_run" test-database
expect_failure pg_response_triple_recovered "$review_before" 4 review_sql "$review_run" test-database
expect_failure pg_response_triple_recovered "$review_before" 3 review_sql invalid-run test-database
review_snapshot=$(jq -c '.review.modified+=1' <<< "$review_after")
expect_failure pg_response_triple_recovered "$review_before" 3 review_sql "$review_run" test-database
review_snapshot=$(jq -c '.checked.modified+=1' <<< "$review_after")
expect_failure pg_response_triple_recovered "$review_before" 3 review_sql "$review_run" test-database
printf 'Legacy migration, liveness and readiness, delivery and exact response review controls passed\n'

# Preserve the identities, states and previously accepted times. Observation
# must happen only after the supplied lower bound and by the DB readback time.
signing_before='{"active":{"state":"ACTIVE"},"seen":{"state":"RETIRED","seen":12,"retired":10,"removed":null},"pending":{"state":"RETIRED","seen":null,"retired":11,"removed":null}}'
pg_signing_staged active seen pending <<< "$signing_before"
expect_failure pg_signing_staged active seen pending <<< '{}'
expect_failure pg_signing_staged active seen pending <<< "$(jq -c '.pending.state="REMOVED"' <<< "$signing_before")"
signing_sql() {
  case "$1" in
    *'jsonb_object_agg'*) printf '%s\n' "$signing_snapshot" ;;
    'SELECT extract(epoch FROM clock_timestamp());') printf '21.0\n' ;;
    *'SET LOCAL SESSION AUTHORIZATION kaname_runtime;'*)
      printf '%s\n' "$signing_changed"
      return "${signing_status:-0}"
      ;;
    *) return 1 ;;
  esac
}
signing_after=$(jq -c '.pending.seen=20' <<< "$signing_before")
signing_snapshot=$signing_after
pg_signing_observed "$signing_before" pending 19 signing_sql
expect_failure pg_signing_observed "$signing_before" pending 20.1 signing_sql
signing_snapshot=$(jq -c '.pending.seen=22' <<< "$signing_after")
expect_failure pg_signing_observed "$signing_before" pending 19 signing_sql
signing_snapshot=$(jq -c '.seen.seen=13' <<< "$signing_after")
expect_failure pg_signing_observed "$signing_before" pending 19 signing_sql
signing_snapshot=$signing_before
expect_failure pg_signing_observed "$signing_before" pending 19 signing_sql
signing_changed=''
pg_signing_probe remove signing_sql pending ''
status=0
signing_status=42 pg_signing_probe remove signing_sql pending '' || status=$?
test "$status" = 42
signing_changed=t
expect_failure pg_signing_probe remove signing_sql pending ''
printf 'Signing retirement rejected stale, missing, future or overwritten observations and early removal\n'
