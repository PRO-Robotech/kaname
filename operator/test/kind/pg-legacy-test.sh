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
export GITHUB_SHA
GITHUB_SHA=$(git rev-parse HEAD)
mode=legacy
annotation='-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md'
path='20261226210000_native_batch_registration_points.sql'
printf '%s\n' '-- example migration' '-- +goose Up' 'SELECT true;' > "$temp/original"
printf '%s\n' '-- example migration' "$annotation" '-- +goose Up' 'SELECT true;' > "$temp/edited"
original=$(git hash-object "$temp/original")
edited=$(git hash-object "$temp/edited")
printf '100644 blob %s\t%s\n' "$original" "$path" > "$temp/old"
printf '100644 blob %s\t%s\n100644 blob %s\t%s\n' "$edited" "$path" "$edited" \
  '20261226215000_delivery_protocol.sql' > "$temp/current"
git() {
  if [[ $1 == show && $2 == "$GITHUB_SHA:internal/migrations/$path" ]]; then
    cat "$temp/edited"
  else
    command git "$@"
  fi
}
compare_migrations "$temp/old" "$temp/current"
original_path=$path
path='20261221161000_subscription_event_ownership.sql'
sed "s/$original_path/$path/g" "$temp/old" > "$temp/inherited-old"
sed "s/$original_path/$path/g" "$temp/current" > "$temp/inherited-current"
expect_failure compare_migrations "$temp/inherited-old" "$temp/inherited-current"
path=$original_path
mode=compatible
expect_failure compare_migrations "$temp/old" "$temp/current"
mode=legacy
cp "$temp/edited" "$temp/approved"
printf '%s\n' '-- example migration' "$annotation" '-- +goose Up' 'SELECT false;' > "$temp/edited"
expect_failure compare_migrations "$temp/old" "$temp/current"
printf '%s\n' '-- example migration' '-- +goose Up' "$annotation" 'SELECT true;' > "$temp/edited"
expect_failure compare_migrations "$temp/old" "$temp/current"
printf '%s\n' '-- example migration' "$annotation" "$annotation" '-- +goose Up' 'SELECT true;' > "$temp/edited"
expect_failure compare_migrations "$temp/old" "$temp/current"
printf '%s\n' '-- example migration' "${annotation/acceptance/architecture}" '-- +goose Up' 'SELECT true;' > "$temp/edited"
expect_failure compare_migrations "$temp/old" "$temp/current"
mv "$temp/approved" "$temp/edited"
printf '100644 blob %s\t%s\n' "$original" '20261226215000_delivery_protocol.sql' >> "$temp/old"
expect_failure compare_migrations "$temp/old" "$temp/current"
sed -i '$d' "$temp/old"
cat "$temp/old" "$temp/old" > "$temp/duplicate"
expect_failure compare_migrations "$temp/duplicate" "$temp/current"
sed '$d' "$temp/current" > "$temp/without-protocol"
expect_failure compare_migrations "$temp/old" "$temp/without-protocol"

curl() {
  if [[ $* == *'/readyz' ]]; then
    printf '%s\n' "$probe_body" > "$legacy_dir/readiness.json"
    printf '%s' "$probe_code"
  else
    printf '%s\n' "$messages"
  fi
}
probe_code=200
probe_body='{"status":"ready"}'
pg_legacy_readyz 15443 200
probe_code=503
probe_body='{"status":"not_ready","dependencies":[{"name":"schema-version","status":"down"}]}'
pg_legacy_readyz 15443 503
expect_failure pg_legacy_readyz 15443 200
probe_body='{"status":"shutting_down"}'
expect_failure pg_legacy_readyz 15443 503
probe_body='{"status":"not_ready","dependencies":[{"name":"schema-version","status":"down"},{"name":"database","status":"down"}]}'
expect_failure pg_legacy_readyz 15443 503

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
printf 'Legacy migration lineage, schema readiness, audit, SMTP identity and lost-reply controls passed\n'
