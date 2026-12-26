#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # The isolated product scenario supplies the Kind context.

pg_active_register_fixtures() (
  local run=$1
  [[ $run =~ ^[0-9a-f]{12}$ ]] || exit 1
  # shellcheck disable=SC2034 # forward and cleanup_forwards use this local array.
  local -a forwards=()
  trap cleanup_forwards EXIT
  forward kaname-internal 9100
  python3 -B "$fixtures/pg-ha-load.py" seed "$work" "$run" --port "$forward_port"
)

pg_active_stage() {
  local run=$1 lease=$2 primary=${3:-}
  [[ $run =~ ^[0-9a-f]{12}$ && $lease =~ ^[1-9][0-9]*$ ]] || return 1
  pg_admin "BEGIN;
    SET LOCAL kind_aa.run='$run';
    SET LOCAL kind_aa.lease='$lease seconds';
    $(cat "$fixtures/pg-active-seed.sql")
    COMMIT;" "$primary"
}

pg_active_pending() {
  local runner=$1
  shift
  "$runner" "$@" 'SELECT evidence FROM kind_aa_fixture.pending;' |
    jq -ce 'select(.work and .event and .delivery and .expiry and (.audit | length == 2))'
}

pg_active_resume() {
  local runner=$1
  shift
  # Move only our abandoned leases past the database clock after proving that
  # they survived intact. The test never clears their fencing tokens or ACKs.
  "$runner" "$@" "BEGIN;
    UPDATE kaname.binding_reconcile_work w SET lease_until=clock_timestamp()-interval '1 second'
    FROM kind_aa_fixture.target f WHERE f.binding_id=w.binding_id AND w.lease_token=f.old_lease;
    UPDATE kaname.resource_reconcile_attempt a SET lease_until=clock_timestamp()-interval '1 second'
    FROM kind_aa_fixture.target f WHERE f.event_id=a.event_id AND a.token=f.old_lease;
    UPDATE kaname.binding_expiry_attempt a SET lease_until=clock_timestamp()-interval '1 second'
    FROM kind_aa_fixture.target f WHERE f.binding_id=a.binding_id AND a.token=f.old_lease;
    COMMIT;"
}

pg_active_recovered() {
  local runner=$1
  shift
  test "$("$runner" "$@" 'SELECT verified FROM kind_aa_fixture.recovered;')" = t
}

pg_active_quota_sql() {
  cat <<'SQL'
SET ROLE kaname_runtime;
SELECT jsonb_build_object(
    'window', (SELECT to_jsonb(q) - 'key_digest' FROM kaname.oauth_quota_failed_proofs q
      WHERE q.key_digest=sha256(kaname.oauth_quota_key_v1() || convert_to('kind-aa-restore','UTF8'))),
    'privateKeyInvisible', NOT has_table_privilege('kaname.authority_oauth_quota_key','SELECT')
);
SQL
}

pg_active_quota_seed() {
  pg_admin "SET ROLE kaname_runtime;
    SELECT kaname.oauth_quota_record_proof_v1(
      sha256(kaname.oauth_quota_key_v1() || convert_to('kind-aa-restore','UTF8')), 3, interval '2 hours');
    SELECT kaname.oauth_quota_record_proof_v1(
      sha256(kaname.oauth_quota_key_v1() || convert_to('kind-aa-restore','UTF8')), 3, interval '2 hours');" >/dev/null
  pg_admin "$(pg_active_quota_sql)" > "$work/pg-external-quota"
  jq -e '.privateKeyInvisible and (.window.failures | length == 2)' "$work/pg-external-quota" >/dev/null
}

pg_active_quota_recovered() {
  local database=$1
  pg_restore_sql "$database" "$(pg_active_quota_sql)" | cmp -s "$work/pg-external-quota" - || return
  # One more failure extends the same restored window under the new login OID.
  # Roll back the probe so a second read must recover the original two proofs.
  test "$(pg_restore_sql "$database" "
    BEGIN;
    SET LOCAL ROLE kaname_runtime;
    SELECT kaname.oauth_quota_record_proof_v1(
      sha256(kaname.oauth_quota_key_v1() || convert_to('kind-aa-restore','UTF8')), 3, interval '2 hours');
    SELECT cardinality(failures)=3 FROM kaname.oauth_quota_failed_proofs
    WHERE key_digest=sha256(kaname.oauth_quota_key_v1() || convert_to('kind-aa-restore','UTF8'));
    ROLLBACK;")" = $'\nt' || return
  pg_restore_sql "$database" "$(pg_active_quota_sql)" | cmp -s "$work/pg-external-quota" -
}
