#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # Sourced by product.sh in the isolated external fixture.

pg_restore_export_identity() {
  k -n kaname-external-db exec -i deploy/postgres -c postgres -- \
    psql -XqAtw -v ON_ERROR_STOP=1 -U kaname_migrator -p 5432 -d kaname -v mode=export \
    < "$repo/operator/postgres/logical-restore.sql"
}

pg_restore_capture_roles() {
  pg_restore_export_identity > "$work/pg-source-identity.json"
  jq -e '.format == "kaname-gen1/1" and .owner == "kaname_migrator" and
    .runtime == "kaname_runtime" and .writer == "kaname_role_writer" and .project == true and
    (.rollback | length == 12) and (.seed | length > 0)' "$work/pg-source-identity.json" >/dev/null
}

pg_restore_apply_identity() {
  local database=$1 identity=$2
  # Use the same production procedure as the runbook. The identity file and
  # the SQL travel on stdin, outside process arguments and workflow logs.
  # shellcheck disable=SC2016
  { cat "$identity"; cat "$repo/operator/postgres/logical-restore.sql"; } |
    k -n kaname-external-db exec -i deploy/postgres -c postgres -- sh -ec '
      IFS= read -r KANAME_RESTORE_IDENTITY
      export KANAME_RESTORE_IDENTITY
      exec psql -XqAtw -v ON_ERROR_STOP=1 -U kaname_migrator -h /tmp -p 55432 -d "$1" -v mode=rebind
    ' sh "$database"
}

pg_restore_reject_identity() {
  local database=$1 identity=$2 expected=$3
  if pg_restore_apply_identity "$database" "$identity" > "$work/pg-restore-refusal.log" 2>&1; then
    printf 'Unsafe PostgreSQL role rebinding succeeded\n' >&2
    return 1
  fi
  grep -Fq "$expected" "$work/pg-restore-refusal.log" || {
    printf 'Expected PostgreSQL refusal was missing: %s\n' "$expected" >&2
    return 1
  }
}

pg_restore_pair_ready() {
  local database=$1
  k -n kaname-external-db exec deploy/postgres -c postgres -- \
    psql -XqAtw -v ON_ERROR_STOP=1 -h /tmp -p 55432 -U kaname_role_writer -d "$database" \
      -c "SELECT kaname.authority_role_actor_pair_ready_v1('kaname_runtime'::regrole, 'kaname_runtime');"
}

pg_restore_worker_grants() {
  local database=$1
  test "$(pg_restore_sql "$database" "
    WITH public_work(name) AS (VALUES ('binding_reconcile_work'), ('binding_reconcile_event'),
        ('binding_reconcile_completion'), ('binding_reconcile_census'), ('binding_reconcile_report'),
        ('resource_reconcile_attempt'), ('binding_expiry_attempt'), ('oauth_quota_pace'),
        ('oauth_quota_failed_proofs'), ('binding_reconcile_observation'),
        ('recovery_dispatch'), ('audit_delivery'), ('invite_mail_delivery'))
    SELECT count(*)=13 AND bool_and(c.relowner='kaname_migrator'::regrole
        AND NOT EXISTS(SELECT FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE']) AS p(privilege)
            WHERE (w.name<>'binding_reconcile_observation' OR p.privilege<>'UPDATE')
              AND NOT has_table_privilege('kaname_runtime',c.oid,p.privilege))
        AND NOT has_table_privilege('kaname_runtime',c.oid,'TRUNCATE')
        AND NOT has_table_privilege('kaname_role_writer',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'))
        AND NOT has_table_privilege('kaname_runtime','kaname.authority_oauth_quota_key','SELECT,INSERT,UPDATE,DELETE')
        AND NOT has_table_privilege('kaname_runtime','kaname_reconcile.binding_registration_delta','SELECT,INSERT,UPDATE,DELETE')
        AND NOT has_table_privilege('kaname_role_writer','kaname_reconcile.binding_registration_delta','SELECT,INSERT,UPDATE,DELETE')
    FROM public_work w JOIN pg_class c ON c.oid=to_regclass('kaname.'||w.name);")" = t
}

pg_restore_rebind_roles() {
  local database=$1 identity="$work/pg-source-identity.json" invalid="$work/pg-wrong-identity.json"
  local probe='kaname.authority_module_seed_execute_ready_v1(oid,text,integer,text,text,text,bigint,text)'
  test "$(pg_restore_pair_ready "$database")" = f
  jq -c '.runtimeOID = .writerOID' "$identity" > "$invalid"
  pg_restore_reject_identity "$database" "$invalid" 'Source identity does not match this archive'
  pg_restore_sql "$database" 'ALTER ROLE kaname_role_writer INHERIT'
  pg_restore_reject_identity "$database" "$identity" 'Expected two limited Kaname LOGIN roles'
  pg_restore_sql "$database" 'ALTER ROLE kaname_role_writer NOINHERIT'

  # Force a late failure after the OID updates. Re-exporting the old document
  # would require the original cluster, so retry with the exact same input.
  pg_restore_sql "$database" "SET ROLE kaname_migrator; REVOKE EXECUTE ON FUNCTION $probe FROM kaname_role_writer"
  pg_restore_reject_identity "$database" "$identity" 'Gen1 storage or grants failed verification'
  test "$(pg_restore_pair_ready "$database")" = f
  pg_restore_sql "$database" "SET ROLE kaname_migrator; GRANT EXECUTE ON FUNCTION $probe TO kaname_role_writer"
  stamp 'Rejected a mismatched source identity and an unsafe LOGIN, rolled back on a missing writer grant'

  pg_restore_apply_identity "$database" "$identity"
  test "$(pg_restore_pair_ready "$database")" = t
  test "$(k -n kaname-external-db exec deploy/postgres -c postgres -- \
      psql -XqAtw -v ON_ERROR_STOP=1 -h /tmp -p 55432 -U kaname_role_writer -d "$database" \
        -c "SELECT kaname.authority_project_create_gen1_ready_v1('kaname_runtime'::regrole, 'kaname_runtime')
               AND kaname.authority_group_create_ready_v1('kaname_runtime'::regrole, 'kaname_runtime');")" = t
  test "$(pg_restore_sql "$database" "
    SET search_path = pg_catalog, kaname;
    SELECT (SELECT count(*) = 12 AND bool_and(
        object_owner = 'kaname_migrator'::regrole AND object_oid = CASE object_kind
          WHEN 'table' THEN object_name::regclass::oid
          WHEN 'function' THEN object_name::regprocedure::oid END
        AND saved_runtime_oids <@ ARRAY['kaname_runtime'::regrole::oid])
      FROM kaname.authority_producer_acl_restore_v2)
      AND (SELECT runtime_oid = 'kaname_runtime'::regrole FROM kaname.authority_sa_key_bootstrap_pin)
      AND NOT EXISTS (SELECT FROM pg_roles r JOIN pg_shdepend d
          ON d.refclassid='pg_authid'::regclass AND d.refobjid=r.oid
          WHERE starts_with(r.rolname::text, 'kind_restore_unused_'))
      AND NOT EXISTS (SELECT FROM kaname.authority_personal_bootstrap_ticket)
      AND NOT EXISTS (SELECT FROM kaname.authority_invite_service_origin_ticket)
      AND NOT EXISTS (SELECT FROM kaname_history.subscription_origin WHERE pending IS NOT NULL);")" = t
  pg_restore_worker_grants "$database"
  # The trusted source and its enrollment must still match, including object OIDs.
  pg_restore_export_identity | cmp -s "$identity" -
  stamp 'Verified the rebound Gen1 pair, 12 ACL snapshot objects, worker and quota grants, and no grants to old OID placeholders'
}
