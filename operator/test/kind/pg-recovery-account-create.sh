#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# shellcheck disable=SC2154 # Sourced by pg-restore.sh in the isolated Kind test.

pg_recovery_account_create_rpc() (
  local pod=$1 pki=$2 run=$3 phase=$4 lane_port issuance_port
  [[ $run =~ ^[0-9a-f]{12}$ && $phase =~ ^(source|restored)$ ]] || return 1
  # shellcheck disable=SC2034 # forward and cleanup_forwards use this array.
  local -a forwards=()
  trap cleanup_forwards EXIT
  forward "pod/$pod" 9100 || return
  lane_port=$forward_port
  forward "pod/$pod" 9096 || return
  issuance_port=$forward_port
  forward "pod/$pod" 9098 || return
  timeout 75s python3 -B "$fixtures/pg-recovery-account-create.py" \
    "$work" "$pki" "$run" "$phase" "$lane_port" "$issuance_port" "$forward_port"
)

pg_recovery_account_create_evidence() {
  local account=$1 held=$2 sql=$3 email
  shift 3
  [[ $account =~ ^acc[a-z0-9]{17}$ && $held =~ ^([0-9]+:[0-9]+:([0-9]+(,[0-9]+)*)?)?$ ]] || return 1
  email=$(jq -ser 'select(length == 1) | [.[0].values[] | select(.key == "loginLaneEmail") | .value] |
    select(length == 1) | .[0] | strings | select(test("\\Akind-[0-9a-f]{16}@kaname\\.example\\.test\\z"))' \
    "$work/edge-environment.json") || {
    printf 'Account.Create evidence requires the synthetic Kind login fixture\n' >&2
    return 1
  }
  # The interval predicates match the v3 verifier's account creation history
  # read. Identify the creator and home account from the independent login fixture.
  "$sql" "$@" "
    WITH snapshots AS MATERIALIZED (
      SELECT coalesce(nullif('$held','')::pg_snapshot,pg_current_snapshot()) AS held,
             pg_current_snapshot() AS observed
    )
    SELECT jsonb_build_object('delta',to_jsonb(d),
      'native',d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid,
      'inInterval',d.generation=r.generation
        AND d.event_xid>=pg_snapshot_xmin(s.held) AND d.event_xid<pg_snapshot_xmax(s.observed)
        AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid
        AND NOT pg_visible_in_snapshot(d.event_xid,s.held)
        AND pg_visible_in_snapshot(d.event_xid,s.observed),
      'createdTogether',d.xmin=a.xmin AND d.xmin=p.xmin AND d.xmin=b.xmin)
    FROM ONLY kaname_reconcile.binding_account_create_delta d
    JOIN ONLY kaname.authority_binding_epoch e ON e.scope=d.keys[2] AND e.generation=d.event_xid::text
      AND e.revision>=d.account_revision
    JOIN ONLY kaname.authority_binding_epoch r ON r.scope=''
    JOIN ONLY kaname.accounts a ON a.id=d.keys[2] AND a.owner_user_id=d.keys[1]
    JOIN ONLY kaname.users u ON u.email='$email' AND u.invite_status='ACTIVE'
      AND u.id=d.keys[1] AND u.account_id=d.keys[5] AND u.account_id<>a.id
    JOIN ONLY kaname.projects p ON p.id=d.keys[3] AND p.account_id=a.id AND p.name='default'
    JOIN ONLY kaname.access_bindings b ON b.id=d.keys[4] AND b.resource_type='account'
      AND b.resource_id=a.id AND b.subject_id=u.id AND b.status='ACTIVE' AND b.deletion_protection
      AND b.role_id='rol72122ce96bfec66e2'
    CROSS JOIN snapshots s WHERE d.keys[2]='$account' AND d.account_revision IN (5,6);" |
    jq -sce 'select(length == 1) | .[0]'
}

pg_recovery_account_create_catalog() {
  local database=$1
  test "$(pg_restore_sql "$database" "
    WITH objects AS (
      SELECT 'kaname_reconcile.binding_account_create_delta'::regclass AS journal,
        'kaname._authority_binding_record_account_create_v1()'::regprocedure AS producer,
        'kaname.authority_binding_stage_rebase_publication_v3(text,text[],jsonb,bigint,uuid,integer,integer)'::regprocedure AS verifier,
        'kaname_migrator'::regrole AS owner
    )
    SELECT c.relowner=o.owner
      AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
        WHERE a.grantee<>o.owner)
      AND p.proowner=o.owner AND p.prosecdef AND v.proowner=o.owner AND v.prosecdef
      AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        WHERE a.grantee<>o.owner)
      AND EXISTS(SELECT FROM aclexplode(coalesce(v.proacl,acldefault('f',v.proowner))) a
        WHERE a.grantee=0 AND a.grantor=o.owner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)
      AND NOT EXISTS(SELECT FROM aclexplode(coalesce(v.proacl,acldefault('f',v.proowner))) a
        WHERE a.grantee<>o.owner AND (a.grantee<>0 OR a.is_grantable))
      AND NOT EXISTS(SELECT FROM unnest(ARRAY['kaname_runtime','kaname_role_writer']::name[]) acl_login(role_name)
        WHERE has_any_column_privilege(acl_login.role_name,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
          OR has_table_privilege(acl_login.role_name,c.oid,'DELETE,TRUNCATE,TRIGGER')
          OR has_function_privilege(acl_login.role_name,p.oid,'EXECUTE')
          OR NOT has_function_privilege(acl_login.role_name,v.oid,'EXECUTE'))
      AND EXISTS(SELECT FROM pg_trigger t JOIN pg_constraint k ON k.oid=t.tgconstraint AND k.conrelid=t.tgrelid
        WHERE t.tgrelid='kaname.authority_binding_epoch'::regclass AND t.tgname='binding_account_create_delta'
          AND t.tgfoid=p.oid AND t.tgtype=5 AND t.tgenabled='A' AND t.tgdeferrable AND t.tginitdeferred
          AND k.contype='t' AND k.condeferrable AND k.condeferred)
    FROM objects o JOIN pg_class c ON c.oid=o.journal JOIN pg_proc p ON p.oid=o.producer
    JOIN pg_proc v ON v.oid=o.verifier;")" = t
}

pg_recovery_account_create_seed() {
  local run=$1 uid pod held account
  # The public OAuth client belongs to this isolated fixture and follows the
  # archive. The account and its journal row are created only by the product.
  pg_signing_seed_client pg_admin "$run" || return
  uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}') || return
  pod=$(api_pods_for_current_revision "$uid" | jq -er '
    [.items[] | select(any(.status.containerStatuses[]?; .name == "kaname" and .ready))][0].metadata.name') || return
  held=$(pg_admin 'SELECT pg_current_snapshot()::text;') || return
  account=$(pg_recovery_account_create_rpc "$pod" "$work/pki" "$run" source) || return
  pg_recovery_account_create_evidence "$account" "$held" pg_admin |
    jq -ce 'select(.native and .inInterval and .createdTogether) | .delta' > "$work/pg-external-account-create" || return
  stamp 'Captured the original Account.Create witness before logical backup'
}

pg_recovery_account_create_restore() {
  local database=$1 pod=$2 pki=$3 run=$4 imported source held account
  pg_recovery_account_create_catalog "$database" || {
    printf 'Fresh-cluster logical restore had invalid Account.Create journal ownership, ACLs or trigger identity\n' >&2
    return 1
  }
  source="$work/pg-external-account-create"
  imported=$(jq -er '.keys[1]' "$source") || return
  held=$(pg_restore_sql "$database" 'SELECT pg_current_snapshot()::text;') || return
  pg_recovery_account_create_evidence "$imported" "$held" pg_restore_sql "$database" |
    jq -e --slurpfile source "$source" '.delta == $source[0] and (.native | not) and (.inInterval | not)' >/dev/null || {
    printf 'Fresh-cluster logical restore did not preserve and exclude the imported Account.Create witness\n' >&2
    return 1
  }
  account=$(pg_recovery_account_create_rpc "$pod" "$pki" "$run" restored) || return
  [[ $account != "$imported" ]] || return 1
  pg_recovery_account_create_evidence "$account" "$held" pg_restore_sql "$database" |
    jq -e '.native and .inInterval and .createdTogether' >/dev/null || {
    printf 'Fresh-cluster logical restore had no native witness for the completed Account.Create operation\n' >&2
    return 1
  }
  pg_recovery_account_create_evidence "$imported" '' pg_admin |
    jq -e --slurpfile source "$source" '.delta == $source[0] and .native' >/dev/null || return
  stamp 'Fresh-cluster logical restore preserved the old Account.Create row, excluded its foreign transaction evidence and accepted a locally committed witness with rebound grants'
}
