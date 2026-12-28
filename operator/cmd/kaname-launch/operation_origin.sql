-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The same check is installed by migration 070000. The session-local copy
-- also works before the first application schema has been created.
CREATE FUNCTION pg_temp._operation_bootstrap_origin_v1() RETURNS boolean
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp SET lock_timeout='1s' AS $bootstrap_origin$
DECLARE
    database_id oid;
    owner_id oid;
    proof_schema oid;
    creation_table oid;
    origin_view oid;
    columns text[];
    constraints text[];
    required_constraints constant text[] := ARRAY['PRIMARY KEY (singleton)', 'CHECK (singleton)'];
    phase_constraint constant text := $phase$CHECK ((phase = ANY (ARRAY['created'::text, 'started'::text, 'migrated'::text, 'consumed'::text, 'retired'::text])))$phase$;
BEGIN
    SELECT d.oid, d.datdba, n.oid, c.oid, m.oid
    INTO database_id, owner_id, proof_schema, creation_table, origin_view
    FROM pg_database d
    JOIN pg_namespace n ON n.nspname='kaname_bootstrap' AND n.nspowner=d.datdba
    JOIN pg_class c ON c.relnamespace=n.oid AND c.relname='creation' AND c.relowner=d.datdba
    JOIN pg_class m ON m.relnamespace=n.oid AND m.relname='database_origin' AND m.relowner=d.datdba
    JOIN pg_am a ON a.oid=c.relam AND a.oid=m.relam AND a.amname='heap'
    WHERE d.datname=current_database() AND d.datdba=current_user::regrole
        AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relispartition
        AND m.relkind='m' AND m.relpersistence='p' AND m.relispopulated;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    LOCK TABLE ONLY kaname_bootstrap.creation IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    IF EXISTS (SELECT FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a
               WHERE n.oid=proof_schema AND (a.grantee<>owner_id OR a.grantor<>owner_id))
       OR EXISTS (SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
                  WHERE c.oid IN (creation_table,origin_view) AND (a.grantee<>owner_id OR a.grantor<>owner_id))
       OR EXISTS (SELECT FROM pg_attribute c CROSS JOIN LATERAL aclexplode(c.attacl) a
                  WHERE c.attrelid IN (creation_table,origin_view) AND (a.grantee<>owner_id OR a.grantor<>owner_id))
       OR EXISTS (SELECT FROM pg_class WHERE oid=creation_table AND (relrowsecurity OR relforcerowsecurity))
       OR EXISTS (SELECT FROM pg_trigger WHERE tgrelid IN (creation_table,origin_view))
       OR EXISTS (SELECT FROM pg_rewrite WHERE ev_class=creation_table OR (ev_class=origin_view AND rulename<>'_RETURN'))
       OR EXISTS (SELECT FROM pg_inherits WHERE inhrelid IN (creation_table,origin_view)
                                               OR inhparent IN (creation_table,origin_view))
       OR EXISTS (SELECT FROM pg_index WHERE (indrelid=creation_table AND NOT indisprimary) OR indrelid=origin_view)
       OR btrim(pg_get_viewdef(origin_view)) IS DISTINCT FROM 'SELECT gen_random_uuid() AS instance_id;' THEN
        RETURN false;
    END IF;

    SELECT array_agg(a.attname::text || ':' || a.atttypid::regtype::text || ':' || a.attnotnull::text ORDER BY a.attnum)
    INTO columns FROM pg_attribute a LEFT JOIN pg_type t ON t.oid=a.atttypid
    WHERE a.attrelid=creation_table AND a.attnum>0
    HAVING bool_and(NOT (a.attisdropped OR a.atthasdef OR a.attgenerated<>'' OR a.attidentity<>'')
        AND a.atttypmod=-1 AND a.attcollation=t.typcollation);
    IF columns IS DISTINCT FROM ARRAY['singleton:boolean:true', 'origin:uuid:true', 'provisioning_id:uuid:true', 'database_oid:oid:true',
        'database_name:name:true', 'owner_oid:oid:true', 'owner_name:name:true', 'installation_uid:text:true',
        'target_version:bigint:true', 'phase:text:true', 'operation_instance:uuid:false', 'operation_epoch:uuid:false',
        'initializer:text:false', 'migration_ledger:text:false'] THEN
        RETURN false;
    END IF;

    SELECT array_agg(pg_get_constraintdef(oid)) INTO constraints FROM pg_constraint
    WHERE conrelid=creation_table AND convalidated AND contype<>'n';
    IF NOT coalesce(constraints @> required_constraints AND constraints <@ (required_constraints || phase_constraint), false)
       OR EXISTS (SELECT FROM pg_constraint WHERE conrelid=creation_table AND NOT convalidated) THEN
        RETURN false;
    END IF;

    RETURN EXISTS (
        SELECT FROM ONLY kaname_bootstrap.creation c CROSS JOIN kaname_bootstrap.database_origin live
        WHERE c.singleton AND c.database_oid=database_id AND c.database_name=current_database()
            AND c.owner_oid=owner_id AND c.owner_name=current_user AND c.installation_uid<>''
            AND c.target_version=20261228044326 AND c.origin=live.instance_id
            AND c.provisioning_id::text COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
            AND c.origin<>'00000000-0000-0000-0000-000000000000'
    );
END
$bootstrap_origin$;
