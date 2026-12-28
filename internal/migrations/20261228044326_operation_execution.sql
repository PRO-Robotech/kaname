-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-operation-recovery.md

-- +goose Up
SET LOCAL lock_timeout = '10s';
-- Existing writers hold operations before the protocol. A claimed batch or
-- a terminal transaction must finish before this schema boundary can move.
LOCK TABLE ONLY kaname.operations, ONLY kaname.delivery_protocol IN ACCESS EXCLUSIVE MODE NOWAIT;

-- A physical replica receives the actual row through WAL. A full logical
-- archive contains the definition and REFRESH, not this row. A copied
-- approval is therefore inert even if all names, role OIDs and timestamps
-- coincide. A missing or unpopulated origin cannot authorize a write.
CREATE MATERIALIZED VIEW kaname_reconcile.operation_execution_origin AS
    SELECT pg_catalog.gen_random_uuid() AS instance_id WITH DATA;
-- The owner records the closed source first, then its durable WAL position
-- in a second transaction on that source. Logical copies have a new origin.
-- The receipt never grants authority independently of the protocol row.
CREATE TABLE kaname_reconcile.operation_transfer_receipt (
    seal uuid PRIMARY KEY CHECK (seal<>'00000000-0000-0000-0000-000000000000'),
    database_name text NOT NULL CHECK (database_name<>''),
    database_oid oid NOT NULL CHECK (database_oid<>0),
    owner_oid oid NOT NULL CHECK (owner_oid<>0),
    instance_id uuid NOT NULL CHECK (instance_id<>'00000000-0000-0000-0000-000000000000'),
    operation_epoch uuid NOT NULL CHECK (operation_epoch<>'00000000-0000-0000-0000-000000000000'),
    attachment text NOT NULL CHECK (attachment COLLATE "C" ~ '^[0-9a-f]{64}$'),
    generation uuid NOT NULL CHECK (generation<>'00000000-0000-0000-0000-000000000000'),
    ledger_stamp text NOT NULL CHECK (ledger_stamp COLLATE "C" ~ '^[0-9a-f]{64}$'),
    source_timeline text NOT NULL CHECK (source_timeline COLLATE "C" ~ '^[0-9A-F]{8}$' AND source_timeline<>'00000000'),
    source_started_at timestamptz NOT NULL CHECK (isfinite(source_started_at)),
    source_observed_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(source_observed_at)),
    source_address text NOT NULL,
    source_port integer NOT NULL CHECK (source_port BETWEEN 0 AND 65535),
    flush_lsn pg_lsn CHECK (flush_lsn>'0/0'::pg_lsn),
    -- An isolated source may finish the second commit after a restart.
    -- Keep the first start as evidence of the seal, and record separately
    -- which postmaster actually observed the durable WAL boundary.
    boundary_started_at timestamptz CHECK (isfinite(boundary_started_at)),
    CHECK ((flush_lsn IS NULL)=(boundary_started_at IS NULL)),
    target_timeline text,
    target_started_at timestamptz,
    -- Only an owner-reviewed restore can end a seal on the same timeline.
    -- This is a new writer, never a continuation of a physical lease.
    restore_kind text,
    restore_evidence text,
    restore_instance uuid,
    restore_epoch uuid,
    restore_attachment text,
    -- A transfer with unrelated API writes continuing cannot attest a
    -- database-wide restore point, even after both standbys replay it.
    live_switchover boolean NOT NULL DEFAULT false,
    CHECK (NOT live_switchover OR restore_kind IS NULL),
    CHECK (NOT live_switchover OR boundary_started_at IS NULL OR boundary_started_at=source_started_at),
    CHECK (CASE WHEN restore_kind IS NULL THEN
           restore_evidence IS NULL AND restore_instance IS NULL AND restore_epoch IS NULL AND restore_attachment IS NULL
        ELSE restore_kind IN ('physical','logical') AND target_timeline IS NOT NULL
          AND restore_evidence IS NOT NULL AND restore_evidence COLLATE "C" ~ '^[0-9a-f]{64}$'
          AND restore_instance IS NOT NULL AND restore_instance<>'00000000-0000-0000-0000-000000000000'
          AND (restore_instance=instance_id)=(restore_kind='physical')
          AND restore_epoch IS NOT NULL AND restore_epoch NOT IN (operation_epoch,'00000000-0000-0000-0000-000000000000')
          AND restore_attachment IS NOT NULL AND restore_attachment<>attachment
          AND restore_attachment COLLATE "C" ~ '^[0-9a-f]{64}$' END),
    CHECK ((target_timeline IS NULL AND target_started_at IS NULL) OR
           (flush_lsn IS NOT NULL AND target_timeline IS NOT NULL AND target_started_at IS NOT NULL
            AND target_timeline COLLATE "C" ~ '^[0-9A-F]{8}$'
            AND target_timeline<>'00000000' AND isfinite(target_started_at)
            AND (restore_kind IS NOT NULL OR target_timeline<>source_timeline)))
);
CREATE UNIQUE INDEX operation_transfer_one_pending ON kaname_reconcile.operation_transfer_receipt
    ((true)) WHERE target_timeline IS NULL;
ALTER TABLE kaname.delivery_protocol
    ADD COLUMN operation_instance uuid,
    ADD COLUMN operation_epoch uuid,
    ADD COLUMN operation_attachment text,
    ADD COLUMN operation_seal uuid,
    ADD COLUMN operation_timeline text,
    ADD COLUMN operation_approved_epoch uuid;
-- The runtime can distinguish a planned live pause only on the original
-- primary. It already sees the seal in delivery_protocol.
-- Do not expose transfer receipts to the application. A completed physical
-- handoff can link a lost COMMIT response to the immediately preceding
-- writer, only on its approved successor. Compare both the timeline and
-- server start in UTC epoch seconds. A restart cannot inherit a pending
-- reply, and neither restore mode proves continuity.
CREATE VIEW kaname.operation_execution_instance WITH (security_barrier=true) AS
    SELECT i.instance_id, i.primary_timeline,
           (SELECT r.seal FROM ONLY kaname_reconcile.operation_transfer_receipt r
            WHERE r.target_timeline IS NULL AND r.live_switchover AND r.restore_kind IS NULL
              AND r.instance_id=i.instance_id AND r.source_timeline=i.primary_timeline
              AND r.database_name=pg_catalog.current_database()
              AND r.database_oid=(SELECT d.oid FROM pg_catalog.pg_database d
                                  WHERE d.datname=pg_catalog.current_database())
              AND r.source_started_at=pg_catalog.pg_postmaster_start_time()
              AND r.source_observed_at<=pg_catalog.clock_timestamp()) AS live_seal,
           (SELECT pg_catalog.min(ROW(r.source_timeline,EXTRACT(EPOCH FROM r.source_started_at))::text)
            FROM ONLY kaname_reconcile.operation_transfer_receipt r
            JOIN ONLY kaname.delivery_protocol p ON p.singleton
              AND NOT p.response_review_pending AND p.operation_seal IS NULL
              AND p.operation_approved_epoch=p.operation_epoch
              AND p.operation_instance=r.instance_id AND p.operation_epoch=r.operation_epoch
              AND p.operation_attachment COLLATE "C"=r.attachment AND p.generation=r.generation
              AND p.operation_timeline COLLATE "C"=r.target_timeline
            JOIN pg_catalog.pg_database d ON d.datname=pg_catalog.current_database()
              AND r.database_name=d.datname AND r.database_oid=d.oid AND r.owner_oid=d.datdba
            WHERE r.restore_kind IS NULL AND r.flush_lsn IS NOT NULL
              AND r.boundary_started_at=r.source_started_at
              AND r.instance_id=i.instance_id AND r.target_timeline COLLATE "C"=i.primary_timeline
              AND r.source_timeline COLLATE "C"<r.target_timeline
              AND r.target_started_at=pg_catalog.pg_postmaster_start_time()
            HAVING count(*)=1) AS previous_writer
    FROM (
        SELECT instance_id,
               CASE WHEN NOT pg_catalog.pg_is_in_recovery()
                         AND pg_catalog.current_setting('synchronous_commit') <> 'off'
                    THEN pg_catalog.left(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_insert_lsn()),8)
               END AS primary_timeline
        FROM kaname_reconcile.operation_execution_origin
    ) i;
REVOKE ALL ON TABLE kaname_reconcile.operation_execution_origin, kaname.operation_execution_instance,
    kaname_reconcile.operation_transfer_receipt FROM PUBLIC;
-- +goose StatementBegin
DO $origin_acl$
DECLARE actor name;
BEGIN
    FOR actor IN
        SELECT DISTINCT r.rolname FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) a
        JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE c.oid IN ('kaname_reconcile.operation_execution_origin'::regclass,
                        'kaname_reconcile.operation_transfer_receipt'::regclass,
                        'kaname.operation_execution_instance'::regclass) AND a.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE kaname_reconcile.operation_execution_origin, kaname.operation_execution_instance, kaname_reconcile.operation_transfer_receipt FROM %I CASCADE',actor);
    END LOOP;
    -- Existing installations may have already enrolled their runtime.
    -- New grants via authority_protocol_grant_runtime include service views.
    FOR actor IN
        SELECT DISTINCT r.rolname FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) a
        JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE c.oid='kaname.delivery_protocol'::regclass AND a.grantee<>c.relowner AND a.privilege_type='SELECT'
    LOOP
        EXECUTE format('GRANT SELECT ON TABLE kaname.operation_execution_instance TO %I',actor);
    END LOOP;
END
$origin_acl$;
-- +goose StatementEnd
-- A promoted physical copy retains the original instance and execution
-- leases. Only the owner can attest WAL continuity and authorize a different
-- timeline. In particular, a missing witness there does not prove rollback.
UPDATE ONLY kaname.delivery_protocol SET
    (operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance),
    operation_attachment=nullif(pg_catalog.current_setting('kaname.operation_attachment',true),''),
    operation_epoch=gen_random_uuid(), response_review_pending=true WHERE singleton;
ALTER TABLE kaname.delivery_protocol
    ALTER COLUMN operation_instance SET NOT NULL,
    ALTER COLUMN operation_epoch SET NOT NULL,
    ALTER COLUMN operation_timeline SET NOT NULL,
    ADD CONSTRAINT operation_authority_nonzero CHECK (
        operation_instance<>'00000000-0000-0000-0000-000000000000'
        AND operation_epoch<>'00000000-0000-0000-0000-000000000000'
        AND operation_timeline COLLATE "C" ~ '^[0-9A-F]{8}$' AND operation_timeline<>'00000000'
        AND (operation_attachment IS NULL OR operation_attachment COLLATE "C" ~ '^[0-9a-f]{64}$')
        -- An older launcher can clear the response review flag. It cannot
        -- approve this operation epoch or attach an unbound plain Up.
        AND CASE WHEN response_review_pending THEN operation_approved_epoch IS NULL
                 ELSE operation_attachment IS NOT NULL
                      AND operation_approved_epoch IS NOT DISTINCT FROM operation_epoch END
        AND (operation_seal IS NULL OR
            (operation_seal<>'00000000-0000-0000-0000-000000000000'
             AND NOT leased AND NOT pending AND response_review_pending)));

-- The admission, execution witness, cancellation and recovery compete for
-- the same row. The call arguments and private response are never copied.
-- Pending rows from an earlier executable have NULL execution_due_at.
ALTER TABLE kaname.operations
    ADD COLUMN execution_due_at timestamptz,
    ADD COLUMN execution_token uuid,
    ADD COLUMN execution_started_at timestamptz,
    ADD COLUMN execution_effect text,
    ADD COLUMN execution_review text,
    ADD COLUMN execution_instance uuid,
    ADD COLUMN execution_epoch uuid,
    ADD CONSTRAINT operation_execution_state CHECK (
        (execution_due_at IS NULL OR isfinite(execution_due_at))
        AND ((execution_due_at IS NULL AND execution_instance IS NULL AND execution_epoch IS NULL)
          OR (execution_due_at IS NOT NULL AND execution_instance IS NOT NULL AND execution_epoch IS NOT NULL
              AND execution_instance<>'00000000-0000-0000-0000-000000000000'
              AND execution_epoch<>'00000000-0000-0000-0000-000000000000'))
        AND (execution_review IS NULL OR execution_review IN ('legacy', 'unknown', 'unreadable', 'conflict'))
        AND ((execution_token IS NULL AND execution_started_at IS NULL AND execution_effect IS NULL)
          OR (execution_token IS NOT NULL AND execution_token <> '00000000-0000-0000-0000-000000000000'
              AND execution_started_at IS NOT NULL AND isfinite(execution_started_at)
              AND execution_due_at IS NOT NULL
              AND execution_due_at > execution_started_at
              AND execution_due_at <= execution_started_at + interval '270 seconds'
              AND (execution_effect IS NULL OR execution_effect IN ('applied', 'cutoff'))))
    );
CREATE INDEX operations_pending_execution ON kaname.operations (execution_due_at NULLS FIRST, id)
    WHERE NOT done AND execution_review IS NULL;
CREATE INDEX operations_internal_history ON kaname.operations (created_at DESC,id DESC)
    WHERE account_id IS NULL AND execution_due_at IS NOT NULL AND metadata_type IN (
          'type.googleapis.com/kaname.cloud.iam.v1.RevokeMetadata',
          'type.googleapis.com/kaname.cloud.iam.v1.CreateInteractiveClientMetadata',
          'type.googleapis.com/kaname.cloud.iam.v1.UpdateInteractiveClientMetadata',
          'type.googleapis.com/kaname.cloud.iam.v1.DeleteInteractiveClientMetadata');
ALTER TABLE kaname.operations ALTER COLUMN execution_token SET STATISTICS 0;

LOCK TABLE ONLY kaname.resource_mirror IN SHARE ROW EXCLUSIVE MODE;

-- Existing admissions have no evidence of the generation they observed.
-- The new reader refuses to apply them. It does not adopt a live generation.
ALTER TABLE kaname.operation_admissions ADD COLUMN mirror_generation uuid,
    ADD CONSTRAINT operation_mirror_generation_shape CHECK (mirror_generation IS NULL OR
        (mirror AND target_type ~ '^[^.]+[.][^.]+$' AND target_type NOT LIKE 'iam.%'));

-- External dotted types and the native iam.* types share a protected registry.
-- Only the physical creation and removal of a mirror row change its generation.
INSERT INTO kaname.operation_live_instances (object_type, object_id)
SELECT object_type, object_id FROM ONLY kaname.resource_mirror
WHERE object_type ~ '^[^.]+[.][^.]+$' AND object_type NOT LIKE 'iam.%';

-- +goose StatementBegin
CREATE FUNCTION kaname.operation_track_mirror_instance() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_RELID <> 'kaname.resource_mirror'::regclass THEN
        RAISE EXCEPTION 'unsupported mirror instance source' USING ERRCODE = '23001';
    END IF;
    IF TG_OP = 'TRUNCATE' THEN
        DELETE FROM ONLY kaname.operation_live_instances
        WHERE object_type ~ '^[^.]+[.][^.]+$' AND object_type NOT LIKE 'iam.%';
        RETURN NULL;
    END IF;
    IF TG_OP IN ('DELETE', 'UPDATE') AND OLD.object_type ~ '^[^.]+[.][^.]+$' AND OLD.object_type NOT LIKE 'iam.%' THEN
        DELETE FROM ONLY kaname.operation_live_instances
        WHERE (object_type, object_id) = (OLD.object_type, OLD.object_id);
        IF NOT FOUND THEN
            RAISE EXCEPTION 'missing live mirror instance' USING ERRCODE = '23001';
        END IF;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') AND NEW.object_type ~ '^[^.]+[.][^.]+$' AND NEW.object_type NOT LIKE 'iam.%' THEN
        INSERT INTO kaname.operation_live_instances (object_type, object_id)
        VALUES (NEW.object_type, NEW.object_id);
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION kaname.operation_track_mirror_instance() FROM PUBLIC;
-- +goose StatementBegin
DO $private$
DECLARE
    grantee_name name;
BEGIN
    FOR grantee_name IN
        SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) a
        JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE p.oid='kaname.operation_track_mirror_instance()'::regprocedure AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kaname.operation_track_mirror_instance() FROM %I CASCADE',grantee_name);
    END LOOP;
END
$private$;
-- +goose StatementEnd

CREATE TRIGGER operation_mirror_instance_changed AFTER INSERT OR DELETE ON kaname.resource_mirror
    FOR EACH ROW EXECUTE FUNCTION kaname.operation_track_mirror_instance();
CREATE TRIGGER operation_mirror_instance_moved AFTER UPDATE ON kaname.resource_mirror
    FOR EACH ROW WHEN ((OLD.object_type, OLD.object_id) IS DISTINCT FROM (NEW.object_type, NEW.object_id))
    EXECUTE FUNCTION kaname.operation_track_mirror_instance();
CREATE TRIGGER operation_mirror_instance_truncated AFTER TRUNCATE ON kaname.resource_mirror
    FOR EACH STATEMENT EXECUTE FUNCTION kaname.operation_track_mirror_instance();
ALTER TABLE kaname.resource_mirror ENABLE ALWAYS TRIGGER operation_mirror_instance_changed;
ALTER TABLE kaname.resource_mirror ENABLE ALWAYS TRIGGER operation_mirror_instance_moved;
ALTER TABLE kaname.resource_mirror ENABLE ALWAYS TRIGGER operation_mirror_instance_truncated;

-- The installation launcher can reuse this check inside its owner transaction.
-- Check the catalog before touching either optional relation. Only the
-- ordinary table is updated, and it must have the provisioner's exact shape.
-- +goose StatementBegin
CREATE FUNCTION kaname_reconcile._operation_bootstrap_origin_v1() RETURNS boolean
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
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname_reconcile._operation_bootstrap_origin_v1() FROM PUBLIC;

-- Only a guarded migration transaction may bind a started creation to the
-- installed epoch. Its commit hook checks the new ledger row and the entire
-- preceding journal. Standalone Goose Up must leave no such binding.

-- Only INSERT initializes the deadline. Take the protocol lock before
-- accepting an operation, including old clients.
-- +goose StatementBegin
CREATE FUNCTION kaname.initialize_operation_execution() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $admission$
DECLARE
    admitted_instance uuid;
    admitted_epoch uuid;
    prior text:=current_setting('lock_timeout');
    limit_wait boolean:=prior::interval=interval '0' OR prior::interval>interval '100 milliseconds';
BEGIN
    IF NEW.execution_due_at IS NOT NULL OR NEW.execution_token IS NOT NULL
       OR NEW.execution_started_at IS NOT NULL OR NEW.execution_effect IS NOT NULL
       OR NEW.execution_review IS NOT NULL OR NEW.execution_instance IS NOT NULL OR NEW.execution_epoch IS NOT NULL THEN
        RAISE EXCEPTION 'operation execution must begin with admission' USING ERRCODE='42501';
    END IF;
    -- SKIP LOCKED applies to rows only. Bound the wait for the origin
    -- relation during a restore, preserving any shorter caller deadline.
    IF limit_wait THEN PERFORM set_config('lock_timeout','100ms',true); END IF;
    SELECT operation_instance,operation_epoch INTO admitted_instance,admitted_epoch
    FROM ONLY kaname.delivery_protocol
    WHERE singleton AND NOT response_review_pending
        AND (operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
    FOR SHARE SKIP LOCKED;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'operation admission is not active'
            USING ERRCODE='55000', CONSTRAINT='operation_admission_closed';
    END IF;
    IF limit_wait THEN PERFORM set_config('lock_timeout',prior,true); END IF;
    IF NOT NEW.done THEN
        NEW.execution_instance := admitted_instance;
        NEW.execution_epoch := admitted_epoch;
        NEW.execution_due_at := clock_timestamp() + interval '120 seconds';
    END IF;
    RETURN NEW;
END
$admission$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.initialize_operation_execution() FROM PUBLIC;

-- The predecessor's reconciler can write a terminal without a new INSERT.
-- After the update has locked its operation, pin the confirmed authority
-- through COMMIT. Delivery can be paused independently. Neither a stale
-- writer origin nor an in-progress authority change permits a terminal.
-- +goose StatementBegin
CREATE FUNCTION kaname.guard_operation_terminal() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $terminal$
DECLARE
    prior text:=current_setting('lock_timeout');
    limit_wait boolean:=prior::interval=interval '0' OR prior::interval>interval '100 milliseconds';
BEGIN
    -- PostgreSQL 16 omits materialized views from LOCK on a view. Keep
    -- the terminal UPDATE bounded even while the origin is refreshing.
    IF limit_wait THEN PERFORM set_config('lock_timeout','100ms',true); END IF;
    LOCK TABLE ONLY kaname.delivery_protocol IN ROW SHARE MODE NOWAIT;
    LOCK TABLE ONLY kaname.operation_execution_instance IN ACCESS SHARE MODE NOWAIT;
    PERFORM FROM ONLY kaname.delivery_protocol p
    WHERE p.singleton AND p.operation_seal IS NULL
      AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
      AND (CASE WHEN p.response_review_pending THEN
            -- A signed SECURITY DEFINER command still has its runtime login.
            session_user=current_user AND current_setting('role')='none'
              AND session_user::regrole=(SELECT relowner FROM pg_class WHERE oid=TG_RELID)
           ELSE p.operation_attachment<>'' AND p.operation_approved_epoch IS NOT DISTINCT FROM p.operation_epoch
           END)
    FOR SHARE OF p SKIP LOCKED;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'operation terminal write is not active' USING ERRCODE='55000';
    END IF;
    IF limit_wait THEN PERFORM set_config('lock_timeout',prior,true); END IF;
    RETURN NULL;
END
$terminal$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.guard_operation_terminal() FROM PUBLIC;

-- Extend the signed User UPDATE trigger manifest by exactly one entry.
-- Verify and reverse every transitive pin so the adjacent releases share
-- the same signed SQL behavior at their respective schema boundaries.
-- +goose StatementBegin
CREATE FUNCTION kaname_reconcile._repin_operation_terminal_manifest_v1(p_install boolean) RETURNS void
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $manifest$
DECLARE
    item record;
    edit jsonb;
    fn regprocedure;
    source text;
    definition text;
    replacement text;
    prior text;
    next text;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    FOR item IN SELECT * FROM (VALUES
        (1,'_authority_metadata_user_operation_triggers_v1()',
         '752d4d82c85f72b40d1df0cfb71c5e7a400ff549610d757e59c6f64accb24dbe','3cc27a953137137c7be4bf6b2f987e2814c58fa6bacda006c0741850b77034ae',jsonb_build_array(
            jsonb_build_array($before$WITH expected(trigger_name,trigger_type,function_name,predicate,digest) AS (VALUES$before$,$after$WITH expected(trigger_name,trigger_type,function_name,predicate,digest) AS (VALUES
    ('operation_execution_terminal',17,'guard_operation_terminal',
        '((NOT old.done) AND new.done)',
        '1a15249c48bb94f60fe14c37a045cc8998baa9378660b10eb061f09971ac6aca'),$after$),
            jsonb_build_array($before$            AND NOT (p.prosecdef OR p.proleakproof OR p.proisstrict OR p.proretset)$before$,$after$            AND p.prosecdef=(t.tgname='operation_execution_terminal')
            AND NOT (p.proleakproof OR p.proisstrict OR p.proretset)$after$))),
        (2,'_authority_metadata_user_exports_v1(oid,boolean)',
         '977f1ebf892c4d79e450a1f8fdd52b792e17c1589cc6d84c96d1ea6f66346d0b','7703eb57d32d8f62b689d88692b907bfe41dfd2d1b8e029de781ba66997c226a',jsonb_build_array(
            jsonb_build_array('752d4d82c85f72b40d1df0cfb71c5e7a400ff549610d757e59c6f64accb24dbe','3cc27a953137137c7be4bf6b2f987e2814c58fa6bacda006c0741850b77034ae'))),
        (3,'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '71dabc959e6248712f0b11427555df024fa52c2b1c4b40db5a8cff42128938bb','d66204529e8137143346e900827d51143acb81f448bb9496b4ad42fc84b8acf4',jsonb_build_array(
            jsonb_build_array('977f1ebf892c4d79e450a1f8fdd52b792e17c1589cc6d84c96d1ea6f66346d0b','7703eb57d32d8f62b689d88692b907bfe41dfd2d1b8e029de781ba66997c226a')))
    ) AS changes(position,signature,before_digest,after_digest,edits) ORDER BY position
    LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO source,definition
        FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(source,'UTF8')),'hex')
            IS DISTINCT FROM (CASE WHEN p_install THEN item.before_digest ELSE item.after_digest END)
           OR length(definition)-length(replace(definition,source,''))<>length(source) THEN
            RAISE EXCEPTION 'signed User terminal predecessor differs: %',fn USING ERRCODE='55000';
        END IF;
        replacement:=source;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            prior:=edit->>(CASE WHEN p_install THEN 0 ELSE 1 END);
            next:=edit->>(CASE WHEN p_install THEN 1 ELSE 0 END);
            IF length(replacement)-length(replace(replacement,prior,''))<>length(prior) THEN
                RAISE EXCEPTION 'signed User terminal replacement is ambiguous: %',fn USING ERRCODE='55000';
            END IF;
            replacement:=replace(replacement,prior,next);
        END LOOP;
        IF encode(sha256(convert_to(replacement,'UTF8')),'hex')
            IS DISTINCT FROM (CASE WHEN p_install THEN item.after_digest ELSE item.before_digest END) THEN
            RAISE EXCEPTION 'signed User terminal replacement differs: %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,source,replacement);
    END LOOP;
    IF kaname._authority_metadata_user_operation_triggers_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'signed User terminal trigger manifest differs' USING ERRCODE='55000';
    END IF;
END
$manifest$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname_reconcile._repin_operation_terminal_manifest_v1(boolean) FROM PUBLIC;

-- The isolated command LOGIN has no general access to operations. Bind an
-- opaque attempt to its transaction through this single finite write. A
-- command that already wrote a typed terminal only needs a final fence:
-- the terminal must be a successful version written by this transaction.
-- +goose StatementBegin
CREATE FUNCTION kaname.record_operation_effect_v1(p_id text,p_attempt uuid,p_instance uuid,p_epoch uuid) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $effect$
DECLARE
    at_start timestamptz;
    deadline timestamptz;
    terminal boolean;
    own_success boolean;
    observed timestamptz;
    admitted_instance uuid;
    admitted_epoch uuid;
BEGIN
    IF pg_trigger_depth()<>0 OR kaname._authority_role_actor_login_current_v1() IS NULL THEN
        RAISE EXCEPTION 'operation executor is not enrolled' USING ERRCODE='42501';
    END IF;
    SELECT o.execution_started_at,o.execution_due_at,o.done,
           o.error_code IS NULL AND o.response_type IS NOT NULL AND
           o.xmin::text::bigint=(pg_current_xact_id_if_assigned()::text::numeric % 4294967296),
           o.execution_instance,o.execution_epoch
      INTO at_start,deadline,terminal,own_success,admitted_instance,admitted_epoch
      FROM ONLY kaname.operations o
      WHERE o.id=p_id AND o.execution_token=p_attempt AND o.execution_review IS NULL
            AND o.execution_effect IS NULL
            AND (o.execution_instance,o.execution_epoch)=(p_instance,p_epoch)
      FOR NO KEY UPDATE NOWAIT;
    IF NOT FOUND OR NOT EXISTS (SELECT FROM ONLY kaname.delivery_protocol
        WHERE singleton AND NOT response_review_pending
          AND operation_instance=admitted_instance AND operation_epoch=admitted_epoch
          AND (operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
        FOR SHARE SKIP LOCKED) THEN
        RETURN false;
    END IF;
    observed := clock_timestamp();
    IF (at_start<=observed AND deadline>observed) IS NOT TRUE THEN
        RETURN false;
    END IF;
    IF terminal THEN
        RETURN own_success IS TRUE;
    END IF;
    UPDATE ONLY kaname.operations SET execution_effect='applied'
        WHERE (execution_instance,execution_epoch)=(p_instance,p_epoch)
          AND id=p_id AND execution_token=p_attempt AND NOT done AND execution_effect IS NULL;
    RETURN FOUND;
END
$effect$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.record_operation_effect_v1(text,uuid,uuid,uuid) FROM PUBLIC;

-- Only the two issuance commands need to persist a public projection from
-- the isolated writer. Bind the exact admission bytes, response kind and
-- attempt. The application constructs a separate allowlisted public reply.
-- +goose StatementBegin
CREATE FUNCTION kaname.record_operation_issuance_v1(p_id text,p_attempt uuid,p_kind text,p_public bytea,p_admission bytea,
                                                   p_instance uuid,p_epoch uuid)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $issuance$
DECLARE
    expected text;
BEGIN
    expected := CASE p_kind
        WHEN 'type.googleapis.com/kaname.cloud.iam.v1.IssueSAKeyResponse' THEN
             'type.googleapis.com/kaname.cloud.iam.v1.IssueSAKeyMetadata'
        WHEN 'type.googleapis.com/kaname.cloud.iam.v1.IssueUserTokenResponse' THEN
             'type.googleapis.com/kaname.cloud.iam.v1.IssueUserTokenMetadata'
    END;
    IF expected IS NULL OR coalesce(octet_length(p_public),0)=0 OR coalesce(octet_length(p_admission),0)=0 THEN
        RETURN false;
    END IF;
    IF NOT kaname.record_operation_effect_v1(p_id,p_attempt,p_instance,p_epoch) THEN
        RETURN false;
    END IF;
    UPDATE ONLY kaname.operations SET done=true,modified_at=clock_timestamp(),
        response_type=p_kind,response_data=p_public
    WHERE id=p_id AND execution_token=p_attempt AND NOT done
      AND (execution_instance,execution_epoch)=(p_instance,p_epoch)
      AND metadata_type=expected AND metadata_data=p_admission AND execution_effect='applied'
      AND execution_due_at>clock_timestamp();
    IF NOT FOUND THEN
        -- Never leave a bare effect witness after a rejected projection.
        RAISE EXCEPTION 'issuance does not match admission' USING ERRCODE='42501';
    END IF;
    RETURN true;
END
$issuance$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid) FROM PUBLIC;

-- A gateway's authority to finish just the second stage is private. The
-- immutable record is inserted with the admission, before the API can
-- attempt either write. Only retention of the parent removes this record.
CREATE TABLE kaname_reconcile.operation_revocation (
    operation_id text PRIMARY KEY REFERENCES kaname.operations(id) ON DELETE CASCADE,
    admitted_at timestamptz NOT NULL,
    principal_type text NOT NULL,
    principal_id text NOT NULL,
    metadata bytea NOT NULL,
    intent bytea NOT NULL CHECK (octet_length(intent) BETWEEN 1 AND 8192),
    digest bytea NOT NULL CHECK (octet_length(digest)=32)
);
ALTER TABLE kaname_reconcile.operation_revocation ALTER COLUMN intent SET STATISTICS 0;
REVOKE ALL ON TABLE kaname_reconcile.operation_revocation FROM PUBLIC;
-- +goose StatementBegin
DO $private_intent$
DECLARE actor name;
BEGIN
    FOR actor IN
        SELECT DISTINCT r.rolname FROM pg_class c
        CROSS JOIN LATERAL aclexplode(c.relacl) a JOIN pg_roles r ON r.oid=a.grantee
        WHERE c.oid='kaname_reconcile.operation_revocation'::regclass AND a.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE kaname_reconcile.operation_revocation FROM %I CASCADE',actor);
    END LOOP;
END
$private_intent$;
-- +goose StatementEnd

-- No attachment to an existing admission, including after an unsuccessful
-- COMMIT reply. Readers cannot rewrite, move, or trim an admitted command.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_revocation_intent_v1(p_id text,p_intent bytea,p_admission jsonb) RETURNS bytea
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $intent$
DECLARE answer bytea;
BEGIN
    IF pg_trigger_depth()<>0 THEN
        RAISE EXCEPTION 'invalid revocation caller' USING ERRCODE='42501';
    END IF;
    IF p_intent IS NOT NULL THEN
        -- Parent and proof can only be born together. A second call for a
        -- previously admitted ID fails on the parent's primary key.
        INSERT INTO kaname.operations(id,description,created_at,created_by,modified_at,done,
            metadata_type,metadata_data,resource_id,principal_type,principal_id,principal_display_name)
        VALUES (p_id,p_admission->>'description',(p_admission->>'created')::timestamptz,p_admission->>'by',
            (p_admission->>'modified')::timestamptz,false,'type.googleapis.com/kaname.cloud.iam.v1.RevokeMetadata',
            decode(p_admission->>'metadata','base64'),p_admission->>'user',
            p_admission->>'principal_type',p_admission->>'principal_id',p_admission->>'display');
        INSERT INTO kaname_reconcile.operation_revocation
            (operation_id,admitted_at,principal_type,principal_id,metadata,intent,digest)
        SELECT o.id,o.created_at,o.principal_type,o.principal_id,o.metadata_data,p_intent,sha256(p_intent)
        FROM ONLY kaname.operations o
        WHERE o.id=p_id AND NOT o.done AND o.execution_token IS NULL AND o.execution_due_at IS NOT NULL
          AND o.execution_review IS NULL AND o.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.RevokeMetadata'
        RETURNING intent INTO answer;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'missing revocation admission' USING ERRCODE='42501';
        END IF;
    ELSE
        SELECT v.intent INTO answer FROM ONLY kaname_reconcile.operation_revocation v
        JOIN ONLY kaname.operations o ON o.id=v.operation_id
        JOIN ONLY kaname.delivery_protocol p ON p.singleton AND NOT p.response_review_pending
          AND (p.operation_instance,p.operation_epoch)=(o.execution_instance,o.execution_epoch)
          AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
        WHERE v.operation_id=p_id AND o.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.RevokeMetadata'
          AND o.created_at=v.admitted_at AND o.metadata_data=v.metadata AND o.principal_type=v.principal_type
          AND o.principal_id=v.principal_id AND NOT o.done AND o.execution_review IS NULL
          AND o.execution_token IS NOT NULL AND v.digest=sha256(v.intent);
    END IF;
    RETURN answer;
END
$intent$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.operation_revocation_intent_v1(text,bytea,jsonb) FROM PUBLIC;

-- The owner invokes this during the existing enrollment. A role from an
-- old installation cannot confer authority after restore or reconfiguration.
-- +goose StatementBegin
CREATE FUNCTION kaname.install_operation_executor_v1(p_runtime regrole,p_executor regrole) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE
    actor name;
    other_role name;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_drain();
    SELECT a.role_name INTO actor FROM ONLY kaname.authority_role_actor_login a
    JOIN pg_roles r ON (r.oid,r.rolname)=(a.runtime_oid,a.runtime_name)
    JOIN pg_roles s ON (s.oid,s.rolname)=(a.role_oid,a.role_name)
    WHERE a.singleton AND a.runtime_oid=p_runtime::oid AND a.role_oid=p_executor::oid
      AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
      AND kaname._authority_role_actor_ordinary_login_v1(s.oid)
      AND NOT EXISTS (SELECT FROM pg_auth_members m WHERE m.roleid=s.oid);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'operation executor requires the enrolled pair' USING ERRCODE='42501';
    END IF;
    REVOKE ALL ON FUNCTION kaname.record_operation_effect_v1(text,uuid,uuid,uuid), kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid) FROM PUBLIC;
    FOR other_role IN
        SELECT DISTINCT r.rolname FROM pg_proc f
        CROSS JOIN LATERAL aclexplode(f.proacl) a JOIN pg_roles r ON r.oid=a.grantee
        WHERE f.oid IN ('kaname.record_operation_effect_v1(text,uuid,uuid,uuid)'::regprocedure,
                        'kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid)'::regprocedure)
          AND a.grantee<>f.proowner AND (a.grantee<>p_executor::oid OR a.is_grantable)
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kaname.record_operation_effect_v1(text,uuid,uuid,uuid), kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid) FROM %I CASCADE',other_role);
    END LOOP;
    REVOKE ALL ON FUNCTION kaname.operation_revocation_intent_v1(text,bytea,jsonb) FROM PUBLIC;
    FOR other_role IN
        SELECT DISTINCT r.rolname FROM pg_proc f
        CROSS JOIN LATERAL aclexplode(f.proacl) a JOIN pg_roles r ON r.oid=a.grantee
        WHERE f.oid='kaname.operation_revocation_intent_v1(text,bytea,jsonb)'::regprocedure
          AND a.grantee<>f.proowner AND (a.grantee<>p_runtime::oid OR a.is_grantable)
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kaname.operation_revocation_intent_v1(text,bytea,jsonb) FROM %I CASCADE',other_role);
    END LOOP;
    EXECUTE format('GRANT EXECUTE ON FUNCTION kaname.operation_revocation_intent_v1(text,bytea,jsonb) TO %s',p_runtime);
    EXECUTE format('GRANT EXECUTE ON FUNCTION kaname.record_operation_effect_v1(text,uuid,uuid,uuid), kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid) TO %I',actor);
END
$install$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.install_operation_executor_v1(regrole,regrole) FROM PUBLIC;

-- The schema owner may have default EXECUTE grants (including WITH GRANT
-- OPTION). Leave no named grantee until explicit enrollment.
-- +goose StatementBegin
DO $private$
DECLARE
    grantee_name name;
BEGIN
    FOR grantee_name IN
        SELECT DISTINCT r.rolname
        FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) a
        JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE p.oid IN ('kaname.initialize_operation_execution()'::regprocedure,
                        'kaname.guard_operation_terminal()'::regprocedure,
                        'kaname_reconcile._repin_operation_terminal_manifest_v1(boolean)'::regprocedure,
                        'kaname.operation_revocation_intent_v1(text,bytea,jsonb)'::regprocedure,
                        'kaname.record_operation_effect_v1(text,uuid,uuid,uuid)'::regprocedure,
                        'kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid)'::regprocedure,
                        'kaname.install_operation_executor_v1(regrole,regrole)'::regprocedure,
                        'kaname_reconcile._operation_bootstrap_origin_v1()'::regprocedure)
          AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kaname.guard_operation_terminal(), kaname_reconcile._repin_operation_terminal_manifest_v1(boolean), kaname.initialize_operation_execution(), kaname.operation_revocation_intent_v1(text,bytea,jsonb), kaname.record_operation_effect_v1(text,uuid,uuid,uuid), kaname.install_operation_executor_v1(regrole,regrole), kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid), kaname_reconcile._operation_bootstrap_origin_v1() FROM %I CASCADE',grantee_name);
    END LOOP;
END
$private$;
-- +goose StatementEnd
CREATE TRIGGER operation_execution_admission BEFORE INSERT ON kaname.operations
FOR EACH ROW EXECUTE FUNCTION kaname.initialize_operation_execution();
ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER operation_execution_admission;

CREATE TRIGGER operation_execution_terminal AFTER UPDATE ON kaname.operations
FOR EACH ROW WHEN (NOT OLD.done AND NEW.done) EXECUTE FUNCTION kaname.guard_operation_terminal();
ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER operation_execution_terminal;
SELECT kaname_reconcile._repin_operation_terminal_manifest_v1(true);

-- +goose Down
LOCK TABLE ONLY kaname.operations, ONLY kaname.delivery_protocol IN ACCESS EXCLUSIVE MODE NOWAIT;
LOCK TABLE ONLY kaname.operation_admissions, ONLY kaname.resource_mirror IN ACCESS EXCLUSIVE MODE NOWAIT;
LOCK TABLE ONLY kaname.operation_live_instances IN EXCLUSIVE MODE NOWAIT;
LOCK TABLE ONLY kaname_reconcile.operation_transfer_receipt IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $pending$
BEGIN
    IF EXISTS (SELECT FROM ONLY kaname_reconcile.operation_transfer_receipt WHERE target_timeline IS NULL)
        OR NOT EXISTS (SELECT FROM ONLY kaname.delivery_protocol WHERE singleton AND operation_seal IS NULL
        AND (operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)) THEN
        RAISE EXCEPTION 'resolve operation transfer before rollback' USING ERRCODE='55000';
    END IF;
    IF EXISTS (SELECT FROM ONLY kaname.operations WHERE NOT done) THEN
        RAISE EXCEPTION 'resolve pending operations before rollback' USING ERRCODE='55000';
    END IF;
END
$pending$;
-- +goose StatementEnd

-- Keep the proof outside the versioned schema. A successful rollback
-- closes its lifecycle atomically with the DDL and the Goose ledger.
-- A foreign or restored proof has no authority on this database.
-- +goose StatementBegin
DO $bootstrap_retired$
BEGIN
    IF kaname_reconcile._operation_bootstrap_origin_v1() THEN
        UPDATE ONLY kaname_bootstrap.creation
        SET phase='retired', operation_instance=NULL, operation_epoch=NULL
        WHERE singleton AND phase IN ('created','started','migrated','consumed');
    END IF;
END
$bootstrap_retired$;
-- +goose StatementEnd
DROP FUNCTION kaname_reconcile._operation_bootstrap_origin_v1();
DROP TRIGGER operation_execution_terminal ON kaname.operations;
SELECT kaname_reconcile._repin_operation_terminal_manifest_v1(false);
DROP FUNCTION kaname_reconcile._repin_operation_terminal_manifest_v1(boolean);
DROP FUNCTION kaname.guard_operation_terminal();
DROP TRIGGER operation_execution_admission ON kaname.operations;
DROP FUNCTION kaname.initialize_operation_execution();
DROP FUNCTION kaname.operation_revocation_intent_v1(text,bytea,jsonb);
DROP TABLE kaname_reconcile.operation_revocation;
DROP FUNCTION kaname.install_operation_executor_v1(regrole,regrole);
DROP FUNCTION kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid);
DROP FUNCTION kaname.record_operation_effect_v1(text,uuid,uuid,uuid);
DROP INDEX kaname.operations_internal_history;
DROP INDEX kaname.operations_pending_execution;
ALTER TABLE kaname.operations
    DROP CONSTRAINT operation_execution_state,
    DROP COLUMN execution_instance,
    DROP COLUMN execution_epoch,
    DROP COLUMN execution_review,
    DROP COLUMN execution_effect,
    DROP COLUMN execution_started_at,
    DROP COLUMN execution_token,
    DROP COLUMN execution_due_at;
DROP VIEW kaname.operation_execution_instance;
ALTER TABLE kaname.delivery_protocol
    DROP CONSTRAINT operation_authority_nonzero,
    DROP COLUMN operation_approved_epoch,
    DROP COLUMN operation_timeline,
    DROP COLUMN operation_seal,
    DROP COLUMN operation_attachment,
    DROP COLUMN operation_instance,
    DROP COLUMN operation_epoch;
DROP MATERIALIZED VIEW kaname_reconcile.operation_execution_origin;
DROP TABLE kaname_reconcile.operation_transfer_receipt;

DROP TRIGGER operation_mirror_instance_truncated ON kaname.resource_mirror;
DROP TRIGGER operation_mirror_instance_moved ON kaname.resource_mirror;
DROP TRIGGER operation_mirror_instance_changed ON kaname.resource_mirror;
DROP FUNCTION kaname.operation_track_mirror_instance();
DELETE FROM ONLY kaname.operation_live_instances
WHERE object_type ~ '^[^.]+[.][^.]+$' AND object_type NOT LIKE 'iam.%';
ALTER TABLE kaname.operation_admissions DROP COLUMN mirror_generation;
