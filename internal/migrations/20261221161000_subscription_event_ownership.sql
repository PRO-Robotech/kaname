-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1061
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- Keep the existing payload and the FULL writer's reserved positions
-- intact. A position from before this migration cannot be attributed to
-- a current instance. Readers must re-sync instead of backfilling it.
CREATE TABLE kaname_history.subscription_origin (
    sequence_no bigint PRIMARY KEY REFERENCES kaname.resource_journal(sequence_no) ON UPDATE CASCADE ON DELETE CASCADE,
    native text NOT NULL,
    target text NOT NULL,
    generation uuid,
    pending xid8,
    account_id text,
    account_generation uuid,
    project_generation uuid,
    removed_memberships jsonb,
    CHECK (pending IS NULL OR generation IS NULL)
);
CREATE UNIQUE INDEX subscription_birth ON kaname_history.subscription_origin(pending,native,target)
    WHERE pending IS NOT NULL;
REVOKE ALL ON TABLE kaname_history.subscription_origin FROM PUBLIC;

-- For some types the journal INSERT runs before operation_track_instance.
-- A pending birth is resolved in the same transaction, once, for that
-- exact creation. Delete followed by recreation never relabels old rows.
-- +goose StatementBegin
CREATE FUNCTION kaname_history.capture_subscription_origin() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    object_kind text;
    instance uuid;
    owner_id text;
    owner_instance uuid;
    project_instance uuid;
    memberships jsonb;
BEGIN
    IF TG_RELID <> 'kaname.resource_journal'::regclass OR TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'Invalid subscription source' USING ERRCODE='42501';
    END IF;
    object_kind := CASE NEW.resource_kind
        WHEN 'account' THEN 'iam.account'
        WHEN 'project' THEN 'iam.project'
        WHEN 'iam_group' THEN 'iam.group'
        WHEN 'iam_user' THEN 'iam.user'
        WHEN 'iam_service_account' THEN 'iam.serviceAccount'
        WHEN 'iam_role' THEN 'iam.role'
        WHEN 'iam_access_binding' THEN 'iam.accessBinding'
    END;
    SELECT i.generation INTO instance FROM ONLY kaname.operation_live_instances i
        WHERE i.object_type=object_kind AND i.object_id=NEW.resource_id;
    IF NEW.resource_kind='iam_user' THEN
        IF NEW.event_type='DELETED' THEN
            SELECT jsonb_object_agg(i.object_id,i.generation) INTO memberships
              FROM jsonb_to_recordset(NEW.scope) AS x(type text,id text)
              JOIN ONLY kaname.operation_live_instances i ON i.object_type='iam.account' AND i.object_id=x.id
             WHERE x.type='account';
        END IF;
    ELSIF NEW.resource_kind='account' THEN
        -- The account itself is the target. Its journal scope is the cluster.
        owner_id := NEW.resource_id;
        owner_instance := instance;
    ELSIF NEW.resource_kind='project' THEN
        project_instance := instance;
        owner_id := NEW.scope->0->>'id';
    ELSIF NEW.project_id<>'' THEN
        SELECT p.account_id,i.generation INTO owner_id,project_instance
          FROM ONLY kaname.projects p JOIN ONLY kaname.operation_live_instances i
            ON i.object_type='iam.project' AND i.object_id=p.id
         WHERE p.id=NEW.project_id;
    ELSIF NEW.scope->0->>'type'='account' THEN
        owner_id := NEW.scope->0->>'id';
    END IF;
    IF owner_id IS NOT NULL AND NEW.resource_kind<>'account' THEN
        SELECT i.generation INTO owner_instance FROM ONLY kaname.operation_live_instances i
         WHERE i.object_type='iam.account' AND i.object_id=owner_id;
    END IF;
    INSERT INTO kaname_history.subscription_origin
        (sequence_no,native,target,generation,pending,account_id,account_generation,project_generation,removed_memberships)
    VALUES (NEW.sequence_no,object_kind,NEW.resource_id,instance,
        CASE WHEN instance IS NULL AND NEW.event_type='CREATED' THEN pg_current_xact_id() END,
        owner_id,owner_instance,project_instance,memberships);
    RETURN NULL;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname_history.confirm_subscription_birth() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_RELID <> 'kaname.operation_live_instances'::regclass OR TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'Invalid subscription instance' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY kaname_history.subscription_origin o
       SET pending=NULL, generation=NEW.generation,
           account_generation=CASE WHEN o.native='iam.account' THEN NEW.generation ELSE o.account_generation END,
           project_generation=CASE WHEN o.native='iam.project' THEN NEW.generation ELSE o.project_generation END
     WHERE o.pending=pg_current_xact_id() AND o.native=NEW.object_type AND o.target=NEW.object_id;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname_history.capture_subscription_origin(), kaname_history.confirm_subscription_birth() FROM PUBLIC;

CREATE TRIGGER subscription_capture AFTER INSERT ON kaname.resource_journal
    FOR EACH ROW EXECUTE FUNCTION kaname_history.capture_subscription_origin();
CREATE TRIGGER subscription_birth AFTER INSERT ON kaname.operation_live_instances
    FOR EACH ROW EXECUTE FUNCTION kaname_history.confirm_subscription_birth();
ALTER TABLE kaname.resource_journal ENABLE ALWAYS TRIGGER subscription_capture;
ALTER TABLE kaname.operation_live_instances ENABLE ALWAYS TRIGGER subscription_birth;

-- Runtime gets the read projection only, never writes to the evidence.
CREATE VIEW kaname.subscription_origin WITH (security_barrier=true) AS
    SELECT o.sequence_no,o.native,o.target,o.generation,o.account_id,o.account_generation,o.project_generation,o.removed_memberships
      FROM ONLY kaname_history.subscription_origin o JOIN ONLY kaname.resource_journal j USING (sequence_no)
     WHERE has_table_privilege(current_user,'kaname.resource_journal','SELECT');
-- +goose StatementBegin
DO $runtime$
DECLARE reader text;
BEGIN
    REVOKE ALL ON TABLE kaname.subscription_origin FROM PUBLIC;
    FOR reader IN
        SELECT DISTINCT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee
        WHERE c.oid='kaname.resource_journal'::regclass AND r.oid<>c.relowner AND a.privilege_type='SELECT'
    LOOP
        EXECUTE format('GRANT SELECT ON TABLE kaname.subscription_origin TO %I',reader);
    END LOOP;
END $runtime$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
-- DownTo commits each migration on its own. A later refusal cannot
-- recover the generation of an event already stripped of its origin.
LOCK TABLE kaname.authority_account_access_state, kaname.operation_live_instances,
    kaname.resource_journal, kaname_history.subscription_origin IN SHARE ROW EXCLUSIVE MODE;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM ONLY kaname.authority_account_access_state WHERE suspended) THEN
        RAISE EXCEPTION 'Cannot remove subscription protection during account suspension' USING ERRCODE='55000';
    END IF;
    IF EXISTS (SELECT FROM ONLY kaname_history.subscription_origin) THEN
        RAISE EXCEPTION 'Cannot discard subscription event ownership' USING ERRCODE='55000';
    END IF;
END
$guard$;
-- +goose StatementEnd
DROP VIEW kaname.subscription_origin;
DROP TRIGGER subscription_birth ON kaname.operation_live_instances;
DROP TRIGGER subscription_capture ON kaname.resource_journal;
DROP FUNCTION kaname_history.confirm_subscription_birth();
DROP FUNCTION kaname_history.capture_subscription_origin();
DROP TABLE kaname_history.subscription_origin;
