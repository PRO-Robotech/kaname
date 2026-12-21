-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Приёмка #1248, `docs/engineering/acceptance/operation-history-is-scoped-to-its-resource.md`.
-- OH-05, OH-10, OH-11, OH-15, OH-17.

-- +goose Up
-- The process passes an ephemeral per-command witness only to its own
-- detached worker. A locator, a proposed ID or a copied index is insufficient.
ALTER TABLE kaname.operation_admissions ADD COLUMN write_proof bytea,
    ADD CONSTRAINT operation_write_proof_shape CHECK (write_proof IS NULL OR
        (proposed AND target_generation IS NULL AND octet_length(write_proof) = 32));

-- +goose StatementBegin
CREATE FUNCTION kaname.operation_confirm_creation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    command jsonb;
    admission kaname.operation_admissions%ROWTYPE;
    source record;
BEGIN
    IF TG_RELID <> 'kaname.operation_live_instances'::regclass OR TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'invalid creation source' USING ERRCODE = '23001';
    END IF;
    command := nullif(current_setting('kaname.operation_creation',true),'')::jsonb;
    IF command IS NULL OR command->>'target_type' IS DISTINCT FROM NEW.object_type THEN
        -- E.g. an account also creates a default project.
        RETURN NULL;
    END IF;
    SELECT a.* INTO admission
      FROM ONLY kaname.operation_admissions a
      JOIN ONLY kaname.operations o ON o.id = a.operation_id AND o.created_at = a.issued_at
       AND o.principal_id = a.principal_id AND o.principal_type = a.principal_type
       AND o.metadata_type = a.metadata_type AND NOT o.done
     WHERE a.operation_id = command->>'operation_id' AND a.proposed AND NOT a.mirror
       AND a.target_generation IS NULL AND a.target_type = NEW.object_type AND a.target_id = NEW.object_id
       AND a.principal_type = command->>'principal_type' AND a.principal_id = command->>'principal_id'
       AND a.write_proof = sha256(convert_to(command->>'proof','UTF8'))
       AND a.metadata_type = 'type.googleapis.com/kaname.cloud.iam.v1.' ||
        CASE NEW.object_type
            WHEN 'iam.account' THEN 'CreateAccountMetadata'
            WHEN 'iam.project' THEN 'CreateProjectMetadata'
            WHEN 'iam.group' THEN 'CreateGroupMetadata'
            WHEN 'iam.role' THEN 'CreateRoleMetadata'
            WHEN 'iam.accessBinding' THEN 'CreateAccessBindingMetadata'
            WHEN 'iam.serviceAccount' THEN 'CreateServiceAccountMetadata'
        END
       FOR UPDATE OF o,a;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unconfirmed creation command' USING ERRCODE = '23001';
    END IF;
    SELECT * INTO source FROM kaname.operation_live_target(NEW.object_type,NEW.object_id);
    IF NOT FOUND OR source.generation IS DISTINCT FROM NEW.generation OR
       (NEW.object_type <> 'iam.account' AND
         (admission.account_id,admission.account_generation) IS DISTINCT FROM
         (source.account_id,source.account_generation)) OR
       (NEW.object_type <> 'iam.project' AND
         (admission.project_id,admission.project_generation) IS DISTINCT FROM
         (source.project_id,source.project_generation)) THEN
        RAISE EXCEPTION 'changed creation ownership' USING ERRCODE = '23001';
    END IF;
    UPDATE ONLY kaname.operation_admissions
       SET target_generation = NEW.generation, write_proof = NULL,
           account_id = source.account_id, account_generation = source.account_generation,
           project_id = source.project_id, project_generation = source.project_generation
     WHERE operation_id = admission.operation_id;
    RETURN NULL;
END $$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION kaname.operation_confirm_creation() FROM PUBLIC;
CREATE TRIGGER operation_creation_commit AFTER INSERT ON kaname.operation_live_instances
    FOR EACH ROW WHEN (nullif(current_setting('kaname.operation_creation',true),'') IS NOT NULL)
    EXECUTE FUNCTION kaname.operation_confirm_creation();
ALTER TABLE kaname.operation_live_instances ENABLE ALWAYS TRIGGER operation_creation_commit;

-- +goose Down
DROP TRIGGER operation_creation_commit ON kaname.operation_live_instances;
DROP FUNCTION kaname.operation_confirm_creation();
ALTER TABLE kaname.operation_admissions DROP COLUMN write_proof;
