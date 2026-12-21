-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка #1248, `docs/engineering/acceptance/operation-history-is-scoped-to-its-resource.md`.
-- OH-01, OH-05, OH-08, OH-12, OH-15, OH-17.

-- +goose Up
-- The public runtime and the two signed writers use different logins.
-- Only the runtime can reserve a public receipt. A reservation is neither
-- an operation nor a right to read one. No bearer or raw metadata is stored.
CREATE TABLE kaname.operation_user_reservations (
    operation_id text PRIMARY KEY,
    issued_at timestamptz NOT NULL,
    principal_type text NOT NULL,
    principal_id text NOT NULL,
    session_id text,
    metadata_type text NOT NULL,
    metadata_digest bytea NOT NULL,
    user_id text NOT NULL,
    generation uuid NOT NULL,
    proof bytea NOT NULL CHECK (octet_length(proof) = 32),
    expires_at timestamptz NOT NULL
);
REVOKE ALL ON kaname.operation_user_reservations FROM PUBLIC;
CREATE INDEX operation_user_reservations_expiry ON kaname.operation_user_reservations (expires_at);

-- +goose StatementBegin
CREATE FUNCTION kaname.operation_admit_signed_user() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    ticket text := nullif(current_setting('kaname.signed_user_receipt', true), '');
BEGIN
    IF ticket IS NULL THEN
        -- A writer invoked outside the public service cannot create a receipt.
        RETURN NEW;
    END IF;
    PERFORM kaname.authority_protocol_require_owner();
    IF TG_RELID <> 'kaname.operations'::regclass OR TG_OP <> 'INSERT' OR TG_WHEN <> 'AFTER'
       OR NEW.done OR NEW.created_by IS DISTINCT FROM NEW.principal_id
       OR NEW.user_access_labels = NEW.signed_second_factor_reset
       OR NEW.metadata_type IS DISTINCT FROM ('type.googleapis.com/kaname.cloud.iam.v1.' ||
            CASE WHEN NEW.user_access_labels THEN 'UpdateUserMetadata' ELSE 'ResetSecondFactorMetadata' END)
    THEN
        RAISE EXCEPTION 'invalid signed user operation' USING ERRCODE='42501';
    END IF;
    WITH reserved AS (
        DELETE FROM ONLY kaname.operation_user_reservations r
         WHERE r.operation_id = NEW.id AND r.issued_at = NEW.created_at
           AND r.principal_type = NEW.principal_type AND r.principal_id = NEW.principal_id
           AND r.metadata_type = NEW.metadata_type AND r.metadata_digest = sha256(NEW.metadata_data)
           AND r.user_id = NEW.resource_id AND r.proof = sha256(convert_to(ticket,'UTF8'))
           AND r.expires_at > clock_timestamp()
           AND (r.session_id IS NULL OR (r.principal_type='user' AND EXISTS (
               SELECT FROM kaname.operation_live_session(r.principal_id,r.session_id,NULL) s
                WHERE s.scope_mode='global')))
        RETURNING r.*
    )
    INSERT INTO kaname.operation_admissions
        (operation_id,issued_at,principal_type,principal_id,metadata_type,
         target_type,target_id,target_generation,proposed,mirror)
    SELECT r.operation_id,r.issued_at,r.principal_type,r.principal_id,r.metadata_type,
           'iam.user',r.user_id,r.generation,false,false
      FROM reserved r JOIN kaname.operation_live_target('iam.user',NEW.resource_id) t
        ON t.generation=r.generation AND t.account_id IS NULL AND t.project_id IS NULL;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'signed user operation admission unavailable' USING ERRCODE='42501';
    END IF;
    PERFORM set_config('kaname.signed_user_receipt','',true);
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.operation_admit_signed_user() FROM PUBLIC;
CREATE TRIGGER operation_admit_signed_user AFTER INSERT ON kaname.operations
FOR EACH ROW WHEN (NEW.user_access_labels OR NEW.signed_second_factor_reset)
EXECUTE FUNCTION kaname.operation_admit_signed_user();
ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER operation_admit_signed_user;

-- +goose Down
DROP TRIGGER operation_admit_signed_user ON kaname.operations;
DROP FUNCTION kaname.operation_admit_signed_user();
DROP TABLE kaname.operation_user_reservations;
