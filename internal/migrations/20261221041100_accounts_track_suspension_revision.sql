-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1061
-- +goose Up
SELECT kaname.authority_protocol_drain();
-- Serialize the initial population with account creation and removal.
LOCK TABLE kaname.accounts IN SHARE ROW EXCLUSIVE MODE;
CREATE TABLE kaname.authority_account_access_state (
    account_id text PRIMARY KEY REFERENCES kaname.accounts(id) ON DELETE CASCADE,
    suspended boolean NOT NULL DEFAULT false,
    revision bigint NOT NULL DEFAULT 0,
    changed_at timestamptz,
    CHECK ((revision=0) = (changed_at IS NULL)),
    CHECK (revision > 0 OR (revision = 0 AND NOT suspended))
);
-- Read-only projection. Runtime never receives write access to the state
-- or membership in the migration owner role. DISTINCT makes the view
-- non-updatable even when a wider default ACL is configured.
CREATE VIEW kaname.active_account_ids WITH (security_barrier=true) AS
    SELECT DISTINCT account_id FROM kaname.authority_account_access_state
    WHERE NOT suspended AND has_table_privilege(current_user,'kaname.accounts','SELECT');
-- The authority_ namespace is excluded from blanket runtime DML grants.
-- Remove default write ACLs and mirror existing account read privileges.
-- +goose StatementBegin
DO $acl$
DECLARE role_name text;
BEGIN
    IF EXISTS (SELECT FROM ONLY kaname.authority_role_actor_login e
         LEFT JOIN pg_catalog.pg_roles seat ON seat.oid=e.role_oid AND seat.rolname=e.role_name
         LEFT JOIN pg_catalog.pg_roles app ON app.oid=e.runtime_oid AND app.rolname=e.runtime_name
         WHERE seat.oid IS NULL OR app.oid IS NULL OR e.role_oid=e.runtime_oid
            OR NOT kaname._authority_role_actor_ordinary_login_v1(e.role_oid)
            OR EXISTS (SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=e.role_oid)
            OR NOT has_table_privilege(e.role_oid,'kaname.accounts','SELECT')) THEN
        RAISE EXCEPTION 'role executor registration differs' USING ERRCODE='55000';
    END IF;
    REVOKE ALL ON TABLE kaname.authority_account_access_state, kaname.active_account_ids FROM PUBLIC;
    FOR role_name IN
        SELECT DISTINCT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee
        WHERE c.oid IN ('kaname.authority_account_access_state'::regclass,'kaname.active_account_ids'::regclass) AND r.oid<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE kaname.authority_account_access_state, kaname.active_account_ids FROM %I',role_name);
    END LOOP;
    FOR role_name IN
        SELECT DISTINCT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee
        WHERE c.oid='kaname.accounts'::regclass AND r.oid<>c.relowner AND a.privilege_type='SELECT'
    LOOP
        EXECUTE format('GRANT SELECT ON TABLE kaname.active_account_ids TO %I',role_name);
    END LOOP;
END
$acl$;
-- +goose StatementEnd

INSERT INTO kaname.authority_account_access_state(account_id) SELECT id FROM kaname.accounts;

-- +goose StatementBegin
CREATE FUNCTION kaname.account_access_initialize() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_RELID <> 'kaname.accounts'::regclass OR TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'Invalid account source' USING ERRCODE='42501';
    END IF;
    INSERT INTO kaname.authority_account_access_state(account_id) VALUES(NEW.id);
    RETURN NEW;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.account_access_initialize() FROM PUBLIC;
CREATE TRIGGER account_access_initialize AFTER INSERT ON kaname.accounts
    FOR EACH ROW EXECUTE FUNCTION kaname.account_access_initialize();

-- Before any row wait, enter the existing protocol. Unsigned compatibility
-- writers hold its global fence. Signed writers must cover the exact account.
-- +goose StatementBegin
CREATE FUNCTION kaname.account_access_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE proof jsonb;
BEGIN
    proof:=kaname.authority_protocol_attestation();
    IF TG_LEVEL='STATEMENT' THEN RETURN NULL; END IF;
    IF NEW.account_id IS DISTINCT FROM OLD.account_id
       OR NEW.suspended IS NOT DISTINCT FROM OLD.suspended
       OR NEW.revision IS DISTINCT FROM OLD.revision+1
       OR (proof IS NOT NULL AND proof->>'mode' IS DISTINCT FROM 'global'
           AND (proof->'accounts' ? OLD.account_id) IS DISTINCT FROM true) THEN
        RAISE EXCEPTION 'Invalid account state transition' USING ERRCODE='42501';
    END IF;
    NEW.changed_at:=clock_timestamp();
    RETURN NEW;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.account_access_guard() FROM PUBLIC;
CREATE TRIGGER account_access_entry BEFORE UPDATE ON kaname.authority_account_access_state
    FOR EACH STATEMENT EXECUTE FUNCTION kaname.account_access_guard();
CREATE TRIGGER account_access_guard BEFORE UPDATE ON kaname.authority_account_access_state
    FOR EACH ROW EXECUTE FUNCTION kaname.account_access_guard();

-- A change to the account itself has already entered the existing writer
-- protocol in the statement guard. Recheck under the row lock as well,
-- including on DELETE before the cascading cleanup of the access row.
-- +goose StatementBegin
CREATE FUNCTION kaname.account_change_requires_active() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM 1 FROM kaname.authority_account_access_state
        WHERE account_id=OLD.id AND NOT suspended FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Account unavailable' USING ERRCODE='42501';
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.account_change_requires_active() FROM PUBLIC;
CREATE TRIGGER account_change_requires_active BEFORE UPDATE OR DELETE ON kaname.accounts
    FOR EACH ROW EXECUTE FUNCTION kaname.account_change_requires_active();

-- Admission and cancellation must serialize with an in-flight transition.
-- Select the exact state row by account, never the entire active set.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_hold_active_account(account_key text, instance uuid)
RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM 1 FROM ONLY kaname.authority_account_access_state s
        WHERE s.account_id=account_key AND NOT s.suspended FOR SHARE;
    RETURN FOUND AND kaname.operation_instance_matches('iam.account',account_key,instance);
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.operation_hold_active_account(text,uuid) FROM PUBLIC;
-- +goose StatementBegin
DO $runtime$
DECLARE runtime_role text;
BEGIN
    FOR runtime_role IN
        SELECT DISTINCT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee
        WHERE c.oid='kaname.operations'::regclass AND r.oid<>c.relowner
            AND a.privilege_type='INSERT' AND has_table_privilege(r.oid,'kaname.operations','UPDATE')
    LOOP
        EXECUTE format('GRANT EXECUTE ON FUNCTION kaname.operation_hold_active_account(text,uuid) TO %I',runtime_role);
    END LOOP;
END
$runtime$;
-- +goose StatementEnd

-- Keep the role executor's existing ABI, OIDs and exact storage checks.
-- Only this enrolled account reader additionally needs SELECT on the
-- active-ID projection. The underlying authority table is never granted.
-- +goose StatementBegin
DO $account_read$
DECLARE
    item record;
    edit jsonb;
    entry regprocedure;
    src text;
    definition text;
    body text;
    delimiter text;
    upgraded boolean := true;
BEGIN
    PERFORM kaname.authority_protocol_require_drain();
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'authority storage is not ready' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_role_actor_grant_v1(regrole)','7451acdc3948866a649c6b99b7d01c33b8b5da3954a0625c3c758811b79fa5c1','cd5cbebbd1a3e6c729553b1705d7d8b15ed1ddff1fb713321bf95e306e38924f',$patch$[["'accounts','projects','clusters','users'","'accounts','active_account_ids','projects','clusters','users'"]]$patch$::jsonb),
        ('_authority_crud_storage_v3()','badaa53126f23ad2623f582d557beaedc467a3d7c611e71df9491c1c4b911dba','83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc',$patch$[["7451acdc3948866a649c6b99b7d01c33b8b5da3954a0625c3c758811b79fa5c1","cd5cbebbd1a3e6c729553b1705d7d8b15ed1ddff1fb713321bf95e306e38924f"]]$patch$::jsonb),
        ('_authority_full_contract_storage_v3()','0b6f78ded490ee2523126eb7ab06925797719c527fd9c5188a65e7b366d090fe','fa5ec2bf6a59941fee52b1454778863e859c6106d2825164a517d0ebb95811df',$patch$[["badaa53126f23ad2623f582d557beaedc467a3d7c611e71df9491c1c4b911dba","83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc"]]$patch$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','f64c4845b2321b794c23a30ba59646c78ade8e87c34a8c379fb0b7c75bd51120','5afe451ebefe3096d94ac477b28cccbab11660f34750b0b2c962eb9381f2135c',$patch$[["badaa53126f23ad2623f582d557beaedc467a3d7c611e71df9491c1c4b911dba","83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc"],["0b6f78ded490ee2523126eb7ab06925797719c527fd9c5188a65e7b366d090fe","fa5ec2bf6a59941fee52b1454778863e859c6106d2825164a517d0ebb95811df"]]$patch$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','56bc67069d90a16f2fa98b312c36e3c93ac874e76ce810941ac2211e6899ef48','9cf7619b9a5cb2f0d01ae6fb2fcb0f01917a50d113e129a06757c94fbad5f2c0',$patch$[["0b6f78ded490ee2523126eb7ab06925797719c527fd9c5188a65e7b366d090fe","fa5ec2bf6a59941fee52b1454778863e859c6106d2825164a517d0ebb95811df"]]$patch$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','1f8da7ec53b1530ebf3d92566db892485cc42dd5d88708a80bb5e58a647e1d8c','93bcbab82535fc2aebdc49c7a5f2e91e3c22a6b5324fe287446c262b1f7c7bad',$patch$[["56bc67069d90a16f2fa98b312c36e3c93ac874e76ce810941ac2211e6899ef48","9cf7619b9a5cb2f0d01ae6fb2fcb0f01917a50d113e129a06757c94fbad5f2c0"]]$patch$::jsonb)
    ) AS expected(signature,prior,installed,changes) LOOP
        entry:=('kaname.'||item.signature)::regprocedure;
        SELECT p.prosrc,pg_catalog.pg_get_functiondef(p.oid) INTO STRICT src,definition
          FROM pg_catalog.pg_proc p WHERE p.oid=entry AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(src,'UTF8')),'hex') IS DISTINCT FROM
                (CASE WHEN upgraded THEN item.prior ELSE item.installed END) THEN
            RAISE EXCEPTION 'unexpected predecessor for %',item.signature USING ERRCODE='55000';
        END IF;
        body:=src;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
            IF upgraded THEN body:=replace(body,edit->>0,edit->>1);
            ELSE body:=replace(body,edit->>1,edit->>0); END IF;
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,src)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||src||delimiter)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM
                (CASE WHEN upgraded THEN item.installed ELSE item.prior END) THEN
            RAISE EXCEPTION 'unexpected transition for %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||src||delimiter,quote_literal(body));
        IF (SELECT p.prosrc FROM pg_catalog.pg_proc p WHERE p.oid=entry) IS DISTINCT FROM body THEN
            RAISE EXCEPTION 'unexpected installation for %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'authority storage is not ready after installation' USING ERRCODE='55000';
    END IF;
END;
$account_read$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
LOCK TABLE kaname.accounts IN ACCESS EXCLUSIVE MODE;
LOCK TABLE kaname.authority_account_access_state IN ACCESS EXCLUSIVE MODE;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT 1 FROM kaname.accounts a LEFT JOIN kaname.authority_account_access_state s
               ON s.account_id=a.id WHERE s.revision IS DISTINCT FROM 0) THEN
        RAISE EXCEPTION 'Cannot drop account suspension history';
    END IF;
END
$guard$;
-- +goose StatementEnd
-- Keep the role executor's existing ABI, OIDs and exact storage checks.
-- Only this enrolled account reader additionally needs SELECT on the
-- active-ID projection. The underlying authority table is never granted.
-- +goose StatementBegin
DO $account_read$
DECLARE
    item record;
    edit jsonb;
    entry regprocedure;
    src text;
    definition text;
    body text;
    delimiter text;
    upgraded boolean := false;
BEGIN
    PERFORM kaname.authority_protocol_require_drain();
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'authority storage is not ready' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_role_actor_grant_v1(regrole)','7451acdc3948866a649c6b99b7d01c33b8b5da3954a0625c3c758811b79fa5c1','cd5cbebbd1a3e6c729553b1705d7d8b15ed1ddff1fb713321bf95e306e38924f',$patch$[["'accounts','projects','clusters','users'","'accounts','active_account_ids','projects','clusters','users'"]]$patch$::jsonb),
        ('_authority_crud_storage_v3()','badaa53126f23ad2623f582d557beaedc467a3d7c611e71df9491c1c4b911dba','83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc',$patch$[["7451acdc3948866a649c6b99b7d01c33b8b5da3954a0625c3c758811b79fa5c1","cd5cbebbd1a3e6c729553b1705d7d8b15ed1ddff1fb713321bf95e306e38924f"]]$patch$::jsonb),
        ('_authority_full_contract_storage_v3()','0b6f78ded490ee2523126eb7ab06925797719c527fd9c5188a65e7b366d090fe','fa5ec2bf6a59941fee52b1454778863e859c6106d2825164a517d0ebb95811df',$patch$[["badaa53126f23ad2623f582d557beaedc467a3d7c611e71df9491c1c4b911dba","83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc"]]$patch$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','f64c4845b2321b794c23a30ba59646c78ade8e87c34a8c379fb0b7c75bd51120','5afe451ebefe3096d94ac477b28cccbab11660f34750b0b2c962eb9381f2135c',$patch$[["badaa53126f23ad2623f582d557beaedc467a3d7c611e71df9491c1c4b911dba","83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc"],["0b6f78ded490ee2523126eb7ab06925797719c527fd9c5188a65e7b366d090fe","fa5ec2bf6a59941fee52b1454778863e859c6106d2825164a517d0ebb95811df"]]$patch$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','56bc67069d90a16f2fa98b312c36e3c93ac874e76ce810941ac2211e6899ef48','9cf7619b9a5cb2f0d01ae6fb2fcb0f01917a50d113e129a06757c94fbad5f2c0',$patch$[["0b6f78ded490ee2523126eb7ab06925797719c527fd9c5188a65e7b366d090fe","fa5ec2bf6a59941fee52b1454778863e859c6106d2825164a517d0ebb95811df"]]$patch$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','1f8da7ec53b1530ebf3d92566db892485cc42dd5d88708a80bb5e58a647e1d8c','93bcbab82535fc2aebdc49c7a5f2e91e3c22a6b5324fe287446c262b1f7c7bad',$patch$[["56bc67069d90a16f2fa98b312c36e3c93ac874e76ce810941ac2211e6899ef48","9cf7619b9a5cb2f0d01ae6fb2fcb0f01917a50d113e129a06757c94fbad5f2c0"]]$patch$::jsonb)
    ) AS expected(signature,prior,installed,changes) LOOP
        entry:=('kaname.'||item.signature)::regprocedure;
        SELECT p.prosrc,pg_catalog.pg_get_functiondef(p.oid) INTO STRICT src,definition
          FROM pg_catalog.pg_proc p WHERE p.oid=entry AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(src,'UTF8')),'hex') IS DISTINCT FROM
                (CASE WHEN upgraded THEN item.prior ELSE item.installed END) THEN
            RAISE EXCEPTION 'unexpected predecessor for %',item.signature USING ERRCODE='55000';
        END IF;
        body:=src;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
            IF upgraded THEN body:=replace(body,edit->>0,edit->>1);
            ELSE body:=replace(body,edit->>1,edit->>0); END IF;
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,src)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||src||delimiter)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM
                (CASE WHEN upgraded THEN item.installed ELSE item.prior END) THEN
            RAISE EXCEPTION 'unexpected transition for %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||src||delimiter,quote_literal(body));
        IF (SELECT p.prosrc FROM pg_catalog.pg_proc p WHERE p.oid=entry) IS DISTINCT FROM body THEN
            RAISE EXCEPTION 'unexpected installation for %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'authority storage is not ready after installation' USING ERRCODE='55000';
    END IF;
END;
$account_read$;
-- +goose StatementEnd

DROP TRIGGER account_change_requires_active ON kaname.accounts;
DROP FUNCTION kaname.account_change_requires_active();
DROP TRIGGER account_access_initialize ON kaname.accounts;
DROP FUNCTION kaname.account_access_initialize();
DROP FUNCTION kaname.operation_hold_active_account(text,uuid);
DROP VIEW kaname.active_account_ids;
DROP TABLE kaname.authority_account_access_state;
DROP FUNCTION kaname.account_access_guard();
