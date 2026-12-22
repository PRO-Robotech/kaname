-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1061
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- The maintenance rewrite moves child references before changing clusters.id.
-- Only this invoker's exact transition may name a not-yet-current cluster.
-- The rewriter still checks its full census and all deferred foreign keys.
-- +goose StatementBegin
DO $guard$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_proc p
        WHERE p.oid='kaname.rename_cluster_anchor(text,text)'::regprocedure
          AND p.proowner=current_user::regrole AND NOT p.prosecdef
          AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=
              'cbc68f7300118a299983495bb772f93f0477e4fd9e1fd93422754aa3fc7abee9') THEN
        RAISE EXCEPTION 'Unconfirmed cluster rewriter' USING ERRCODE='55000';
    END IF;
END
$guard$;
-- +goose StatementEnd
ALTER FUNCTION kaname.rename_cluster_anchor(text,text) RENAME TO rewrite_cluster_anchor_references;
-- +goose StatementBegin
CREATE FUNCTION kaname.rename_cluster_anchor(p_old text,p_new text)
RETURNS TABLE(place text,kind text,moved bigint)
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    LOCK TABLE kaname.clusters IN ACCESS EXCLUSIVE MODE;
    IF p_old IS DISTINCT FROM kaname.cluster_anchor() OR p_new IS NULL OR p_new='' OR p_new=p_old THEN
        RAISE EXCEPTION 'Invalid cluster transition' USING ERRCODE='55000';
    END IF;
    CREATE TEMP TABLE kaname_anchor_transition (
        prior_id text NOT NULL, next_id text NOT NULL, backend integer NOT NULL, tx xid8 NOT NULL
    ) ON COMMIT DROP;
    INSERT INTO pg_temp.kaname_anchor_transition VALUES (p_old,p_new,pg_backend_pid(),pg_current_xact_id());
    RETURN QUERY SELECT * FROM kaname.rewrite_cluster_anchor_references(p_old,p_new);
    IF p_new IS DISTINCT FROM kaname.cluster_anchor() THEN
        RAISE EXCEPTION 'Incomplete cluster transition' USING ERRCODE='55000';
    END IF;
    DROP TABLE pg_temp.kaname_anchor_transition;
END $$;
-- +goose StatementEnd

-- A role's definition tier and the recipient do not identify the account
-- receiving the grant. Subject rows carry the same anchor via a composite
-- parent FK, even on a cascading delete. Only the cluster root is global.
-- +goose StatementBegin
CREATE FUNCTION kaname.account_binding_owner(kind text,target text) RETURNS text
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE result text;
BEGIN
    IF kind='account' AND target IS NOT NULL THEN
        RETURN target;
    ELSIF kind='project' THEN
        SELECT account_id INTO result FROM ONLY kaname.projects WHERE id=target;
        IF FOUND AND result IS NOT NULL THEN
            RETURN result;
        END IF;
    ELSIF kind='cluster' AND target=kaname.cluster_anchor() THEN
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'Unconfirmed grant owner' USING ERRCODE='55000',CONSTRAINT='account_scope_unconfirmed';
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.account_binding_owner(text,text) FROM PUBLIC;

-- The existing statement fence precedes row locks. Check the actual effect,
-- including the source of a move, never the entire lock footprint. AFTER
-- observes the final row and leaves conflict handling and FK checks intact.
-- +goose StatementBegin
CREATE FUNCTION kaname.account_scope_requires_active() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    src text;
    dst text;
    owner_id text;
    blocked boolean;
    expiry_proof jsonb;
    prior_anchor text;
    next_anchor text;
BEGIN
    IF TG_WHEN <> 'AFTER' OR TG_LEVEL <> 'ROW' THEN
        RAISE EXCEPTION 'Invalid account scope trigger' USING ERRCODE='42501';
    END IF;
    -- Only a global-to-global UPDATE may use the maintenance transition.
    -- A temporary relation owned by an application login is not evidence.
    IF TG_OP='UPDATE' AND TG_RELID IN ('kaname.roles'::regclass,'kaname.access_bindings'::regclass,
                                      'kaname.access_binding_subjects'::regclass)
       AND EXISTS (SELECT FROM pg_catalog.pg_class WHERE oid=to_regclass('pg_temp.kaname_anchor_transition')
                   AND relowner=current_user::regrole AND relkind='r' AND relpersistence='t') THEN
        IF TG_RELID='kaname.roles'::regclass THEN
            IF OLD.account_id IS NULL AND NEW.account_id IS NULL
               AND OLD.project_id IS NULL AND NEW.project_id IS NULL THEN
                prior_anchor:=OLD.cluster_id;
                next_anchor:=NEW.cluster_id;
            END IF;
        ELSIF OLD.resource_type='cluster' AND NEW.resource_type='cluster' THEN
            prior_anchor:=OLD.resource_id;
            next_anchor:=NEW.resource_id;
        END IF;
        IF prior_anchor IS NOT NULL AND next_anchor IS NOT NULL
           AND EXISTS (SELECT FROM ONLY pg_temp.kaname_anchor_transition
                       WHERE prior_id=prior_anchor AND next_id=next_anchor
                         AND backend=pg_backend_pid() AND tx=pg_current_xact_id_if_assigned()) THEN
            RETURN NULL;
        END IF;
    END IF;
    IF TG_RELID='kaname.human_sessions'::regclass THEN
        -- operation_bind_session has already resolved the immutable scope.
        -- Do not infer this restriction from a person's home account.
        IF kaname.operation_hold_active_account(NEW.operation_account_id,NEW.operation_account_generation)
           IS DISTINCT FROM true THEN
            RAISE EXCEPTION 'Permission denied' USING ERRCODE='42501',CONSTRAINT='account_scope_suspended';
        END IF;
        RETURN NULL;
    ELSIF TG_RELID IN ('kaname.access_bindings'::regclass,'kaname.access_binding_subjects'::regclass) THEN
        IF TG_RELID='kaname.access_bindings'::regclass AND TG_OP='UPDATE' THEN
            -- Only a proven expiry may remove a grant while suspended.
            -- No extra changes to its scope, labels or contents are allowed.
            IF OLD.status='ACTIVE' AND NEW.status='REVOKED' AND NEW.revocation_reason='EXPIRED'
               AND OLD.expires_at <= NEW.revoked_at AND NEW.revoked_at <= clock_timestamp()
               AND to_jsonb(NEW) = (to_jsonb(OLD) || jsonb_build_object(
                    'status','REVOKED','revocation_reason','EXPIRED','revoked_at',NEW.revoked_at)) THEN
                expiry_proof:=kaname.authority_protocol_attestation();
                IF NEW.revoked_at=(expiry_proof->>'decision_at')::timestamptz THEN
                    RETURN NULL;
                END IF;
                -- Compatibility reconciliation has no signed decision_at.
                -- Require its owner-issued receipt for this very transaction.
                -- The existing validator checks the invoker, ACL and locks.
                IF expiry_proof IS NULL AND NEW.revoked_at=statement_timestamp()
                   AND EXISTS (SELECT FROM pg_catalog.pg_class WHERE oid=to_regclass('pg_temp.kaname_authority_reconcile')
                       AND relowner=current_user::regrole AND relkind='r' AND relpersistence='t') THEN
                    PERFORM kaname._authority_audit_binding_store_v3();
                    IF EXISTS (SELECT FROM pg_temp.kaname_authority_reconcile
                               WHERE singleton AND backend=pg_backend_pid()
                                 AND transaction_id=pg_current_xact_id_if_assigned()) THEN
                        RETURN NULL;
                    END IF;
                END IF;
            END IF;
        END IF;
        -- The installation sweep retracts legacy grants left behind by a
        -- physically deleted scope. A hidden account still has a row.
        -- For a subject, only a cascade with its binding gone qualifies.
        IF TG_OP='DELETE' AND (
                (OLD.resource_type='project' AND NOT EXISTS (SELECT FROM ONLY kaname.projects WHERE id=OLD.resource_id))
             OR (OLD.resource_type='account' AND NOT EXISTS (SELECT FROM ONLY kaname.accounts WHERE id=OLD.resource_id))) THEN
            IF TG_RELID='kaname.access_bindings'::regclass THEN
                RETURN NULL;
            ELSIF NOT EXISTS (SELECT FROM ONLY kaname.access_bindings WHERE id=OLD.binding_id)
                AND EXISTS (SELECT FROM pg_catalog.pg_constraint
                    WHERE conrelid=TG_RELID AND conname='access_binding_subjects_scope_fk'
                      AND confrelid='kaname.access_bindings'::regclass AND confdeltype='c'
                      AND NOT condeferrable AND convalidated) THEN
                RETURN NULL;
            END IF;
        END IF;
        IF TG_OP <> 'INSERT' THEN
            src:=kaname.account_binding_owner(OLD.resource_type,OLD.resource_id);
        END IF;
        IF TG_OP <> 'DELETE' THEN
            dst:=kaname.account_binding_owner(NEW.resource_type,NEW.resource_id);
        END IF;
    ELSIF TG_RELID='kaname.memberships'::regclass THEN
        -- Checked at the same deferred boundary as the two initially
        -- deferred FKs. Bootstrap may insert the person before the account.
        -- A removed parent already has its own admission. A live pair never
        -- qualifies for the cascade exception, even on a direct DELETE.
        IF TG_OP='DELETE' AND (
                NOT EXISTS (SELECT FROM ONLY kaname.users WHERE id=OLD.user_id)
                OR NOT EXISTS (SELECT FROM ONLY kaname.accounts WHERE id=OLD.account_id)) THEN
            IF (SELECT count(*) FROM pg_catalog.pg_constraint c
                WHERE c.conrelid=TG_RELID AND c.contype='f' AND c.convalidated
                    AND c.confdeltype='c' AND
                    ((c.conname='memberships_user_fk' AND c.confrelid='kaname.users'::regclass)
                    OR (c.conname='memberships_account_fk' AND c.confrelid='kaname.accounts'::regclass)))=2 THEN
                RETURN NULL;
            END IF;
            RAISE EXCEPTION 'Unconfirmed membership parent' USING ERRCODE='55000',CONSTRAINT='account_scope_unconfirmed';
        END IF;
        IF TG_OP <> 'INSERT' THEN src:=OLD.account_id; END IF;
        IF TG_OP <> 'DELETE' THEN dst:=NEW.account_id; END IF;
    ELSIF TG_RELID='kaname.group_members'::regclass THEN
        IF TG_OP <> 'INSERT' THEN
            SELECT g.account_id INTO src FROM ONLY kaname.groups g WHERE g.id=OLD.group_id;
            IF NOT FOUND THEN
                -- An immediate FK proves a parent existed. Only a cascading
                -- delete can now lack that parent. Its own guard checks OLD
                -- and aborts the entire transaction if the account is held.
                IF TG_OP='DELETE' AND EXISTS (
                        SELECT FROM pg_catalog.pg_constraint
                        WHERE conrelid=TG_RELID AND conname='group_members_group_fk'
                          AND confrelid='kaname.groups'::regclass AND confdeltype='c'
                          AND NOT condeferrable AND convalidated)
                    AND EXISTS (
                        SELECT FROM pg_catalog.pg_trigger
                        WHERE tgrelid='kaname.groups'::regclass AND tgfoid='kaname.account_scope_requires_active()'::regprocedure
                          AND tgname=TG_NAME AND tgenabled IN ('O','A')) THEN
                    RETURN NULL;
                END IF;
                RAISE EXCEPTION 'Unconfirmed group owner' USING ERRCODE='55000',CONSTRAINT='account_scope_unconfirmed';
            END IF;
        END IF;
        IF TG_OP <> 'DELETE' THEN
            SELECT g.account_id INTO STRICT dst FROM ONLY kaname.groups g WHERE g.id=NEW.group_id;
        END IF;
    ELSIF TG_RELID IN ('kaname.projects'::regclass,'kaname.groups'::regclass,
        'kaname.service_accounts'::regclass,'kaname.grant_delegations'::regclass,'kaname.roles'::regclass) THEN
        IF TG_OP <> 'INSERT' THEN
            src:=OLD.account_id;
            IF TG_RELID='kaname.roles'::regclass THEN
                IF OLD.project_id IS NOT NULL THEN
                    SELECT p.account_id INTO STRICT src FROM ONLY kaname.projects p WHERE p.id=OLD.project_id;
                ELSIF src IS NULL AND OLD.cluster_id IS DISTINCT FROM kaname.cluster_anchor() THEN
                    RAISE EXCEPTION 'Unconfirmed role owner' USING ERRCODE='55000';
                END IF;
            END IF;
        END IF;
        IF TG_OP <> 'DELETE' THEN
            dst:=NEW.account_id;
            IF TG_RELID='kaname.roles'::regclass THEN
                IF NEW.project_id IS NOT NULL THEN
                    SELECT p.account_id INTO STRICT dst FROM ONLY kaname.projects p WHERE p.id=NEW.project_id;
                ELSIF dst IS NULL AND NEW.cluster_id IS DISTINCT FROM kaname.cluster_anchor() THEN
                    RAISE EXCEPTION 'Unconfirmed role owner' USING ERRCODE='55000';
                END IF;
            END IF;
        END IF;
    ELSE
        RAISE EXCEPTION 'Invalid account scope source' USING ERRCODE='42501';
    END IF;
    FOR owner_id IN SELECT DISTINCT k FROM unnest(ARRAY[src,dst]) k WHERE k IS NOT NULL ORDER BY k LOOP
        SELECT s.suspended INTO blocked FROM ONLY kaname.authority_account_access_state s
          WHERE s.account_id=owner_id FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Account status unavailable' USING ERRCODE='55000',CONSTRAINT='account_scope_unconfirmed';
        ELSIF blocked THEN
            RAISE EXCEPTION 'Permission denied' USING ERRCODE='42501',CONSTRAINT='account_scope_suspended';
        END IF;
    END LOOP;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.account_scope_requires_active() FROM PUBLIC;
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.projects
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OF bearer_digest
    ON kaname.human_sessions FOR EACH ROW WHEN (NEW.operation_scope='account')
    EXECUTE FUNCTION kaname.account_scope_requires_active();
-- Protect creation, removal and reassignment of membership. The state of
-- an existing membership is a projection of global identity activation.
-- Its existing trigger and signed admission must remain atomic across all
-- memberships. It can never make a suspended account visible.
CREATE CONSTRAINT TRIGGER account_scope_requires_active
    AFTER INSERT OR DELETE OR UPDATE OF id,user_id,account_id ON kaname.memberships
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.group_members
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.groups
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.service_accounts
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.grant_delegations
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.roles
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();

CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.access_bindings
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.access_binding_subjects
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();

-- Keep the previous readiness contract intact. Its exact list of UPDATE
-- triggers deliberately rejects an unrecognized write path, even an AFTER
-- trigger. The new probe adds precisely one verified path to that list.
-- +goose StatementBegin
DO $migration$
DECLARE
    body text;
    recipient record;
BEGIN
    SELECT p.prosrc INTO STRICT body FROM pg_catalog.pg_proc p
      WHERE p.oid='kaname.authority_metadata_group_access_label_ready_v3()'::regprocedure
        AND p.proowner=current_user::regrole
        AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='a40145131744fac22158120297ef66142b70138912fa95f9d0668b3866ff2204';
    body:=replace(body,'    IF (SELECT array_agg(t.tgname::text',$guard$    -- Verify the account fence itself, including its access rights and the
    -- complete AFTER ROW event set. A trigger with only the right name is
    -- insufficient to authorize a group writer.
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_trigger t
        JOIN pg_catalog.pg_proc f ON f.oid=t.tgfoid
        JOIN pg_catalog.pg_language l ON l.oid=f.prolang
        WHERE t.tgrelid=group_table AND t.tgname='account_scope_requires_active'
          AND t.tgtype=29 AND t.tgenabled='O' AND NOT t.tgisinternal AND t.tgattr=''::int2vector
          AND t.tgparentid=0 AND t.tgconstrrelid=0 AND t.tgconstrindid=0 AND t.tgconstraint=0
          AND NOT t.tgdeferrable AND NOT t.tginitdeferred AND t.tgqual IS NULL
          AND t.tgnargs=0 AND octet_length(t.tgargs)=0 AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
          AND f.oid=to_regprocedure('kaname.account_scope_requires_active()')
          AND f.proowner=current_user::regrole AND f.prokind='f' AND f.prosecdef AND f.provolatile='v' AND f.proparallel='u'
          AND f.prorettype='trigger'::regtype AND NOT(f.proretset OR f.proisstrict OR f.proleakproof)
          AND f.proargnames IS NULL AND f.proargmodes IS NULL AND f.proallargtypes IS NULL
          AND f.pronargdefaults=0 AND f.provariadic=0 AND f.prosupport=0 AND f.protrftypes IS NULL
          AND f.probin IS NULL AND f.prosqlbody IS NULL AND l.lanname='plpgsql'
          AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND encode(sha256(convert_to(f.prosrc,'UTF8')),'hex')='617b40b27350cd58cbc7a924f5d9eeab229984ca33b0908e4413b98e54b8add5'
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) acl
                         WHERE acl.grantee<>f.proowner)) THEN
        RETURN false;
    END IF;

    IF (SELECT array_agg(t.tgname::text$guard$);
    body:=replace(body,
        $old$'access_labels_immutable','authority_protocol_row'$old$,
        $new$'access_labels_immutable','account_scope_requires_active','authority_protocol_row'$new$);
    IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM 'cadf9f1bbc86dcdd0ea0f49c703c9dd5e581bd082b34a33302879f2440b09476' THEN
        RAISE EXCEPTION 'unexpected group suspension readiness body' USING ERRCODE='55000';
    END IF;
    EXECUTE format('CREATE FUNCTION kaname.authority_metadata_group_access_label_ready_v4() '
        'RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L', body);
    -- Keep default privileges from exposing the private trigger function
    -- or granting another login the right to delegate the public probe.
    FOR recipient IN SELECT DISTINCT p.oid::regprocedure AS signature, r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(p.proacl) a JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE p.oid IN ('kaname.account_scope_requires_active()'::regprocedure,
                        'kaname.authority_metadata_group_access_label_ready_v4()'::regprocedure)
          AND a.grantee<>p.proowner LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',recipient.signature,recipient.rolname);
    END LOOP;
END;
$migration$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION kaname.authority_metadata_group_access_label_ready_v4() TO PUBLIC;

-- +goose Down
SELECT kaname.authority_protocol_drain();
LOCK TABLE kaname.authority_account_access_state IN SHARE ROW EXCLUSIVE MODE;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM ONLY kaname.authority_account_access_state WHERE suspended) THEN
        RAISE EXCEPTION 'Cannot remove write protection during account suspension' USING ERRCODE='55000';
    END IF;
END
$guard$;
-- +goose StatementEnd
DROP FUNCTION kaname.authority_metadata_group_access_label_ready_v4();
DROP TRIGGER account_scope_requires_active ON kaname.projects;
DROP TRIGGER account_scope_requires_active ON kaname.human_sessions;
DROP TRIGGER account_scope_requires_active ON kaname.memberships;
DROP TRIGGER account_scope_requires_active ON kaname.group_members;
DROP TRIGGER account_scope_requires_active ON kaname.groups;
DROP TRIGGER account_scope_requires_active ON kaname.service_accounts;
DROP TRIGGER account_scope_requires_active ON kaname.grant_delegations;
DROP TRIGGER account_scope_requires_active ON kaname.roles;
DROP TRIGGER account_scope_requires_active ON kaname.access_bindings;
DROP TRIGGER account_scope_requires_active ON kaname.access_binding_subjects;
DROP FUNCTION kaname.account_scope_requires_active();
DROP FUNCTION kaname.account_binding_owner(text,text);
DROP FUNCTION kaname.rename_cluster_anchor(text,text);
ALTER FUNCTION kaname.rewrite_cluster_anchor_references(text,text) RENAME TO rename_cluster_anchor;
