-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1061, PRO-Robotech/kaname#1197

-- +goose Up
SELECT kaname.authority_protocol_drain();

-- The writer epochs coordinate locks and include conservative global and
-- per-user dependencies. A list in B must be able to continue after an
-- independent grant in A. Keep a separate monotonic revision per owner.
CREATE TABLE kaname_history.page_revisions (
    scope text PRIMARY KEY,
    revision bigint NOT NULL,
    generation uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid()
);
-- The unrestricted aggregate needs only account revisions, even after
-- many unrelated global principals have acquired their own grants.
CREATE INDEX page_account_revisions ON kaname_history.page_revisions(revision)
    WHERE scope LIKE 'account:%';
CREATE TABLE kaname_history.page_changes (
    xid xid8 NOT NULL,
    scope text NOT NULL,
    PRIMARY KEY (xid,scope)
);
-- +goose StatementBegin
DO $acl$
DECLARE item record;
BEGIN
    REVOKE ALL ON TABLE kaname_history.page_changes,kaname_history.page_revisions FROM PUBLIC;
    FOR item IN
        SELECT DISTINCT roles.rolname, c.relname
        FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) acl
        JOIN pg_catalog.pg_roles roles ON roles.oid = acl.grantee
        WHERE c.oid IN ('kaname_history.page_changes'::regclass,'kaname_history.page_revisions'::regclass)
          AND roles.oid <> c.relowner
    LOOP
        EXECUTE pg_catalog.format('REVOKE ALL ON TABLE kaname_history.%I FROM %I', item.relname, item.rolname);
    END LOOP;
END
$acl$;
-- +goose StatementEnd
INSERT INTO kaname_history.page_revisions(scope,revision) VALUES ('*',0);

-- Resolve the affected owner from the protected source. A role belongs
-- to the account that owns its project. A relation belongs to the owner
-- of its object, not to the subject of the grant.
-- +goose StatementBegin
CREATE FUNCTION kaname_history.page_scopes(src text, item jsonb, previous boolean) RETURNS SETOF text
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    owner_id text;
    actor text;
    affected record;
BEGIN
    -- FK cascades run after the parent has disappeared. Its OLD row
    -- already contributes its exact scope. A child must not turn a
    -- proved local change into a platform-wide invalidation.
    IF previous THEN
        IF src IN ('access_binding_subjects','access_binding_emitted_tuples','access_binding_target_members')
           AND NOT EXISTS (SELECT FROM ONLY kaname.access_bindings b WHERE b.id=item->>'binding_id') THEN
            RETURN;
        END IF;
        IF starts_with(src,'role_')
           AND NOT EXISTS (SELECT FROM ONLY kaname.roles r WHERE r.id=item->>'role_id') THEN
            RETURN;
        END IF;
    END IF;
    CASE src
    WHEN 'group_members' THEN
        IF previous AND NOT EXISTS (SELECT FROM ONLY kaname.groups g WHERE g.id=item->>'group_id') THEN
            -- OLD group accounts are covered by the parent. Include
            -- surviving grants whose recipients depend on this group.
            RETURN QUERY
                SELECT DISTINCT coalesce('account:' || kaname.authority_protocol_row_account(
                            'access_bindings',to_jsonb(b)),'*')
                  FROM ONLY kaname.access_bindings b
                 WHERE b.status IN ('ACTIVE','PENDING')
                   AND ((b.subject_type='group' AND b.subject_id=item->>'group_id') OR EXISTS (
                        SELECT FROM ONLY kaname.access_binding_subjects s
                         WHERE s.binding_id=b.id AND s.subject_type='group' AND s.subject_id=item->>'group_id'));
            RETURN;
        END IF;
        SELECT * INTO STRICT affected FROM kaname.authority_group_member_scopes(
            item->>'group_id',item->>'member_type',item->>'member_id');
        IF affected.global_scope THEN
            RETURN NEXT '*';
        ELSE
            RETURN QUERY SELECT 'account:' || x FROM unnest(affected.accounts) x;
        END IF;
        RETURN;
    WHEN 'cluster_admin_grants' THEN
        RETURN NEXT 'actor:' || (item->>'subject_type') || ':' || (item->>'subject_id');
        RETURN;
    WHEN 'relation_fact' THEN
        IF item->>'object_type' IN ('cluster','iam_user') THEN
            actor := item->>'subject';
            IF actor ~ '^(user|service_account):[^#*]+$' THEN
                RETURN NEXT 'actor:' || actor;
                RETURN;
            END IF;
        END IF;
        owner_id := kaname.authority_policy_object_account(item->>'object_type',item->>'object_id');
    WHEN 'resource_parent_edge' THEN
        owner_id := kaname.authority_policy_object_account(item->>'object_type',item->>'object_id');
    WHEN 'resource_mirror' THEN
        owner_id := nullif(item->>'parent_account_id','');
        IF owner_id IS NULL THEN
            SELECT p.account_id INTO owner_id FROM ONLY kaname.projects p WHERE p.id=item->>'parent_project_id';
        END IF;
    ELSE
        owner_id := kaname.authority_protocol_row_account(src,item);
    END CASE;
    -- Unknown or platform-wide changes require a fresh traversal. The
    -- authorization and current owner are still evaluated on every page.
    RETURN NEXT coalesce('account:' || nullif(owner_id,''),'*');
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname_history.page_scopes(text,jsonb,boolean) FROM PUBLIC;

-- Collect the distinct owners of both old and new rows. Transition tables
-- keep the number of pending entries independent of a grant's fan-out.
-- +goose StatementBegin
CREATE FUNCTION kaname_history.queue_page_changes() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_TABLE_SCHEMA <> 'kaname' OR TG_LEVEL <> 'STATEMENT' OR TG_WHEN <> 'AFTER' THEN
        RAISE EXCEPTION 'Invalid page visibility source' USING ERRCODE='42501';
    END IF;
    IF TG_OP='TRUNCATE' THEN
        INSERT INTO kaname_history.page_changes VALUES (pg_current_xact_id(),'*')
        ON CONFLICT DO NOTHING;
    END IF;
    IF TG_OP IN ('DELETE','UPDATE') THEN
        INSERT INTO kaname_history.page_changes(xid,scope)
        SELECT DISTINCT pg_current_xact_id(),key
        FROM old_page_rows r CROSS JOIN LATERAL kaname_history.page_scopes(TG_TABLE_NAME,to_jsonb(r),true) key
        ON CONFLICT DO NOTHING;
    END IF;
    IF TG_OP IN ('INSERT','UPDATE') THEN
        INSERT INTO kaname_history.page_changes(xid,scope)
        SELECT DISTINCT pg_current_xact_id(),key
        FROM new_page_rows r CROSS JOIN LATERAL kaname_history.page_scopes(TG_TABLE_NAME,to_jsonb(r),false) key
        ON CONFLICT DO NOTHING;
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname_history.queue_page_changes() FROM PUBLIC;

-- The first deferred trigger drains this transaction in one common order,
-- after the writer's ordinary locks. Aborts do not publish a revision.
-- +goose StatementBegin
CREATE FUNCTION kaname_history.flush_page_changes() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_RELID <> 'kaname_history.page_changes'::regclass OR NEW.xid <> pg_current_xact_id() THEN
        RAISE EXCEPTION 'Invalid page revision source' USING ERRCODE='42501';
    END IF;
    WITH pending AS (
        DELETE FROM ONLY kaname_history.page_changes WHERE xid=NEW.xid RETURNING scope
    )
    INSERT INTO kaname_history.page_revisions AS r(scope,revision)
        SELECT scope,1 FROM pending ORDER BY scope COLLATE "C"
    ON CONFLICT (scope) DO UPDATE SET revision=r.revision+1;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname_history.flush_page_changes() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER page_changes_flush AFTER INSERT ON kaname_history.page_changes
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION kaname_history.flush_page_changes();
ALTER TABLE kaname_history.page_changes ENABLE ALWAYS TRIGGER page_changes_flush;

-- +goose StatementBegin
DO $sources$
DECLARE src text;
BEGIN
    FOREACH src IN ARRAY ARRAY[
        'accounts','projects','roles','groups','service_accounts','memberships','grant_delegations',
        'cluster_admin_grants','group_members','access_bindings','access_binding_subjects',
        'access_binding_target_members','access_binding_emitted_tuples',
        'resource_mirror','resource_parent_edge','relation_fact'
    ] LOOP
        EXECUTE format('CREATE TRIGGER page_changes_insert AFTER INSERT ON kaname.%I REFERENCING NEW TABLE AS new_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes()',src);
        EXECUTE format('CREATE TRIGGER page_changes_update AFTER UPDATE ON kaname.%I REFERENCING OLD TABLE AS old_page_rows NEW TABLE AS new_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes()',src);
        EXECUTE format('CREATE TRIGGER page_changes_delete AFTER DELETE ON kaname.%I REFERENCING OLD TABLE AS old_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes()',src);
        EXECUTE format('CREATE TRIGGER page_changes_truncate AFTER TRUNCATE ON kaname.%I FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes()',src);
        EXECUTE format('ALTER TABLE kaname.%I ENABLE ALWAYS TRIGGER page_changes_insert',src);
        EXECUTE format('ALTER TABLE kaname.%I ENABLE ALWAYS TRIGGER page_changes_update',src);
        EXECUTE format('ALTER TABLE kaname.%I ENABLE ALWAYS TRIGGER page_changes_delete',src);
        EXECUTE format('ALTER TABLE kaname.%I ENABLE ALWAYS TRIGGER page_changes_truncate',src);
    END LOOP;
END
$sources$;
-- +goose StatementEnd

-- Static DDL makes every role subtable visible to the composition audit.
CREATE TRIGGER page_changes_insert AFTER INSERT ON kaname.role_rule_selectors REFERENCING NEW TABLE AS new_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_update AFTER UPDATE ON kaname.role_rule_selectors REFERENCING OLD TABLE AS old_page_rows NEW TABLE AS new_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_delete AFTER DELETE ON kaname.role_rule_selectors REFERENCING OLD TABLE AS old_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_truncate AFTER TRUNCATE ON kaname.role_rule_selectors FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
ALTER TABLE kaname.role_rule_selectors ENABLE ALWAYS TRIGGER page_changes_insert;
ALTER TABLE kaname.role_rule_selectors ENABLE ALWAYS TRIGGER page_changes_update;
ALTER TABLE kaname.role_rule_selectors ENABLE ALWAYS TRIGGER page_changes_delete;
ALTER TABLE kaname.role_rule_selectors ENABLE ALWAYS TRIGGER page_changes_truncate;

CREATE TRIGGER page_changes_insert AFTER INSERT ON kaname.role_selector_verbs_pending REFERENCING NEW TABLE AS new_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_update AFTER UPDATE ON kaname.role_selector_verbs_pending REFERENCING OLD TABLE AS old_page_rows NEW TABLE AS new_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_delete AFTER DELETE ON kaname.role_selector_verbs_pending REFERENCING OLD TABLE AS old_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_truncate AFTER TRUNCATE ON kaname.role_selector_verbs_pending FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
ALTER TABLE kaname.role_selector_verbs_pending ENABLE ALWAYS TRIGGER page_changes_insert;
ALTER TABLE kaname.role_selector_verbs_pending ENABLE ALWAYS TRIGGER page_changes_update;
ALTER TABLE kaname.role_selector_verbs_pending ENABLE ALWAYS TRIGGER page_changes_delete;
ALTER TABLE kaname.role_selector_verbs_pending ENABLE ALWAYS TRIGGER page_changes_truncate;

CREATE TRIGGER page_changes_insert AFTER INSERT ON kaname.role_verb REFERENCING NEW TABLE AS new_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_update AFTER UPDATE ON kaname.role_verb REFERENCING OLD TABLE AS old_page_rows NEW TABLE AS new_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_delete AFTER DELETE ON kaname.role_verb REFERENCING OLD TABLE AS old_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_truncate AFTER TRUNCATE ON kaname.role_verb FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
ALTER TABLE kaname.role_verb ENABLE ALWAYS TRIGGER page_changes_insert;
ALTER TABLE kaname.role_verb ENABLE ALWAYS TRIGGER page_changes_update;
ALTER TABLE kaname.role_verb ENABLE ALWAYS TRIGGER page_changes_delete;
ALTER TABLE kaname.role_verb ENABLE ALWAYS TRIGGER page_changes_truncate;

CREATE TRIGGER page_changes_insert AFTER INSERT ON kaname.role_rule_ref REFERENCING NEW TABLE AS new_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_update AFTER UPDATE ON kaname.role_rule_ref REFERENCING OLD TABLE AS old_page_rows NEW TABLE AS new_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_delete AFTER DELETE ON kaname.role_rule_ref REFERENCING OLD TABLE AS old_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_truncate AFTER TRUNCATE ON kaname.role_rule_ref FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
ALTER TABLE kaname.role_rule_ref ENABLE ALWAYS TRIGGER page_changes_insert;
ALTER TABLE kaname.role_rule_ref ENABLE ALWAYS TRIGGER page_changes_update;
ALTER TABLE kaname.role_rule_ref ENABLE ALWAYS TRIGGER page_changes_delete;
ALTER TABLE kaname.role_rule_ref ENABLE ALWAYS TRIGGER page_changes_truncate;

CREATE TRIGGER page_changes_insert AFTER INSERT ON kaname.role_create_binding_rule REFERENCING NEW TABLE AS new_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_update AFTER UPDATE ON kaname.role_create_binding_rule REFERENCING OLD TABLE AS old_page_rows NEW TABLE AS new_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_delete AFTER DELETE ON kaname.role_create_binding_rule REFERENCING OLD TABLE AS old_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_truncate AFTER TRUNCATE ON kaname.role_create_binding_rule FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
ALTER TABLE kaname.role_create_binding_rule ENABLE ALWAYS TRIGGER page_changes_insert;
ALTER TABLE kaname.role_create_binding_rule ENABLE ALWAYS TRIGGER page_changes_update;
ALTER TABLE kaname.role_create_binding_rule ENABLE ALWAYS TRIGGER page_changes_delete;
ALTER TABLE kaname.role_create_binding_rule ENABLE ALWAYS TRIGGER page_changes_truncate;

CREATE TRIGGER page_changes_insert AFTER INSERT ON kaname.role_bind_role_rule REFERENCING NEW TABLE AS new_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_update AFTER UPDATE ON kaname.role_bind_role_rule REFERENCING OLD TABLE AS old_page_rows NEW TABLE AS new_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_delete AFTER DELETE ON kaname.role_bind_role_rule REFERENCING OLD TABLE AS old_page_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
CREATE TRIGGER page_changes_truncate AFTER TRUNCATE ON kaname.role_bind_role_rule FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes();
ALTER TABLE kaname.role_bind_role_rule ENABLE ALWAYS TRIGGER page_changes_insert;
ALTER TABLE kaname.role_bind_role_rule ENABLE ALWAYS TRIGGER page_changes_update;
ALTER TABLE kaname.role_bind_role_rule ENABLE ALWAYS TRIGGER page_changes_delete;
ALTER TABLE kaname.role_bind_role_rule ENABLE ALWAYS TRIGGER page_changes_truncate;

-- NULL covers all accounts. An empty set covers only the platform and
-- the caller. Revisions never decrease and retained keys are never reused.
-- Unrestricted pages aggregate account counters, never resources or grants.
-- +goose StatementBegin
CREATE FUNCTION kaname.read_page_visibility(p_subject text, p_accounts text[]) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    base text := kaname.account_page_visibility(p_accounts);
    dependencies text[] := ARRAY['*','actor:' || p_subject,'member-global:' || p_subject];
    marker jsonb;
    changes numeric;
BEGIN
    IF p_accounts IS NOT NULL THEN
        dependencies := dependencies || ARRAY(
            SELECT unnest(ARRAY['account:' || a,'member-account:' || a || ':' || p_subject])
              FROM unnest(p_accounts) a);
    ELSE
        dependencies := dependencies || ARRAY['member-all:' || p_subject];
    END IF;
    SELECT jsonb_agg(jsonb_build_array(r.scope,r.generation,r.revision) ORDER BY r.scope COLLATE "C")
        INTO marker FROM ONLY kaname_history.page_revisions r WHERE r.scope=ANY(dependencies)
        HAVING bool_or(r.scope='*');
    IF base IS NULL OR marker IS NULL THEN
        RAISE EXCEPTION 'Missing page revision' USING ERRCODE='55000';
    END IF;
    IF p_accounts IS NULL THEN
        SELECT coalesce(sum(r.revision),0) INTO changes
          FROM ONLY kaname_history.page_revisions r WHERE r.scope LIKE 'account:%';
    END IF;
    RETURN encode(sha256(convert_to(jsonb_build_array(base,marker,changes)::text,'UTF8')),'hex');
END $$;
-- +goose StatementEnd
-- Keep the suspended-account probe intact. The successor admits only the
-- exact page revision triggers and checks their private deferred write path.
-- +goose StatementBegin
DO $readiness$
DECLARE
    body text;
    recipient record;
BEGIN
    SELECT p.prosrc INTO STRICT body FROM pg_catalog.pg_proc p
      WHERE p.oid='kaname.authority_metadata_group_access_label_ready_v4()'::regprocedure
        AND p.proowner=current_user::regrole
        AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='cadf9f1bbc86dcdd0ea0f49c703c9dd5e581bd082b34a33302879f2440b09476';
    body:=replace(body,'    IF (SELECT array_agg(t.tgname::text',$page_guard$    -- Verify the page revision routines before trusting their trigger or queue.
    IF EXISTS (SELECT FROM (VALUES
        ('kaname_history.queue_page_changes()', 'pg_catalog.trigger', NULL::text[], true, 'v', false, false,
         'f6db8927b637a3d6cbc26cda0db813e7e630e68732089f466a9982fd9a0b508c'),
        ('kaname_history.flush_page_changes()', 'pg_catalog.trigger', NULL::text[], true, 'v', false, false,
         'b4cf8c501e5c3e223c4d2af1191db218628a2d44758fee3ff136d1c1856228fe'),
        ('kaname_history.page_scopes(text,jsonb,boolean)', 'pg_catalog.text', ARRAY['src','item','previous'], false, 's', true, false,
         'f5c20b26135264a19faa8620f5500ea22c05d8b5f477734944b86282df9bab1a'),
        ('kaname.read_page_visibility(text,text[])', 'pg_catalog.text', ARRAY['p_subject','p_accounts'], true, 's', false, true,
         '3b2221a8f2371e8e9a480418a5dadcde089bdbcc446ac09ea55c091f6cc76d18')
      ) expected(signature,result,argnames,definer,volatility,returns_set,exported,digest)
      WHERE NOT EXISTS (SELECT FROM pg_catalog.pg_proc f
        JOIN pg_catalog.pg_namespace n ON n.oid=f.pronamespace
        JOIN pg_catalog.pg_language l ON l.oid=f.prolang
        WHERE f.oid=to_regprocedure(expected.signature)
          AND n.nspowner=current_user::regrole AND f.proowner=n.nspowner
          AND f.prokind='f' AND f.prosecdef=expected.definer
          AND f.provolatile::text=expected.volatility AND f.proparallel='u'
          AND f.prorettype=to_regtype(expected.result) AND f.proretset=expected.returns_set
          AND NOT(f.proisstrict OR f.proleakproof)
          AND f.proargnames IS NOT DISTINCT FROM expected.argnames
          AND f.proargmodes IS NULL AND f.proallargtypes IS NULL
          AND f.pronargdefaults=0 AND f.provariadic=0 AND f.prosupport=0 AND f.protrftypes IS NULL
          AND f.probin IS NULL AND f.prosqlbody IS NULL AND l.lanname='plpgsql'
          AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND encode(sha256(convert_to(f.prosrc,'UTF8')),'hex')=expected.digest
          AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc other
                          WHERE other.pronamespace=f.pronamespace AND other.proname=f.proname AND other.oid<>f.oid)
          AND NOT EXISTS (SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) acl
              WHERE acl.grantee<>f.proowner AND (NOT expected.exported OR acl.grantee<>0
                 OR acl.grantor<>f.proowner OR acl.is_grantable OR acl.privilege_type<>'EXECUTE'))
          AND (NOT expected.exported OR EXISTS (
              SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) acl
              WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE')))) THEN
        RETURN false;
    END IF;

    IF (SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE c.oid IN (to_regclass('kaname_history.page_changes'),to_regclass('kaname_history.page_revisions'))
          AND n.nspowner=current_user::regrole AND c.relowner=n.nspowner
          AND c.relkind='r' AND c.relpersistence='p'
          AND NOT(c.relhasrules OR c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition)
          AND NOT EXISTS (SELECT FROM pg_catalog.pg_inherits i WHERE c.oid IN (i.inhparent,i.inhrelid))
          AND NOT EXISTS (SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) acl
                          WHERE acl.grantee<>c.relowner)
          AND NOT EXISTS (SELECT FROM pg_catalog.pg_attribute a CROSS JOIN LATERAL aclexplode(a.attacl) acl
                          WHERE a.attrelid=c.oid AND acl.grantee<>c.relowner))<>2
       OR NOT EXISTS (SELECT FROM pg_catalog.pg_trigger t
        JOIN pg_catalog.pg_constraint c ON c.oid=t.tgconstraint
        WHERE t.tgrelid=to_regclass('kaname_history.page_changes') AND t.tgname='page_changes_flush'
          AND t.tgfoid=to_regprocedure('kaname_history.flush_page_changes()')
          AND t.tgtype=5 AND t.tgenabled='A' AND NOT t.tgisinternal AND t.tgparentid=0
          AND t.tgconstrrelid=0 AND t.tgconstrindid=0 AND t.tgattr=''::int2vector
          AND t.tgdeferrable AND t.tginitdeferred AND t.tgqual IS NULL
          AND t.tgnargs=0 AND octet_length(t.tgargs)=0 AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
          AND c.conrelid=t.tgrelid AND c.conname=t.tgname AND c.contype='t' AND c.condeferrable AND c.condeferred)
       OR EXISTS (SELECT FROM pg_catalog.pg_trigger t
          WHERE t.tgrelid IN (to_regclass('kaname_history.page_changes'),to_regclass('kaname_history.page_revisions'))
            AND NOT t.tgisinternal
            AND (t.tgrelid<>to_regclass('kaname_history.page_changes') OR t.tgname<>'page_changes_flush')) THEN
        RETURN false;
    END IF;

    IF EXISTS (SELECT FROM (VALUES
        ('page_changes_insert',4,NULL::text,'new_page_rows'),
        ('page_changes_update',16,'old_page_rows','new_page_rows'),
        ('page_changes_delete',8,'old_page_rows',NULL::text),
        ('page_changes_truncate',32,NULL::text,NULL::text)
      ) expected(name,event,old_rows,new_rows)
      WHERE NOT EXISTS (SELECT FROM pg_catalog.pg_trigger t
        WHERE t.tgrelid=group_table AND t.tgname=expected.name AND t.tgtype=expected.event
          AND t.tgfoid=to_regprocedure('kaname_history.queue_page_changes()')
          AND t.tgenabled='A' AND NOT t.tgisinternal AND t.tgattr=''::int2vector
          AND t.tgparentid=0 AND t.tgconstrrelid=0 AND t.tgconstrindid=0 AND t.tgconstraint=0
          AND NOT t.tgdeferrable AND NOT t.tginitdeferred AND t.tgqual IS NULL
          AND t.tgnargs=0 AND octet_length(t.tgargs)=0
          AND t.tgoldtable::text IS NOT DISTINCT FROM expected.old_rows
          AND t.tgnewtable::text IS NOT DISTINCT FROM expected.new_rows)) THEN
        RETURN false;
    END IF;

    IF (SELECT array_agg(t.tgname::text$page_guard$);
    body:=replace(body,
        $old$'operation_instance_changed','policy_epoch_update'$old$,
        $new$'operation_instance_changed','page_changes_update','policy_epoch_update'$new$);
    IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM 'f7248380bcb44794ec48cf7ece39dbeb502f6b59173e3024c437ba3981397bbd' THEN
        RAISE EXCEPTION 'unexpected group page revision readiness body' USING ERRCODE='55000';
    END IF;
    EXECUTE format('CREATE FUNCTION kaname.authority_metadata_group_access_label_ready_v5() '
        'RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L', body);

    FOR recipient IN
        SELECT DISTINCT p.oid::regprocedure AS signature, acl.grantee, r.rolname
          FROM pg_catalog.pg_proc p
          CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) acl
          LEFT JOIN pg_catalog.pg_roles r ON r.oid=acl.grantee
         WHERE p.oid IN ('kaname.authority_metadata_group_access_label_ready_v5()'::regprocedure,
                         'kaname_history.page_scopes(text,jsonb,boolean)'::regprocedure,
                         'kaname_history.queue_page_changes()'::regprocedure,
                         'kaname_history.flush_page_changes()'::regprocedure,
                         'kaname.read_page_visibility(text,text[])'::regprocedure)
           AND acl.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',recipient.signature,
            CASE WHEN recipient.grantee=0 THEN 'PUBLIC' ELSE quote_ident(recipient.rolname) END);
    END LOOP;
END;
$readiness$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION kaname.read_page_visibility(text,text[]) TO PUBLIC;
GRANT EXECUTE ON FUNCTION kaname.authority_metadata_group_access_label_ready_v5() TO PUBLIC;

-- Keep the existing relation and outbox graph closed. The four page
-- triggers have a distinct owner schema and ALWAYS mode. Propagate the
-- exact body through the storage and metadata assertions in one transaction.
-- +goose StatementBegin
DO $page_graph$
DECLARE
    checks text;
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
    -- Reuse just the verified page routines and private queue. A native
    -- delete does not depend on group metadata enrollment or group rows.
    SELECT substring(p.prosrc FROM strpos(p.prosrc,$start$    -- Verify the page revision routines before trusting their trigger or queue.$start$)
              FOR strpos(p.prosrc,$stop$    IF EXISTS (SELECT FROM (VALUES
        ('page_changes_insert'$stop$)-strpos(p.prosrc,$start$    -- Verify the page revision routines before trusting their trigger or queue.$start$))
        INTO STRICT checks FROM pg_catalog.pg_proc p
        WHERE p.oid='kaname.authority_metadata_group_access_label_ready_v5()'::regprocedure
          AND p.proowner=current_user::regrole
          AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='f7248380bcb44794ec48cf7ece39dbeb502f6b59173e3024c437ba3981397bbd';
    FOR item IN SELECT * FROM (VALUES
        ('_authority_native_delete_batch_graph_v4()','7b70a67aa67a72d2bf2a1136bf0477cda6239ef79b6ace61e4b2e6d8f3f841e6','6ba04241af7a5d5c065010c9481db0708930d561b00139b4938a8096f2fd984e',jsonb_build_array(
           jsonb_build_array($match$ IF EXISTS(SELECT 1 FROM (VALUES$match$, checks||$match$ IF EXISTS(SELECT 1 FROM (VALUES$match$),
           jsonb_build_array($match$  ('relation_fact','policy_epoch_truncate','authority_policy_changed()',32,NULL,NULL)$match$,$match$  ('relation_fact','policy_epoch_truncate','authority_policy_changed()',32,NULL,NULL),
  ('relation_fact','page_changes_insert','kaname_history.queue_page_changes()',4,NULL,'new_page_rows'),
  ('relation_fact','page_changes_update','kaname_history.queue_page_changes()',16,'old_page_rows','new_page_rows'),
  ('relation_fact','page_changes_delete','kaname_history.queue_page_changes()',8,'old_page_rows',NULL),
  ('relation_fact','page_changes_truncate','kaname_history.queue_page_changes()',32,NULL,NULL)$match$),
           jsonb_build_array($match$t.tgfoid<>to_regprocedure('kaname.'||e.signature)$match$,$match$t.tgfoid IS DISTINCT FROM
    CASE WHEN e.signature='kaname_history.queue_page_changes()' THEN to_regprocedure(e.signature)
         ELSE to_regprocedure('kaname.'||e.signature) END$match$),
           jsonb_build_array($match$t.tgenabled<>'O'$match$,$match$t.tgparentid<>0 OR t.tgconstrrelid<>0 OR t.tgconstrindid<>0
  OR t.tgenabled::text<>CASE WHEN e.signature='kaname_history.queue_page_changes()' THEN 'A' ELSE 'O' END$match$))),
        ('_authority_crud_storage_v3()','83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc','d5d67e06af6cb4d6f2dc623b56ef28d82a4e73b29b22d527b3e43fd51e13ae8f',$pins$[["7b70a67aa67a72d2bf2a1136bf0477cda6239ef79b6ace61e4b2e6d8f3f841e6","6ba04241af7a5d5c065010c9481db0708930d561b00139b4938a8096f2fd984e"]]$pins$::jsonb),
        ('_authority_full_contract_storage_v3()','fa5ec2bf6a59941fee52b1454778863e859c6106d2825164a517d0ebb95811df','722b21ff65866ccec8fd6fcada568f14621763b930db0b6322112d6023b59979',$pins$[["83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc","d5d67e06af6cb4d6f2dc623b56ef28d82a4e73b29b22d527b3e43fd51e13ae8f"]]$pins$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','5afe451ebefe3096d94ac477b28cccbab11660f34750b0b2c962eb9381f2135c','245bff68f48046902ad32acc4bc313f3d46bc2b20fe2446be4ce5ab89e8c6f84',$pins$[["83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc","d5d67e06af6cb4d6f2dc623b56ef28d82a4e73b29b22d527b3e43fd51e13ae8f"],["fa5ec2bf6a59941fee52b1454778863e859c6106d2825164a517d0ebb95811df","722b21ff65866ccec8fd6fcada568f14621763b930db0b6322112d6023b59979"]]$pins$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','9cf7619b9a5cb2f0d01ae6fb2fcb0f01917a50d113e129a06757c94fbad5f2c0','ba7a7ff8816f23e66a7d3f457f48b6c7a248464bdb8124644b827d045ec57731',$pins$[["fa5ec2bf6a59941fee52b1454778863e859c6106d2825164a517d0ebb95811df","722b21ff65866ccec8fd6fcada568f14621763b930db0b6322112d6023b59979"]]$pins$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','93bcbab82535fc2aebdc49c7a5f2e91e3c22a6b5324fe287446c262b1f7c7bad','faa306b02a9435efd31941ce9a38ebe2e662c9b7b7d600b55f576d3e04c5592e',$pins$[["9cf7619b9a5cb2f0d01ae6fb2fcb0f01917a50d113e129a06757c94fbad5f2c0","ba7a7ff8816f23e66a7d3f457f48b6c7a248464bdb8124644b827d045ec57731"]]$pins$::jsonb)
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
$page_graph$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $check_graph$
BEGIN
    IF kaname._authority_native_delete_batch_graph_v4() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'native delete callback graph is not ready' USING ERRCODE='55000';
    END IF;
END
$check_graph$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
-- Keep the existing relation and outbox graph closed. The four page
-- triggers have a distinct owner schema and ALWAYS mode. Propagate the
-- exact body through the storage and metadata assertions in one transaction.
-- +goose StatementBegin
DO $page_graph$
DECLARE
    checks text;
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
    -- Reuse just the verified page routines and private queue. A native
    -- delete does not depend on group metadata enrollment or group rows.
    SELECT substring(p.prosrc FROM strpos(p.prosrc,$start$    -- Verify the page revision routines before trusting their trigger or queue.$start$)
              FOR strpos(p.prosrc,$stop$    IF EXISTS (SELECT FROM (VALUES
        ('page_changes_insert'$stop$)-strpos(p.prosrc,$start$    -- Verify the page revision routines before trusting their trigger or queue.$start$))
        INTO STRICT checks FROM pg_catalog.pg_proc p
        WHERE p.oid='kaname.authority_metadata_group_access_label_ready_v5()'::regprocedure
          AND p.proowner=current_user::regrole
          AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='f7248380bcb44794ec48cf7ece39dbeb502f6b59173e3024c437ba3981397bbd';
    FOR item IN SELECT * FROM (VALUES
        ('_authority_native_delete_batch_graph_v4()','7b70a67aa67a72d2bf2a1136bf0477cda6239ef79b6ace61e4b2e6d8f3f841e6','6ba04241af7a5d5c065010c9481db0708930d561b00139b4938a8096f2fd984e',jsonb_build_array(
           jsonb_build_array($match$ IF EXISTS(SELECT 1 FROM (VALUES$match$, checks||$match$ IF EXISTS(SELECT 1 FROM (VALUES$match$),
           jsonb_build_array($match$  ('relation_fact','policy_epoch_truncate','authority_policy_changed()',32,NULL,NULL)$match$,$match$  ('relation_fact','policy_epoch_truncate','authority_policy_changed()',32,NULL,NULL),
  ('relation_fact','page_changes_insert','kaname_history.queue_page_changes()',4,NULL,'new_page_rows'),
  ('relation_fact','page_changes_update','kaname_history.queue_page_changes()',16,'old_page_rows','new_page_rows'),
  ('relation_fact','page_changes_delete','kaname_history.queue_page_changes()',8,'old_page_rows',NULL),
  ('relation_fact','page_changes_truncate','kaname_history.queue_page_changes()',32,NULL,NULL)$match$),
           jsonb_build_array($match$t.tgfoid<>to_regprocedure('kaname.'||e.signature)$match$,$match$t.tgfoid IS DISTINCT FROM
    CASE WHEN e.signature='kaname_history.queue_page_changes()' THEN to_regprocedure(e.signature)
         ELSE to_regprocedure('kaname.'||e.signature) END$match$),
           jsonb_build_array($match$t.tgenabled<>'O'$match$,$match$t.tgparentid<>0 OR t.tgconstrrelid<>0 OR t.tgconstrindid<>0
  OR t.tgenabled::text<>CASE WHEN e.signature='kaname_history.queue_page_changes()' THEN 'A' ELSE 'O' END$match$))),
        ('_authority_crud_storage_v3()','83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc','d5d67e06af6cb4d6f2dc623b56ef28d82a4e73b29b22d527b3e43fd51e13ae8f',$pins$[["7b70a67aa67a72d2bf2a1136bf0477cda6239ef79b6ace61e4b2e6d8f3f841e6","6ba04241af7a5d5c065010c9481db0708930d561b00139b4938a8096f2fd984e"]]$pins$::jsonb),
        ('_authority_full_contract_storage_v3()','fa5ec2bf6a59941fee52b1454778863e859c6106d2825164a517d0ebb95811df','722b21ff65866ccec8fd6fcada568f14621763b930db0b6322112d6023b59979',$pins$[["83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc","d5d67e06af6cb4d6f2dc623b56ef28d82a4e73b29b22d527b3e43fd51e13ae8f"]]$pins$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','5afe451ebefe3096d94ac477b28cccbab11660f34750b0b2c962eb9381f2135c','245bff68f48046902ad32acc4bc313f3d46bc2b20fe2446be4ce5ab89e8c6f84',$pins$[["83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc","d5d67e06af6cb4d6f2dc623b56ef28d82a4e73b29b22d527b3e43fd51e13ae8f"],["fa5ec2bf6a59941fee52b1454778863e859c6106d2825164a517d0ebb95811df","722b21ff65866ccec8fd6fcada568f14621763b930db0b6322112d6023b59979"]]$pins$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','9cf7619b9a5cb2f0d01ae6fb2fcb0f01917a50d113e129a06757c94fbad5f2c0','ba7a7ff8816f23e66a7d3f457f48b6c7a248464bdb8124644b827d045ec57731',$pins$[["fa5ec2bf6a59941fee52b1454778863e859c6106d2825164a517d0ebb95811df","722b21ff65866ccec8fd6fcada568f14621763b930db0b6322112d6023b59979"]]$pins$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','93bcbab82535fc2aebdc49c7a5f2e91e3c22a6b5324fe287446c262b1f7c7bad','faa306b02a9435efd31941ce9a38ebe2e662c9b7b7d600b55f576d3e04c5592e',$pins$[["9cf7619b9a5cb2f0d01ae6fb2fcb0f01917a50d113e129a06757c94fbad5f2c0","ba7a7ff8816f23e66a7d3f457f48b6c7a248464bdb8124644b827d045ec57731"]]$pins$::jsonb)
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
$page_graph$;
-- +goose StatementEnd
DROP FUNCTION kaname.authority_metadata_group_access_label_ready_v5();
DROP FUNCTION kaname.read_page_visibility(text,text[]);
-- +goose StatementBegin
DO $sources$
DECLARE src text;
BEGIN
    FOREACH src IN ARRAY ARRAY[
        'accounts','projects','roles','groups','service_accounts','memberships','grant_delegations',
        'cluster_admin_grants','group_members','access_bindings','access_binding_subjects',
        'access_binding_target_members','access_binding_emitted_tuples',
        'resource_mirror','resource_parent_edge','relation_fact'
    ] LOOP
        EXECUTE format('DROP TRIGGER page_changes_insert ON kaname.%I',src);
        EXECUTE format('DROP TRIGGER page_changes_update ON kaname.%I',src);
        EXECUTE format('DROP TRIGGER page_changes_delete ON kaname.%I',src);
        EXECUTE format('DROP TRIGGER page_changes_truncate ON kaname.%I',src);
    END LOOP;
END
$sources$;
-- +goose StatementEnd

-- Static DDL makes every role subtable visible to the composition audit.
DROP TRIGGER page_changes_insert ON kaname.role_rule_selectors;
DROP TRIGGER page_changes_update ON kaname.role_rule_selectors;
DROP TRIGGER page_changes_delete ON kaname.role_rule_selectors;
DROP TRIGGER page_changes_truncate ON kaname.role_rule_selectors;

DROP TRIGGER page_changes_insert ON kaname.role_selector_verbs_pending;
DROP TRIGGER page_changes_update ON kaname.role_selector_verbs_pending;
DROP TRIGGER page_changes_delete ON kaname.role_selector_verbs_pending;
DROP TRIGGER page_changes_truncate ON kaname.role_selector_verbs_pending;

DROP TRIGGER page_changes_insert ON kaname.role_verb;
DROP TRIGGER page_changes_update ON kaname.role_verb;
DROP TRIGGER page_changes_delete ON kaname.role_verb;
DROP TRIGGER page_changes_truncate ON kaname.role_verb;

DROP TRIGGER page_changes_insert ON kaname.role_rule_ref;
DROP TRIGGER page_changes_update ON kaname.role_rule_ref;
DROP TRIGGER page_changes_delete ON kaname.role_rule_ref;
DROP TRIGGER page_changes_truncate ON kaname.role_rule_ref;

DROP TRIGGER page_changes_insert ON kaname.role_create_binding_rule;
DROP TRIGGER page_changes_update ON kaname.role_create_binding_rule;
DROP TRIGGER page_changes_delete ON kaname.role_create_binding_rule;
DROP TRIGGER page_changes_truncate ON kaname.role_create_binding_rule;

DROP TRIGGER page_changes_insert ON kaname.role_bind_role_rule;
DROP TRIGGER page_changes_update ON kaname.role_bind_role_rule;
DROP TRIGGER page_changes_delete ON kaname.role_bind_role_rule;
DROP TRIGGER page_changes_truncate ON kaname.role_bind_role_rule;
DROP TRIGGER page_changes_flush ON kaname_history.page_changes;
DROP FUNCTION kaname_history.flush_page_changes();
DROP FUNCTION kaname_history.queue_page_changes();
DROP FUNCTION kaname_history.page_scopes(text,jsonb,boolean);
DROP TABLE kaname_history.page_changes;
DROP TABLE kaname_history.page_revisions;

-- +goose StatementBegin
DO $check_graph$
BEGIN
    IF kaname._authority_native_delete_batch_graph_v4() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'native delete callback graph is not ready' USING ERRCODE='55000';
    END IF;
END
$check_graph$;
-- +goose StatementEnd
