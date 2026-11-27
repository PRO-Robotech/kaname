-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
-- A named target in a nested rule identifies the container. Native IAM anchors
-- and persisted ancestor edges can both identify that container. A missing
-- catalogue mapping or unsupported ancestor kind cannot prove its exclusion.
CREATE FUNCTION kaname._authority_binding_gen1_container_v1(
    p_binding text,p_project text,p_account text,p_target jsonb,p_scope_type text,p_scope_id text,
    p_module text,p_resources jsonb,p_names jsonb,p_labels jsonb,p_access jsonb
) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $container$
 WITH named AS (
    SELECT t->>'type' typ,t->>'id' id FROM jsonb_array_elements(coalesce(p_target->'resources','[]'::jsonb)) t
 ), known(typ,model,native_id) AS (
    VALUES ('iam.project','project',p_project),('iam.account','account',p_account)
 ), edges AS (
    SELECT e.parent_type,e.parent_id FROM ONLY kaname.resource_parent_edge e
    JOIN ONLY kaname.catalog_resource child ON child.live AND child.dotted='iam.accessBinding' AND child.object_type=e.object_type
    WHERE e.object_id=p_binding
 ), coordinates AS (
    SELECT typ,id FROM named
    UNION ALL SELECT k.typ,k.native_id FROM known k WHERE k.native_id IS NOT NULL AND NOT EXISTS(SELECT FROM named)
    UNION ALL SELECT k.typ,e.parent_id FROM edges e JOIN known k ON k.model=e.parent_type WHERE NOT EXISTS(SELECT FROM named)
 )
 SELECT
    -- With no named target, an unknown container type may still select the child.
    (NOT EXISTS(SELECT FROM named) AND (p_module<>'iam'
        OR EXISTS(SELECT FROM jsonb_array_elements_text(p_resources) r WHERE r NOT IN ('project','account'))))
    OR EXISTS(
        SELECT FROM coordinates q LEFT JOIN known k ON k.typ=q.typ
        LEFT JOIN ONLY kaname.projects pr ON q.typ='iam.project' AND pr.id=q.id
        LEFT JOIN ONLY kaname.accounts a ON q.typ='iam.account' AND a.id=q.id
        LEFT JOIN ONLY kaname.resource_mirror m ON (m.object_type,m.object_id)=(q.typ,q.id)
        LEFT JOIN ONLY kaname.projects mp ON mp.id=m.parent_project_id
        WHERE p_module IN ('*',split_part(q.typ,'.',1)) AND (p_resources ? '*' OR p_resources ? split_part(q.typ,'.',2))
          AND (coalesce(nullif(p_names,'null'::jsonb),'[]'::jsonb)='[]'::jsonb OR p_names ? q.id)
          AND (k.typ IS NULL OR NOT EXISTS(SELECT FROM ONLY kaname.catalog_resource child WHERE child.live AND child.dotted='iam.accessBinding')
            OR NOT EXISTS(SELECT FROM ONLY kaname.catalog_resource c WHERE c.dotted=k.typ AND c.live AND c.object_type=k.model)
            OR ((k.native_id=q.id OR EXISTS(SELECT FROM edges e WHERE (e.parent_type,e.parent_id)=(k.model,q.id)))
                AND (
                  -- An incomplete native source supplies no exclusion proof.
                  (pr.id IS NULL AND a.id IS NULL)
                  OR ((p_scope_type='cluster' OR (p_scope_type='project' AND pr.id=p_scope_id)
                      OR (p_scope_type='account' AND coalesce(pr.account_id,a.id)=p_scope_id))
                    AND coalesce(pr.labels,a.labels) @> coalesce(nullif(p_labels,'null'::jsonb),'{}'::jsonb)
                    AND coalesce(pr.access_labels,a.access_labels) @> coalesce(nullif(p_access,'null'::jsonb),'{}'::jsonb))
                  OR ((p_scope_type='cluster' OR (p_scope_type='project' AND m.parent_project_id=p_scope_id)
                      OR (p_scope_type='account' AND coalesce(nullif(m.parent_account_id,''),mp.account_id)=p_scope_id))
                    AND m.labels @> coalesce(nullif(p_labels,'null'::jsonb),'{}'::jsonb) AND m.access_labels @> coalesce(nullif(p_access,'null'::jsonb),'{}'::jsonb))
                )))
    );
$container$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Gen1 has no enrolled binding Grant verifier. Allow an ordinary label write
-- only when it cannot add an object to a live or pending binding's selector.
-- Removals are monotone because ordinary selectors use positive containment.
CREATE FUNCTION kaname._authority_binding_gen1_label_guard_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE
    contract integer; phase text; account text; project text; at_time timestamptz;
BEGIN
    IF TG_RELID<>'kaname.access_bindings'::regclass OR TG_OP<>'UPDATE' OR TG_WHEN<>'AFTER' OR TG_LEVEL<>'ROW' THEN
        RAISE EXCEPTION 'invalid binding metadata trigger' USING ERRCODE='42501';
    END IF;
    IF OLD.labels @> NEW.labels THEN RETURN NULL; END IF;
    SELECT required_contract INTO STRICT contract FROM ONLY kaname.authority_writer_contract WHERE singleton FOR SHARE;
    IF contract=2 THEN RETURN NULL; END IF;
    SELECT i.phase INTO STRICT phase FROM ONLY kaname.authority_semantic_identity i WHERE i.singleton FOR SHARE;
    -- The uninitialized schema predates installation of a semantic authority.
    -- A closed or invalidated handoff never restores the uninitialized path.
    IF phase='uninitialized' AND NOT EXISTS(SELECT FROM ONLY kaname.authority_bundle_handoff WHERE singleton) THEN RETURN NULL; END IF;
    IF contract<>1 OR current_setting('transaction_isolation')<>'read committed' THEN
        RAISE EXCEPTION 'binding metadata source snapshot unavailable' USING ERRCODE='40001';
    END IF;

    -- Binding epoch triggers on roles, access_bindings, projected selectors,
    -- projects and their TRUNCATE paths all lock the global row. Local writers
    -- take KEY SHARE. FOR UPDATE conflicts with both local and global writers.
    -- A fresh READ COMMITTED query after the lock sees their committed work.
    -- A preceding deletion_protection statement can already hold KEY SHARE.
    -- Do not wait to upgrade two concurrent transactions after either wrote.
    BEGIN
        PERFORM scope FROM ONLY kaname.authority_binding_epoch WHERE scope='' FOR UPDATE NOWAIT;
        IF NOT FOUND THEN RAISE EXCEPTION 'binding metadata root unavailable' USING ERRCODE='40001'; END IF;
    EXCEPTION WHEN lock_not_available THEN
        RAISE EXCEPTION 'binding metadata root is changing' USING ERRCODE='40001';
    END;
    CASE NEW.resource_type
        WHEN 'account' THEN account:=NEW.resource_id;
        WHEN 'project' THEN project:=NEW.resource_id;
            SELECT account_id INTO STRICT account FROM ONLY kaname.projects WHERE id=project;
        WHEN 'cluster' THEN NULL;
        ELSE RAISE EXCEPTION 'unknown binding metadata anchor' USING ERRCODE='42501';
    END CASE;
    at_time:=clock_timestamp();
    IF EXISTS(
        SELECT FROM ONLY kaname.access_bindings b JOIN ONLY kaname.roles r ON r.id=b.role_id AND r.live
        CROSS JOIN LATERAL (SELECT coalesce(jsonb_array_length(b.target->'resources'),0)=0 OR
            (b.target->'resources') @> jsonb_build_array(jsonb_build_object('type','iam.accessBinding','id',NEW.id)) AS has_object) target
        WHERE b.revoked_at IS NULL AND b.status IN ('PENDING','ACTIVE') AND (b.expires_at IS NULL OR b.expires_at>at_time)
          AND (b.resource_type='cluster' OR (b.resource_type='account' AND b.resource_id=account)
            OR (b.resource_type='project' AND b.resource_id=project))
          AND (
            -- A target on a nested rule restricts its container. When the changed
            -- binding is the child its own ID need not occur in the named target.
            EXISTS(SELECT FROM ONLY kaname.role_rule_selectors s WHERE s.role_id=b.role_id AND
                ((s.object_types @> ARRAY['iam.accessBinding'] AND s.arm='labels'
                    AND ((s.container_type IS NULL AND target.has_object) OR (s.container_type IS NOT NULL AND
                        kaname._authority_binding_gen1_container_v1(NEW.id,project,account,b.target,b.resource_type,b.resource_id,
                            split_part(s.container_type,'.',1),jsonb_build_array(split_part(s.container_type,'.',2)),
                            to_jsonb(s.container_resource_names),s.container_match_labels,s.container_match_access_labels)))
                    AND NEW.labels @> s.match_labels AND NOT (OLD.labels @> s.match_labels))
                OR (s.container_type='iam.accessBinding' AND s.container_arm='labels' AND target.has_object
                    AND NEW.labels @> s.container_match_labels AND NOT (OLD.labels @> s.container_match_labels))))
            OR EXISTS(SELECT FROM jsonb_array_elements(r.rules) rule
                CROSS JOIN LATERAL jsonb_array_elements(jsonb_build_array(rule)||coalesce(nullif(rule->'children','null'::jsonb),'[]'::jsonb))
                    WITH ORDINALITY nodes(node,ord)
                WHERE rule->>'module' IN ('iam','*') AND (node->'resources' ? 'accessBinding' OR node->'resources' ? '*')
                    AND ((ord=1 AND target.has_object) OR (ord>1 AND
                        kaname._authority_binding_gen1_container_v1(NEW.id,project,account,b.target,b.resource_type,b.resource_id,
                            rule->>'module',rule->'resources',rule->'resource_names',rule->'match_labels',rule->'match_access_labels')))
                    AND NEW.labels @> (node->'match_labels')
                    AND NOT (OLD.labels @> (node->'match_labels')))
          )
    ) THEN
        RAISE EXCEPTION 'binding metadata requires Grant authority' USING ERRCODE='42501',CONSTRAINT='binding_gen1_metadata_grant';
    END IF;
    RETURN NULL;
END;
$guard$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY['kaname._authority_binding_gen1_label_guard_v1()'::regprocedure,
        'kaname._authority_binding_gen1_container_v1(text,text,text,jsonb,text,text,text,jsonb,jsonb,jsonb,jsonb)'::regprocedure] LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END LOOP;
END;
$acl$;
-- +goose StatementEnd
CREATE TRIGGER binding_gen1_metadata_grant AFTER UPDATE ON kaname.access_bindings
FOR EACH ROW WHEN (OLD.labels IS DISTINCT FROM NEW.labels)
EXECUTE FUNCTION kaname._authority_binding_gen1_label_guard_v1();

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
DROP TRIGGER binding_gen1_metadata_grant ON kaname.access_bindings;
DROP FUNCTION kaname._authority_binding_gen1_label_guard_v1();
DROP FUNCTION kaname._authority_binding_gen1_container_v1(text,text,text,jsonb,text,text,text,jsonb,jsonb,jsonb,jsonb);
