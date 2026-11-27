-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
-- This proof concerns one ordinary object and one verified user. A role must
-- have exactly the authored and materialized direct get rule below. Wider
-- roles and unknown projection states continue to the installed Grant guard.
CREATE OR REPLACE FUNCTION kaname._authority_group_gen1_old_cover_v1(
    wanted_id text,focal_id text,old_labels jsonb,new_labels jsonb,decision_at timestamptz
) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER COST 500 SET search_path=pg_catalog,pg_temp AS $cover$
 WITH wanted AS MATERIALIZED (
    SELECT w.* FROM ONLY kaname.access_bindings w
    JOIN ONLY kaname.users u ON w.subject_type='user' AND w.subject_id=u.id AND u.email_verified_at IS NOT NULL
    WHERE w.id=wanted_id AND w.revoked_at IS NULL AND w.status IN ('ACTIVE','PENDING')
      AND (w.expires_at IS NULL OR w.expires_at>decision_at) AND w.delegation_id IS NULL
      AND (coalesce(jsonb_array_length(w.target->'resources'),0)=0 OR
           (w.target->'resources') @> jsonb_build_array(jsonb_build_object('type','iam.group','id',focal_id)))
 ), sources AS MATERIALIZED (
    SELECT p.id,p.role_id FROM wanted w JOIN ONLY kaname.access_bindings p ON
      (p.subject_type,p.subject_id,p.resource_type,p.resource_id,p.scope,p.target,p.grant_capability_version)=
      (w.subject_type,w.subject_id,w.resource_type,w.resource_id,w.scope,w.target,w.grant_capability_version)
    WHERE p.id<>w.id AND p.revoked_at IS NULL AND p.status='ACTIVE' AND p.delegation_id IS NULL
      AND (p.expires_at IS NULL OR (p.expires_at>decision_at AND p.expires_at>=w.expires_at))
    LIMIT 64
 ), images AS (
    SELECT id,role_id,new_labels labels,true adding FROM wanted
    UNION ALL SELECT id,role_id,old_labels,false FROM sources
 ), exact AS MATERIALIZED (
    SELECT i.id,i.adding,r.is_system,r.owner_module FROM images i
    JOIN ONLY kaname.roles r ON r.id=i.role_id AND r.live
    JOIN ONLY kaname.role_rule_selectors s ON s.role_id=r.id AND s.live
    JOIN ONLY kaname.role_verb v ON v.role_id=r.id AND v.object_type='iam.group' AND v.verb='get'
    WHERE jsonb_array_length(r.rules)=1
      AND (r.rules->0)-'match_labels'='{"module":"iam","resources":["group"],"verbs":["get"]}'::jsonb
      AND s.container_type IS NULL AND NOT s.created_by_subject AND s.object_types=ARRAY['iam.group']
      AND s.rule_fp=CASE WHEN jsonb_array_length(r.rules)=1 AND (r.rules->0)-'match_labels'=
          '{"module":"iam","resources":["group"],"verbs":["get"]}'::jsonb
          THEN kaname._authority_resource_rule_fingerprint_v2(r.rules->0,false) END
      AND s.verbs_by_type='{"iam.group":["get"]}' AND s.match_access_labels='{}'
      AND s.match_labels=coalesce(r.rules->0->'match_labels','{}'::jsonb)
      AND cardinality(s.resource_names)=0
      AND ((s.arm='labels' AND r.permissions='[]' AND i.labels @> s.match_labels)
          OR (NOT i.adding AND s.arm='anchor' AND s.match_labels='{}' AND r.permissions='["iam.group.*.get"]'))
      AND NOT EXISTS(SELECT FROM ONLY kaname.role_rule_selectors x WHERE x.role_id=r.id AND x.rule_fp<>s.rule_fp)
      AND NOT EXISTS(SELECT FROM ONLY kaname.role_verb x WHERE x.role_id=r.id AND (x.object_type,x.verb)<>(v.object_type,v.verb))
      AND NOT EXISTS(SELECT FROM ONLY kaname.role_selector_verbs_pending x WHERE x.role_id=r.id)
      AND NOT EXISTS(SELECT FROM ONLY kaname.role_create_binding_rule x WHERE x.role_id=r.id)
      AND NOT EXISTS(SELECT FROM ONLY kaname.role_bind_role_rule x WHERE x.role_id=r.id)
      AND NOT EXISTS(SELECT FROM ONLY kaname.authority_role_access_label_rule x WHERE x.role_id=r.id)
      AND (SELECT count(*)=1 AND bool_and((a.subject_type,a.subject_id,a.resource_type,a.resource_id)=
           (w.subject_type,w.subject_id,w.resource_type,w.resource_id))
           FROM ONLY kaname.access_binding_subjects a CROSS JOIN wanted w WHERE a.binding_id=i.id)
 )
 SELECT EXISTS(SELECT FROM exact w JOIN exact p ON NOT p.adding AND w.adding
    AND p.is_system=w.is_system AND p.owner_module IS NOT DISTINCT FROM w.owner_module)
    AND EXISTS(SELECT FROM ONLY kaname.catalog_resource c JOIN ONLY kaname.catalog_verb v
        ON v.module=c.module AND v.resource=c.resource AND v.verb='get' AND v.per_object AND v.live
        JOIN ONLY kaname.catalog_module m ON m.module=c.module AND m.live
        WHERE c.dotted='iam.group' AND c.object_type='iam_group' AND c.live);
$cover$;
-- +goose StatementEnd

-- +goose StatementBegin
-- A named target in a nested rule identifies the container. Native IAM anchors
-- and persisted ancestor edges can both identify that container. A missing
-- catalogue mapping or unsupported ancestor kind cannot prove its exclusion.
CREATE OR REPLACE FUNCTION kaname._authority_group_gen1_container_v1(
    p_group text,p_account text,p_target jsonb,p_scope_type text,p_scope_id text,
    p_module text,p_resources jsonb,p_names jsonb,p_labels jsonb,p_access jsonb
) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $container$
 WITH named AS (
    SELECT t->>'type' typ,t->>'id' id FROM jsonb_array_elements(coalesce(p_target->'resources','[]'::jsonb)) t
 ), known(typ,model,native_id) AS (
    VALUES ('iam.project','project',NULL::text),('iam.account','account',p_account)
 ), edges AS (
    SELECT e.parent_type,e.parent_id FROM ONLY kaname.resource_parent_edge e
    JOIN ONLY kaname.catalog_resource child ON child.live AND child.dotted='iam.group' AND child.object_type=e.object_type
    WHERE e.object_id=p_group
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
          AND (k.typ IS NULL OR NOT EXISTS(SELECT FROM ONLY kaname.catalog_resource child WHERE child.live AND child.dotted='iam.group')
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

-- A group is natively account-scoped. A persisted ancestor may nevertheless
-- place the selected container in another binding scope. The raw guard and the
-- enrolled reader both check that coordinate while holding the binding root.
-- Cross-scope effects absent from the native metadata proof require refusal.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname._authority_group_gen1_cross_scope_v1(
    p_group text,p_account text,p_old jsonb,p_new jsonb,p_at timestamptz
) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $cross_scope$
 SELECT NOT p_old @> p_new AND EXISTS(SELECT FROM ONLY kaname.resource_parent_edge e
   WHERE e.object_type='iam_group' AND e.object_id=p_group) AND EXISTS(
   SELECT FROM ONLY kaname.access_bindings b JOIN ONLY kaname.roles r ON r.id=b.role_id AND r.live
   WHERE b.resource_type IN ('project','account') AND (b.resource_type<>'account' OR b.resource_id<>p_account)
     AND b.status IN ('ACTIVE','PENDING') AND b.revoked_at IS NULL AND (b.expires_at IS NULL OR b.expires_at>p_at)
     AND (EXISTS(SELECT FROM ONLY kaname.role_rule_selectors s WHERE s.role_id=b.role_id
       AND s.container_type IS NOT NULL AND s.object_types @> ARRAY['iam.group'] AND s.arm='labels'
       AND p_new @> s.match_labels AND NOT p_old @> s.match_labels
       AND kaname._authority_group_gen1_container_v1(p_group,p_account,b.target,b.resource_type,b.resource_id,
         split_part(s.container_type,'.',1),jsonb_build_array(split_part(s.container_type,'.',2)),
         to_jsonb(s.container_resource_names),s.container_match_labels,s.container_match_access_labels))
      OR EXISTS(SELECT FROM jsonb_array_elements(r.rules) rule CROSS JOIN LATERAL
        jsonb_array_elements(coalesce(nullif(rule->'children','null'::jsonb),'[]'::jsonb)) child
        WHERE rule->>'module' IN ('iam','*') AND (child->'resources' ? 'group' OR child->'resources' ? '*')
         AND p_new @> (child->'match_labels') AND NOT p_old @> (child->'match_labels')
         AND kaname._authority_group_gen1_container_v1(p_group,p_account,b.target,b.resource_type,b.resource_id,
           rule->>'module',rule->'resources',rule->'resource_names',rule->'match_labels',rule->'match_access_labels'))))
$cross_scope$;
-- +goose StatementEnd

-- The shared login and older replicas retain safe writes during rolling updates.
-- The enrolled operation is recognized only while its owner-held function runs.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname._authority_group_gen1_label_guard_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE contract integer; frozen jsonb; proof jsonb; seat jsonb; at_time timestamptz;
BEGIN
    IF TG_RELID<>'kaname.groups'::regclass OR TG_WHEN<>'AFTER' OR TG_OP<>'UPDATE' OR TG_LEVEL<>'ROW' THEN
        RAISE EXCEPTION 'invalid group metadata origin' USING ERRCODE='42501';
    END IF;
    IF (OLD.id,OLD.account_id) IS DISTINCT FROM (NEW.id,NEW.account_id) THEN
        RAISE EXCEPTION 'group metadata coordinate changed' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_grant';
    END IF;
    IF OLD.labels @> NEW.labels THEN RETURN NULL; END IF;
    SELECT required_contract INTO STRICT contract FROM ONLY kaname.authority_writer_contract WHERE singleton FOR SHARE;
    IF contract=2 THEN RETURN NULL; END IF;
    IF contract<>1 OR current_setting('transaction_isolation')<>'read committed' THEN
        RAISE EXCEPTION 'group metadata source snapshot unavailable' USING ERRCODE='40001';
    END IF;
    seat:=kaname._authority_role_actor_login_current_v1();
    IF seat IS NOT NULL AND to_regprocedure('kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)') IS NOT NULL THEN
        proof:=kaname.authority_protocol_attestation();
        frozen:=kaname._authority_sequence_store_v3()->'frozen';
        IF frozen->>'kind'='group.metadata.gen1' AND frozen->>'mode'='group.metadata.executing'
           AND frozen->'seat'=seat AND frozen->'old'=to_jsonb(OLD) AND frozen->'result'=to_jsonb(NEW)
           AND frozen->'at'=proof->'decision_at' AND proof->>'invoker_oid'=seat->>'invoker_oid'
           AND proof->>'writer_contract'='1' AND proof->>'consumer_finalized'='true' THEN RETURN NULL; END IF;
    END IF;
    BEGIN
        PERFORM FROM ONLY kaname.authority_binding_epoch WHERE scope='' FOR UPDATE NOWAIT;
        IF NOT FOUND THEN RAISE EXCEPTION 'group metadata root absent' USING ERRCODE='40001'; END IF;
    EXCEPTION WHEN lock_not_available THEN
        RAISE EXCEPTION 'group metadata root changed' USING ERRCODE='40001';
    END;
    at_time:=clock_timestamp();
    IF kaname._authority_group_gen1_cross_scope_v1(NEW.id,NEW.account_id,OLD.labels,NEW.labels,at_time) THEN
        RAISE EXCEPTION 'group nested Grant scope unconfirmed' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_grant';
    END IF;
    IF EXISTS (
        SELECT FROM ONLY kaname.access_bindings b JOIN ONLY kaname.roles r ON r.id=b.role_id AND r.live
        CROSS JOIN LATERAL (SELECT coalesce(jsonb_array_length(b.target->'resources'),0)=0 OR
          (b.target->'resources') @> jsonb_build_array(jsonb_build_object('type','iam.group','id',NEW.id)) AS has_object) t
        WHERE b.status IN ('ACTIVE','PENDING') AND b.revoked_at IS NULL AND (b.expires_at IS NULL OR b.expires_at>at_time)
          AND (b.resource_type NOT IN ('project','account') OR (b.resource_type='account' AND b.resource_id=NEW.account_id))
          AND (EXISTS(SELECT FROM ONLY kaname.role_rule_selectors s WHERE s.role_id=r.id AND
               ((s.object_types @> ARRAY['iam.group'] AND s.arm='labels' AND ((s.container_type IS NULL AND t.has_object) OR
                   (s.container_type IS NOT NULL AND kaname._authority_group_gen1_container_v1(NEW.id,NEW.account_id,
                     b.target,b.resource_type,b.resource_id,split_part(s.container_type,'.',1),
                     jsonb_build_array(split_part(s.container_type,'.',2)),to_jsonb(s.container_resource_names),
                     s.container_match_labels,s.container_match_access_labels)))
                 AND NEW.labels @> s.match_labels AND NOT OLD.labels @> s.match_labels)
                OR (s.container_type='iam.group' AND s.container_arm='labels' AND t.has_object
                 AND NEW.labels @> s.container_match_labels AND NOT OLD.labels @> s.container_match_labels)))
            OR EXISTS(SELECT FROM jsonb_array_elements(r.rules) rule
               CROSS JOIN LATERAL jsonb_array_elements(jsonb_build_array(rule) ||
                   coalesce(nullif(rule->'children','null'::jsonb),'[]'::jsonb)) WITH ORDINALITY nodes(node,ord)
               WHERE rule->>'module' IN ('iam','*') AND (node->'resources' ? 'group' OR node->'resources' ? '*')
                 AND ((ord=1 AND t.has_object) OR
                       (ord>1 AND kaname._authority_group_gen1_container_v1(NEW.id,NEW.account_id,
                         b.target,b.resource_type,b.resource_id,rule->>'module',rule->'resources',
                         rule->'resource_names',rule->'match_labels',rule->'match_access_labels'))) AND NEW.labels @> (node->'match_labels')
                 AND NOT OLD.labels @> (node->'match_labels')))
          AND NOT kaname._authority_group_gen1_old_cover_v1(b.id,NEW.id,OLD.labels,NEW.labels,at_time)
    ) THEN
        RAISE EXCEPTION 'group metadata requires Grant authority' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_grant';
    END IF;
    RETURN NULL;
END;
$guard$;
-- +goose StatementEnd
CREATE OR REPLACE TRIGGER group_gen1_metadata_grant AFTER UPDATE ON kaname.groups
FOR EACH ROW WHEN (OLD.labels IS DISTINCT FROM NEW.labels)
EXECUTE FUNCTION kaname._authority_group_gen1_label_guard_v1();

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_group_gen1_metadata_prepare_v1(
    p_actor jsonb,p_id text,p_physical jsonb,p_patch jsonb,p_audit text,
    p_model text,p_catalog text,p_projector text,p_population jsonb,p_runtime oid,p_login text
) RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE seat jsonb; proof jsonb; entered timestamptz; physical jsonb; prior jsonb; next_row jsonb;
    outputs jsonb; reconcile_id bigint;
BEGIN
    seat:=kaname._authority_role_actor_login_current_v1();
    IF seat IS NULL OR kaname.authority_role_actor_pair_ready_v1(p_runtime,p_login) IS DISTINCT FROM true
       OR current_setting('transaction_isolation')<>'read committed'
       OR has_any_column_privilege(session_user,'kaname.groups','UPDATE')
       THEN RAISE EXCEPTION 'group metadata enrollment changed' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_contract'; END IF;
    IF jsonb_typeof(p_actor) IS DISTINCT FROM 'object' OR NOT p_actor ?& ARRAY['type','id']
       OR p_actor-ARRAY['type','id']<>'{}' OR p_actor->>'type' NOT IN ('user','service_account')
       OR jsonb_typeof(p_actor->'type') IS DISTINCT FROM 'string' OR jsonb_typeof(p_actor->'id') IS DISTINCT FROM 'string'
       OR (p_actor->>'id') COLLATE "C" !~ '^[a-zA-Z0-9_-]{1,64}$'
       OR coalesce(p_id,'') COLLATE "C" !~ '^grp[a-zA-Z0-9_-]{1,61}$'
       OR jsonb_typeof(p_patch) IS DISTINCT FROM 'object' OR octet_length(p_patch::text)>1048576
       OR NOT (p_patch ? 'labels') OR p_patch-ARRAY['name','description','labels']<>'{}'
       OR jsonb_typeof(p_patch->'labels') IS DISTINCT FROM 'object'
       OR kaname.labels_valid(p_patch->'labels') IS DISTINCT FROM true
       OR EXISTS(SELECT FROM jsonb_each(p_patch->'labels') x WHERE jsonb_typeof(x.value)<>'string')
       OR (p_patch ? 'name' AND (jsonb_typeof(p_patch->'name') IS DISTINCT FROM 'string'
           OR (p_patch->>'name') COLLATE "C" !~ '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$'))
       OR (p_patch ? 'description' AND (jsonb_typeof(p_patch->'description') IS DISTINCT FROM 'string' OR length(p_patch->>'description')>256))
       THEN RAISE EXCEPTION 'invalid enrolled group metadata entry' USING ERRCODE='42501'; END IF;
    entered:=kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],
       jsonb_build_array(jsonb_build_object('kind','group','id',p_id)),
       'resource',p_model,p_catalog,p_projector,'participant',p_population);
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'writer_contract' IS DISTINCT FROM '1' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'purpose' IS DISTINCT FROM 'participant'
       OR proof->>'invoker_oid' IS DISTINCT FROM seat->>'invoker_oid'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'full' OR proof->>'consumer_abi' IS DISTINCT FROM '2'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'false' THEN
        RAISE EXCEPTION 'group metadata participant changed' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_contract';
    END IF;
    -- Pin rename uniqueness, audit and reconcile slots before the authorization clock.
    IF p_patch ? 'name' THEN LOCK TABLE ONLY kaname.groups IN SHARE ROW EXCLUSIVE MODE NOWAIT; END IF;
    SELECT jsonb_build_array(g.xmin::text,g.ctid::text,to_jsonb(g)),to_jsonb(g) INTO physical,prior
      FROM ONLY kaname.groups g WHERE g.id=p_id FOR UPDATE OF g NOWAIT;
    IF physical IS NULL OR physical IS DISTINCT FROM p_physical THEN
        RAISE EXCEPTION 'group metadata physical OLD changed' USING ERRCODE='40001';
    END IF;
    next_row:=prior||p_patch;
    PERFORM FROM ONLY kaname.authority_policy_epoch WHERE key='*' FOR UPDATE NOWAIT;
    IF NOT FOUND THEN RAISE EXCEPTION 'group metadata policy root absent' USING ERRCODE='40001'; END IF;
    PERFORM FROM ONLY kaname.authority_policy_epoch WHERE key='group:'||p_id FOR UPDATE NOWAIT;
    IF NOT FOUND THEN RAISE EXCEPTION 'group metadata epoch absent' USING ERRCODE='40001'; END IF;
    PERFORM FROM ONLY kaname.authority_binding_epoch WHERE scope='' FOR UPDATE NOWAIT;
    IF NOT FOUND THEN RAISE EXCEPTION 'group metadata binding root absent' USING ERRCODE='40001'; END IF;
    PERFORM FROM ONLY kaname.authority_binding_epoch WHERE scope=prior->>'account_id' FOR UPDATE NOWAIT;
    IF NOT FOUND THEN RAISE EXCEPTION 'group metadata account epoch absent' USING ERRCODE='40001'; END IF;
    IF kaname._authority_group_gen1_cross_scope_v1(p_id,prior->>'account_id',prior->'labels',next_row->'labels',clock_timestamp()) THEN
        RAISE EXCEPTION 'group nested Grant scope unconfirmed' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_grant';
    END IF;
    IF next_row<>prior THEN
        LOCK TABLE ONLY kaname.audit_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;
        IF NOT pg_try_advisory_xact_lock(1262569298,hashtext(p_audit))
           OR EXISTS(SELECT FROM ONLY kaname.audit_outbox WHERE id=p_audit) THEN
            RAISE EXCEPTION 'group audit slot occupied' USING ERRCODE='40001';
        END IF;
    END IF;
    IF next_row->'labels'<>prior->'labels' THEN
        LOCK TABLE ONLY kaname.resource_reconcile_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;
        reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        IF NOT pg_try_advisory_xact_lock(1262569299,hashtext(reconcile_id::text))
           OR EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox WHERE id=reconcile_id) THEN
            RAISE EXCEPTION 'group reconcile slot occupied' USING ERRCODE='40001';
        END IF;
    END IF;
    outputs:=kaname._authority_metadata_group_ordinary_outputs_v1(prior,next_row,p_actor->>'id',p_audit,reconcile_id);
    PERFORM kaname._authority_sequence_reserve_v3('metadata',outputs->'maximum',16);
    PERFORM kaname._authority_sequence_freeze_v3(jsonb_build_object('mode','authorize','kind','group.metadata.gen1',
      'actor',p_actor,'id',p_id,'physical',physical,'old',prior,'result',next_row,'outputs',outputs,'seat',seat,
      'runtime',p_runtime,'login',p_login));
    RETURN entered;
EXCEPTION WHEN lock_not_available THEN RAISE EXCEPTION 'group metadata source busy' USING ERRCODE='40001';
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_group_gen1_metadata_execute_v1(p_actor jsonb,p_at timestamptz)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $execute$
#variable_conflict error
DECLARE proof jsonb; program jsonb; expected jsonb; seat jsonb; outputs jsonb; result jsonb; actual jsonb;
    physical jsonb; audit kaname.audit_outbox; reconcile kaname.resource_reconcile_outbox;
BEGIN
    seat:=kaname._authority_role_actor_login_current_v1();
    proof:=kaname.authority_protocol_attestation();
    program:=kaname._authority_sequence_store_v3();
    expected:=program->'frozen';
    IF seat IS NULL OR expected->'seat' IS DISTINCT FROM seat OR proof->>'invoker_oid' IS DISTINCT FROM seat->>'invoker_oid'
        OR has_any_column_privilege(session_user,'kaname.groups','UPDATE')
        OR kaname.authority_role_actor_pair_ready_v1((expected->>'runtime')::oid,expected->>'login') IS DISTINCT FROM true
        OR proof->>'writer_contract' IS DISTINCT FROM '1' OR proof->>'kind' IS DISTINCT FROM 'resource'
        OR proof->>'purpose' IS DISTINCT FROM 'participant' OR proof->>'mode' IS DISTINCT FROM 'global'
        OR proof->>'consumer_profile' IS DISTINCT FROM 'full' OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
        OR program->>'family' IS DISTINCT FROM 'metadata' OR expected->>'kind' IS DISTINCT FROM 'group.metadata.gen1'
        OR program->'selected' IS DISTINCT FROM 'null'::jsonb OR expected->>'mode' IS DISTINCT FROM 'authorize'
        OR expected->'actor' IS DISTINCT FROM p_actor OR p_at IS NULL OR p_at IS DISTINCT FROM (proof->>'decision_at')::timestamptz
        OR NOT coalesce(p_at>(program->>'staged_decision_at')::timestamptz,false) THEN
        RAISE EXCEPTION 'group metadata approval differs from preparation' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_contract';
    END IF;
    SELECT jsonb_build_array(g.xmin::text,g.ctid::text,to_jsonb(g)),to_jsonb(g) INTO physical,actual FROM ONLY kaname.groups g
      WHERE g.id=expected->>'id';
    IF physical IS DISTINCT FROM expected->'physical' THEN RAISE EXCEPTION 'group metadata OLD changed' USING ERRCODE='40001'; END IF;
    result:=expected->'result';
    outputs:=expected->'outputs';
    PERFORM kaname._authority_sequence_select_v3(CASE WHEN result=actual THEN ARRAY[]::integer[] ELSE ARRAY[1] END,p_at);
    UPDATE pg_temp.kaname_authority_sequence_program s SET frozen=s.frozen||jsonb_build_object(
      'mode','group.metadata.executing','at',proof->'decision_at'),frozen_mode='group.metadata.executing'
      WHERE s.singleton AND s.nonce=(proof->>'nonce')::uuid AND s.frozen=expected;
    IF NOT FOUND THEN RAISE EXCEPTION 'group metadata program changed' USING ERRCODE='40001'; END IF;
    IF result<>actual THEN
        UPDATE ONLY kaname.groups g SET name=result->>'name',description=result->>'description',labels=result->'labels'
          WHERE g.id=expected->>'id' RETURNING to_jsonb(g) INTO STRICT actual;
        audit:=jsonb_populate_record(NULL::kaname.audit_outbox,outputs->'audit_row');
        INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload,status,attempts,created_at,next_attempt_at)
          VALUES(audit.id,audit.event_type,audit.tenant_account_id,audit.event_payload,audit.status,audit.attempts,audit.created_at,audit.next_attempt_at);
        IF outputs->'changed_fields' ? 'labels' THEN
            reconcile:=jsonb_populate_record(NULL::kaname.resource_reconcile_outbox,outputs->'reconcile_row');
            INSERT INTO kaname.resource_reconcile_outbox(id,object_type,object_id,event_type,created_at,attempt_count)
              OVERRIDING SYSTEM VALUE VALUES(reconcile.id,reconcile.object_type,reconcile.object_id,reconcile.event_type,reconcile.created_at,reconcile.attempt_count);
        END IF;
    END IF;
    IF actual IS DISTINCT FROM result THEN RAISE EXCEPTION 'group metadata result changed' USING ERRCODE='40001'; END IF;
    -- Group reserves one metadata program. The single completion trigger on
    -- its INSERT must finish before returning to the authorization-only phase.
    -- Constraint names can repeat within the temporary schema; SET CONSTRAINTS
    -- must never dispatch an additional caller-owned trigger under this definer.
    IF (SELECT count(*)=1 AND bool_and(c.contype='t' AND c.condeferrable AND c.condeferred AND
        EXISTS(SELECT FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class r ON r.oid=t.tgrelid
          WHERE t.tgconstraint=c.oid AND t.tgrelid=c.conrelid AND t.tgenabled='O' AND t.tgtype=5
            AND t.tgdeferrable AND t.tginitdeferred AND t.tgnargs=0 AND t.tgqual IS NULL
            AND r.relowner=current_user::regrole AND r.relpersistence='t' AND r.relnamespace=c.connamespace
            AND r.oid='pg_temp.kaname_authority_sequence_program'::regclass
            AND t.tgfoid='kaname.authority_sequence_program_completion_v3()'::regprocedure))
        FROM pg_catalog.pg_constraint c WHERE c.connamespace=pg_my_temp_schema()
          AND c.conname='authority_sequence_program_completion_v3')
        IS DISTINCT FROM true THEN RAISE EXCEPTION 'group metadata completion constraint changed' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_contract'; END IF;
    SET CONSTRAINTS pg_temp.authority_sequence_program_completion_v3 IMMEDIATE;
    UPDATE pg_temp.kaname_authority_sequence_program s SET
        frozen=s.frozen||jsonb_build_object('mode','authorize'),frozen_mode='authorize'
        WHERE s.singleton AND s.nonce=(proof->>'nonce')::uuid AND s.frozen_mode='group.metadata.executing';
    IF NOT FOUND THEN RAISE EXCEPTION 'group metadata completion is stale' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_contract'; END IF;
    RETURN actual;
END;
$execute$;
-- +goose StatementEnd
-- +goose StatementBegin
-- Owner installation binds this single entry to the independently enrolled
-- LOGIN. Re-enrollment revokes direct privileges on the old seat through
-- the existing role actor lifecycle; the function also checks at every call.
CREATE FUNCTION kaname.authority_group_gen1_metadata_install_v1() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE seat name; fn regprocedure;
    grantee record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    SELECT s.role_name INTO seat FROM ONLY kaname.authority_role_actor_login s
        JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(s.role_oid,s.role_name)
        JOIN pg_catalog.pg_roles u ON (u.oid,u.rolname)=(s.runtime_oid,s.runtime_name)
        WHERE s.singleton AND s.role_oid<>s.runtime_oid AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
          AND kaname._authority_role_actor_ordinary_login_v1(u.oid)
          AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=r.oid)
          AND NOT has_any_column_privilege(r.oid,'kaname.groups','UPDATE');
    FOREACH fn IN ARRAY ARRAY[
        'kaname.authority_group_gen1_metadata_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,text,jsonb,oid,text)'::regprocedure,
        'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)'::regprocedure,
        'kaname._authority_group_gen1_cross_scope_v1(text,text,jsonb,jsonb,timestamptz)'::regprocedure,
        'kaname._authority_group_gen1_container_v1(text,text,jsonb,text,text,text,jsonb,jsonb,jsonb,jsonb)'::regprocedure,
        'kaname._authority_group_gen1_old_cover_v1(text,text,jsonb,jsonb,timestamptz)'::regprocedure,
        'kaname._authority_group_gen1_label_guard_v1()'::regprocedure] LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
        IF seat IS NOT NULL AND fn IN ('kaname.authority_group_gen1_metadata_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,text,jsonb,oid,text)'::regprocedure,
            'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)'::regprocedure) THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,seat);
        END IF;
    END LOOP;
END;
$install$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure:='kaname.authority_group_gen1_metadata_install_v1()'::regprocedure; grantee record;
BEGIN
    FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
            CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
    END LOOP;
    PERFORM kaname.authority_group_gen1_metadata_install_v1();
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
-- Older binaries can still write groups directly. Keep the owner-only guard
-- and its private predicates at this boundary. Dropping the enrolled execute
-- function also disables its sole exception. Up reinstalls the same trigger
-- atomically after the owner drain.
DROP FUNCTION kaname.authority_group_gen1_metadata_install_v1();
DROP FUNCTION kaname.authority_group_gen1_metadata_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,text,jsonb,oid,text);
DROP FUNCTION kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz);
