-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
-- This proof concerns one ordinary object and one verified user. A role must
-- have exactly the authored and materialized direct get rule below. Wider
-- roles and unknown projection states continue to the installed Grant guard.
CREATE FUNCTION kaname._authority_binding_gen1_old_cover_v1(
    wanted_id text,focal_id text,old_labels jsonb,new_labels jsonb,decision_at timestamptz
) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER COST 500 SET search_path=pg_catalog,pg_temp AS $cover$
 WITH wanted AS MATERIALIZED (
    SELECT w.* FROM ONLY kaname.access_bindings w
    JOIN ONLY kaname.users u ON w.subject_type='user' AND w.subject_id=u.id AND u.email_verified_at IS NOT NULL
    WHERE w.id=wanted_id AND w.revoked_at IS NULL AND w.status IN ('ACTIVE','PENDING')
      AND (w.expires_at IS NULL OR w.expires_at>decision_at) AND w.delegation_id IS NULL
      AND (coalesce(jsonb_array_length(w.target->'resources'),0)=0 OR
           (w.target->'resources') @> jsonb_build_array(jsonb_build_object('type','iam.accessBinding','id',focal_id)))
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
    JOIN ONLY kaname.role_verb v ON v.role_id=r.id AND v.object_type='iam.accessBinding' AND v.verb='get'
    WHERE jsonb_array_length(r.rules)=1
      AND (r.rules->0)-'match_labels'='{"module":"iam","resources":["accessBinding"],"verbs":["get"]}'::jsonb
      AND s.container_type IS NULL AND NOT s.created_by_subject AND s.object_types=ARRAY['iam.accessBinding']
      AND s.rule_fp=CASE WHEN jsonb_array_length(r.rules)=1 AND (r.rules->0)-'match_labels'=
          '{"module":"iam","resources":["accessBinding"],"verbs":["get"]}'::jsonb
          THEN kaname._authority_resource_rule_fingerprint_v2(r.rules->0,false) END
      AND s.verbs_by_type='{"iam.accessBinding":["get"]}' AND s.match_access_labels='{}'
      AND s.match_labels=coalesce(r.rules->0->'match_labels','{}'::jsonb)
      AND cardinality(s.resource_names)=0
      AND ((s.arm='labels' AND r.permissions='[]' AND i.labels @> s.match_labels)
          OR (NOT i.adding AND s.arm='anchor' AND s.match_labels='{}' AND r.permissions='["iam.accessBinding.*.get"]'))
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
        WHERE c.dotted='iam.accessBinding' AND c.object_type='iam_access_binding' AND c.live);
$cover$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure:='kaname._authority_binding_gen1_old_cover_v1(text,text,jsonb,jsonb,timestamptz)'::regprocedure;
    grantee record;
BEGIN
    FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
            CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $edit$
DECLARE fn regprocedure:='kaname._authority_binding_gen1_label_guard_v1()'::regprocedure;
    body text; ddl text; old_text text:=$was$          AND (
            -- A target on a nested rule$was$; new_text text:=$now$          AND NOT ((to_jsonb(OLD)-ARRAY['labels','deletion_protection'])=(to_jsonb(NEW)-ARRAY['labels','deletion_protection'])
            AND kaname._authority_binding_gen1_old_cover_v1(b.id,NEW.id,OLD.labels,NEW.labels,at_time))
          AND (
            -- A target on a nested rule$now$;
BEGIN
    SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT body,ddl FROM pg_catalog.pg_proc p
    WHERE p.oid=fn AND p.proowner=current_user::regrole;
    IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM 'd6f362a4de11d8e7329bd1a4508354f3f655f47bff7e6d8a21a30562e8836827'
       OR strpos(body,old_text)=0 THEN
        RAISE EXCEPTION 'unexpected gen1 metadata guard' USING ERRCODE='55000';
    END IF;
    EXECUTE replace(ddl,body,replace(body,old_text,new_text));
    IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
        IS DISTINCT FROM 'c07dfa546692ad38a69a959e93f67cdadc0220858ea0fbcf3be3af093fca1b87' THEN
        RAISE EXCEPTION 'unexpected gen1 metadata guard result' USING ERRCODE='55000';
    END IF;
END;
$edit$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
-- +goose StatementBegin
DO $edit$
DECLARE fn regprocedure:='kaname._authority_binding_gen1_label_guard_v1()'::regprocedure;
    body text; ddl text; old_text text:=$was$          AND NOT ((to_jsonb(OLD)-ARRAY['labels','deletion_protection'])=(to_jsonb(NEW)-ARRAY['labels','deletion_protection'])
            AND kaname._authority_binding_gen1_old_cover_v1(b.id,NEW.id,OLD.labels,NEW.labels,at_time))
          AND (
            -- A target on a nested rule$was$; new_text text:=$now$          AND (
            -- A target on a nested rule$now$;
BEGIN
    SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT body,ddl FROM pg_catalog.pg_proc p
    WHERE p.oid=fn AND p.proowner=current_user::regrole;
    IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM 'c07dfa546692ad38a69a959e93f67cdadc0220858ea0fbcf3be3af093fca1b87'
       OR strpos(body,old_text)=0 THEN
        RAISE EXCEPTION 'unexpected gen1 metadata guard' USING ERRCODE='55000';
    END IF;
    EXECUTE replace(ddl,body,replace(body,old_text,new_text));
    IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
        IS DISTINCT FROM 'd6f362a4de11d8e7329bd1a4508354f3f655f47bff7e6d8a21a30562e8836827' THEN
        RAISE EXCEPTION 'unexpected gen1 metadata guard result' USING ERRCODE='55000';
    END IF;
END;
$edit$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_binding_gen1_old_cover_v1(text,text,jsonb,jsonb,timestamptz);
