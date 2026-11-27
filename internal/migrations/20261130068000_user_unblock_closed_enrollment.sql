-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- This reports an enrolled, intact owner-side preparation/effect graph. Its
-- only extra privilege is a boolean read for the current finite role LOGIN.
-- No request entry point, decision receipt, or business write is delegated.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_unblock_enrollment_profile_v1(p_model text,p_catalog text,
    p_projector text,p_revision bigint,p_digest text) RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $profile$
 SELECT p_revision>=0
   AND EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
     CROSS JOIN ONLY kaname.authority_semantic_identity a CROSS JOIN ONLY kaname.authority_writer_protocol w
     CROSS JOIN ONLY kaname.authority_bundle_handoff b
     WHERE c.singleton AND a.singleton AND w.singleton AND b.singleton
       AND c.required_contract=c.staged_contract AND w.protocol_version=1 AND a.protocol_version=1
       AND (a.model_id,a.catalog_id,a.projector_version)=(p_model,p_catalog,p_projector)
       AND (b.model_id,b.catalog_id,b.projector_version)=(p_model,p_catalog,p_projector)
       AND encode(sha256(convert_to(b.model_source,'UTF8')),'hex')=p_model
       AND encode(sha256(b.catalog_json),'hex')=p_catalog
       AND ((c.required_contract=1 AND p_revision=0 AND a.phase='prepared' AND w.enforcement='compatibility')
         OR (c.required_contract=1 AND p_revision=0 AND a.phase='active' AND w.enforcement='strict')
         OR (c.required_contract=2 AND a.phase='active' AND w.enforcement='strict')))
   AND CASE p_revision WHEN 0 THEN p_digest=''
       AND NOT EXISTS(SELECT FROM ONLY kaname.publication_model_revision)
       AND NOT EXISTS(SELECT FROM ONLY kaname.authority_publication_activation)
     ELSE p_digest='sha256:'||p_model AND EXISTS(
       SELECT FROM ONLY kaname.authority_publication_activation a
       JOIN ONLY kaname.publication_model_revision p ON p.revision=a.revision
       WHERE a.singleton AND NOT a.manual_hold
         AND (p.revision,p.digest,p.catalog_id)=(p_revision,p_digest,p_catalog)
         AND p.revision=(SELECT max(r.revision) FROM ONLY kaname.publication_model_revision r)
         AND encode(sha256(p.model_text),'hex')=p_model)
     END
$profile$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_unblock_enrollment_storage_v1() RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $storage$
 SELECT kaname._authority_full_contract_storage_v3() IS TRUE
   AND NOT EXISTS(SELECT FROM (VALUES
     ('_authority_user_unblock_prepare_v1(text,text,text,text,uuid,bigint,text)',
       '97ad353bcee16ba0f981aaf32e6b658955b91c95729b98d159cfe81fb70f9e09','jsonb',false,
       ARRAY['p_request','p_actor_type','p_actor','p_target','p_nonce','p_revision','p_digest']),
     ('_authority_user_unblock_hold_sources_v1(uuid,text,text,text,text)',
       'a26e1e0e455ea99a70dc9e12280168bf197c47feb170f91007862f5223fcabb7','record',true,
       ARRAY['p_nonce','p_target','p_model','p_catalog','p_projector','scope_evidence','cutoff']),
     ('_authority_user_unblock_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text)',
       '5e29842fe53ca5a57fc93ff1465d58a16a2749091f685868a4a2480f1ac4fe18','jsonb',false,
       ARRAY['p_target','p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_at',
         'p_binding','p_recipient_type','p_recipient_id','p_rule_fp','p_role','p_binding_xmin','p_binding_ctid',
         'p_role_xmin','p_role_ctid','p_rows','p_reads','p_wanted_binding','p_wanted_role','p_wanted_origin']),
     ('_authority_user_unblock_effect_frame_v1(uuid,boolean)',
       'ae33c442e8aa3ce7af111f3f900fac86cb7452354840af9cc9c22a05880c4c88','jsonb',false,ARRAY['p_nonce','p_final']),
     ('_authority_user_unblock_effect_reserve_v1(uuid,text,text)',
       '709cc53f277952140eed83b9a192f821294cc0d0ec8d6ad2f3a1d634ee01da4b','void',false,ARRAY['p_nonce','p_request','p_audit']),
     ('_authority_user_unblock_effect_v1(uuid,text,timestamptz,bytea)',
       'dc31ab0e1c9b7b7a03d6c83ee5ed5c4ab7bc08ac79639881208f6061fc45f291','bytea',false,
       ARRAY['p_nonce','p_request','p_at','p_response'])
   ) e(signature,digest,result,returns_set,names)
   WHERE NOT EXISTS(SELECT FROM pg_proc f JOIN pg_language l ON l.oid=f.prolang
     WHERE f.oid=to_regprocedure('kaname.'||e.signature) AND f.proowner=current_user::regrole AND f.prokind='f'
       AND l.lanname='plpgsql' AND f.provolatile='v' AND f.proparallel='u'
       AND NOT(f.prosecdef OR f.proisstrict OR f.proleakproof) AND f.proretset=e.returns_set
       AND f.prorettype=to_regtype(e.result) AND f.proargnames=e.names
       AND CASE WHEN e.returns_set THEN f.proargmodes::text[]=ARRAY['i','i','i','i','i','t','t']
           AND f.proallargtypes=ARRAY['uuid'::regtype,'text'::regtype,'text'::regtype,'text'::regtype,
             'text'::regtype,'jsonb'::regtype,'timestamptz'::regtype]::oid[]
         ELSE f.proargmodes IS NULL AND f.proallargtypes IS NULL END
       AND f.pronargdefaults=0 AND f.provariadic=0 AND f.prosupport=0 AND f.probin IS NULL AND f.prosqlbody IS NULL
       AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
       AND encode(sha256(convert_to(f.prosrc,'UTF8')),'hex')=e.digest
       AND NOT EXISTS(SELECT FROM pg_proc sibling WHERE sibling.pronamespace=f.pronamespace
         AND sibling.proname=f.proname AND sibling.oid<>f.oid)
       AND NOT EXISTS(SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
         WHERE a.grantee<>f.proowner)))
$storage$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_unblock_closed_ready_v1(p_runtime oid,p_runtime_name text,p_model text,
    p_catalog text,p_projector text,p_revision bigint,p_digest text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE
 root oid:=current_user::regrole; seat oid:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
 probe oid:='kaname.authority_user_unblock_closed_ready_v1(oid,text,text,text,text,bigint,text)'::regprocedure;
BEGIN
 RETURN seat IS NOT NULL AND p_runtime IS NOT NULL AND p_runtime_name IS NOT NULL
   AND pg_trigger_depth()=0 AND current_setting('session_replication_role')='origin'
   AND kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS TRUE
   AND kaname._authority_user_unblock_enrollment_profile_v1(p_model,p_catalog,p_projector,p_revision,p_digest) IS TRUE
   AND kaname._authority_user_unblock_enrollment_storage_v1() IS TRUE
   AND has_function_privilege(seat,probe,'EXECUTE') AND NOT has_function_privilege(p_runtime,probe,'EXECUTE')
   AND NOT EXISTS(SELECT FROM pg_proc f CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
     WHERE f.oid=probe AND a.grantee<>root
       AND (a.grantee<>seat OR a.grantor<>root OR a.is_grantable OR a.privilege_type<>'EXECUTE'));
END;
$ready$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_unblock_closed_enroll_v1(p_runtime regrole,p_seat regrole,p_model text,
    p_catalog text,p_projector text,p_revision bigint,p_digest text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $enroll$
DECLARE seat_name name; item record;
 probe regprocedure:='kaname.authority_user_unblock_closed_ready_v1(oid,text,text,text,text,bigint,text)'::regprocedure;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 PERFORM kaname.authority_protocol_drain();
 IF current_user IS DISTINCT FROM session_user OR current_setting('session_replication_role')<>'origin'
   OR kaname._authority_user_unblock_enrollment_profile_v1(p_model,p_catalog,p_projector,p_revision,p_digest) IS DISTINCT FROM true
   OR kaname._authority_user_unblock_enrollment_storage_v1() IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'user unblock enrollment requires the intact signed owner graph' USING ERRCODE='42501';
 END IF;
 SELECT e.role_name INTO seat_name FROM ONLY kaname.authority_role_actor_login e
   JOIN pg_roles r ON (r.oid,r.rolname)=(e.runtime_oid,e.runtime_name)
   JOIN pg_roles s ON (s.oid,s.rolname)=(e.role_oid,e.role_name)
   WHERE e.singleton AND (e.runtime_oid,e.role_oid)=(p_runtime::oid,p_seat::oid)
     AND e.runtime_oid<>e.role_oid
     AND kaname._authority_role_actor_ordinary_login_v1(e.runtime_oid)
     AND kaname._authority_role_actor_ordinary_login_v1(e.role_oid)
     AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.roleid=e.role_oid)
     AND has_schema_privilege(e.role_oid,'kaname','USAGE')
     AND has_function_privilege(e.role_oid,'kaname.authority_role_actor_pair_ready_v1(oid,text)','EXECUTE');
 IF NOT FOUND THEN
   RAISE EXCEPTION 'user unblock enrollment requires the current independent finite LOGIN' USING ERRCODE='42501';
 END IF;
 FOR item IN SELECT a.grantee,r.rolname FROM pg_proc f
   CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
   LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE f.oid=probe AND a.grantee<>f.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',probe,
      CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
 END LOOP;
 EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',probe,seat_name);
END;
$enroll$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $custody$
DECLARE item record;
BEGIN
 FOR item IN SELECT f.oid::regprocedure AS fn,a.grantee,r.rolname FROM pg_proc f
   CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
   LEFT JOIN pg_roles r ON r.oid=a.grantee
   WHERE f.pronamespace='kaname'::regnamespace AND f.proname IN(
      '_authority_user_unblock_enrollment_profile_v1','_authority_user_unblock_enrollment_storage_v1',
      'authority_user_unblock_closed_ready_v1','authority_user_unblock_closed_enroll_v1') AND a.grantee<>f.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',item.fn,
      CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
 END LOOP;
END;
$custody$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
DROP FUNCTION kaname.authority_user_unblock_closed_enroll_v1(regrole,regrole,text,text,text,bigint,text);
DROP FUNCTION kaname.authority_user_unblock_closed_ready_v1(oid,text,text,text,text,bigint,text);
DROP FUNCTION kaname._authority_user_unblock_enrollment_storage_v1();
DROP FUNCTION kaname._authority_user_unblock_enrollment_profile_v1(text,text,text,bigint,text);
