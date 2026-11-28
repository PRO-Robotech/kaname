-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The enrolled service completes its own approved Grant on the original signed transaction.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_surface_v1(p_executor oid) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $surface$
DECLARE owner_oid oid:=current_user::regrole;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 IF p_executor IS NULL OR p_executor=owner_oid THEN RETURN false;END IF;
 -- The role profile intentionally lacks the two private transition functions.
 -- Recheck executable ABI and its private targets at use, even after startup.
 RETURN NOT EXISTS(
  SELECT FROM (VALUES
   ('authority_resource_first_registration_ready_v1(oid,text)','bool'::regtype,'s',true,ARRAY['p_runtime','p_runtime_name'],NULL::text),
   ('authority_resource_first_registration_execute_v1(integer,integer)','jsonb'::regtype,'v',true,ARRAY['p_rows','p_reads'],NULL::text),
   ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','jsonb'::regtype,'v',true,
    ARRAY['p_intent','p_expected','p_keys','p_epochs','p_rows','p_reads'],'0902c6a39647047282608e354728fc39da3e016e750f7a694450e8b325ae631f'),
   ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)','jsonb'::regtype,'v',true,
    ARRAY['p_envelope','p_refs','p_model','p_catalog','p_projector','p_rows','p_reads'],'277f2255b72d96c8197d70913e2e81bf73bde54cee0626e78f51efa021d9d281'),
   ('authority_resource_first_registration_clock_v1(jsonb,integer,integer)','jsonb'::regtype,'v',true,
    ARRAY['p_intent','p_rows','p_reads'],'099cdfe25af3671c9c1dc21c43e9b10d9416701b26608149ecfa4467fb5ff73e'),
   ('_authority_resource_first_registration_select_v1(integer,integer)','jsonb'::regtype,'v',false,ARRAY['p_rows','p_reads'],'baaed8e5d0b60e3c2ea805574cdfb2475f2df06724481cd14a63007419e68895'),
   ('_authority_resource_first_registration_body_v1()','jsonb'::regtype,'v',false,NULL::text[],'482b4097dae5e07c5d5ab2f7d51934585d06f058e23edb70cae31e48b7dad0c1')
  ) f(signature,ret,vol,exported,argnames,sha)
  WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure('kaname.'||f.signature)
   AND p.prokind='f' AND p.proowner=owner_oid AND p.prorettype=f.ret AND p.provolatile::text=f.vol
   AND p.prosecdef=f.exported AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
   AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql') AND p.proparallel='u' AND p.provariadic=0 AND p.pronargdefaults=0
   AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.proargnames IS NOT DISTINCT FROM f.argnames
   AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND (f.sha IS NULL OR encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=f.sha)
   AND has_function_privilege(p_executor,p.oid,'EXECUTE')=f.exported
   AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
    WHERE a.grantee<>owner_oid AND (NOT f.exported OR a.grantee<>p_executor OR a.grantor<>owner_oid OR a.is_grantable))));
END;
$surface$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_resource_first_registration_ready_v1(p_runtime oid,p_runtime_name text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE executor oid;
BEGIN
 IF p_runtime IS NULL OR p_runtime_name IS NULL OR pg_trigger_depth()<>0
  OR kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true THEN RETURN false;END IF;
 executor:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
 IF executor IS NULL OR executor=p_runtime OR has_schema_privilege(p_runtime,'kaname','USAGE') IS DISTINCT FROM true
  OR has_table_privilege(p_runtime,'kaname.resource_mirror','INSERT') IS DISTINCT FROM true
  OR has_table_privilege(p_runtime,'kaname.resource_mirror','SELECT') IS DISTINCT FROM true
  OR has_column_privilege(p_runtime,'kaname.resource_mirror','access_labels','INSERT') IS DISTINCT FROM true
  OR kaname._authority_resource_first_registration_surface_v1(executor) IS DISTINCT FROM true THEN RETURN false;END IF;
 -- Called by the enrolled startup probe outside the decision fence. The full closure pins both endpoints,
 -- the private implementation, the linked writer profile and the physical callbacks used by the body.
 RETURN kaname._authority_full_contract_storage_v3() IS TRUE;
END;
$ready$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_resource_first_registration_execute_v1(p_rows integer,p_reads integer) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $execute_body$
DECLARE
 executor oid;selected jsonb;applied jsonb;used_rows integer;used_reads integer;
 -- Fixed envelope for the entry, pair, function/ACL checks, seven step dispatches and auxiliary readbacks.
 -- The selector charges the frozen variable-size commands, write images, held keys and reservations.
 fixed_rows constant integer:=64;fixed_reads constant integer:=64;
BEGIN
 IF pg_trigger_depth()<>0 OR current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN
  RAISE EXCEPTION 'first registration execution requires direct read committed entry' USING ERRCODE='42501';END IF;
 IF p_rows IS NULL OR p_rows NOT BETWEEN fixed_rows AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN fixed_reads AND 4096 THEN
  RAISE EXCEPTION 'first registration execution exceeds budget' USING ERRCODE='54000';END IF;
 executor:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
 IF executor IS NULL OR kaname._authority_resource_first_registration_surface_v1(executor) IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration execution requires the enrolled writer' USING ERRCODE='42501';END IF;
 -- This dedicated LOGIN represents the enrolled Go Grant verifier. Its invocation is the authorization signal.
 -- Selection proves the persisted evidence on this physical connection and keeps the original decision time.
 selected:=kaname._authority_resource_first_registration_select_v1(p_rows-fixed_rows,p_reads-fixed_reads);
 used_rows:=(selected->>'rows')::integer;used_reads:=(selected->>'reads')::integer;
 IF used_rows IS NULL OR used_rows NOT BETWEEN 1 AND p_rows-fixed_rows OR used_reads IS NULL OR used_reads NOT BETWEEN 1 AND p_reads-fixed_reads THEN
  RAISE EXCEPTION 'first registration selection cost exceeds budget' USING ERRCODE='54000';END IF;
 IF NOT coalesce(isfinite((selected->>'decision_at')::timestamptz),false) THEN
  RAISE EXCEPTION 'first registration selection time is missing' USING ERRCODE='42501';END IF;
 applied:=kaname._authority_resource_first_registration_body_v1();
 IF applied->'decision_at' IS DISTINCT FROM selected->'decision_at' OR jsonb_typeof(applied->'result') IS DISTINCT FROM 'object' THEN
  RAISE EXCEPTION 'first registration completion differs from the selected attempt' USING ERRCODE='42501';END IF;
 RETURN jsonb_build_object('decision_at',selected->'decision_at','result',applied->'result',
  'rows',fixed_rows+used_rows,'reads',fixed_reads+used_reads);
END;
$execute_body$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure;grantee record;seat name;
BEGIN
 FOREACH fn IN ARRAY ARRAY['kaname._authority_resource_first_registration_surface_v1(oid)'::regprocedure,
  'kaname.authority_resource_first_registration_ready_v1(oid,text)'::regprocedure,'kaname.authority_resource_first_registration_execute_v1(integer,integer)'::regprocedure] LOOP
  FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
   CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
   LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
  END LOOP;
 END LOOP;
 SELECT r.rolname INTO seat FROM ONLY kaname.authority_role_actor_login e
 JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(e.role_oid,e.role_name)
 JOIN pg_catalog.pg_roles u ON (u.oid,u.rolname)=(e.runtime_oid,e.runtime_name)
 WHERE e.singleton AND e.role_oid<>e.runtime_oid AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
  AND kaname._authority_role_actor_ordinary_login_v1(u.oid) AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=r.oid);
 IF FOUND THEN
  EXECUTE format('GRANT EXECUTE ON FUNCTION kaname.authority_resource_first_registration_ready_v1(oid,text),kaname.authority_resource_first_registration_execute_v1(integer,integer) TO %I',seat);
 END IF;
END;
$acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_role_actor_grant_v1(regrole)',
         'a0ef7338fddb7059f43cfc56d6f111f252753e2e50370c060adcc1df9c734a92',
         '3dcb3ffb0fa5355b8bda08221718750d036208991f99f4ee219abb12a36968ba',
         jsonb_build_array(
          jsonb_build_array($was$'authority_resource_first_registration_clock_v1(jsonb,integer,integer)'$was$,$becomes$'authority_resource_first_registration_clock_v1(jsonb,integer,integer)',
  'authority_resource_first_registration_ready_v1(oid,text)','authority_resource_first_registration_execute_v1(integer,integer)'$becomes$))),
        ('_authority_crud_storage_v3()',
         'd878246ed3a8326b40f1b981e86ac3ed649fc7862efbccba1fab5d5d6d16d74d',
         'ad6b9770424dc55ef151fb32b3dcbeed074d1bcb646d81171e5baba84c325e3c',
         jsonb_build_array(
          jsonb_build_array($was$a0ef7338fddb7059f43cfc56d6f111f252753e2e50370c060adcc1df9c734a92$was$,$becomes$3dcb3ffb0fa5355b8bda08221718750d036208991f99f4ee219abb12a36968ba$becomes$),
          jsonb_build_array($was$ ('_authority_resource_first_registration_select_v1(integer,integer)','baaed8e5d0b60e3c2ea805574cdfb2475f2df06724481cd14a63007419e68895',false,'v',true,'private'),$was$,$becomes$ ('_authority_resource_first_registration_surface_v1(oid)','08ef309a12ad2b3ef195b7bf1dfd8c39c9bae34add43ab7248251d5b845d2549',false,'s',true,'private'),
 ('authority_resource_first_registration_ready_v1(oid,text)','83ccbd47430599f175fc4109aa18fbe588a279fba05c704ecb9de296435e14ec',true,'s',true,'role_login'),
 ('authority_resource_first_registration_execute_v1(integer,integer)','4dfea9ca9ca5c7b2098476761b57aa3d8da9f80dfb27529eee834af129c8ca88',true,'v',true,'role_login'),
 ('_authority_resource_first_registration_select_v1(integer,integer)','baaed8e5d0b60e3c2ea805574cdfb2475f2df06724481cd14a63007419e68895',false,'v',true,'private'),$becomes$),
          jsonb_build_array($was$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;$was$,$becomes$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
 IF EXISTS(SELECT FROM (VALUES ('_authority_resource_first_registration_surface_v1(oid)','bool'::regtype,ARRAY['p_executor']),
   ('authority_resource_first_registration_ready_v1(oid,text)','bool'::regtype,ARRAY['p_runtime','p_runtime_name']),
   ('authority_resource_first_registration_execute_v1(integer,integer)','jsonb'::regtype,ARRAY['p_rows','p_reads'])) f(signature,rettype,argnames)
  WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure('kaname.'||f.signature)
   AND p.proowner=owner_oid AND p.prokind='f' AND p.prorettype=f.rettype AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
   AND p.proparallel='u' AND p.provariadic=0 AND p.pronargdefaults=0 AND p.proargnames=f.argnames
   AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])) THEN RETURN false;END IF;$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '3c377acd8f38fc82e7acf39030debdd8e0c768fae3ca312f0133a24be8de57cd',
         'f376e60b08ea133fa2df0b86acc871212798189f087af609cdd0306069a153bd',
         jsonb_build_array(
          jsonb_build_array($was$d878246ed3a8326b40f1b981e86ac3ed649fc7862efbccba1fab5d5d6d16d74d$was$,$becomes$ad6b9770424dc55ef151fb32b3dcbeed074d1bcb646d81171e5baba84c325e3c$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '69092f2ac10adf2eda06a1aeeb00c6de65638a393b12b7b61c039cdbc4b0eabb',
         '205479837e42225dad874683670661f1c2af644463c87ea29dfce97d54a76b04',
         jsonb_build_array(
          jsonb_build_array($was$d878246ed3a8326b40f1b981e86ac3ed649fc7862efbccba1fab5d5d6d16d74d$was$,$becomes$ad6b9770424dc55ef151fb32b3dcbeed074d1bcb646d81171e5baba84c325e3c$becomes$),
          jsonb_build_array($was$3c377acd8f38fc82e7acf39030debdd8e0c768fae3ca312f0133a24be8de57cd$was$,$becomes$f376e60b08ea133fa2df0b86acc871212798189f087af609cdd0306069a153bd$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '65281a9c54cfa2a7b6b6e406a8ff75097e94365953ece82dd85efcecfd2b756f',
         '326ff8bde546d4d0e42ab6866598a985e4cdd92bbdcffc7c2fd8bfadba7f4b26',
         jsonb_build_array(
          jsonb_build_array($was$3c377acd8f38fc82e7acf39030debdd8e0c768fae3ca312f0133a24be8de57cd$was$,$becomes$f376e60b08ea133fa2df0b86acc871212798189f087af609cdd0306069a153bd$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '20362acf438733e3b385717413a28b119cd50eab84ec28eebbfb419ea79a664a',
         '1544ebbe18d4d908b3d9ffea6b8e7d85a09b89abe8c016be71ae4919b32dee13',
         jsonb_build_array(
          jsonb_build_array($was$65281a9c54cfa2a7b6b6e406a8ff75097e94365953ece82dd85efcecfd2b756f$was$,$becomes$326ff8bde546d4d0e42ab6866598a985e4cdd92bbdcffc7c2fd8bfadba7f4b26$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration enrolled execution predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration enrolled execution replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration enrolled execution body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration enrolled execution installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration enrolled execution storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '1544ebbe18d4d908b3d9ffea6b8e7d85a09b89abe8c016be71ae4919b32dee13',
         '20362acf438733e3b385717413a28b119cd50eab84ec28eebbfb419ea79a664a',
         jsonb_build_array(
          jsonb_build_array($was$326ff8bde546d4d0e42ab6866598a985e4cdd92bbdcffc7c2fd8bfadba7f4b26$was$,$becomes$65281a9c54cfa2a7b6b6e406a8ff75097e94365953ece82dd85efcecfd2b756f$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '326ff8bde546d4d0e42ab6866598a985e4cdd92bbdcffc7c2fd8bfadba7f4b26',
         '65281a9c54cfa2a7b6b6e406a8ff75097e94365953ece82dd85efcecfd2b756f',
         jsonb_build_array(
          jsonb_build_array($was$f376e60b08ea133fa2df0b86acc871212798189f087af609cdd0306069a153bd$was$,$becomes$3c377acd8f38fc82e7acf39030debdd8e0c768fae3ca312f0133a24be8de57cd$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '205479837e42225dad874683670661f1c2af644463c87ea29dfce97d54a76b04',
         '69092f2ac10adf2eda06a1aeeb00c6de65638a393b12b7b61c039cdbc4b0eabb',
         jsonb_build_array(
          jsonb_build_array($was$f376e60b08ea133fa2df0b86acc871212798189f087af609cdd0306069a153bd$was$,$becomes$3c377acd8f38fc82e7acf39030debdd8e0c768fae3ca312f0133a24be8de57cd$becomes$),
          jsonb_build_array($was$ad6b9770424dc55ef151fb32b3dcbeed074d1bcb646d81171e5baba84c325e3c$was$,$becomes$d878246ed3a8326b40f1b981e86ac3ed649fc7862efbccba1fab5d5d6d16d74d$becomes$))),
        ('_authority_full_contract_storage_v3()',
         'f376e60b08ea133fa2df0b86acc871212798189f087af609cdd0306069a153bd',
         '3c377acd8f38fc82e7acf39030debdd8e0c768fae3ca312f0133a24be8de57cd',
         jsonb_build_array(
          jsonb_build_array($was$ad6b9770424dc55ef151fb32b3dcbeed074d1bcb646d81171e5baba84c325e3c$was$,$becomes$d878246ed3a8326b40f1b981e86ac3ed649fc7862efbccba1fab5d5d6d16d74d$becomes$))),
        ('_authority_crud_storage_v3()',
         'ad6b9770424dc55ef151fb32b3dcbeed074d1bcb646d81171e5baba84c325e3c',
         'd878246ed3a8326b40f1b981e86ac3ed649fc7862efbccba1fab5d5d6d16d74d',
         jsonb_build_array(
          jsonb_build_array($was$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
 IF EXISTS(SELECT FROM (VALUES ('_authority_resource_first_registration_surface_v1(oid)','bool'::regtype,ARRAY['p_executor']),
   ('authority_resource_first_registration_ready_v1(oid,text)','bool'::regtype,ARRAY['p_runtime','p_runtime_name']),
   ('authority_resource_first_registration_execute_v1(integer,integer)','jsonb'::regtype,ARRAY['p_rows','p_reads'])) f(signature,rettype,argnames)
  WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure('kaname.'||f.signature)
   AND p.proowner=owner_oid AND p.prokind='f' AND p.prorettype=f.rettype AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
   AND p.proparallel='u' AND p.provariadic=0 AND p.pronargdefaults=0 AND p.proargnames=f.argnames
   AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])) THEN RETURN false;END IF;$was$,$becomes$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;$becomes$),
          jsonb_build_array($was$ ('_authority_resource_first_registration_surface_v1(oid)','08ef309a12ad2b3ef195b7bf1dfd8c39c9bae34add43ab7248251d5b845d2549',false,'s',true,'private'),
 ('authority_resource_first_registration_ready_v1(oid,text)','83ccbd47430599f175fc4109aa18fbe588a279fba05c704ecb9de296435e14ec',true,'s',true,'role_login'),
 ('authority_resource_first_registration_execute_v1(integer,integer)','4dfea9ca9ca5c7b2098476761b57aa3d8da9f80dfb27529eee834af129c8ca88',true,'v',true,'role_login'),
 ('_authority_resource_first_registration_select_v1(integer,integer)','baaed8e5d0b60e3c2ea805574cdfb2475f2df06724481cd14a63007419e68895',false,'v',true,'private'),$was$,$becomes$ ('_authority_resource_first_registration_select_v1(integer,integer)','baaed8e5d0b60e3c2ea805574cdfb2475f2df06724481cd14a63007419e68895',false,'v',true,'private'),$becomes$),
          jsonb_build_array($was$3dcb3ffb0fa5355b8bda08221718750d036208991f99f4ee219abb12a36968ba$was$,$becomes$a0ef7338fddb7059f43cfc56d6f111f252753e2e50370c060adcc1df9c734a92$becomes$))),
        ('authority_role_actor_grant_v1(regrole)',
         '3dcb3ffb0fa5355b8bda08221718750d036208991f99f4ee219abb12a36968ba',
         'a0ef7338fddb7059f43cfc56d6f111f252753e2e50370c060adcc1df9c734a92',
         jsonb_build_array(
          jsonb_build_array($was$'authority_resource_first_registration_clock_v1(jsonb,integer,integer)',
  'authority_resource_first_registration_ready_v1(oid,text)','authority_resource_first_registration_execute_v1(integer,integer)'$was$,$becomes$'authority_resource_first_registration_clock_v1(jsonb,integer,integer)'$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration enrolled execution predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration enrolled execution replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration enrolled execution body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration enrolled execution installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration enrolled execution storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_resource_first_registration_execute_v1(integer,integer);
DROP FUNCTION kaname.authority_resource_first_registration_ready_v1(oid,text);
DROP FUNCTION kaname._authority_resource_first_registration_surface_v1(oid);
