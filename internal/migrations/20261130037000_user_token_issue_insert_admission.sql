-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- INVOKER is intentional. The ordinary INSERT and an INSERT submitted by
-- the service LOGIN itself do not run as the table owner. The sole production
-- INSERT inside owner code occurs after the final grant and one-shot receipt.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_token_issue_insert_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $insert$
DECLARE caller jsonb; proof jsonb; rel text; prior kaname.user_oauth_clients%ROWTYPE;
BEGIN
    IF TG_RELID<>'kaname.user_oauth_clients'::regclass OR TG_OP NOT IN ('INSERT','UPDATE') OR TG_WHEN<>'BEFORE'
       OR TG_LEVEL<>'ROW' OR TG_NARGS<>0 OR pg_trigger_depth()<>1 OR current_setting('session_replication_role')<>'origin' THEN
        RAISE EXCEPTION 'unexpected user token storage operation' USING ERRCODE='42501';
    END IF;
    -- Last-use bookkeeping is the only supported UPDATE. Changing a verifier,
    -- principal or expiry on an existing row would otherwise bypass issuance.
    IF TG_OP='UPDATE' THEN
        prior:=OLD;
        prior.last_used_at:=NEW.last_used_at;
        IF record_send(prior) IS DISTINCT FROM record_send(NEW) THEN
            RAISE EXCEPTION 'issued user token credentials are immutable' USING ERRCODE='42501';
        END IF;
        RETURN NEW;
    END IF;
    IF current_user::regrole IS DISTINCT FROM (SELECT nspowner FROM pg_namespace WHERE oid='kaname'::regnamespace) THEN
        RAISE EXCEPTION 'user token insert requires its protected writer' USING ERRCODE='42501';
    END IF;
    caller:=kaname._authority_role_actor_login_current_v1();
    IF caller IS NULL OR current_setting('transaction_isolation')<>'read committed' THEN
        RAISE EXCEPTION 'user token insert requires its enrolled login' USING ERRCODE='42501';
    END IF;
    FOREACH rel IN ARRAY ARRAY['kaname_user_token_issue_image','kaname_user_token_issue_consumer'] LOOP
        IF NOT EXISTS (SELECT FROM pg_class c WHERE c.oid=to_regclass('pg_temp.'||rel)
            AND c.relnamespace=pg_my_temp_schema() AND c.relkind='r' AND c.relpersistence='t'
            AND c.relowner=current_user::regrole AND NOT EXISTS (
                SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)) THEN
            RAISE EXCEPTION 'user token insert lacks its protected preparation' USING ERRCODE='42501';
        END IF;
    END LOOP;
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'consumer_abi' IS DISTINCT FROM '2'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR proof->>'invoker_oid' IS DISTINCT FROM caller->>'invoker_oid'
       OR EXISTS(SELECT FROM ONLY pg_temp.kaname_user_token_issue_consumer) THEN
        RAISE EXCEPTION 'user token insert lacks its consumed decision' USING ERRCODE='42501';
    END IF;
    DELETE FROM ONLY pg_temp.kaname_user_token_issue_image i WHERE i.singleton AND i.backend=pg_backend_pid()
        AND i.transaction_id=pg_current_xact_id_if_assigned() AND i.login_oid=session_user::regrole
        AND i.credential=NEW.id AND i.image_digest=sha256(record_send(NEW));
    IF NOT FOUND THEN
        RAISE EXCEPTION 'user token insert differs from its protected image' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END;
$insert$;
-- +goose StatementEnd
CREATE TRIGGER authority_user_token_issue BEFORE INSERT OR UPDATE ON kaname.user_oauth_clients
FOR EACH ROW EXECUTE FUNCTION kaname._authority_user_token_issue_insert_v1();
ALTER TABLE kaname.user_oauth_clients DISABLE TRIGGER authority_user_token_issue;

-- A signed model identity also needs the exact relationships evaluated in
-- the native writer. Unrelated published modules may add their own types.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_token_issue_model_v1(p_source text) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $model$
DECLARE raw text; line text; current_type text; definition text; rhs text; in_relations boolean:=false;
    have_user boolean:=false; have_cluster boolean:=false; issuer boolean:=false; subject boolean:=false; admin boolean:=false; lines integer:=0;
BEGIN
    IF p_source IS NULL OR octet_length(p_source) NOT BETWEEN 1 AND 8388608 THEN RETURN false;END IF;
    FOREACH raw IN ARRAY string_to_array(p_source,E'\n') LOOP
        lines:=lines+1;
        IF lines>100000 THEN RETURN false;END IF;
        line:=btrim(raw,E' \t\r');
        IF line='' OR left(line,1)='#' THEN CONTINUE;END IF;
        -- ParseModel trims Unicode whitespace. Accept only an unambiguous
        -- ASCII spelling of executable declarations; comments may be UTF-8.
        IF line COLLATE "C" ~ E'[^\t -~]' THEN RETURN false;END IF;
        IF left(raw,5)='type ' THEN
            current_type:=btrim(substr(raw,6),E' \t\r');in_relations:=false;
            IF current_type='iam_user' THEN IF have_user THEN RETURN false;END IF;have_user:=true;END IF;
            IF current_type='cluster' THEN IF have_cluster THEN RETURN false;END IF;have_cluster:=true;END IF;
        ELSIF left(raw,10)='condition ' THEN
            current_type:=NULL;in_relations:=false;
        ELSIF line='relations' THEN
            in_relations:=true;
        ELSIF current_type IN ('iam_user','cluster') AND left(line,7)='define ' THEN
            IF NOT in_relations OR strpos(line,':')=0 THEN RETURN false;END IF;
            definition:=btrim(substr(split_part(line,':',1),8),E' \t');
            rhs:=btrim(substr(line,strpos(line,':')+1),E' \t');
            IF current_type='iam_user' AND definition='token_issuer' THEN
                IF issuer OR rhs<>'subject' THEN RETURN false;END IF;issuer:=true;
            ELSIF current_type='iam_user' AND definition='subject' THEN
                IF subject OR rhs !~ E'^\\[[ \t]*user[ \t]*\\]$' THEN RETURN false;END IF;subject:=true;
            ELSIF current_type='cluster' AND definition='system_admin' THEN
                IF admin OR rhs !~ E'^\\[[ \t]*(user[ \t]*,[ \t]*service_account|service_account[ \t]*,[ \t]*user)[ \t]*\\]$' THEN RETURN false;END IF;admin:=true;
            END IF;
        END IF;
    END LOOP;
    RETURN issuer AND subject AND admin;
END;
$model$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_token_issue_admission_v1(p_executor oid) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $admission$
DECLARE tab oid:='kaname.user_oauth_clients'::regclass; owner_oid oid:=current_user::regrole;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    RETURN kaname._authority_user_token_issue_write_code_v1() IS TRUE
      AND EXISTS(SELECT FROM ONLY kaname.authority_bundle_handoff b WHERE b.singleton
          AND encode(sha256(convert_to(b.model_source,'UTF8')),'hex')=b.model_id
          AND kaname._authority_user_token_issue_model_v1(b.model_source))
      AND EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
          WHERE c.oid=tab AND c.relowner=owner_oid AND n.nspowner=owner_oid AND c.relkind='r'
            AND c.relpersistence='p' AND NOT(c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules)
            AND NOT EXISTS(SELECT FROM pg_inherits WHERE inhparent=tab OR inhrelid=tab))
      AND EXISTS (SELECT FROM pg_trigger t WHERE t.tgrelid=tab AND t.tgname='authority_user_token_issue'
          AND t.tgfoid='kaname._authority_user_token_issue_insert_v1()'::regprocedure AND t.tgtype=23 AND t.tgenabled='A'
          AND NOT t.tgisinternal AND t.tgconstraint=0 AND t.tgparentid=0 AND NOT(t.tgdeferrable OR t.tginitdeferred)
          AND t.tgattr=''::int2vector AND t.tgnargs=0 AND t.tgargs=''::bytea AND t.tgqual IS NULL
          AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL)
      AND EXISTS (SELECT FROM pg_trigger t WHERE t.tgrelid=tab AND t.tgname='user_oauth_clients_quota_count'
          AND t.tgfoid='kaname.quota_count()'::regprocedure AND t.tgtype=13 AND t.tgenabled IN ('O','A')
          AND NOT t.tgisinternal AND t.tgconstraint=0 AND t.tgparentid=0 AND NOT(t.tgdeferrable OR t.tginitdeferred)
          AND t.tgattr=''::int2vector AND t.tgnargs=2 AND t.tgargs=decode('69616d2e757365722e63726564656e7469616c00757365725f696400','hex')
          AND t.tgqual IS NULL AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL)
      AND EXISTS (SELECT FROM pg_proc q JOIN pg_language l ON l.oid=q.prolang WHERE q.oid='kaname.quota_count()'::regprocedure
          AND q.proowner=owner_oid AND q.prokind='f' AND q.prorettype='trigger'::regtype AND q.pronargs=0
          AND NOT(q.prosecdef OR q.proretset OR q.proisstrict OR q.proleakproof) AND l.lanname='plpgsql' AND q.provolatile='v'
          AND q.proparallel='u' AND q.proconfig IS NULL AND q.prosupport=0 AND q.prosqlbody IS NULL
          AND encode(sha256(convert_to(q.prosrc,'UTF8')),'hex')='8a489518afe6d6a12f1d360b6d544f2ac7c6d466373451118af9d610f058d747')
      AND NOT EXISTS (SELECT FROM pg_trigger t WHERE t.tgrelid=tab AND (t.tgtype & 20)<>0 AND NOT t.tgisinternal
          AND t.tgname NOT IN ('authority_user_token_issue','authority_user_token_unique','user_oauth_clients_quota_count'))
      AND NOT EXISTS (SELECT FROM (VALUES
          ('_authority_user_token_issue_write_code_v1()','boolean'::regtype,false,NULL::text[],'5350742525d8189d5b6084c835ff5df141e7c61d3ae61b25b20ebaf6c55c2777'),
          ('_authority_user_token_issue_model_v1(text)','boolean'::regtype,false,ARRAY['p_source'],'c2dd101faf7fee5222bd6b8c217afa069820e36c433dbff79da741d5c5c82c47'),
          ('authority_user_token_issue_ready_v1()','boolean'::regtype,true,NULL::text[],'b9a3cb25c355ed87948868cf64010e02d2507bb34bd53c79ca713d672750ae6b'),
          ('_authority_user_token_issue_insert_v1()','trigger'::regtype,false,NULL::text[],'5d46117d789f43592a5733034675c54fd06ff105a9fc397222b83bfc298c50bb'),
          ('authority_user_token_issue_prewait_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text)','void'::regtype,true,
           ARRAY['p_actor_type','p_actor_id','p_image','p_audit','p_model','p_catalog','p_projector','p_revision','p_digest'],'0fc4bf3d41ca995cb1a11d7b017cd74809db562ad601063c95f4a654c04d50f0'),
          ('authority_user_token_issue_execute_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer)','integer'::regtype,true,
           ARRAY['p_actor_type','p_actor_id','p_image','p_audit','p_model','p_catalog','p_projector','p_revision','p_digest','p_decision_at','p_rows'],
           '0799eecb8c506f9a0877edf6d60503249e79fecbf2ece1ae1a4abee1fff79761')) e(signature,result,enrolled,args,digest)
        WHERE NOT EXISTS (SELECT FROM pg_proc p JOIN pg_language l ON l.oid=p.prolang
          WHERE p.oid=to_regprocedure('kaname.'||e.signature) AND p.proowner=owner_oid AND p.prokind='f'
            AND p.prorettype=e.result AND p.prosecdef=e.enrolled AND l.lanname='plpgsql' AND p.provolatile=CASE WHEN e.result='boolean'::regtype THEN (CASE WHEN e.signature='_authority_user_token_issue_model_v1(text)' THEN 'i'::"char" ELSE 's'::"char" END) ELSE 'v'::"char" END AND p.proparallel='u'
            AND NOT(p.proretset OR p.proleakproof OR p.proisstrict) AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
            AND p.proargnames IS NOT DISTINCT FROM e.args AND p.provariadic=0 AND p.pronargdefaults=0 AND p.prosupport=0
            AND p.probin IS NULL AND p.prosqlbody IS NULL AND p.protrftypes IS NULL AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
            AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.digest
            AND NOT EXISTS(SELECT FROM pg_proc sibling WHERE sibling.pronamespace=p.pronamespace AND sibling.proname=p.proname AND sibling.oid<>p.oid)
            AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner
               AND (NOT e.enrolled OR a.grantee<>p_executor OR a.grantor<>p.proowner OR a.is_grantable))
            AND (NOT e.enrolled OR EXISTS(SELECT FROM aclexplode(p.proacl) a WHERE a.grantee=p_executor AND a.privilege_type='EXECUTE'
                AND a.grantor=p.proowner AND NOT a.is_grantable))));
END;
$admission$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_token_issue_ready_v1() RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE caller jsonb;
BEGIN
    caller:=kaname._authority_role_actor_login_current_v1();
    IF caller IS NULL THEN RETURN false;END IF;
    RETURN kaname._authority_user_token_issue_admission_v1((caller->>'invoker_oid')::oid);
END;
$ready$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_token_issue_install_v1(p_runtime regrole,p_executor regrole,p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE fn regprocedure;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_drain();
    LOCK TABLE ONLY kaname.user_oauth_clients IN ACCESS EXCLUSIVE MODE;
    IF p_revision IS NULL OR p_revision<0 OR p_digest IS DISTINCT FROM (CASE WHEN p_revision=0 THEN '' ELSE 'sha256:'||p_model END)
        OR NOT coalesce((SELECT (p.revision,p.digest,p.catalog_id)=(p_revision,p_digest,p_catalog)
                         FROM ONLY kaname.publication_model_revision p ORDER BY p.revision DESC LIMIT 1),p_revision=0)
        OR (p_revision>0 AND NOT EXISTS(SELECT FROM ONLY kaname.authority_publication_activation
                      WHERE singleton AND revision=p_revision AND NOT manual_hold FOR SHARE))
        OR kaname.authority_full_contract_validate_v3(p_model,p_catalog,p_projector) IS DISTINCT FROM true
        OR NOT EXISTS(SELECT FROM ONLY kaname.authority_role_actor_login e JOIN pg_roles r ON (r.oid,r.rolname)=(e.runtime_oid,e.runtime_name)
          JOIN pg_roles s ON (s.oid,s.rolname)=(e.role_oid,e.role_name) WHERE e.singleton AND r.oid=p_runtime AND s.oid=p_executor
          AND r.oid<>s.oid AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
          AND kaname._authority_role_actor_ordinary_login_v1(s.oid) AND NOT EXISTS(SELECT FROM pg_auth_members WHERE roleid=s.oid)) THEN
        RAISE EXCEPTION 'user token installation requires the active FULL identity and its enrolled login pair' USING ERRCODE='42501';
    END IF;
    FOREACH fn IN ARRAY ARRAY[
        'kaname.authority_user_token_issue_ready_v1()'::regprocedure,
        'kaname.authority_user_token_issue_prewait_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text)'::regprocedure,
        'kaname.authority_user_token_issue_execute_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer)'::regprocedure
    ] LOOP
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,(SELECT rolname FROM pg_roles WHERE oid=p_executor));
    END LOOP;
    ALTER TABLE kaname.user_oauth_clients ENABLE ALWAYS TRIGGER authority_user_token_issue;
    IF kaname._authority_user_token_issue_admission_v1(p_executor::oid) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user token insert admission differs' USING ERRCODE='55000';
    END IF;
END;
$install$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_token_issue_uninstall_v1() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $uninstall$
DECLARE target record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_drain();
    LOCK TABLE ONLY kaname.user_oauth_clients IN ACCESS EXCLUSIVE MODE;
    FOR target IN SELECT p.oid::regprocedure AS fn,a.grantee,r.rolname FROM pg_proc p CROSS JOIN LATERAL
        aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a LEFT JOIN pg_roles r ON r.oid=a.grantee
        WHERE p.oid IN ('kaname.authority_user_token_issue_ready_v1()'::regprocedure,
              'kaname.authority_user_token_issue_prewait_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text)'::regprocedure,
              'kaname.authority_user_token_issue_execute_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer)'::regprocedure)
          AND a.grantee<>p.proowner LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',target.fn,CASE WHEN target.grantee=0 THEN 'PUBLIC' ELSE quote_ident(target.rolname) END);
    END LOOP;
    ALTER TABLE kaname.user_oauth_clients DISABLE TRIGGER authority_user_token_issue;
END;
$uninstall$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.authority_user_token_issue_prewait_v1(
    p_actor_type text,p_actor_id text,p_image kaname.user_oauth_clients,p_audit text,
    p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prewait$
DECLARE caller jsonb; proof jsonb;
BEGIN
    caller:=kaname._authority_role_actor_login_current_v1();
    IF caller IS NULL OR current_setting('transaction_isolation')<>'read committed' OR pg_trigger_depth()<>0 THEN
        RAISE EXCEPTION 'user token preparation requires enrolled service' USING ERRCODE='42501';
    END IF;
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
       OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'
       OR proof->>'invoker_oid' IS DISTINCT FROM caller->>'invoker_oid'
       OR proof->>'model_id' IS DISTINCT FROM p_model OR proof->>'catalog_id' IS DISTINCT FROM p_catalog
       OR proof->>'projector_version' IS DISTINCT FROM p_projector THEN
        RAISE EXCEPTION 'user token preparation lacks its signed decision' USING ERRCODE='42501';
    END IF;
    IF kaname._authority_user_token_issue_write_code_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user token writer implementation changed' USING ERRCODE='55000';
    END IF;
    PERFORM kaname._authority_user_token_issue_prepare_image_v1(p_actor_type,p_actor_id,p_image,p_audit);
    -- prepare_image acquired the target table lock. Activation or downgrade
    -- cannot cross this attempt after the check below.
    IF kaname._authority_user_token_issue_admission_v1(session_user::regrole) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user token insert admission is unavailable' USING ERRCODE='55000';
    END IF;
    PERFORM kaname._authority_user_token_unique_reserve_v1(p_image.id,p_image.credential_kind,p_image.secret_hash);
    PERFORM kaname._authority_user_token_issue_receipt_v1(p_actor_type,p_actor_id,p_image,p_audit,
        p_model,p_catalog,p_projector,p_revision,p_digest,NULL);
END;
$prewait$;
-- +goose StatementEnd

-- Honour nonstandard ALTER DEFAULT PRIVILEGES. Only the dedicated install
-- transaction may grant service commands; lifecycle and trigger stay private.
-- +goose StatementBegin
DO $acl$
DECLARE target record;
BEGIN
    FOR target IN SELECT p.oid::regprocedure AS fn,a.grantee,r.rolname FROM pg_proc p CROSS JOIN LATERAL
        aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a LEFT JOIN pg_roles r ON r.oid=a.grantee
        WHERE p.oid IN ('kaname.authority_user_token_issue_ready_v1()'::regprocedure,
                        'kaname.authority_user_token_issue_install_v1(regrole,regrole,text,text,text,bigint,text)'::regprocedure,
                        'kaname.authority_user_token_issue_uninstall_v1()'::regprocedure,
                        'kaname._authority_user_token_issue_admission_v1(oid)'::regprocedure,
                        'kaname._authority_user_token_issue_model_v1(text)'::regprocedure,
                        'kaname._authority_user_token_issue_insert_v1()'::regprocedure)
          AND a.grantee<>p.proowner LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',target.fn,CASE WHEN target.grantee=0 THEN 'PUBLIC' ELSE quote_ident(target.rolname) END);
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
LOCK TABLE ONLY kaname.user_oauth_clients IN ACCESS EXCLUSIVE MODE;
-- An active deployment needs an explicit compatibility decision before Down.
-- +goose StatementBegin
DO $rollback$
DECLARE target record;
BEGIN
    IF NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid='kaname.user_oauth_clients'::regclass
        AND tgname='authority_user_token_issue' AND tgenabled='D') THEN
        RAISE EXCEPTION 'deactivate user token insert admission before downgrade' USING ERRCODE='55000';
    END IF;
    -- The migration already holds the drain. Restore the owner-only ACL on
    -- the two commands that survive Down.
    FOR target IN SELECT p.oid::regprocedure AS fn,a.grantee,r.rolname FROM pg_proc p CROSS JOIN LATERAL
        aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a LEFT JOIN pg_roles r ON r.oid=a.grantee
        WHERE p.oid IN (
            'kaname.authority_user_token_issue_prewait_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text)'::regprocedure,
            'kaname.authority_user_token_issue_execute_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer)'::regprocedure)
          AND a.grantee<>p.proowner LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',target.fn,
            CASE WHEN target.grantee=0 THEN 'PUBLIC' ELSE quote_ident(target.rolname) END);
    END LOOP;
END;
$rollback$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.authority_user_token_issue_prewait_v1(
    p_actor_type text,p_actor_id text,p_image kaname.user_oauth_clients,p_audit text,
    p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prewait$
DECLARE caller jsonb; proof jsonb;
BEGIN
    caller:=kaname._authority_role_actor_login_current_v1();
    IF caller IS NULL OR current_setting('transaction_isolation')<>'read committed' OR pg_trigger_depth()<>0 THEN
        RAISE EXCEPTION 'user token preparation requires enrolled service' USING ERRCODE='42501';
    END IF;
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
       OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'
       OR proof->>'invoker_oid' IS DISTINCT FROM caller->>'invoker_oid'
       OR proof->>'model_id' IS DISTINCT FROM p_model OR proof->>'catalog_id' IS DISTINCT FROM p_catalog
       OR proof->>'projector_version' IS DISTINCT FROM p_projector THEN
        RAISE EXCEPTION 'user token preparation lacks its signed decision' USING ERRCODE='42501';
    END IF;
    IF kaname._authority_user_token_issue_write_code_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user token writer implementation changed' USING ERRCODE='55000';
    END IF;
    PERFORM kaname._authority_user_token_issue_prepare_image_v1(p_actor_type,p_actor_id,p_image,p_audit);
    PERFORM kaname._authority_user_token_unique_reserve_v1(p_image.id,p_image.credential_kind,p_image.secret_hash);
    PERFORM kaname._authority_user_token_issue_receipt_v1(p_actor_type,p_actor_id,p_image,p_audit,
        p_model,p_catalog,p_projector,p_revision,p_digest,NULL);
END;
$prewait$;
-- +goose StatementEnd
DROP TRIGGER authority_user_token_issue ON kaname.user_oauth_clients;
DROP FUNCTION kaname.authority_user_token_issue_uninstall_v1();
DROP FUNCTION kaname.authority_user_token_issue_install_v1(regrole,regrole,text,text,text,bigint,text);
DROP FUNCTION kaname.authority_user_token_issue_ready_v1();
DROP FUNCTION kaname._authority_user_token_issue_admission_v1(oid);
DROP FUNCTION kaname._authority_user_token_issue_insert_v1();
DROP FUNCTION kaname._authority_user_token_issue_model_v1(text);
