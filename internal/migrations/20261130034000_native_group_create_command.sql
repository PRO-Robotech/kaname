-- +goose Up
-- Private resource command used only by a trusted Group.Create adapter.
-- A runtime login has no entry point in this migration.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_group_create_complete_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $complete$
DECLARE
    proof jsonb;
    final_at timestamptz;
BEGIN
    IF TG_OP <> 'INSERT' OR TG_WHEN <> 'AFTER' OR TG_LEVEL <> 'ROW'
       OR TG_RELID IS DISTINCT FROM to_regclass('pg_temp.kaname_group_create_command')::oid
       OR NOT EXISTS (SELECT FROM pg_catalog.pg_class WHERE oid=TG_RELID AND relnamespace=pg_my_temp_schema()
                      AND relowner=current_user::regrole AND relpersistence='t' AND relkind='r') THEN
        RAISE EXCEPTION 'group creation completion origin differs' USING ERRCODE='42501';
    END IF;
    proof:=kaname.authority_protocol_attestation();
    SELECT c.completed_at INTO STRICT final_at FROM ONLY pg_temp.kaname_group_create_command c
        WHERE c.nonce=(proof->>'nonce')::uuid AND c.nonce=NEW.nonce;
    IF final_at IS NULL OR final_at IS DISTINCT FROM (proof->>'decision_at')::timestamptz THEN
        RAISE EXCEPTION 'group creation command is incomplete' USING ERRCODE='42501';
    END IF;
    PERFORM kaname._authority_sequence_complete_v3();
    RETURN NULL;
END;
$complete$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_group_create_prewait_v1(p_group jsonb,p_actor_type text,p_actor_id text,
    p_audit text,p_rows integer,p_reads integer) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE
    proof jsonb;
    invoker oid;
    gid text:=p_group->>'id';
    aid text:=p_group->>'account_id';
    account_present boolean;
    occupied_id text;
    name_owner text;
    image jsonb;
    journal jsonb;
    pointer jsonb;
    rec_id bigint;
    role_name text;
    seq_reads integer;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    proof:=kaname.authority_protocol_attestation();
    IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed'
       OR proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'full' OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR (proof->>'nonce') IS NULL OR (proof->>'decision_at') IS NULL THEN
        RAISE EXCEPTION 'native group requires signed FULL group decision' USING ERRCODE='42501';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN 12 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 48 AND 4096 THEN
        RAISE EXCEPTION 'native group command budget exhausted' USING ERRCODE='54000';
    END IF;
    IF jsonb_typeof(p_group) IS DISTINCT FROM 'object' OR octet_length(p_group::text)>8388608
       OR (p_group-ARRAY['id','account_id','name','description','labels']) IS DISTINCT FROM '{}'::jsonb
       OR NOT (p_group ?& ARRAY['id','account_id','name','description','labels'])
       OR EXISTS(SELECT FROM jsonb_each(p_group-'labels') e WHERE jsonb_typeof(e.value)<>'string')
       OR gid COLLATE "C" !~ '^grp[a-zA-Z0-9_-]{1,61}$' OR aid COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
       OR p_group->>'name' COLLATE "C" !~ '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$'
       OR length(p_group->>'description')>256 OR jsonb_typeof(p_group->'labels') IS DISTINCT FROM 'object'
       OR kaname.labels_valid(p_group->'labels') IS DISTINCT FROM true
       OR p_actor_type IS NULL OR p_actor_type NOT IN ('user','service_account')
       OR coalesce(p_actor_id,'') COLLATE "C" !~ '^[^:#*[:space:][:cntrl:]]{1,64}$'
       OR coalesce(p_audit,'') COLLATE "C" !~ '^evt_[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{20,30}$' THEN
        RAISE EXCEPTION 'invalid native group command image' USING ERRCODE='22023';
    END IF;
    invoker:=(proof->>'invoker_oid')::oid;
    IF invoker IS NULL OR NOT has_table_privilege(invoker,'kaname.groups','INSERT')
       OR NOT has_table_privilege(invoker,'kaname.audit_outbox','INSERT')
       OR NOT has_table_privilege(invoker,'kaname.fga_outbox','INSERT')
       OR NOT has_table_privilege(invoker,'kaname.resource_reconcile_outbox','INSERT')
       OR NOT has_table_privilege(invoker,'kaname.resource_journal','INSERT')
       OR NOT has_table_privilege(invoker,'kaname.relation_fact','INSERT') OR NOT has_table_privilege(invoker,'kaname.relation_fact','UPDATE')
       OR NOT has_sequence_privilege(invoker,'kaname.resource_reconcile_outbox_id_seq','USAGE,UPDATE')
       OR EXISTS(SELECT FROM unnest(ARRAY['groups','accounts','audit_outbox','fga_outbox','resource_journal','relation_fact','resource_reconcile_outbox']) t
                 WHERE NOT has_table_privilege(invoker,to_regclass('kaname.'||t),'SELECT')) THEN
        RAISE EXCEPTION 'native group original body privileges missing' USING ERRCODE='42501';
    END IF;
    IF to_regclass('pg_temp.kaname_group_create_command') IS NOT NULL OR kaname._authority_sequence_store_v3() IS NOT NULL THEN
        RAISE EXCEPTION 'native group command already present' USING ERRCODE='42501';
    END IF;

    -- The original groups PK and (account_id,name) unique index have no
    -- reservable gap. Hold their writer relation before checking both keys.
    LOCK TABLE ONLY kaname.groups, ONLY kaname.relation_fact IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    LOCK TABLE ONLY kaname.authority_policy_epoch IN EXCLUSIVE MODE NOWAIT;
    LOCK TABLE ONLY kaname.audit_outbox, ONLY kaname.resource_reconcile_outbox,
               ONLY kaname.fga_outbox, ONLY kaname.resource_journal IN ROW EXCLUSIVE MODE NOWAIT;
    PERFORM id FROM ONLY kaname.accounts WHERE id=aid FOR KEY SHARE NOWAIT;
    account_present:=FOUND;
    SELECT g.id INTO occupied_id FROM ONLY kaname.groups g WHERE g.id=gid;
    SELECT g.id INTO name_owner FROM ONLY kaname.groups g WHERE g.account_id=aid AND g.name=p_group->>'name';
    IF EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE object_type='iam_group' AND object_id=gid) THEN
        RAISE EXCEPTION 'group pointer predicate changed' USING ERRCODE='40001';
    END IF;
    rec_id:=nextval('kaname.resource_reconcile_outbox_id_seq');
    IF rec_id<=0 OR NOT pg_try_advisory_xact_lock(1262569298,hashtext(p_audit))
       OR NOT pg_try_advisory_xact_lock(1262569299,hashtext(rec_id::text)) THEN
        RAISE EXCEPTION 'group event keys busy' USING ERRCODE='40001';
    END IF;
    IF EXISTS(SELECT FROM ONLY kaname.audit_outbox WHERE id=p_audit)
       OR EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox WHERE id=rec_id) THEN
        RAISE EXCEPTION 'group event identity changed' USING ERRCODE='40001';
    END IF;
    image:=p_group||jsonb_build_object('access_labels','{}'::jsonb);
    journal:=jsonb_build_object('resource_kind','iam_group','resource_id',gid,'project_id',kaname.resource_journal_project('iam_group',image),
        'scope',kaname.resource_journal_scope('iam_group',image),'event_type','CREATED','payload',jsonb_build_object('id',gid));
    pointer:=jsonb_build_object('event_type','fga.tuple.write','payload',
        jsonb_build_object('user','account:'||aid,'relation','account','object','iam_group:'||gid));
    seq_reads:=kaname._authority_sequence_reserve_v3('resource',jsonb_build_array(
        jsonb_build_object('ordinal',1,'table','resource_journal','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction'),
        jsonb_build_object('ordinal',2,'table','fga_outbox','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction')),
        p_reads-32);
    -- Only the owner can see the held caller-visible constraint outcomes.
    -- The public preparation result carries the same budget for every outcome.
    CREATE TEMP TABLE kaname_group_create_command(
        nonce uuid PRIMARY KEY, account_present boolean NOT NULL, occupied_id text, name_owner text, completed_at timestamptz
    ) ON COMMIT DROP;
    REVOKE ALL ON pg_temp.kaname_group_create_command FROM PUBLIC;
    FOR role_name IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE c.oid='pg_temp.kaname_group_create_command'::regclass AND a.grantee<>c.relowner
    LOOP EXECUTE format('REVOKE ALL ON pg_temp.kaname_group_create_command FROM %I',role_name); END LOOP;
    CREATE CONSTRAINT TRIGGER group_create_complete AFTER INSERT ON pg_temp.kaname_group_create_command
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION kaname._authority_group_create_complete_v1();
    INSERT INTO pg_temp.kaname_group_create_command(nonce,account_present,occupied_id,name_owner)
        VALUES ((proof->>'nonce')::uuid,account_present,occupied_id,name_owner);
    PERFORM kaname._authority_sequence_freeze_v3(jsonb_build_object('kind','group.create','state_oid','pg_temp.kaname_group_create_command'::regclass::oid,
        'group',image,'actor_type',p_actor_type,'actor_id',p_actor_id,'audit_id',p_audit,'reconcile_id',rec_id,'pointer',pointer,'journal',journal));
    RETURN jsonb_build_object('rows',12,'reads',32+seq_reads);
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'native group command changed while preparing' USING ERRCODE='40001';
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_group_create_apply_v1(p_decision timestamptz,p_rows integer,p_reads integer) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $apply$
DECLARE
    proof jsonb;
    program jsonb;
    command jsonb;
    body jsonb;
    actual jsonb;
    stamp timestamptz:=transaction_timestamp();
    aid text;
    gid text;
    held record;
    affected integer;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_rows IS NULL OR p_rows NOT BETWEEN 12 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 16 AND 4096 THEN
        RAISE EXCEPTION 'native group execution budget exhausted' USING ERRCODE='54000';
    END IF;
    proof:=kaname.authority_protocol_attestation();
    program:=kaname._authority_sequence_store_v3();
    command:=program->'frozen';
    IF proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'full' OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR program->>'family' IS DISTINCT FROM 'resource' OR command->>'kind' IS DISTINCT FROM 'group.create'
       OR program->'selected' IS DISTINCT FROM 'null'::jsonb OR p_decision IS NULL
       OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM p_decision
       OR (program->>'staged_decision_at')::timestamptz IS NULL OR (program->>'staged_decision_at')::timestamptz >=p_decision
       OR NOT EXISTS (SELECT FROM pg_catalog.pg_class WHERE oid=to_regclass('pg_temp.kaname_group_create_command')
            AND oid=(command->>'state_oid')::oid AND relnamespace=pg_my_temp_schema()
            AND relowner=current_user::regrole AND relkind='r' AND relpersistence='t') THEN
        RAISE EXCEPTION 'native group needs its retained Grant clock and original command' USING ERRCODE='42501';
    END IF;
    SELECT c.account_present,c.occupied_id,c.name_owner INTO held FROM ONLY pg_temp.kaname_group_create_command c
        WHERE c.nonce=(proof->>'nonce')::uuid AND c.completed_at IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'native group command consumed' USING ERRCODE='42501';END IF;
    IF NOT held.account_present THEN
        RAISE EXCEPTION 'group account missing' USING ERRCODE='23503',CONSTRAINT='groups_account_fk';
    END IF;
    IF held.occupied_id IS NOT NULL THEN
        RAISE EXCEPTION 'group id already exists' USING ERRCODE='23505',CONSTRAINT='groups_pkey';
    END IF;
    IF held.name_owner IS NOT NULL THEN
        RAISE EXCEPTION 'group name already exists' USING ERRCODE='23505',CONSTRAINT='groups_account_name_unique';
    END IF;
    body:=(command->'group')||jsonb_build_object('created_at',p_decision);
    aid:=body->>'account_id';
    gid:=body->>'id';
    PERFORM kaname._authority_sequence_bind_v3(jsonb_build_array(
        jsonb_build_object('ordinal',1,'origin',jsonb_build_object('table','groups','operation','INSERT','when','AFTER','old',NULL,'new',body),
                           'row',command->'journal'),
        jsonb_build_object('ordinal',2,'origin',jsonb_build_object('family','group.create','id',gid),'row',command->'pointer')),p_decision);
    INSERT INTO kaname.groups AS g(id,account_id,name,description,labels,created_at)
        VALUES (gid,aid,body->>'name',body->>'description',body->'labels',p_decision)
        RETURNING to_jsonb(g) INTO STRICT actual;
    IF actual IS DISTINCT FROM body THEN RAISE EXCEPTION 'native group insert image differs' USING ERRCODE='40001';END IF;
    INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload,status,attempts,created_at,next_attempt_at)
        VALUES (command->>'audit_id','iam.group.created',aid,jsonb_build_object('actor',command->>'actor_id',
           'resource_type','group','resource_id',gid,'account_id',aid,'name',body->>'name'),'pending',0,stamp,stamp);
    INSERT INTO kaname.fga_outbox(event_type,payload,created_at)
        VALUES (command#>>'{pointer,event_type}',command#>'{pointer,payload}',stamp);
    INSERT INTO kaname.resource_reconcile_outbox(id,object_type,object_id,event_type,created_at)
        OVERRIDING SYSTEM VALUE VALUES ((command->>'reconcile_id')::bigint,'iam.group',gid,'mirror.upsert',stamp);
    IF NOT EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE object_type='iam_group' AND object_id=gid
        AND relation='account' AND subject='account:'||aid AND condition_name='' AND condition_params='{}'::jsonb) THEN
        RAISE EXCEPTION 'native group structural fact was not folded' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_group_create_command SET completed_at=p_decision
        WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL;
    GET DIAGNOSTICS affected=ROW_COUNT;
    IF affected<>1 THEN RAISE EXCEPTION 'native group completion lifetime differs' USING ERRCODE='42501';END IF;
    PERFORM kaname._authority_sequence_complete_v3();
    RETURN jsonb_build_object('group',actual,'decision_at',p_decision,'rows',12,'reads',16);
END;
$apply$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY['kaname._authority_group_create_complete_v1()'::regprocedure,
        'kaname._authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer)'::regprocedure,
        'kaname._authority_group_create_apply_v1(timestamptz,integer,integer)'::regprocedure]
    LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
            CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END); END LOOP;
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION kaname._authority_group_create_apply_v1(timestamptz,integer,integer);
DROP FUNCTION kaname._authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer);
DROP FUNCTION kaname._authority_group_create_complete_v1();
