-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

ALTER TABLE ONLY kaname.authority_account_create_executor
    ADD CONSTRAINT authority_account_create_executor_login_pair_key
    UNIQUE (runtime_oid, runtime_name, executor_oid, executor_name);

CREATE TABLE kaname.authority_project_create_executor (
    singleton boolean PRIMARY KEY CHECK(singleton),
    runtime_oid oid NOT NULL,
    runtime_name name NOT NULL,
    executor_oid oid NOT NULL,
    executor_name name NOT NULL,
    CHECK(runtime_oid<>executor_oid AND runtime_name<>executor_name),
    CONSTRAINT authority_project_create_executor_account_pair_fk
        FOREIGN KEY (runtime_oid, runtime_name, executor_oid, executor_name)
        REFERENCES kaname.authority_account_create_executor (runtime_oid, runtime_name, executor_oid, executor_name)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_project_create_gen1_proof_v1(p_finalized boolean) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $proof$
DECLARE proof jsonb;
BEGIN
    proof:=kaname.authority_protocol_attestation();
    IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed'
       OR proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'purpose' IS DISTINCT FROM 'participant'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '1'
       OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR (proof->>'consumer_finalized')::boolean IS DISTINCT FROM p_finalized
       OR proof->>'invoker_oid' IS DISTINCT FROM (kaname._authority_role_actor_login_current_v1()->>'invoker_oid')
       OR proof->>'nonce' IS NULL OR proof->>'decision_at' IS NULL
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
           CROSS JOIN ONLY kaname.authority_semantic_identity a CROSS JOIN ONLY kaname.authority_writer_protocol w
           WHERE c.singleton AND a.singleton AND w.singleton AND c.required_contract=1 AND c.staged_contract=1
             AND a.protocol_version=1 AND w.protocol_version=1
             AND ((a.phase='prepared' AND w.enforcement='compatibility') OR (a.phase='active' AND w.enforcement='strict'))) THEN
        RAISE EXCEPTION 'Project.Create requires its signed Gen1 participant' USING ERRCODE='42501';
    END IF;
    RETURN proof;
END;
$proof$;

CREATE FUNCTION kaname._authority_project_create_gen1_complete_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $complete$
DECLARE proof jsonb; completed timestamptz;
BEGIN
    IF TG_OP<>'INSERT' OR TG_WHEN<>'AFTER' OR TG_LEVEL<>'ROW'
       OR TG_RELID IS DISTINCT FROM to_regclass('pg_temp.kaname_project_create_command')::oid
       OR NOT EXISTS(SELECT FROM pg_catalog.pg_class WHERE oid=TG_RELID AND relnamespace=pg_my_temp_schema()
           AND relowner=current_user::regrole AND relpersistence='t' AND relkind='r') THEN
        RAISE EXCEPTION 'Project.Create completion origin differs' USING ERRCODE='42501';
    END IF;
    proof:=kaname._authority_project_create_gen1_proof_v1(true);
    SELECT c.completed_at INTO STRICT completed FROM ONLY pg_temp.kaname_project_create_command c
        WHERE c.nonce=NEW.nonce AND c.nonce=(proof->>'nonce')::uuid;
    IF completed IS NULL OR completed IS DISTINCT FROM (proof->>'decision_at')::timestamptz THEN
        RAISE EXCEPTION 'Project.Create command is incomplete' USING ERRCODE='42501';
    END IF;
    PERFORM kaname._authority_sequence_complete_v3();
    RETURN NULL;
END;
$complete$;

CREATE FUNCTION kaname._authority_project_create_gen1_insert_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE proof jsonb; program jsonb; held jsonb; manifest jsonb; intent jsonb;
BEGIN
    IF TG_RELID IS DISTINCT FROM 'kaname.projects'::regclass::oid OR TG_OP<>'INSERT' OR TG_WHEN<>'BEFORE' OR TG_LEVEL<>'ROW' THEN
        RAISE EXCEPTION 'Project.Create insert origin differs' USING ERRCODE='42501';
    END IF;
    IF NOT EXISTS(SELECT FROM ONLY kaname.authority_project_create_executor WHERE singleton)
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract WHERE singleton AND required_contract=1) THEN
        RETURN NEW;
    END IF;
    proof:=kaname.authority_protocol_attestation();

    -- Account.Create owns precisely one default project at step two.
    IF proof->>'consumer_profile'='resource_source_pending' THEN
        held:=kaname._authority_account_create_command_v1(proof,NULL,ARRAY['applying']);
        manifest:=kaname._authority_resource_manifest_v2();
        IF held IS NULL OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
           OR (held->>'decision_at')::timestamptz IS DISTINCT FROM (proof->>'decision_at')::timestamptz
           OR manifest->'intent' IS DISTINCT FROM held->'intent'
           OR manifest->>'state' IS DISTINCT FROM 'body'
           OR manifest->'registration_program_claimed' IS DISTINCT FROM 'true'::jsonb
           OR manifest->'object_command' IS DISTINCT FROM '2'::jsonb
           OR manifest#>>'{registration_program,commands,1,kind}' IS DISTINCT FROM 'project.insert'
           OR NOT EXISTS(SELECT FROM jsonb_array_elements(manifest->'writes') entries(w)
                WHERE w->>'table'='projects' AND w->>'operation'='INSERT' AND w->'command'='2'::jsonb
                AND w->'old'='null'::jsonb AND w->'new'=to_jsonb(NEW)) THEN
            RAISE EXCEPTION 'account default project differs from its second command' USING ERRCODE='42501';
        END IF;
        RETURN NEW;
    END IF;

    -- Personal holds an accepted ticket on its primary identity transaction.
    IF proof->>'kind'='identity' AND proof->>'consumer_profile'='typed' THEN
        held:=kaname._authority_personal_bootstrap_state_v1();
        intent:=held->'intent';
        IF held->>'phase' IS DISTINCT FROM 'authorized'
           OR NOT coalesce(isfinite((held->>'decision_at')::timestamptz),false)
           OR to_jsonb(NEW) IS DISTINCT FROM jsonb_build_object(
                'id',intent->>'ProjectID','account_id',intent->>'AccountID','name','default','description','',
                'labels','{}'::jsonb,'access_labels','{}'::jsonb,'created_at',(held->>'decision_at')::timestamptz)
           OR NOT EXISTS(SELECT FROM ONLY kaname.accounts a WHERE a.id=NEW.account_id
                AND a.xmin=pg_current_xact_id()::xid
                AND kaname._authority_personal_bootstrap_account_v1(to_jsonb(a))) THEN
            RAISE EXCEPTION 'personal default project differs from its accepted ticket' USING ERRCODE='42501';
        END IF;
        RETURN NEW;
    END IF;

    proof:=kaname._authority_project_create_gen1_proof_v1(true);
    program:=kaname._authority_sequence_store_v3();
    IF program->>'family' IS DISTINCT FROM 'resource' OR program#>>'{frozen,kind}' IS DISTINCT FROM 'project.create'
       OR program->>'decision_at' IS DISTINCT FROM proof->>'decision_at'
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_project_create_executor e WHERE e.singleton
           AND e.executor_oid=(proof->>'invoker_oid')::oid AND e.executor_name=session_user)
       OR NOT EXISTS(SELECT FROM pg_catalog.pg_class c
           WHERE c.oid=to_regclass('pg_temp.kaname_project_create_command') AND c.oid=(program#>>'{frozen,state_oid}')::oid
             AND c.relnamespace=pg_my_temp_schema() AND c.relowner=current_user::regrole
             AND c.relpersistence='t' AND c.relkind='r')
       OR to_jsonb(NEW) IS DISTINCT FROM ((program#>'{frozen,project}')||
          jsonb_build_object('created_at',(proof->>'decision_at')::timestamptz)) THEN
        RAISE EXCEPTION 'Project.Create insert needs its retained exact image' USING ERRCODE='42501';
    END IF;
    IF NOT EXISTS(SELECT FROM ONLY pg_temp.kaname_project_create_command c WHERE c.nonce=(proof->>'nonce')::uuid AND c.completed_at IS NULL) THEN
        RAISE EXCEPTION 'Project.Create insert command was consumed' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END;
$guard$;
-- +goose StatementEnd

CREATE TRIGGER projects_create_command_guard BEFORE INSERT ON kaname.projects
    FOR EACH ROW EXECUTE FUNCTION kaname._authority_project_create_gen1_insert_v1();

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_project_create_gen1_prepare_v1(p_project jsonb,p_actor_type text,p_actor_id text,p_audit text,
    p_model text,p_catalog text,p_projector text,p_population jsonb,p_rows integer,p_reads integer,p_runtime oid,p_runtime_name text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE
    proof jsonb; entry_at timestamptz; aid text:=p_project->>'account_id'; pid text:=p_project->>'id';
    image jsonb; journal jsonb; pointers jsonb; rec_id bigint; seq_reads integer; role_name name;
    account_present boolean; id_present boolean; name_present boolean;
BEGIN
    IF kaname.authority_project_create_gen1_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true
       OR current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' OR pg_trigger_depth()<>0
       OR to_regclass('pg_temp.kaname_project_create_command') IS NOT NULL THEN
        RAISE EXCEPTION 'Project.Create needs its enrolled Gen1 executor' USING ERRCODE='42501';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN 16 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 52 AND 4096 THEN
        RAISE EXCEPTION 'Project.Create prewait budget exceeded' USING ERRCODE='54000';
    END IF;
    IF jsonb_typeof(p_project) IS DISTINCT FROM 'object' OR octet_length(p_project::text)>8388608
       OR p_project-ARRAY['id','account_id','name','description','labels']<>'{}'::jsonb
       OR NOT (p_project ?& ARRAY['id','account_id','name','description','labels'])
       OR EXISTS(SELECT FROM jsonb_each(p_project-'labels') e WHERE jsonb_typeof(e.value)<>'string')
       OR pid COLLATE "C" !~ '^prj[a-zA-Z0-9_-]{1,61}$' OR aid COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
       OR p_project->>'name' COLLATE "C" !~ '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$'
       OR length(p_project->>'description')>256 OR jsonb_typeof(p_project->'labels') IS DISTINCT FROM 'object'
       OR kaname.labels_valid(p_project->'labels') IS DISTINCT FROM true
       OR p_actor_type IS NULL OR p_actor_type NOT IN ('user','service_account')
       OR coalesce(p_actor_id,'') COLLATE "C" !~ '^[^:#*[:space:][:cntrl:]]{1,64}$'
       OR coalesce(p_audit,'') COLLATE "C" !~ '^evt_[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{20,30}$' THEN
        RAISE EXCEPTION 'invalid Project.Create command image' USING ERRCODE='22023';
    END IF;
    entry_at:=kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],
        jsonb_build_array(jsonb_build_object('kind','account','id',aid)),
        'resource',p_model,p_catalog,p_projector,'participant',p_population);
    proof:=kaname._authority_project_create_gen1_proof_v1(false);

    -- The project name constraint and the two absent folded tuples are held
    -- by their write-conflicting relation locks. The FK and epoch rows are
    -- acquired here, before the one final decision stamp.
    IF NOT pg_try_advisory_xact_lock(hashtextextended('kaname.resource_registration_writers',0)) THEN
        RAISE EXCEPTION 'Project.Create registration predicate is busy' USING ERRCODE='40001';
    END IF;
    LOCK TABLE ONLY kaname.projects, ONLY kaname.relation_fact IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    LOCK TABLE ONLY kaname.authority_policy_epoch, ONLY kaname.authority_binding_epoch IN EXCLUSIVE MODE NOWAIT;
    LOCK TABLE ONLY kaname.audit_outbox, ONLY kaname.resource_reconcile_outbox,
               ONLY kaname.fga_outbox, ONLY kaname.resource_journal IN ROW EXCLUSIVE MODE NOWAIT;
    PERFORM id FROM ONLY kaname.accounts WHERE id=aid FOR KEY SHARE NOWAIT;
    account_present:=FOUND;
    IF p_actor_type='user' THEN
        PERFORM id FROM ONLY kaname.users WHERE id=p_actor_id FOR SHARE NOWAIT;
    ELSE
        PERFORM id FROM ONLY kaname.service_accounts WHERE id=p_actor_id FOR SHARE NOWAIT;
    END IF;
    PERFORM scope FROM ONLY kaname.authority_binding_epoch WHERE scope IN ('',aid) ORDER BY scope COLLATE "C" FOR UPDATE NOWAIT;
    IF NOT pg_try_advisory_xact_lock(1262569303,hashtext(kaname._authority_crud_unique_key_v3('projects',p_project))) THEN
        RAISE EXCEPTION 'Project.Create unique key is busy' USING ERRCODE='40001';
    END IF;
    id_present:=EXISTS(SELECT FROM ONLY kaname.projects WHERE id=pid);
    name_present:=EXISTS(SELECT FROM ONLY kaname.projects WHERE account_id=aid AND name=p_project->>'name');
    IF EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE object_type='project' AND object_id=pid) THEN
        RAISE EXCEPTION 'Project.Create structural predicate changed' USING ERRCODE='40001';
    END IF;
    rec_id:=nextval('kaname.resource_reconcile_outbox_id_seq');
    IF rec_id<=0 OR NOT pg_try_advisory_xact_lock(1262569298,hashtext(p_audit))
       OR NOT pg_try_advisory_xact_lock(1262569299,hashtext(rec_id::text))
       OR EXISTS(SELECT FROM ONLY kaname.audit_outbox WHERE id=p_audit)
       OR EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox WHERE id=rec_id) THEN
        RAISE EXCEPTION 'Project.Create event time changed' USING ERRCODE='40001';
    END IF;
    image:=p_project||jsonb_build_object('access_labels','{}'::jsonb);
    journal:=jsonb_build_object('resource_kind','project','resource_id',pid,'project_id',kaname.resource_journal_project('project',image),
        'scope',kaname.resource_journal_scope('project',image),'event_type','CREATED','payload',jsonb_build_object('id',pid));
    SELECT jsonb_agg(jsonb_build_object('event_type','fga.tuple.write','payload',jsonb_build_object(
        'user',t->>'User','relation',t->>'Relation','object',t->>'Object')) ORDER BY ordinal)
    INTO STRICT pointers FROM jsonb_array_elements(kaname._authority_crud_structural_v3('project',pid,aid)) WITH ORDINALITY AS v(t,ordinal);
    IF jsonb_array_length(pointers) IS DISTINCT FROM 2 THEN
        RAISE EXCEPTION 'Project.Create structural image differs' USING ERRCODE='42501';
    END IF;
    seq_reads:=kaname._authority_sequence_reserve_v3('resource',jsonb_build_array(
        jsonb_build_object('ordinal',1,'table','resource_journal','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction'),
        jsonb_build_object('ordinal',2,'table','fga_outbox','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction'),
        jsonb_build_object('ordinal',3,'table','fga_outbox','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction')),p_reads-40);
    CREATE TEMP TABLE kaname_project_create_command(
        nonce uuid PRIMARY KEY, account_present boolean NOT NULL, id_present boolean NOT NULL,
        name_present boolean NOT NULL, completed_at timestamptz
    ) ON COMMIT DROP;
    REVOKE ALL ON pg_temp.kaname_project_create_command FROM PUBLIC;
    FOR role_name IN SELECT DISTINCT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee WHERE c.oid='pg_temp.kaname_project_create_command'::regclass AND a.grantee<>c.relowner
    LOOP EXECUTE format('REVOKE ALL ON pg_temp.kaname_project_create_command FROM %I CASCADE',role_name); END LOOP;
    CREATE CONSTRAINT TRIGGER project_create_complete AFTER INSERT ON pg_temp.kaname_project_create_command
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION kaname._authority_project_create_gen1_complete_v1();
    INSERT INTO pg_temp.kaname_project_create_command(nonce,account_present,id_present,name_present)
        VALUES((proof->>'nonce')::uuid,account_present,id_present,name_present);
    PERFORM kaname._authority_sequence_freeze_v3(jsonb_build_object('kind','project.create',
        'state_oid','pg_temp.kaname_project_create_command'::regclass::oid,'project',image,'actor_id',p_actor_id,
        'audit_id',p_audit,'reconcile_id',rec_id,'pointers',pointers,'journal',journal));
    RETURN jsonb_build_object('entry_at',entry_at,'rows',16,'reads',40+seq_reads);
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'Project.Create physical source is changing' USING ERRCODE='40001';
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_project_create_gen1_apply_v1(p_decision timestamptz,p_rows integer,p_reads integer,
    p_runtime oid,p_runtime_name text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $apply$
DECLARE
    proof jsonb; program jsonb; command jsonb; body jsonb; actual jsonb; pointers jsonb; event jsonb; held record;
    aid text; pid text; stamp timestamptz:=transaction_timestamp(); affected integer;
BEGIN
    IF kaname.authority_project_create_gen1_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true OR pg_trigger_depth()<>0 THEN
        RAISE EXCEPTION 'Project.Create executor pair differs' USING ERRCODE='42501';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN 16 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 20 AND 4096 THEN
        RAISE EXCEPTION 'Project.Create body budget exceeded' USING ERRCODE='54000';
    END IF;
    proof:=kaname._authority_project_create_gen1_proof_v1(true);
    program:=kaname._authority_sequence_store_v3();
    command:=program->'frozen';
    IF program->>'family' IS DISTINCT FROM 'resource' OR command->>'kind' IS DISTINCT FROM 'project.create'
       OR program->'selected' IS DISTINCT FROM 'null'::jsonb OR p_decision IS NULL OR NOT isfinite(p_decision)
       OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM p_decision
       OR (program->>'staged_decision_at')::timestamptz IS NULL OR (program->>'staged_decision_at')::timestamptz>=p_decision
       OR NOT EXISTS(SELECT FROM pg_catalog.pg_class WHERE oid=to_regclass('pg_temp.kaname_project_create_command')
           AND oid=(command->>'state_oid')::oid AND relnamespace=pg_my_temp_schema() AND relowner=current_user::regrole
           AND relkind='r' AND relpersistence='t') THEN
        RAISE EXCEPTION 'Project.Create needs its held command and final clock' USING ERRCODE='42501';
    END IF;
    SELECT c.account_present,c.id_present,c.name_present INTO held FROM ONLY pg_temp.kaname_project_create_command c
        WHERE c.nonce=(proof->>'nonce')::uuid AND c.completed_at IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'Project.Create command already consumed' USING ERRCODE='42501';END IF;
    IF NOT held.account_present THEN RAISE EXCEPTION 'project account missing' USING ERRCODE='23503',CONSTRAINT='projects_account_fk';END IF;
    IF held.id_present THEN RAISE EXCEPTION 'project id already exists' USING ERRCODE='23505',CONSTRAINT='projects_pkey';END IF;
    IF held.name_present THEN RAISE EXCEPTION 'project name already exists' USING ERRCODE='23505',CONSTRAINT='projects_account_name_unique';END IF;

    body:=(command->'project')||jsonb_build_object('created_at',p_decision);
    aid:=body->>'account_id';
    pid:=body->>'id';
    pointers:=command->'pointers';
    PERFORM kaname._authority_sequence_bind_v3(jsonb_build_array(
        jsonb_build_object('ordinal',1,'origin',jsonb_build_object('table','projects','operation','INSERT','when','AFTER','old',NULL,'new',body),
                          'row',command->'journal'),
        jsonb_build_object('ordinal',2,'origin',jsonb_build_object('family','project.create','id',pid),'row',pointers->0),
        jsonb_build_object('ordinal',3,'origin',jsonb_build_object('family','project.create','id',pid),'row',pointers->1)),p_decision);
    INSERT INTO kaname.projects AS p(id,account_id,name,description,labels,created_at)
        VALUES(pid,aid,body->>'name',body->>'description',body->'labels',p_decision) RETURNING to_jsonb(p) INTO STRICT actual;
    IF actual IS DISTINCT FROM body THEN RAISE EXCEPTION 'Project.Create inserted image differs' USING ERRCODE='40001';END IF;
    INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload,status,attempts,created_at,next_attempt_at)
        VALUES(command->>'audit_id','iam.project.created',aid,jsonb_build_object(
            'actor',command->>'actor_id','resource_type','project','resource_id',pid,'account_id',aid,'name',body->>'name'),
            'pending',0,stamp,stamp);
    FOR event IN SELECT v.value FROM jsonb_array_elements(pointers) WITH ORDINALITY AS v(value,ordinal) ORDER BY v.ordinal LOOP
        INSERT INTO kaname.fga_outbox(event_type,payload,created_at)
            VALUES(event->>'event_type',event->'payload',stamp);
        IF NOT EXISTS(SELECT FROM ONLY kaname.relation_fact
            WHERE object_type='project' AND object_id=pid AND relation=event#>>'{payload,relation}'
              AND subject=event#>>'{payload,user}' AND condition_name='' AND condition_params='{}'::jsonb) THEN
            RAISE EXCEPTION 'Project.Create structural fact was not folded' USING ERRCODE='42501';
        END IF;
    END LOOP;
    INSERT INTO kaname.resource_reconcile_outbox(id,object_type,object_id,event_type,created_at)
        OVERRIDING SYSTEM VALUE VALUES((command->>'reconcile_id')::bigint,'iam.project',pid,'mirror.upsert',stamp);
    UPDATE ONLY pg_temp.kaname_project_create_command SET completed_at=p_decision
        WHERE nonce=(proof->>'nonce')::uuid AND completed_at IS NULL;
    GET DIAGNOSTICS affected=ROW_COUNT;
    IF affected<>1 THEN RAISE EXCEPTION 'Project.Create completion lifetime differs' USING ERRCODE='42501';END IF;
    PERFORM kaname._authority_sequence_complete_v3();
    RETURN jsonb_build_object('project',actual,'decision_at',p_decision,'rows',16,'reads',20);
END;
$apply$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_project_create_gen1_dependencies_v1(p_executor oid) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $dependencies$
DECLARE root oid:=current_user::regrole;
BEGIN
    RETURN NOT EXISTS(SELECT FROM (VALUES
      ('authority_account_create_ready_v1(oid,text)','938b2e480dd692e7342719ed9ae920b7fcfcb88e56998027fa06d42157eea8cb',
        ARRAY['p_runtime','p_runtime_name']),
      ('authority_personal_bootstrap_ready_v1()','a06e60c9feddbdeafaa9ac1ba4561055030e376966ec843d8d48193a2a655faa',NULL)
    ) expected(signature,digest,args) WHERE NOT EXISTS(
      SELECT FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
      JOIN pg_catalog.pg_language l ON l.oid=p.prolang
      WHERE p.oid=to_regprocedure('kaname.'||expected.signature) AND n.nspname='kaname'
        AND p.proowner=root AND n.nspowner=root AND p.prokind='f' AND l.lanname='plpgsql'
        AND p.prosecdef AND p.provolatile='s' AND p.proparallel='u' AND p.prorettype='boolean'::regtype
        AND NOT(p.proretset OR p.proisstrict OR p.proleakproof)
        AND p.proargnames IS NOT DISTINCT FROM expected.args AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
        AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0
        AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
        AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=expected.digest
        AND has_function_privilege(p_executor,p.oid,'EXECUTE')
        AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc other WHERE other.pronamespace=n.oid
                        AND other.proname=p.proname AND other.oid<>p.oid)
        AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',root))) a
            WHERE a.grantee<>root AND (a.grantee<>p_executor OR a.is_grantable OR a.privilege_type<>'EXECUTE'))))
    AND EXISTS(SELECT FROM pg_catalog.pg_constraint c
        WHERE c.conrelid='kaname.authority_project_create_executor'::regclass
          AND c.confrelid='kaname.authority_account_create_executor'::regclass
          AND c.conname='authority_project_create_executor_account_pair_fk'
          AND c.contype='f' AND c.convalidated AND NOT(c.condeferrable OR c.condeferred)
          AND c.confupdtype='r' AND c.confdeltype='r' AND c.confmatchtype='s'
          AND c.conkey=ARRAY[2,3,4,5]::smallint[] AND c.confkey=ARRAY[2,3,4,5]::smallint[]
          AND (SELECT count(*) FROM pg_catalog.pg_trigger t WHERE t.tgconstraint=c.oid)=4
          AND NOT EXISTS(SELECT FROM pg_catalog.pg_trigger t WHERE t.tgconstraint=c.oid
                         AND (NOT t.tgisinternal OR t.tgenabled<>'O')));
END;
$dependencies$;

CREATE FUNCTION kaname.authority_project_create_gen1_ready_v1(p_runtime oid,p_runtime_name text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE owner_oid oid:=current_user::regrole; seat oid:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
BEGIN
    IF seat IS NULL OR kaname._authority_project_create_gen1_dependencies_v1(seat) IS DISTINCT FROM true THEN
        RETURN false;
    END IF;
    RETURN kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS TRUE
       AND kaname.authority_personal_bootstrap_ready_v1() IS TRUE
       AND EXISTS(SELECT FROM ONLY kaname.authority_project_create_executor e
           WHERE e.singleton AND (e.runtime_oid,e.runtime_name::text,e.executor_oid,e.executor_name)=(p_runtime,p_runtime_name,seat,session_user))
       AND EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_project_create_executor'::regclass
           AND c.relowner=owner_oid AND c.relkind='r' AND c.relpersistence='p' AND NOT(c.relrowsecurity OR c.relforcerowsecurity)
           AND has_table_privilege(p_runtime,c.oid,'SELECT')
           AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE c.oid IN (i.inhparent,i.inhrelid))
           AND NOT EXISTS(SELECT FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attacl IS NOT NULL)
           AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
               WHERE a.grantee<>owner_oid AND (a.grantee<>p_runtime OR a.is_grantable OR a.privilege_type<>'SELECT')))
       AND EXISTS(SELECT FROM pg_catalog.pg_trigger t WHERE t.tgrelid='kaname.projects'::regclass
           AND t.tgname='projects_create_command_guard' AND t.tgfoid='kaname._authority_project_create_gen1_insert_v1()'::regprocedure
           AND t.tgenabled='O' AND t.tgtype=7 AND NOT(t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred)
           AND t.tgnargs=0 AND t.tgqual IS NULL)
       AND NOT has_any_column_privilege(seat,'kaname.projects','INSERT')
       AND has_table_privilege(seat,'kaname.projects','SELECT')
       AND NOT has_table_privilege(seat,'kaname.projects','TRIGGER,TRUNCATE')
       AND has_table_privilege(p_runtime,'kaname.projects','INSERT')
       AND NOT EXISTS(SELECT FROM (VALUES
           ('resource_journal','resource_journal_sequence_no_seq'),('fga_outbox','fga_outbox_id_seq')
       ) w(table_name,sequence_name) WHERE NOT has_table_privilege(seat,to_regclass('kaname.'||w.table_name),'INSERT')
         OR NOT has_sequence_privilege(seat,to_regclass('kaname.'||w.sequence_name),'USAGE,UPDATE'))
       AND NOT EXISTS(SELECT FROM unnest(ARRAY['audit_outbox','resource_reconcile_outbox','relation_fact']) w(table_name)
           WHERE NOT has_table_privilege(p_runtime,to_regclass('kaname.'||w.table_name),'INSERT'))
       AND has_table_privilege(p_runtime,'kaname.relation_fact','UPDATE')
       AND has_sequence_privilege(p_runtime,'kaname.resource_reconcile_outbox_id_seq','USAGE,UPDATE')
       AND kaname._authority_full_contract_storage_v3() IS TRUE
       AND kaname.authority_access_label_storage_valid_v1() IS TRUE
       AND NOT EXISTS(SELECT FROM (VALUES
           ('_authority_project_create_gen1_dependencies_v1(oid)','ba6c1ae20caf67889fdba72f91e8858ffe2ed3c148909a42a9b2477ceb0fc217',false,false,'boolean','s'),
           ('_authority_project_create_gen1_proof_v1(boolean)','0cdf21bb311344ad340ac4ba04678e95171fc07b62fa251ee755792fc52dd857',false,false,'jsonb','v'),
           ('_authority_project_create_gen1_complete_v1()','c61e77a83e5a4aae56c1ccc29197d0d4c9d12ccf68a2a6d07862f7b6a8f5405e',false,true,'trigger','v'),
           ('_authority_project_create_gen1_insert_v1()','8be709a54bde23d91e82ba744b1ec1203be033ccb02b5723b4925f60a29a2c55',false,true,'trigger','v'),
           ('authority_project_create_gen1_prepare_v1(jsonb,text,text,text,text,text,text,jsonb,integer,integer,oid,text)','e76934dca347ff7cf711109e2a12f87cb5203a743d3de599f27680d0f3e7cd91',true,true,'jsonb','v'),
           ('authority_project_create_gen1_apply_v1(timestamptz,integer,integer,oid,text)','c1c1f43d9bb3274bd9655d6c52b89b124fe3b59f027c32e51e66ea43a9043b36',true,true,'jsonb','v')
       ) e(signature,digest,exported,definer,result,volatility) WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_proc p
           WHERE p.oid=to_regprocedure('kaname.'||e.signature) AND p.proowner=owner_oid AND p.prokind='f'
             AND p.prorettype=to_regtype(e.result) AND p.provolatile::text=e.volatility AND p.prosecdef=e.definer AND p.proparallel='u'
             AND NOT(p.proretset OR p.proisstrict OR p.proleakproof) AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
             AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0
             AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
             AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
             AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.digest
             AND has_function_privilege(seat,p.oid,'EXECUTE')=e.exported
             AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc x WHERE x.pronamespace=p.pronamespace AND x.proname=p.proname AND x.oid<>p.oid)
             AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>owner_oid
                 AND (NOT e.exported OR a.grantee<>seat OR a.privilege_type<>'EXECUTE' OR a.is_grantable))));
END;
$ready$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_project_create_gen1_clear_acl_v1() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $acl$
DECLARE grant_row record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    FOR grant_row IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE c.oid='kaname.authority_project_create_executor'::regclass AND a.grantee<>c.relowner
    LOOP EXECUTE format('REVOKE ALL ON TABLE kaname.authority_project_create_executor FROM %s CASCADE',
        CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END);END LOOP;
    FOR grant_row IN SELECT DISTINCT p.oid::regprocedure AS fn,a.grantee,r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE p.pronamespace='kaname'::regnamespace AND
          (starts_with(p.proname::text,'authority_project_create_gen1_') OR starts_with(p.proname::text,'_authority_project_create_gen1_'))
          AND a.grantee<>p.proowner
    LOOP EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',grant_row.fn,
        CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END);END LOOP;
END;
$acl$;

CREATE FUNCTION kaname.authority_project_create_gen1_install_v1(p_runtime regrole,p_executor regrole) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE runtime_login name; executor_login name; fn regprocedure;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    SELECT ordinary.rolname,seat.rolname INTO runtime_login,executor_login FROM ONLY kaname.authority_role_actor_login pair
        JOIN pg_catalog.pg_roles ordinary ON (ordinary.oid,ordinary.rolname)=(pair.runtime_oid,pair.runtime_name)
        JOIN pg_catalog.pg_roles seat ON (seat.oid,seat.rolname)=(pair.role_oid,pair.role_name)
        WHERE pair.singleton AND (pair.runtime_oid,pair.role_oid)=(p_runtime::oid,p_executor::oid)
          AND kaname._authority_role_actor_ordinary_login_v1(p_runtime::oid)
          AND kaname._authority_role_actor_ordinary_login_v1(p_executor::oid)
          AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=seat.oid)
          AND NOT has_any_column_privilege(seat.oid,'kaname.projects','INSERT');
    IF NOT FOUND THEN RAISE EXCEPTION 'Project.Create needs a restricted enrolled pair' USING ERRCODE='42501';END IF;
    IF NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
        WHERE c.singleton AND c.required_contract=1 AND c.staged_contract=1)
       OR NOT EXISTS(SELECT FROM kaname.authority_protocol_read_bundle())
       OR kaname._authority_account_create_pair_v1(p_runtime::oid,runtime_login::text,p_executor::oid) IS DISTINCT FROM true
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_account_create_executor e WHERE e.singleton
           AND (e.runtime_oid,e.runtime_name,e.executor_oid,e.executor_name)
               =(p_runtime::oid,runtime_login,p_executor::oid,executor_login))
       OR kaname._authority_project_create_gen1_dependencies_v1(p_executor::oid) IS DISTINCT FROM true
       OR NOT has_table_privilege(p_runtime::oid,'kaname.authority_account_create_executor','SELECT')
       OR EXISTS(SELECT FROM (VALUES
           (p_executor::oid,'kaname.authority_account_create_ready_v1(oid,text)'),
           (p_executor::oid,'kaname.authority_personal_bootstrap_ready_v1()'),
           (p_executor::oid,'kaname.authority_personal_bootstrap_ticket_issue_v1(text,text)'),
           (p_runtime::oid,'kaname.authority_personal_bootstrap_prepare_v1(uuid,text,jsonb,text)'),
           (p_runtime::oid,'kaname.authority_personal_bootstrap_clock_v1(uuid)'),
           (p_runtime::oid,'kaname.authority_personal_bootstrap_accept_v1(uuid,bytea)')
       ) port(login,signature) WHERE NOT has_function_privilege(port.login,port.signature,'EXECUTE')) THEN
        RAISE EXCEPTION 'Project.Create requires Account.Create and Personal enrollment for the same Gen1 LOGIN pair'
            USING ERRCODE='42501';
    END IF;
    PERFORM kaname._authority_project_create_gen1_clear_acl_v1();
    INSERT INTO kaname.authority_project_create_executor AS e VALUES(true,p_runtime::oid,runtime_login,p_executor::oid,executor_login)
        ON CONFLICT(singleton) DO UPDATE SET runtime_oid=EXCLUDED.runtime_oid,runtime_name=EXCLUDED.runtime_name,
            executor_oid=EXCLUDED.executor_oid,executor_name=EXCLUDED.executor_name;
    EXECUTE format('GRANT SELECT ON TABLE kaname.authority_project_create_executor TO %I',runtime_login);
    FOREACH fn IN ARRAY ARRAY['kaname.authority_project_create_gen1_ready_v1(oid,text)'::regprocedure,
        'kaname.authority_project_create_gen1_prepare_v1(jsonb,text,text,text,text,text,text,jsonb,integer,integer,oid,text)'::regprocedure,
        'kaname.authority_project_create_gen1_apply_v1(timestamptz,integer,integer,oid,text)'::regprocedure]
    LOOP EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,executor_login);END LOOP;
END;
$install$;

CREATE FUNCTION kaname.authority_project_create_gen1_uninstall_v1() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $uninstall$
BEGIN
    PERFORM kaname._authority_project_create_gen1_clear_acl_v1();
    DELETE FROM ONLY kaname.authority_project_create_executor WHERE singleton;
END;
$uninstall$;
-- +goose StatementEnd

SELECT kaname._authority_project_create_gen1_clear_acl_v1();

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $enrollment$
BEGIN
    IF EXISTS(SELECT FROM ONLY kaname.authority_project_create_executor WHERE singleton) THEN
        RAISE EXCEPTION 'deactivate Project.Create before removing its executor contract' USING ERRCODE='55000';
    END IF;
END;
$enrollment$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_project_create_gen1_uninstall_v1();
DROP FUNCTION kaname.authority_project_create_gen1_install_v1(regrole,regrole);
DROP FUNCTION kaname._authority_project_create_gen1_clear_acl_v1();
DROP FUNCTION kaname.authority_project_create_gen1_ready_v1(oid,text);
DROP FUNCTION kaname._authority_project_create_gen1_dependencies_v1(oid);
DROP FUNCTION kaname.authority_project_create_gen1_apply_v1(timestamptz,integer,integer,oid,text);
DROP FUNCTION kaname.authority_project_create_gen1_prepare_v1(jsonb,text,text,text,text,text,text,jsonb,integer,integer,oid,text);
DROP TRIGGER projects_create_command_guard ON kaname.projects;
DROP FUNCTION kaname._authority_project_create_gen1_insert_v1();
DROP FUNCTION kaname._authority_project_create_gen1_complete_v1();
DROP FUNCTION kaname._authority_project_create_gen1_proof_v1(boolean);
DROP TABLE kaname.authority_project_create_executor;
ALTER TABLE ONLY kaname.authority_account_create_executor
    DROP CONSTRAINT authority_account_create_executor_login_pair_key;
