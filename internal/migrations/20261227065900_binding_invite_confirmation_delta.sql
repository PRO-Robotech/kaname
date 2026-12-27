-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-binding-invite-confirmation.md

-- One committed invitation confirmation may change two existing epoch
-- entries and create a third. Keep v3 for the previous application image.
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
CREATE TABLE kaname_reconcile.binding_invite_confirmation_delta (
    slot integer PRIMARY KEY CHECK (slot BETWEEN 0 AND 4095),
    generation text NOT NULL CHECK (generation <> ''),
    event_xid xid8 NOT NULL CHECK (slot=mod(event_xid::text::numeric,4096)::integer),
    previous_revision bigint NOT NULL CHECK (previous_revision>=0),
    revision bigint NOT NULL CHECK (revision-previous_revision=2),
    home_generation text NOT NULL CHECK (home_generation <> ''),
    home_previous_revision bigint NOT NULL CHECK (home_previous_revision>=0),
    home_revision bigint NOT NULL CHECK (home_revision-home_previous_revision=1),
    account_revision bigint NOT NULL CHECK (account_revision=10),
    -- Subject, personal account, project, the two self-bindings, home, membership.
    keys text[] NOT NULL CHECK (array_ndims(keys)=1 AND array_lower(keys,1)=1 AND cardinality(keys)=7
        AND array_position(keys,NULL) IS NULL AND NOT (''=ANY(keys)))
);
CREATE INDEX binding_invite_confirmation_delta_range
    ON kaname_reconcile.binding_invite_confirmation_delta(generation,revision);

-- An application-created table with this name is never evidence.
CREATE FUNCTION kaname._authority_binding_invite_confirmation_stage_v1() RETURNS regclass
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $stage$
    SELECT c.oid::regclass FROM pg_class c
    WHERE c.oid=to_regclass('pg_temp.kaname_invite_confirmation_epoch')
      AND c.relowner=current_user::regrole AND c.relnamespace=pg_my_temp_schema()
      AND c.relkind='r' AND c.relpersistence='t'
      AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhasrules OR c.relispartition)
      AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN (i.inhparent,i.inhrelid))
      AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
      AND NOT EXISTS(SELECT FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attacl IS NOT NULL)
$stage$;

-- PostgreSQL orders triggers of the same kind by name. This observer uses
-- the server's transition tables immediately before the existing epoch bump.
-- It does no catalog work, allocation or epoch read for ordinary ACTIVE
-- updates or for statements without the exact one-user PENDING shape.
CREATE FUNCTION kaname._authority_binding_invite_confirmation_capture_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $capture$
DECLARE
    before_user jsonb;
    after_user jsonb;
    proof jsonb;
    personal jsonb;
    intent jsonb;
    attempt xid8;
    origin numeric;
    root record;
    home record;
    member record;
    stage record;
    ids text[];
    grantee record;
BEGIN
    IF TG_RELID IS DISTINCT FROM 'kaname.users'::regclass OR TG_NAME<>'binding_epoch_invite_capture'
       OR TG_WHEN<>'AFTER' OR TG_LEVEL<>'STATEMENT' OR TG_OP<>'UPDATE'
       OR pg_trigger_depth()<>1 OR current_setting('transaction_isolation')<>'read committed' THEN
        RETURN NULL;
    END IF;
    SELECT to_jsonb(o),to_jsonb(n) INTO before_user,after_user
    FROM (SELECT * FROM invite_epoch_old LIMIT 1) o
    CROSS JOIN (SELECT * FROM invite_epoch_new LIMIT 1) n
    WHERE o.invite_status='PENDING' AND n.invite_status IN ('PENDING','ACTIVE')
      AND o.id=n.id AND n.id<>'' AND o.account_id=n.account_id AND n.account_id<>''
      AND n.email IS NOT NULL AND isfinite(n.email_verified_at);
    IF NOT FOUND OR EXISTS(SELECT FROM invite_epoch_old LIMIT 1 OFFSET 1)
                 OR EXISTS(SELECT FROM invite_epoch_new LIMIT 1 OFFSET 1) THEN
        RETURN NULL;
    END IF;

    IF after_user->>'invite_status'='PENDING' THEN
        -- A recent preceding xmin excludes an earlier write by this
        -- transaction or one of its subtransactions. Old or ambiguous
        -- wraparound provenance simply excludes the optimization.
        IF before_user->>'email_verified_at' IS NOT NULL
           OR before_user-'email_verified_at' IS DISTINCT FROM after_user-'email_verified_at'
           OR before_user->>'external_id' IS DISTINCT FROM ''
           OR before_user->>'admission_carrier' IS DISTINCT FROM ''
           OR before_user->>'invited_by'='' THEN
            RETURN NULL;
        END IF;
    ELSE
        IF before_user->>'external_id' IS DISTINCT FROM ''
           OR before_user->>'admission_carrier' IS DISTINCT FROM ''
           OR before_user->>'expected_login_kind' IS NOT NULL
           OR after_user->>'expected_login_kind' IS DISTINCT FROM 'password'
           OR after_user->>'admission_carrier' IS DISTINCT FROM lower(after_user->>'email')
           OR before_user->>'recovery_path_opened_at' IS NOT NULL
           OR before_user->>'email_verified_at' IS NULL
           OR before_user-ARRAY['invite_status','external_id','admission_carrier','expected_login_kind']
              IS DISTINCT FROM after_user-ARRAY['invite_status','external_id','admission_carrier','expected_login_kind'] THEN
            RETURN NULL;
        END IF;
    END IF;

    proof:=kaname.authority_protocol_attestation();
    attempt:=pg_current_xact_id_if_assigned();
    IF proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'purpose' IS DISTINCT FROM 'participant'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '1'
       OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'typed'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'false' OR current_setting('role')<>'none'
       OR attempt IS NULL OR proof->>'transaction_id' IS DISTINCT FROM attempt::text THEN
        RETURN NULL;
    END IF;
    origin:=mod(attempt::text::numeric,4294967296);
    SELECT e.revision,e.generation,e.xmin::text::numeric AS xmin INTO root
    FROM ONLY kaname.authority_binding_epoch e WHERE e.scope='';
    IF NOT FOUND THEN RETURN NULL; END IF;

    IF after_user->>'invite_status'='PENDING' THEN
        IF to_regclass('pg_temp.kaname_invite_confirmation_epoch') IS NOT NULL
           OR mod(origin-root.xmin+4294967296,4294967296) NOT BETWEEN 1 AND 2147483647 THEN
            RETURN NULL;
        END IF;
        SELECT e.revision,e.generation,e.xmin::text::numeric AS xmin INTO home
        FROM ONLY kaname.authority_binding_epoch e WHERE e.scope=before_user->>'account_id';
        IF NOT FOUND OR mod(origin-home.xmin+4294967296,4294967296) NOT BETWEEN 1 AND 2147483647 THEN
            RETURN NULL;
        END IF;
        -- Service invitations keep their historical origin separately.
        -- Missing inviter fields alone cannot prove that origin.
        SELECT m.id INTO member FROM ONLY kaname.memberships m
        WHERE m.user_id=before_user->>'id' AND m.account_id=before_user->>'account_id'
          AND m.state='PENDING' AND m.invited_by IS NOT DISTINCT FROM (before_user->>'invited_by')
          AND (m.invited_by IS NOT NULL OR EXISTS (
              SELECT FROM ONLY kaname.authority_invite_service_origin o
              WHERE o.recipient=m.user_id AND o.original_account=m.account_id
          ));
        IF NOT FOUND THEN RETURN NULL; END IF;

        CREATE TEMP TABLE pg_temp.kaname_invite_confirmation_epoch (
            singleton boolean PRIMARY KEY CHECK(singleton),
            event_xid xid8 NOT NULL,
            root_generation text NOT NULL,
            root_before bigint NOT NULL,
            user_id text NOT NULL,
            home_id text NOT NULL,
            home_generation text NOT NULL,
            home_before bigint NOT NULL,
            member_id text NOT NULL,
            keys text[]
        ) ON COMMIT DROP;
        REVOKE ALL ON TABLE pg_temp.kaname_invite_confirmation_epoch FROM PUBLIC;
        FOR grantee IN SELECT DISTINCT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
            JOIN pg_roles r ON r.oid=a.grantee
            WHERE c.oid='pg_temp.kaname_invite_confirmation_epoch'::regclass AND a.grantee<>c.relowner
        LOOP
            EXECUTE format('REVOKE ALL ON TABLE pg_temp.kaname_invite_confirmation_epoch FROM %I CASCADE',grantee.rolname);
        END LOOP;
        INSERT INTO pg_temp.kaname_invite_confirmation_epoch
        VALUES(true,attempt,root.generation,root.revision,before_user->>'id',before_user->>'account_id',
            home.generation,home.revision,member.id,NULL);
        RETURN NULL;
    END IF;

    IF kaname._authority_binding_invite_confirmation_stage_v1() IS NULL THEN RETURN NULL; END IF;
    SELECT * INTO STRICT stage FROM ONLY pg_temp.kaname_invite_confirmation_epoch;
    IF stage.keys IS NOT NULL OR stage.event_xid<>attempt OR stage.user_id<>before_user->>'id'
       OR stage.home_id<>before_user->>'account_id' OR stage.root_generation<>root.generation
       OR root.revision-stage.root_before<>1 OR root.xmin<>origin THEN
        RETURN NULL;
    END IF;

    personal:=kaname._authority_personal_bootstrap_state_v1();
    intent:=personal->'intent';
    IF personal->>'phase' IS DISTINCT FROM 'authorized' OR personal->>'branch' IS DISTINCT FROM 'verification'
       OR intent->'Fresh' IS DISTINCT FROM 'false'::jsonb OR personal->'old_user' IS DISTINCT FROM before_user
       OR intent->>'ExternalID' IS DISTINCT FROM after_user->>'external_id'
       OR intent->>'UserID' IS DISTINCT FROM stage.user_id OR intent->>'PreviousAccount' IS DISTINCT FROM stage.home_id
       OR jsonb_array_length(personal->'old_members') IS DISTINCT FROM 1
       OR personal#>>'{old_members,0,id}' IS DISTINCT FROM stage.member_id
       OR personal#>>'{old_members,0,account_id}' IS DISTINCT FROM stage.home_id
       OR personal#>>'{old_members,0,state}' IS DISTINCT FROM 'PENDING'
       OR NOT EXISTS (
           SELECT FROM ONLY kaname.memberships m JOIN ONLY kaname.authority_binding_epoch e ON e.scope=m.account_id
           WHERE m.id=stage.member_id AND m.user_id=stage.user_id AND m.account_id=stage.home_id
             AND m.state='ACTIVE' AND m.xmin::text::numeric=origin
             AND (to_jsonb(m)-ARRAY['state','updated_at'])=((personal#>'{old_members,0}')-ARRAY['state','updated_at'])
             AND e.generation=stage.home_generation AND e.revision-stage.home_before=1 AND e.xmin::text::numeric=origin
       ) THEN
        RETURN NULL;
    END IF;
    ids:=ARRAY[stage.user_id,intent->>'AccountID',intent->>'ProjectID',intent->>'OwnerBindingID',
               intent->>'ProjectBindingID',stage.home_id,stage.member_id];
    IF EXISTS(SELECT FROM unnest(ids) k WHERE coalesce(k,'')='')
       OR (SELECT count(DISTINCT k COLLATE "C") FROM unnest(ids) k)<>7 THEN
        RETURN NULL;
    END IF;
    UPDATE ONLY pg_temp.kaname_invite_confirmation_epoch SET keys=ids WHERE singleton;
    RETURN NULL;
END;
$capture$;

-- Pinned writer shape and existing indexed reverse lookups. The verifier
-- should independently pin this producer, its triggers and journal layout.
CREATE FUNCTION kaname._authority_binding_invite_confirmation_sources_v1() RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $sources$
    SELECT NOT EXISTS(
        SELECT FROM (VALUES
          ('kaname.authority_binding_epoch_changed()','72735b93407019d0de1de3eb333f73ca1f8b196c1c2e4d1e515ed2b13d62cffa',true),
          ('kaname._authority_binding_root_update_v1()','af75ef3f10a02552684ed8265d567dcabb6d7da074429c7907644900a948dc92',true),
          ('kaname.authority_binding_epoch_scope(text,jsonb)','ae4b14d1640a4473eb8852512b1722b6439a178b2f1fde5fdc76dcc637e2fb30',true),
          ('kaname.authority_protocol_row_account(text,jsonb)','36453c01ccca68634dcf0aac077f00cb17a82cb6fe9bb2406ac633380c4b4a9e',true),
          ('kaname.membership_mirror_from_user()','d763127654c0d5852aee7f86d8c5f5ea4fa89464c7f1e3c7df9efbace4e6c405',false),
          ('kaname._authority_personal_bootstrap_deferred_v1()','5c364d12be9e9cb92d8c1c0e506e4d958691cae4647472f537bbdec35fae8e4b',true)
        ) expected(signature,body,definer)
        WHERE NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure(expected.signature)
          AND p.proowner=current_user::regrole AND p.prosecdef=expected.definer AND p.prokind='f'
          AND (NOT expected.definer OR p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])
          AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=expected.body)
    ) AND (SELECT count(*)=2 FROM pg_trigger t
        WHERE t.tgrelid IN ('kaname.users'::regclass,'kaname.memberships'::regclass)
          AND t.tgname='binding_epoch_update' AND t.tgenabled='O' AND t.tgtype=16
          AND t.tgfoid='kaname.authority_binding_epoch_changed()'::regprocedure
          AND t.tgoldtable='old_epoch_rows' AND t.tgnewtable='new_epoch_rows'
          AND t.tgattr=''::int2vector AND t.tgconstraint=0 AND t.tgnargs=0 AND t.tgqual IS NULL
          AND NOT(t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred)
    ) AND EXISTS(SELECT FROM pg_trigger t
        WHERE t.tgrelid='kaname.users'::regclass AND t.tgname='membership_mirrors_user_row'
          AND t.tgfoid='kaname.membership_mirror_from_user()'::regprocedure
          AND t.tgtype=21 AND t.tgenabled='O' AND t.tgqual IS NULL AND t.tgconstraint=0
          AND NOT (t.tgdeferrable OR t.tginitdeferred OR t.tgisinternal) AND t.tgnargs=0
          AND (SELECT array_agg(a.attname::text ORDER BY k.n) FROM unnest(t.tgattr) WITH ORDINALITY k(attnum,n)
               JOIN pg_attribute a ON a.attrelid=t.tgrelid AND a.attnum=k.attnum AND NOT a.attisdropped)
              =ARRAY['account_id','invite_status','invited_by']
    ) AND NOT EXISTS(SELECT FROM pg_trigger t
        WHERE t.tgrelid='kaname.users'::regclass AND t.tgtype=16 AND t.tgenabled IN ('O','A')
          AND t.tgname::text COLLATE "C" > 'binding_epoch_invite_capture'
          AND t.tgname::text COLLATE "C" < 'binding_epoch_update'
    ) AND EXISTS(SELECT FROM pg_trigger t
        WHERE t.tgrelid='kaname.authority_binding_epoch'::regclass AND t.tgname='binding_ordinary_root_update'
          AND t.tgfoid='kaname._authority_binding_root_update_v1()'::regprocedure
          AND t.tgenabled='A' AND t.tgtype=19 AND t.tgattr=''::int2vector
          AND t.tgconstraint=0 AND t.tgnargs=0 AND t.tgqual IS NULL
          AND NOT(t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred)
    ) AND (SELECT count(*)=5 FROM (VALUES
          ('relation_fact_by_subject','relation_fact',ARRAY['subject','relation']),
          ('binding_account_create_pointer_subject','resource_registration_pointer',ARRAY['subject']),
          ('binding_account_create_mirror_parent','resource_mirror',ARRAY['parent_account_id']),
          ('resource_mirror_parent_project_idx','resource_mirror',ARRAY['parent_project_id']),
          ('resource_parent_edge_by_parent','resource_parent_edge',ARRAY['parent_type','parent_id'])
        ) need(index_name,relation_name,columns)
        JOIN pg_class c ON c.relnamespace='kaname'::regnamespace AND c.relname=need.index_name
        JOIN pg_index i ON i.indexrelid=c.oid
        JOIN pg_class parent ON parent.oid=i.indrelid
        JOIN pg_am am ON am.oid=c.relam
        WHERE am.amname='btree' AND c.relkind='i' AND i.indisvalid AND i.indisready AND i.indislive
          AND i.indexprs IS NULL AND i.indpred IS NULL AND i.indnkeyatts=i.indnatts
          AND parent.relnamespace=c.relnamespace AND parent.relname=need.relation_name
          AND need.columns=ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n)
            JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum AND NOT a.attisdropped
            JOIN pg_opclass op ON op.oid=i.indclass[k.n::integer-1]
            WHERE a.attcollation=i.indcollation[k.n::integer-1]
              AND op.opcdefault AND op.opcmethod=c.relam AND op.opcintype=a.atttypid
            ORDER BY k.n)
    )
$sources$;

-- This trigger runs only on a new scope. The personal completion event is
-- queued before creation of that scope. Immediate or reordered completion
-- can forfeit evidence, and never certifies an incomplete ceremony.
CREATE FUNCTION kaname._authority_binding_record_invite_confirmation_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $record$
DECLARE
    stage record;
    personal jsonb;
    attempt xid8;
    origin xid;
    position integer;
    coords text[];
BEGIN
    IF TG_RELID IS DISTINCT FROM 'kaname.authority_binding_epoch'::regclass OR TG_NAME<>'binding_invite_confirmation_delta'
       OR TG_WHEN<>'AFTER' OR TG_LEVEL<>'ROW' OR TG_OP<>'INSERT'
       OR NEW.scope='' OR NEW.revision<>1
       OR to_regclass('pg_temp.kaname_invite_confirmation_epoch') IS NULL
       OR kaname._authority_binding_invite_confirmation_stage_v1() IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT * INTO STRICT stage FROM ONLY pg_temp.kaname_invite_confirmation_epoch;
    attempt:=pg_current_xact_id_if_assigned();
    IF stage.keys IS NULL OR NEW.scope<>stage.keys[2] OR attempt IS DISTINCT FROM stage.event_xid
       OR NEW.generation<>attempt::text OR current_setting('transaction_isolation')<>'read committed' THEN
        RETURN NULL;
    END IF;
    personal:=kaname._authority_personal_bootstrap_state_v1();
    IF personal->>'phase' IS DISTINCT FROM 'completed' OR personal->>'branch' IS DISTINCT FROM 'verification'
       OR personal#>'{intent,Fresh}' IS DISTINCT FROM 'false'::jsonb
       OR ARRAY[personal#>>'{intent,UserID}',personal#>>'{intent,AccountID}',personal#>>'{intent,ProjectID}',
                personal#>>'{intent,OwnerBindingID}',personal#>>'{intent,ProjectBindingID}',personal#>>'{intent,PreviousAccount}']
           IS DISTINCT FROM stage.keys[1:6]
       OR NOT kaname._authority_binding_invite_confirmation_sources_v1() THEN
        RETURN NULL;
    END IF;

    origin:=mod(attempt::text::numeric,4294967296)::text::xid;
    IF NOT EXISTS(
        SELECT FROM ONLY kaname.authority_binding_epoch root
        JOIN ONLY kaname.authority_binding_epoch home ON home.scope=stage.home_id
        JOIN ONLY kaname.authority_binding_epoch born ON born.scope=NEW.scope
        JOIN ONLY kaname.accounts a ON a.id=born.scope AND a.owner_user_id=stage.user_id AND a.xmin=origin
        JOIN ONLY kaname.projects p ON p.id=stage.keys[3] AND p.account_id=a.id AND p.name='default' AND p.xmin=origin
        JOIN ONLY kaname.users u ON u.id=stage.user_id AND u.account_id=home.scope AND u.xmin=origin
          AND u.invite_status='ACTIVE' AND isfinite(u.email_verified_at)
        WHERE root.scope='' AND root.generation=stage.root_generation AND root.revision-stage.root_before=2
          AND root.xmin=origin AND home.generation=stage.home_generation AND home.revision-stage.home_before=1
          AND home.xmin=origin AND born.generation=attempt::text AND born.revision=10 AND born.xmin=origin
    ) THEN
        RETURN NULL;
    END IF;

    coords:=ARRAY['account:'||stage.keys[2],'project:'||stage.keys[3],
                  'iam_access_binding:'||stage.keys[4],'iam_access_binding:'||stage.keys[5],
                  'account:'||stage.keys[2]||'#service_account_creator'];
    IF (SELECT count(*)=4 AND bool_and(f.xmin=origin AND f.condition_name='' AND f.condition_params='{}'::jsonb
           AND (f.subject,f.relation,f.object_type,f.object_id) IN (
             (coords[1],'account','iam_user',stage.user_id),
             (coords[1],'account','project',stage.keys[3]),
             (coords[1],'account','iam_access_binding',stage.keys[4]),
             (coords[2],'project','iam_access_binding',stage.keys[5])))
        FROM (SELECT f.xmin,f.subject,f.relation,f.object_type,f.object_id,f.condition_name,f.condition_params
              FROM ONLY kaname.relation_fact f WHERE f.subject=ANY(coords) LIMIT 5) f)
       IS DISTINCT FROM true
       OR EXISTS(SELECT FROM ONLY kaname.resource_registration_pointer WHERE subject=ANY(coords))
       OR EXISTS(SELECT FROM ONLY kaname.resource_mirror WHERE parent_account_id=stage.keys[2])
       OR EXISTS(SELECT FROM ONLY kaname.resource_mirror WHERE parent_project_id=stage.keys[3])
       OR EXISTS(SELECT FROM ONLY kaname.resource_parent_edge e WHERE (e.parent_type,e.parent_id) IN (
           ('account',stage.keys[2]),('project',stage.keys[3]),('iam_access_binding',stage.keys[4]),
           ('iam_access_binding',stage.keys[5]))) THEN
        RETURN NULL;
    END IF;

    position:=mod(attempt::text::numeric,4096)::integer;
    IF NOT pg_try_advisory_xact_lock(1262569347,position) THEN RETURN NULL; END IF;
    BEGIN
        LOCK TABLE ONLY kaname_reconcile.binding_invite_confirmation_delta IN ROW EXCLUSIVE MODE NOWAIT;
    EXCEPTION WHEN lock_not_available OR undefined_table THEN
        RETURN NULL;
    END;
    IF NOT EXISTS(
        SELECT FROM pg_class c JOIN pg_constraint k ON k.conrelid=c.oid
        JOIN pg_index i ON i.indexrelid=k.conindid
        JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=i.indkey[0]
        WHERE c.oid='kaname_reconcile.binding_invite_confirmation_delta'::regclass
          AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
          AND NOT(c.relrowsecurity OR c.relforcerowsecurity OR c.relhasrules OR c.relispartition)
          AND k.contype='p' AND NOT k.condeferrable AND k.convalidated AND k.conkey=ARRAY[a.attnum]
          AND i.indisvalid AND i.indisready AND i.indislive AND i.indimmediate AND i.indisunique
          AND i.indnatts=1 AND i.indnkeyatts=1 AND i.indexprs IS NULL AND i.indpred IS NULL
          AND a.attname='slot' AND NOT a.attisdropped AND a.atttypid='integer'::regtype
          AND NOT EXISTS(SELECT FROM pg_inherits v WHERE c.oid IN (v.inhparent,v.inhrelid))
          AND NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid=c.oid)
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) acl WHERE acl.grantee<>c.relowner)
          AND NOT EXISTS(SELECT FROM pg_attribute col WHERE col.attrelid=c.oid AND col.attacl IS NOT NULL)
    ) THEN
        RETURN NULL;
    END IF;
    BEGIN
        PERFORM 1 FROM ONLY kaname_reconcile.binding_invite_confirmation_delta d
          WHERE d.slot=position FOR NO KEY UPDATE NOWAIT;
    EXCEPTION WHEN lock_not_available THEN
        RETURN NULL;
    END;

    -- All supported producers own the slot advisory lock. Only the optional
    -- locks use a subtransaction; the journal row keeps the top-level xmin.
    UPDATE ONLY kaname_reconcile.binding_invite_confirmation_delta d
       SET generation=stage.root_generation,event_xid=attempt,previous_revision=stage.root_before,
           revision=stage.root_before+2,home_generation=stage.home_generation,home_previous_revision=stage.home_before,
           home_revision=stage.home_before+1,account_revision=10,keys=stage.keys
       WHERE d.slot=position AND (d.event_xid<attempt
          OR d.xmin<>mod(d.event_xid::text::numeric,4294967296)::text::xid
          OR d.event_xid>=pg_snapshot_xmax(pg_current_snapshot()));
    IF NOT FOUND AND NOT EXISTS(
        SELECT FROM ONLY kaname_reconcile.binding_invite_confirmation_delta d WHERE d.slot=position
    ) THEN
        INSERT INTO kaname_reconcile.binding_invite_confirmation_delta
        VALUES(position,stage.root_generation,attempt,stage.root_before,stage.root_before+2,
               stage.home_generation,stage.home_before,stage.home_before+1,10,stage.keys);
    END IF;
    RETURN NULL;
END;
$record$;

REVOKE ALL ON TABLE kaname_reconcile.binding_invite_confirmation_delta FROM PUBLIC;
REVOKE ALL ON FUNCTION kaname._authority_binding_invite_confirmation_stage_v1(),
    kaname._authority_binding_invite_confirmation_capture_v1(),
    kaname._authority_binding_invite_confirmation_sources_v1(),
    kaname._authority_binding_record_invite_confirmation_v1() FROM PUBLIC;
-- Keep the optional relation out of the main query plan. Even LIMIT 0
-- acquires an AccessShareLock on tables mentioned in the outer statement.
CREATE FUNCTION kaname._authority_binding_invite_confirmation_history_v1(
    p_root text,p_lower bigint,p_upper bigint,p_held pg_snapshot,p_observed pg_snapshot,p_limit bigint)
RETURNS TABLE(event_xid xid8,previous_revision bigint,revision bigint,home_generation text,
              home_previous_revision bigint,home_revision bigint,account_revision bigint,keys text[])
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $history_rows$
BEGIN
    -- This statement is only planned when the ordinary journals leave a gap.
    -- The caller has already pinned the relation without waiting. Stay on
    -- the caller's MVCC snapshot and enforce the limit inside the SRF.
    IF p_limit IS NULL OR p_limit<=0 THEN RETURN; END IF;
    RETURN QUERY
        SELECT d.event_xid,d.previous_revision,d.revision,d.home_generation,d.home_previous_revision,
               d.home_revision,d.account_revision,d.keys
        FROM ONLY kaname_reconcile.binding_invite_confirmation_delta d
        WHERE d.generation=p_root AND d.revision>p_lower AND d.revision<=p_upper
          AND d.previous_revision>=p_lower AND d.revision-d.previous_revision=2
          AND d.home_previous_revision>=0 AND d.home_revision-d.home_previous_revision=1 AND d.account_revision=10
          AND d.slot=mod(d.event_xid::text::numeric,4096)::integer
          AND d.event_xid>=pg_snapshot_xmin(p_held) AND d.event_xid<pg_snapshot_xmax(p_observed)
          AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid
          AND NOT pg_visible_in_snapshot(d.event_xid,p_held) AND pg_visible_in_snapshot(d.event_xid,p_observed)
        LIMIT p_limit;
END;
$history_rows$;
REVOKE ALL ON FUNCTION kaname._authority_binding_invite_confirmation_history_v1(text,bigint,bigint,pg_snapshot,pg_snapshot,bigint) FROM PUBLIC;

DO $acl$
DECLARE grantee record;
BEGIN
    FOR grantee IN
        SELECT DISTINCT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee
        WHERE c.oid='kaname_reconcile.binding_invite_confirmation_delta'::regclass AND a.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE kaname_reconcile.binding_invite_confirmation_delta FROM %I CASCADE',grantee.rolname);
    END LOOP;
    FOR grantee IN
        SELECT p.oid::regprocedure AS signature,r.rolname
        FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a JOIN pg_roles r ON r.oid=a.grantee
        WHERE p.oid IN (
            'kaname._authority_binding_invite_confirmation_history_v1(text,bigint,bigint,pg_snapshot,pg_snapshot,bigint)'::regprocedure,
            'kaname._authority_binding_invite_confirmation_stage_v1()'::regprocedure,
            'kaname._authority_binding_invite_confirmation_capture_v1()'::regprocedure,
            'kaname._authority_binding_invite_confirmation_sources_v1()'::regprocedure,
            'kaname._authority_binding_record_invite_confirmation_v1()'::regprocedure)
          AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I CASCADE',grantee.signature,grantee.rolname);
    END LOOP;
END;
$acl$;

CREATE TRIGGER binding_epoch_invite_capture AFTER UPDATE ON kaname.users
REFERENCING OLD TABLE AS invite_epoch_old NEW TABLE AS invite_epoch_new FOR EACH STATEMENT
EXECUTE FUNCTION kaname._authority_binding_invite_confirmation_capture_v1();

CREATE CONSTRAINT TRIGGER binding_invite_confirmation_delta AFTER INSERT ON kaname.authority_binding_epoch
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
WHEN (NEW.scope<>'' AND NEW.revision=1 AND pg_catalog.to_regclass('pg_temp.kaname_invite_confirmation_epoch') IS NOT NULL)
EXECUTE FUNCTION kaname._authority_binding_record_invite_confirmation_v1();
ALTER TABLE ONLY kaname.authority_binding_epoch ENABLE ALWAYS TRIGGER binding_invite_confirmation_delta;

CREATE FUNCTION kaname._authority_binding_invite_confirmation_reader_ready_v1(pin_sources boolean) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $ready$
BEGIN
    -- Only a residual invitation interval requires the two trigger sources.
    -- Read-only installation checks inspect the catalog without taking write locks.
    IF pin_sources THEN
        BEGIN
            LOCK TABLE ONLY kaname_reconcile.binding_invite_confirmation_delta IN ROW SHARE MODE NOWAIT;
            LOCK TABLE ONLY kaname.users, ONLY kaname.memberships IN ROW EXCLUSIVE MODE NOWAIT;
        EXCEPTION WHEN lock_not_available OR undefined_table THEN
            RETURN false;
        END;
    END IF;
    RETURN EXISTS(
        SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE c.oid=to_regclass('kaname_reconcile.binding_invite_confirmation_delta')
          AND c.relowner=current_user::regrole AND n.nspowner=c.relowner
          AND c.relkind='r' AND c.relpersistence='p'
          AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhasrules OR c.relispartition)
          AND NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid=c.oid)
          AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN (i.inhparent,i.inhrelid))
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
          AND NOT EXISTS(SELECT FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attacl IS NOT NULL)
    ) AND (SELECT count(*)=5 FROM (VALUES
        ('kaname._authority_binding_invite_confirmation_history_v1(text,bigint,bigint,pg_snapshot,pg_snapshot,bigint)', 'plpgsql', 'record', false, 's',
         '854e9ebf2b1e961e331ed2f3d3885236a6baf822f675c1dac4c5a6dbdd088f7f'),
        ('kaname._authority_binding_invite_confirmation_stage_v1()', 'sql', 'regclass', false, 's',
         '3a5c93e970f3b5fcd14da7d7d6547d78c004c38adcf85f13d64cf29d6059e811'),
        ('kaname._authority_binding_invite_confirmation_capture_v1()', 'plpgsql', 'trigger', true, 'v',
         '2cee940dab531efd24317f29c35409d4413d52e27d0b65675c8acdcfe4fd45bd'),
        ('kaname._authority_binding_invite_confirmation_sources_v1()', 'sql', 'boolean', false, 's',
         '89d25fec38b3a6ea71e0c5e576fe25066705dba9724d104511cc5c1a9014c377'),
        ('kaname._authority_binding_record_invite_confirmation_v1()', 'plpgsql', 'trigger', true, 'v',
         'd1ffffc59e2554fc247a46f98da78f205b0f1413aac3b258b996a7c3037645de')
    ) expected(signature,language_name,result_type,definer,volatility,body)
    JOIN pg_proc p ON p.oid=to_regprocedure(expected.signature)
    JOIN pg_language l ON l.oid=p.prolang AND l.lanname=expected.language_name
    WHERE p.proowner=current_user::regrole AND p.prokind='f' AND p.prosecdef=expected.definer
      AND p.prorettype=to_regtype(expected.result_type) AND p.provolatile::text=expected.volatility
      AND p.proparallel='u' AND NOT (p.proisstrict OR p.proleakproof)
      AND p.proretset=(expected.result_type='record')
      AND (NOT p.proretset OR (
          p.proargnames[7:14]=ARRAY['event_xid','previous_revision','revision','home_generation',
              'home_previous_revision','home_revision','account_revision','keys']
          AND p.proallargtypes[7:14]=ARRAY['xid8'::regtype::oid,'bigint'::regtype::oid,'bigint'::regtype::oid,
              'text'::regtype::oid,'bigint'::regtype::oid,'bigint'::regtype::oid,'bigint'::regtype::oid,'text[]'::regtype::oid]
          AND p.proargmodes[7:14]=array_fill('t'::"char",ARRAY[8])))
      AND p.pronargdefaults=0 AND p.provariadic=0 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
      AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=expected.body
    ) AND EXISTS(
        SELECT FROM pg_trigger t
        WHERE t.tgrelid=to_regclass('kaname.users') AND t.tgname='binding_epoch_invite_capture'
          AND t.tgfoid=to_regprocedure('kaname._authority_binding_invite_confirmation_capture_v1()')
          AND t.tgtype=16 AND t.tgenabled='O' AND t.tgconstraint=0
          AND NOT (t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred)
          AND t.tgnargs=0 AND t.tgattr=''::int2vector AND t.tgqual IS NULL
          AND t.tgoldtable='invite_epoch_old' AND t.tgnewtable='invite_epoch_new'
    ) AND EXISTS(
        SELECT FROM pg_trigger t JOIN pg_constraint k ON k.oid=t.tgconstraint AND k.conrelid=t.tgrelid
        WHERE t.tgrelid=to_regclass('kaname.authority_binding_epoch') AND t.tgname='binding_invite_confirmation_delta'
          AND t.tgfoid=to_regprocedure('kaname._authority_binding_record_invite_confirmation_v1()')
          AND t.tgtype=5 AND t.tgenabled='A' AND NOT t.tgisinternal AND t.tgdeferrable AND t.tginitdeferred
          AND t.tgnargs=0 AND t.tgattr=''::int2vector AND t.tgqual IS NOT NULL
          AND substring(pg_get_triggerdef(t.oid,false) FROM ' WHEN (.*) EXECUTE FUNCTION ') COLLATE "C" ~
              $predicate$^[()]*new[.]scope <> ''::text[)]* AND [(]*new[.]revision = [(]*1[)]*(::bigint)?[)]* AND [(]*(pg_catalog[.])?to_regclass[(]'pg_temp[.]kaname_invite_confirmation_epoch'::text[)] IS NOT NULL[)]*$$predicate$
          AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
          AND k.contype='t' AND k.condeferrable AND k.condeferred AND k.convalidated
    ) AND (SELECT count(*)=2 FROM (VALUES
        ('binding_invite_confirmation_delta_pkey', ARRAY['slot'],true),
        ('binding_invite_confirmation_delta_range', ARRAY['generation','revision'],false)
    ) expected(index_name,columns,is_primary)
    JOIN pg_class c ON c.relnamespace=to_regnamespace('kaname_reconcile') AND c.relname=expected.index_name
    JOIN pg_index i ON i.indexrelid=c.oid AND i.indrelid=to_regclass('kaname_reconcile.binding_invite_confirmation_delta')
    JOIN pg_am am ON am.oid=c.relam
    WHERE c.relkind='i' AND am.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
      AND i.indisprimary=expected.is_primary AND i.indisunique=expected.is_primary
      AND (NOT expected.is_primary OR (i.indimmediate AND EXISTS(
          SELECT FROM pg_constraint k WHERE k.conindid=i.indexrelid AND k.conrelid=i.indrelid
            AND k.conname=c.relname AND k.contype='p' AND NOT k.condeferrable AND k.convalidated)))
      AND i.indexprs IS NULL AND i.indpred IS NULL AND i.indnatts=i.indnkeyatts
      AND expected.columns=ARRAY(
          SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n)
          JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum
          JOIN pg_opclass op ON op.oid=i.indclass[k.n::integer-1]
          WHERE NOT a.attisdropped AND a.attcollation=i.indcollation[k.n::integer-1]
            AND op.opcdefault AND op.opcmethod=c.relam AND op.opcintype=a.atttypid
          ORDER BY k.n)
    );
END;
$ready$;
REVOKE ALL ON FUNCTION kaname._authority_binding_invite_confirmation_reader_ready_v1(boolean) FROM PUBLIC;

-- Extend the pinned v3 reader without replacing its entry point, signed
-- participant checks, legacy catalog checks, or final owner snapshot write.
DO $rebase$
DECLARE
    target constant regprocedure:='kaname.authority_binding_stage_rebase_publication_v3(text,text[],jsonb,bigint,uuid,integer,integer)'::regprocedure;
    original text;
    replacement text;
    start_at integer;
    apply_at integer;
BEGIN
    SELECT p.prosrc INTO original
    FROM pg_proc p
    WHERE p.oid=target AND p.proowner=current_user::regrole
      AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
      AND p.prokind='f' AND p.prosecdef AND p.provolatile='v' AND p.proparallel='u'
      AND p.proretset AND NOT (p.proisstrict OR p.proleakproof)
      AND p.prorettype='record'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0)
      AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                     WHERE a.grantee NOT IN (0,p.proowner) AND a.is_grantable);
    IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM 'c451a12ad4b65ba9a9470a8c922ae65a802fb3ee03a1f9822c61118e65dd7ab9'
       OR kaname._authority_binding_invite_confirmation_reader_ready_v1(false) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'unexpected project invite confirmation producer or predecessor' USING ERRCODE='55000';
    END IF;
    IF kaname._authority_binding_invite_confirmation_sources_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'unexpected project invite confirmation sources' USING ERRCODE='55000';
    END IF;

    replacement:=replace(original,$a$    publication_scopes jsonb;
    registrations integer:=0;
    registered_scopes integer:=0;
    fresh_ids text[];
    registration_bumps numeric;$a$,$b$    registrations integer:=0;
    fresh_count integer;
    invited_count integer:=0;
    created_count integer;
    scope_count integer;
    scope_increase bigint;
    registration_bumps numeric;
    home_bumps numeric;
    publication_bumps numeric;
    invite_window boolean;
    invite_needed boolean;
    invite_ready boolean;
    standalone_needed boolean;
    -- Producer and history functions, attached triggers and constraints, journal and
    -- indexes, and the source function's own catalog candidates.
    invite_catalog_rows constant integer:=27;
    invite_reads constant integer:=12;$b$);
    replacement:=replace(replacement,$a$    used_rows integer;
BEGIN$a$,$b$    used_rows integer;
    base_rows integer:=observed_rows;
BEGIN$b$);

    start_at:=strpos(replacement,'        -- One remaining row budget and at most one overflow sentinel');
    apply_at:=strpos(replacement,'    IF verified_count>0 THEN');
    IF start_at=0 OR apply_at<=start_at THEN
        RAISE EXCEPTION 'unexpected binding publication history verifier' USING ERRCODE='55000';
    END IF;
    replacement:=left(replacement,start_at-1)||$history$        scope_increase:=(actual->>'$count')::bigint-(p_expected->>'$count')::bigint;
        IF scope_increase IS NULL OR scope_increase<0 THEN
            RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
        END IF;
        invite_window:=new_revision-old_revision>=2 AND scope_increase>0;

        -- One remaining row budget and one overflow sentinel across all
        -- journals and the point lookups of only the affected scopes.
        WITH published AS MATERIALIZED (
            SELECT d.scope,d.revision,d.event_xid,d.binding_id,d.effective_group_ids
            FROM ONLY kaname_reconcile.binding_publication_delta d
            WHERE d.generation=actual->>'$generation' AND d.slot=mod(d.revision,4096)
              AND (d.scope<>'' OR d.revision>old_revision AND d.revision<=new_revision)
              AND d.event_xid>=pg_snapshot_xmin(held_mvcc) AND d.event_xid<pg_snapshot_xmax(observed_mvcc)
              AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid
              AND NOT pg_visible_in_snapshot(d.event_xid,held_mvcc) AND pg_visible_in_snapshot(d.event_xid,observed_mvcc)
            LIMIT p_rows-base_rows+1
        ), fresh AS MATERIALIZED (
            -- The sealed registration puts the top-level XID in the new
            -- scope's generation. Its journal xmin can be a subtransaction.
            SELECT d.previous_revision,d.revision,d.keys,d.account_revision,origin.event_xid
            FROM ONLY kaname_reconcile.binding_registration_delta d
            CROSS JOIN LATERAL (SELECT CASE WHEN d.account_generation ~ '^[1-9][0-9]{0,18}$'
                                      THEN d.account_generation::xid8 END AS event_xid) origin
            WHERE d.generation=actual->>'$generation' AND d.slot=mod(d.revision,4096)
              AND d.previous_revision>=old_revision AND d.previous_revision<new_revision AND d.revision<=new_revision
              AND d.account_revision>0
              AND origin.event_xid>=pg_snapshot_xmin(held_mvcc) AND origin.event_xid<pg_snapshot_xmax(observed_mvcc)
              AND NOT pg_visible_in_snapshot(origin.event_xid,held_mvcc) AND pg_visible_in_snapshot(origin.event_xid,observed_mvcc)
            LIMIT greatest(0,p_rows-base_rows+1-(SELECT count(*) FROM published))
        ), verified AS MATERIALIZED (
            SELECT d.revision,d.event_xid,d.user_id,d.account_id
            FROM ONLY kaname_reconcile.binding_verification_delta d
            WHERE d.generation=actual->>'$generation' AND d.revision>old_revision AND d.revision<=new_revision
              AND d.slot=mod(d.revision,4096)
              AND d.event_xid>=pg_snapshot_xmin(held_mvcc) AND d.event_xid<pg_snapshot_xmax(observed_mvcc)
              AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid
              AND NOT pg_visible_in_snapshot(d.event_xid,held_mvcc) AND pg_visible_in_snapshot(d.event_xid,observed_mvcc)
            LIMIT greatest(0,p_rows-base_rows+1-(SELECT count(*) FROM published)-(SELECT count(*) FROM fresh))
        ), invite_gap AS MATERIALIZED (
            -- A registration followed by ACTIVE verification and a PENDING
            -- activation can have identical changes in all three counters.
            -- Only the latter leaves two ROOT increments and one birth
            -- uncovered. Missing, overlapping or truncated intervals still
            -- fail the complete coverage check below.
            SELECT invite_window AND scope_increase>(SELECT count(*) FROM fresh)
                AND new_revision-old_revision >= 2
                    + (SELECT count(*) FROM published WHERE scope='')
                    + (SELECT count(*) FROM verified)
                    + (SELECT coalesce(sum(revision-previous_revision),0) FROM fresh) AS needed,
                p_rows-base_rows-(SELECT count(*) FROM published)
                    -(SELECT count(*) FROM fresh)-(SELECT count(*) FROM verified) AS available
        ), invite_plan AS MATERIALIZED (
            SELECT needed,available-CASE WHEN needed THEN invite_catalog_rows ELSE 0 END AS remaining,
                   CASE WHEN NOT needed THEN true
                        WHEN p_reads<read_cost+invite_reads OR available<invite_catalog_rows THEN false
                        WHEN kaname._authority_binding_invite_confirmation_reader_ready_v1(true)
                            THEN kaname._authority_binding_invite_confirmation_sources_v1()
                        ELSE false END AS ready
            FROM invite_gap
        ), invited AS MATERIALIZED (
            SELECT d.* FROM invite_plan i
            CROSS JOIN LATERAL kaname._authority_binding_invite_confirmation_history_v1(
                actual->>'$generation',old_revision,new_revision,held_mvcc,observed_mvcc,
                CASE WHEN i.needed AND i.ready THEN i.remaining+1 ELSE 0 END) d
            WHERE i.needed AND i.ready
        ), need_standalone AS MATERIALIZED (
            SELECT scope_increase>(SELECT count(*) FROM fresh)+(SELECT count(*) FROM invited) AS needed
        ), created AS MATERIALIZED (
            SELECT d.keys,d.account_revision,d.event_xid
            FROM ONLY kaname_reconcile.binding_account_create_delta d
            WHERE d.generation=actual->>'$generation' AND d.slot=mod(d.event_xid::text::numeric,4096)::integer
              AND d.event_xid>=pg_snapshot_xmin(held_mvcc) AND d.event_xid<pg_snapshot_xmax(observed_mvcc)
              AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid
              AND NOT pg_visible_in_snapshot(d.event_xid,held_mvcc) AND pg_visible_in_snapshot(d.event_xid,observed_mvcc)
            LIMIT (SELECT CASE WHEN n.needed AND i.ready AND p_reads>=read_cost+2+
                                   CASE WHEN i.needed THEN invite_reads ELSE 0 END
                         THEN greatest(0,i.remaining+1-(SELECT count(*) FROM invited))
                         ELSE 0 END FROM need_standalone n CROSS JOIN invite_plan i)
        ), root_intervals AS (
            SELECT previous_revision,revision FROM fresh
            UNION ALL SELECT revision-1,revision FROM published WHERE scope=''
            UNION ALL SELECT revision-1,revision FROM verified
            UNION ALL SELECT previous_revision,revision FROM invited
        ), root_ordered AS (
            SELECT r.*,lag(revision,1,old_revision) OVER (ORDER BY previous_revision,revision) AS predecessor
            FROM root_intervals r
        ), births AS MATERIALIZED (
            SELECT keys[2] AS scope,account_revision AS revision,event_xid,keys FROM fresh
            UNION ALL SELECT keys[2],account_revision,event_xid,keys FROM invited
            UNION ALL SELECT keys[2],account_revision,event_xid,keys FROM created
        ), scope_keys AS (
            SELECT scope FROM births
            UNION SELECT keys[6] FROM invited
        ), current_scopes AS MATERIALIZED (
            SELECT e.scope,e.revision,e.generation
            FROM scope_keys k CROSS JOIN LATERAL (
                SELECT scope,revision,generation FROM ONLY kaname.authority_binding_epoch WHERE scope=k.scope OFFSET 0
            ) e
            LIMIT (SELECT CASE WHEN ready THEN greatest(0,remaining+1
                            -(SELECT count(*) FROM invited)-(SELECT count(*) FROM created))
                            ELSE 0 END FROM invite_plan)
        ), scope_intervals AS (
            SELECT scope,0::bigint AS previous_revision,revision,event_xid::text AS generation FROM births
            UNION ALL SELECT keys[6],home_previous_revision,home_revision,home_generation FROM invited
            UNION ALL SELECT p.scope,p.revision-1,p.revision,NULL::text
              FROM published p JOIN scope_keys k ON k.scope=p.scope
        ), scope_ordered AS (
            SELECT s.*,lag(revision) OVER (PARTITION BY scope ORDER BY previous_revision,revision) AS predecessor
            FROM scope_intervals s
        ), scope_totals AS (
            SELECT s.scope,min(s.previous_revision) AS first_revision,max(s.revision) AS last_revision,
                   bool_and(s.revision>s.previous_revision
                            AND (s.predecessor IS NULL OR s.predecessor=s.previous_revision)
                            AND (s.generation IS NULL OR s.generation=e.generation)) AS continuous
            FROM scope_ordered s LEFT JOIN current_scopes e USING(scope)
            GROUP BY s.scope
        ), birth_totals AS (
            SELECT count(*)::integer AS total,coalesce(sum(revision),0) AS bumps,
                   count(DISTINCT scope)=count(*) AND count(DISTINCT event_xid)=count(*)
                   AND coalesce(bool_and(scope<>'' AND NOT (dependencies ?| keys)),true) AS disjoint
            FROM births
        ), invite_totals AS (
            SELECT count(*)::integer AS total,coalesce(sum(home_revision-home_previous_revision),0) AS bumps,
                   count(DISTINCT keys[1])=count(*) AND count(DISTINCT keys[7])=count(*)
                   AND coalesce(bool_and(NOT (dependencies ?| keys) AND keys[2]<>keys[6]
                       AND (SELECT count(DISTINCT k COLLATE "C") FROM unnest(keys) k WHERE coalesce(k,'')<>'')=7),true) AS disjoint
            FROM invited
        ), publication_totals AS (
            SELECT count(*)::integer AS total,count(*) FILTER (WHERE scope<>'') AS bumps,
                   coalesce(bool_and(binding_id<>p_binding AND NOT (dependencies ?| effective_group_ids)),true) AS disjoint
            FROM published
        ), verification_totals AS (
            SELECT count(*)::integer AS total,
                   coalesce(bool_and(NOT (dependencies ?| ARRAY[user_id,account_id])),true)
                   AND count(DISTINCT (event_xid,user_id))=count(*) AS disjoint
            FROM verified
        )
        SELECT p.total,p.bumps,(SELECT count(*) FROM fresh),i.total,i.bumps,(SELECT count(*) FROM created),
               (SELECT count(*) FROM current_scopes),b.total,b.bumps,v.total,n.needed,plan.needed,plan.ready,
               (SELECT coalesce(bool_and(predecessor=previous_revision AND revision>previous_revision),true)
                       AND coalesce(max(revision),old_revision)=new_revision FROM root_ordered)
                 AND NOT EXISTS(
                     SELECT FROM scope_totals s LEFT JOIN current_scopes e USING(scope)
                     LEFT JOIN births b0 USING(scope)
                     WHERE e.scope IS NULL OR s.continuous IS DISTINCT FROM true OR e.revision<>s.last_revision
                        -- Epoch rows are append-only. Each distinct birth
                        -- has a visible local change and starts at revision
                        -- zero. Exact count growth below leaves no room for
                        -- an unrecorded home birth. For existing homes,
                        -- compare the recorded generation as an opaque key
                        -- in scope_totals. After restore it may originate
                        -- from a different PostgreSQL transaction counter.
                        OR (b0.scope IS NOT NULL AND s.first_revision<>0)),
               p.disjoint AND v.disjoint AND b.disjoint AND i.disjoint
        INTO published_count,publication_bumps,fresh_count,invited_count,home_bumps,created_count,
             scope_count,registrations,registration_bumps,verified_count,standalone_needed,invite_needed,invite_ready,covered,disjoint
        FROM birth_totals b CROSS JOIN invite_totals i CROSS JOIN publication_totals p CROSS JOIN verification_totals v
        CROSS JOIN need_standalone n CROSS JOIN invite_plan plan;
        IF invite_needed THEN
            read_cost:=read_cost+invite_reads;
            base_rows:=base_rows+invite_catalog_rows;
            IF p_reads<read_cost OR p_rows<base_rows+published_count+fresh_count+verified_count THEN
                RAISE EXCEPTION 'binding invitation history budget exceeded' USING ERRCODE='54000';
            END IF;
            IF invite_ready IS DISTINCT FROM true THEN
                RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
            END IF;
        END IF;
        IF standalone_needed THEN
            read_cost:=read_cost+2;
            IF p_reads<read_cost THEN
                RAISE EXCEPTION 'account creation history read budget exceeded' USING ERRCODE='54000';
            END IF;
        END IF;
        used_rows:=base_rows+published_count+fresh_count+invited_count+created_count+scope_count+verified_count;
        IF used_rows>p_rows THEN
            RAISE EXCEPTION 'binding publication rebase row budget exceeded' USING ERRCODE='54000';
        END IF;
        IF covered IS DISTINCT FROM true OR disjoint IS DISTINCT FROM true
           OR scope_increase IS DISTINCT FROM registrations::bigint
           OR (actual->>'$sum')::numeric-(p_expected->>'$sum')::numeric IS DISTINCT FROM
               (new_revision-old_revision)::numeric+registration_bumps+home_bumps+publication_bumps THEN
            RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
        END IF;
    ELSE
        used_rows:=base_rows;
    END IF;
$history$||substr(replacement,apply_at);

    replacement:=replace(replacement,$a$    IF verified_count>0 THEN$a$,
                                      $b$    IF verified_count>0 OR invited_count>0 THEN$b$);
    replacement:=replace(replacement,$a$        used_rows:=used_rows+receipts_rows;$a$,$b$        IF snapshot ? 'follow_generation' THEN
            IF snapshot->>'follow_generation' IS DISTINCT FROM p_generation::text
               OR snapshot->>'follow_token' IS DISTINCT FROM p_token::text
               OR snapshot->>'follow_xid' IS DISTINCT FROM pg_current_xact_id_if_assigned()::text THEN
                RAISE EXCEPTION 'binding continuation lost its lease' USING ERRCODE='40001';
            END IF;
        ELSE
            used_rows:=used_rows+receipts_rows;$b$);
    replacement:=replace(replacement,$a$        read_cost:=read_cost+receipts_reads;
        IF p_reads<read_cost OR p_rows<used_rows THEN
            RAISE EXCEPTION 'binding publication follow-on budget exceeded' USING ERRCODE='54000';
        END IF;
        PERFORM kaname.authority_binding_require_follow_on_v1(p_binding,p_generation,p_token);
    END IF;$a$,$b$            read_cost:=read_cost+receipts_reads;
            IF p_reads<read_cost OR p_rows<used_rows THEN
                RAISE EXCEPTION 'binding publication follow-on budget exceeded' USING ERRCODE='54000';
            END IF;
            PERFORM kaname.authority_binding_require_follow_on_v1(p_binding,p_generation,p_token);
        END IF;
    END IF;$b$);
    IF encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM '5e28bd4fbef99be5cae649dfa6664199e672e3cf5edbca799f6b4ffba6ab777f' THEN
        RAISE EXCEPTION 'unexpected binding invite confirmation verifier' USING ERRCODE='55000';
    END IF;
    EXECUTE format('CREATE FUNCTION kaname.authority_binding_stage_rebase_publication_v4(
        p_binding text,p_accounts text[],p_expected jsonb,p_generation bigint,p_token uuid,p_rows integer,p_reads integer)
        RETURNS TABLE(epochs jsonb,logical_rows integer,logical_reads integer)
        LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L',replacement);
END;
$rebase$;

GRANT EXECUTE ON FUNCTION kaname.authority_binding_stage_rebase_publication_v4(text,text[],jsonb,bigint,uuid,integer,integer) TO PUBLIC;
DO $acl$
DECLARE grantee record;
BEGIN
    FOR grantee IN
        SELECT p.oid::regprocedure AS signature,r.rolname
        FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a JOIN pg_roles r ON r.oid=a.grantee
        WHERE p.oid IN (
             'kaname._authority_binding_invite_confirmation_reader_ready_v1(boolean)'::regprocedure,
             'kaname.authority_binding_stage_rebase_publication_v4(text,text[],jsonb,bigint,uuid,integer,integer)'::regprocedure)
          AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I CASCADE',grantee.signature,grantee.rolname);
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DROP FUNCTION kaname.authority_binding_stage_rebase_publication_v4(text,text[],jsonb,bigint,uuid,integer,integer);
DROP FUNCTION kaname._authority_binding_invite_confirmation_reader_ready_v1(boolean);
DROP FUNCTION kaname._authority_binding_invite_confirmation_history_v1(text,bigint,bigint,pg_snapshot,pg_snapshot,bigint);

DROP TRIGGER binding_invite_confirmation_delta ON kaname.authority_binding_epoch;
DROP TRIGGER binding_epoch_invite_capture ON kaname.users;
DROP FUNCTION kaname._authority_binding_record_invite_confirmation_v1();
DROP FUNCTION kaname._authority_binding_invite_confirmation_sources_v1();
DROP FUNCTION kaname._authority_binding_invite_confirmation_capture_v1();
DROP FUNCTION kaname._authority_binding_invite_confirmation_stage_v1();
DROP TABLE kaname_reconcile.binding_invite_confirmation_delta;
-- +goose StatementEnd
