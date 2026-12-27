-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-binding-account-create.md
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- Check absent inbound references before and after the account body
-- with the same indexed predicates. The project-parent index is pre-existing.
CREATE INDEX binding_account_create_pointer_subject ON kaname.resource_registration_pointer(subject);
CREATE INDEX binding_account_create_mirror_parent ON kaname.resource_mirror(parent_account_id);

-- A separate account is not a new user. No shared root increment is needed.
-- Keep a bounded history of the new scopes, with the creator's original
-- account and the native objects which the owner actually committed.
CREATE TABLE kaname_reconcile.binding_account_create_delta (
    slot integer PRIMARY KEY CHECK (slot BETWEEN 0 AND 4095),
    generation text NOT NULL,
    event_xid xid8 NOT NULL CHECK (slot=mod(event_xid::text::numeric,4096)::integer),
    account_revision bigint NOT NULL CHECK (account_revision>0),
    keys text[] NOT NULL CHECK (array_ndims(keys)=1 AND array_lower(keys,1)=1 AND cardinality(keys)=5
        AND array_position(keys,NULL) IS NULL AND NOT (''=ANY(keys)))
);
CREATE INDEX binding_account_create_delta_xid ON kaname_reconcile.binding_account_create_delta(generation,event_xid);
REVOKE ALL ON TABLE kaname_reconcile.binding_account_create_delta FROM PUBLIC;

-- +goose StatementBegin
-- Only the first insertion of a scope can describe a birth. An early
-- SET CONSTRAINTS cannot certify an incomplete body. In that case the
-- project worker will use the ordinary path with a new snapshot.
CREATE FUNCTION kaname._authority_binding_record_account_create_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $record$
DECLARE
    proof jsonb;
    m jsonb;
    intent jsonb;
    actor text;
    home text;
    project text;
    binding text;
    stamp xid8;
    origin xid;
    position integer;
    epoch bigint;
    root_generation text;
    subjects text[];
    ids text[];
BEGIN
    IF TG_RELID IS DISTINCT FROM 'kaname.authority_binding_epoch'::regclass OR TG_WHEN<>'AFTER'
       OR TG_LEVEL<>'ROW' OR TG_OP<>'INSERT' THEN
        RAISE EXCEPTION 'invalid account creation history trigger' USING ERRCODE='42501';
    END IF;
    IF NEW.scope='' OR NEW.revision<>0 OR NEW.generation IS DISTINCT FROM pg_current_xact_id()::text
       OR current_setting('transaction_isolation')<>'read committed'
       OR to_regclass('pg_temp.kaname_authority_resource_manifest') IS NULL THEN
        RETURN NULL;
    END IF;
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'purpose' IS DISTINCT FROM 'participant'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'consumer_profile' IS DISTINCT FROM 'resource_source_pending'
       OR coalesce(proof->>'writer_contract','') NOT IN ('1','2')
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' THEN
        RETURN NULL;
    END IF;
    m:=kaname._authority_resource_manifest_v2();
    intent:=m->'intent';
    IF intent->>'kind' IS DISTINCT FROM 'crud' OR intent->>'command' IS DISTINCT FROM 'account.create'
       OR intent#>>'{input,Account,ID}' IS DISTINCT FROM NEW.scope OR m->>'state' IS DISTINCT FROM 'body'
       OR m->>'registration_program_claimed' IS DISTINCT FROM 'true'
       OR m->>'object_command' IS DISTINCT FROM '11'
       OR jsonb_array_length(m#>'{registration_program,commands}') IS DISTINCT FROM 11
       OR jsonb_array_length(m->'consumed_audit_ids') IS DISTINCT FROM 2
       OR jsonb_array_length(m#>'{registration_body,consumed_journal_ids}') IS DISTINCT FROM
          jsonb_array_length(m#>'{registration_physical,journal}') THEN
        RETURN NULL;
    END IF;
    -- Reserving command 11 precedes its last effect. Check the actual
    -- consumed steps and all auxiliary effects before certifying this
    -- birth. The ordinary deferred resource check still runs independently.
    PERFORM kaname._authority_crud_require_completion_v3(m);
    actor:=intent#>>'{input,Account,OwnerUserID}';
    project:=intent#>>'{input,DefaultProjectID}';
    binding:=intent#>>'{input,OwnerBindingID}';
    stamp:=pg_current_xact_id();
    origin:=mod(stamp::text::numeric,4294967296)::text::xid;
    SELECT u.account_id,e.revision,r.generation INTO home,epoch,root_generation
    FROM ONLY kaname.authority_binding_epoch e
    CROSS JOIN ONLY kaname.authority_binding_epoch r
    JOIN ONLY kaname.accounts a ON a.id=NEW.scope AND a.owner_user_id=actor AND a.xmin=origin
    JOIN ONLY kaname.users u ON u.id=actor AND u.invite_status='ACTIVE' AND u.xmin<>origin
    JOIN ONLY kaname.projects p ON p.id=project AND p.account_id=a.id AND p.name='default' AND p.xmin=origin
    JOIN ONLY kaname.access_bindings b ON b.id=binding AND b.resource_type='account' AND b.resource_id=a.id
        AND b.subject_id=actor AND b.status='ACTIVE' AND b.deletion_protection AND b.xmin=origin
        AND b.role_id=m#>>'{registration_program,commands,10,request,RoleID}'
    WHERE e.scope=NEW.scope AND e.generation=stamp::text AND e.xmin=origin AND r.scope=''
      AND e.revision=CASE proof->>'writer_contract' WHEN '1' THEN 5 ELSE 6 END;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    ids:=ARRAY[actor,NEW.scope,project,binding,home];
    IF EXISTS(SELECT FROM unnest(ids) k WHERE coalesce(k,'')='')
       OR (SELECT count(DISTINCT k COLLATE "C") FROM unnest(ids) k)<>5 THEN
        RETURN NULL;
    END IF;
    -- Do not add reverse lookups to the commit path if a migration
    -- has not installed all the expected access paths. The worker
    -- will detect a missing history row from the epoch vector.
    IF (SELECT count(*) FROM (VALUES
            ('kaname','relation_fact_by_subject','relation_fact',ARRAY['subject','relation']),
            ('kaname','resource_mirror_parent_project_idx','resource_mirror',ARRAY['parent_project_id']),
            ('kaname','binding_account_create_pointer_subject','resource_registration_pointer',ARRAY['subject']),
            ('kaname','binding_account_create_mirror_parent','resource_mirror',ARRAY['parent_account_id'])
        ) AS need(schema_name,index_name,relation,columns_required)
        JOIN pg_catalog.pg_namespace ns ON ns.nspname=need.schema_name
        JOIN pg_catalog.pg_class c ON c.relnamespace=ns.oid AND c.relname=need.index_name
        JOIN pg_catalog.pg_index i ON i.indexrelid=c.oid
        JOIN pg_catalog.pg_class owning ON owning.oid=i.indrelid
        JOIN pg_catalog.pg_am am ON am.oid=c.relam
        WHERE c.relkind='i' AND am.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
          AND NOT i.indisunique AND i.indexprs IS NULL AND i.indpred IS NULL AND i.indnkeyatts=i.indnatts
          AND owning.relnamespace=ns.oid AND owning.relname=need.relation
          AND need.columns_required=ARRAY(
              SELECT a.attname::text FROM pg_catalog.unnest(i.indkey) WITH ORDINALITY AS k(attnum,n)
              JOIN pg_catalog.pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum
              JOIN pg_catalog.pg_opclass op ON op.oid=i.indclass[k.n::integer-1]
              WHERE NOT a.attisdropped AND a.attcollation=i.indcollation[k.n::integer-1]
                AND op.opcdefault AND op.opcmethod=c.relam AND op.opcintype=a.atttypid
              ORDER BY k.n)
    )<>4 THEN
        RETURN NULL;
    END IF;
    -- Reject prior references to these IDs. The only incoming structural
    -- facts now present must be the two just materialized by this body.
    subjects:=ARRAY['account:'||NEW.scope,'project:'||project,'iam_access_binding:'||binding];
    IF (SELECT count(*)=2 AND bool_and(x=origin) FROM
           (SELECT xmin AS x FROM ONLY kaname.relation_fact WHERE subject=ANY(subjects) LIMIT 3) refs) IS DISTINCT FROM true
        OR EXISTS(SELECT FROM ONLY kaname.resource_registration_pointer WHERE subject=ANY(subjects))
        OR EXISTS(SELECT FROM ONLY kaname.resource_mirror WHERE parent_account_id=NEW.scope)
        OR EXISTS(SELECT FROM ONLY kaname.resource_mirror WHERE parent_project_id=project) THEN
        RETURN NULL;
    END IF;
    -- A wraparound collision never queues one unrelated creation behind
    -- another. A missing slot simply prevents reusing an older census.
    position:=mod(stamp::text::numeric,4096)::integer;
    IF NOT pg_try_advisory_xact_lock(1262569346,position) THEN
        RETURN NULL;
    END IF;
    -- The delta is optional. Schema drift must not turn an ordinary
    -- account creation into a missing ON CONFLICT arbiter error.
    -- Only the optional lock runs in a subtransaction. A busy history
    -- relation cannot hold up the user's commit. The row itself must
    -- retain the top-level xid used by the interval verifier.
    BEGIN
        LOCK TABLE ONLY kaname_reconcile.binding_account_create_delta IN ROW EXCLUSIVE MODE NOWAIT;
    EXCEPTION WHEN lock_not_available OR undefined_table THEN
        RETURN NULL;
    END;
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_constraint c
        JOIN pg_catalog.pg_index i ON i.indexrelid=c.conindid AND i.indrelid=c.conrelid
        JOIN pg_catalog.pg_class k ON k.oid=i.indexrelid
        JOIN pg_catalog.pg_am am ON am.oid=k.relam
        JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=i.indkey[0]
        WHERE c.conrelid='kaname_reconcile.binding_account_create_delta'::regclass
          AND c.conname='binding_account_create_delta_pkey' AND c.contype='p'
          AND NOT c.condeferrable AND c.convalidated AND k.relname=c.conname AND am.amname='btree'
          AND i.indisprimary AND i.indisunique AND i.indimmediate AND i.indisvalid AND i.indisready AND i.indislive
          AND i.indnatts=1 AND i.indnkeyatts=1 AND i.indexprs IS NULL AND i.indpred IS NULL
          AND a.attname='slot' AND NOT a.attisdropped
    ) THEN
        RETURN NULL;
    END IF;
    -- Every producer owns this slot's nonblocking transaction lock.
    -- Resolve the row by slot, independently of the constraint name:
    -- concurrent index renames cannot invalidate an ON CONSTRAINT clause.
    UPDATE ONLY kaname_reconcile.binding_account_create_delta d
       SET generation=root_generation,event_xid=stamp,account_revision=epoch,keys=ids
     WHERE d.slot=position AND (d.event_xid<stamp
        -- A restored row carries the original xid8, but a different xmin.
        OR d.xmin<>mod(d.event_xid::text::numeric,4294967296)::text::xid
        OR d.event_xid>=pg_snapshot_xmax(pg_current_snapshot()));
    IF NOT FOUND AND NOT EXISTS (
        SELECT FROM ONLY kaname_reconcile.binding_account_create_delta d WHERE d.slot=position
    ) THEN
        INSERT INTO kaname_reconcile.binding_account_create_delta(slot,generation,event_xid,account_revision,keys)
        VALUES(position,root_generation,stamp,epoch,ids);
    END IF;
    RETURN NULL;
END;
$record$;
REVOKE ALL ON FUNCTION kaname._authority_binding_record_account_create_v1() FROM PUBLIC;
DO $acl$
DECLARE grantee name;
BEGIN
    FOR grantee IN SELECT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee WHERE c.oid='kaname_reconcile.binding_account_create_delta'::regclass
        AND a.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE kaname_reconcile.binding_account_create_delta FROM %I CASCADE',grantee);
    END LOOP;
    FOR grantee IN SELECT r.rolname FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
        JOIN pg_roles r ON r.oid=a.grantee WHERE p.oid='kaname._authority_binding_record_account_create_v1()'::regprocedure
        AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kaname._authority_binding_record_account_create_v1() FROM %I CASCADE',grantee);
    END LOOP;
END;
$acl$;
CREATE CONSTRAINT TRIGGER binding_account_create_delta AFTER INSERT ON kaname.authority_binding_epoch
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
EXECUTE FUNCTION kaname._authority_binding_record_account_create_v1();
ALTER TABLE ONLY kaname.authority_binding_epoch ENABLE ALWAYS TRIGGER binding_account_create_delta;

-- Preserve v2 byte-for-byte for old replicas. Derive the extended SQL
-- verifier from the attested predecessor without copying its compiler.
DO $rebase$
DECLARE
    target constant regprocedure:='kaname.authority_binding_stage_rebase_publication_v2(text,text[],jsonb,bigint,uuid,integer,integer)'::regprocedure;
    body text;
    replacement text;
BEGIN
    SELECT p.prosrc INTO body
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
    IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM 'e2f6166a8538da0fd7eb61dc7fe2c09a8e3b99428c3f53a18dd1083097ce43e2' THEN
        RAISE EXCEPTION 'unexpected binding publication verifier' USING ERRCODE='55000';
    END IF;
    replacement:=body;
    replacement:=replace(replacement,$a$    observed_rows constant integer:=1+coalesce(cardinality(p_accounts),0);$a$,
                                      $b$    observed_rows constant integer:=7+coalesce(cardinality(p_accounts),0);$b$);
    replacement:=replace(replacement,$a$    read_cost integer:=8;$a$,
                                      $b$    read_cost integer:=12;$b$);
    replacement:=replace(replacement,$a$    SELECT kaname.authority_binding_epoch_read(p_accounts),pg_current_snapshot() INTO actual,observed_mvcc;$a$,
                                      $b$    IF NOT project_scope OR p_accounts IS NOT NULL THEN
        RAISE EXCEPTION 'account creation rebase requires direct global project dependencies' USING ERRCODE='42501';
    END IF;
    -- Prevent a concurrent trigger replacement between validation and the
    -- last vector check. Compatible DML on other scopes remains concurrent.
    -- The owner cursor already belongs to this transaction at this point.
    LOCK TABLE ONLY kaname.authority_binding_epoch IN ROW EXCLUSIVE MODE NOWAIT;
    -- The verifier only reads the optional history. A concurrent index
    -- build can delay history writes but must not reject a fresh census.
    LOCK TABLE ONLY kaname_reconcile.binding_account_create_delta IN ROW SHARE MODE NOWAIT;
    LOCK TABLE ONLY kaname.resource_registration_pointer, ONLY kaname.resource_mirror IN ACCESS SHARE MODE NOWAIT;
    IF NOT EXISTS (
        SELECT FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid
        JOIN pg_constraint c ON c.oid=t.tgconstraint AND c.conrelid=t.tgrelid
        WHERE t.tgrelid='kaname.authority_binding_epoch'::regclass AND t.tgname='binding_account_create_delta'
          AND t.tgfoid='kaname._authority_binding_record_account_create_v1()'::regprocedure
          AND t.tgtype=5 AND t.tgenabled='A' AND t.tgdeferrable AND t.tginitdeferred AND NOT t.tgisinternal
          AND t.tgnargs=0 AND t.tgattr=''::int2vector AND t.tgqual IS NULL
          AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
          AND c.contype='t' AND c.condeferrable AND c.condeferred
          AND p.proowner=current_user::regrole AND p.prokind='f' AND p.prosecdef AND p.provolatile='v'
          AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
          AND p.prorettype='trigger'::regtype AND p.proparallel='u' AND NOT (p.proisstrict OR p.proleakproof OR p.proretset)
          AND p.pronargdefaults=0 AND p.provariadic=0 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
          AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='361b43bf39d689a60f7a1ed460637eaac363d26243ac81bec613455253bd7d6d'
    ) THEN
        RAISE EXCEPTION 'account creation verifier requires the deferred scope trigger' USING ERRCODE='42501';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_proc p WHERE p.proowner=current_user::regrole
          AND p.oid=pg_catalog.to_regprocedure('kaname._authority_binding_record_publication_delta_v1(text,text[],jsonb,jsonb)')
          AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
          AND p.prokind='f' AND NOT p.prosecdef AND p.provolatile='v' AND p.proparallel='u'
          AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
          AND p.prorettype='void'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND NOT EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
          AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')='51be21134ae3495c5f5ceb4697fc5eb82f58b8bac8e5678c4d5ce498444274c5'
    ) THEN
        RAISE EXCEPTION 'account creation verifier requires the complete publication producer' USING ERRCODE='42501';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_constraint c
        JOIN pg_catalog.pg_index i ON i.indexrelid=c.conindid AND i.indrelid=c.conrelid
        JOIN pg_catalog.pg_class k ON k.oid=i.indexrelid
        JOIN pg_catalog.pg_am am ON am.oid=k.relam
        JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=i.indkey[0]
        WHERE c.conrelid='kaname_reconcile.binding_account_create_delta'::regclass
          AND c.conname='binding_account_create_delta_pkey' AND c.contype='p'
          AND NOT c.condeferrable AND c.convalidated AND k.relname=c.conname AND am.amname='btree'
          AND i.indisprimary AND i.indisunique AND i.indimmediate AND i.indisvalid AND i.indisready AND i.indislive
          AND i.indnatts=1 AND i.indnkeyatts=1 AND i.indexprs IS NULL AND i.indpred IS NULL
          AND a.attname='slot' AND NOT a.attisdropped
    ) THEN
        RAISE EXCEPTION 'account creation verifier requires an immediate slot primary key' USING ERRCODE='42501';
    END IF;
    -- The read-only census ran on an earlier snapshot. Check all
    -- supporting indexes again before accepting its verification proof.
    IF (SELECT count(*) FROM (VALUES
            ('kaname_reconcile','binding_account_create_delta_xid','binding_account_create_delta',ARRAY['generation','event_xid']),
            ('kaname','binding_account_create_pointer_subject','resource_registration_pointer',ARRAY['subject']),
            ('kaname','binding_account_create_mirror_parent','resource_mirror',ARRAY['parent_account_id'])
        ) AS need(schema_name,index_name,relation,columns_required)
        JOIN pg_catalog.pg_namespace ns ON ns.nspname=need.schema_name
        JOIN pg_catalog.pg_class c ON c.relnamespace=ns.oid AND c.relname=need.index_name
        JOIN pg_catalog.pg_index i ON i.indexrelid=c.oid
        JOIN pg_catalog.pg_class owning ON owning.oid=i.indrelid
        JOIN pg_catalog.pg_am am ON am.oid=c.relam
        WHERE c.relkind='i' AND am.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
          AND NOT i.indisunique AND i.indexprs IS NULL AND i.indpred IS NULL AND i.indnkeyatts=i.indnatts
          AND owning.relnamespace=ns.oid AND owning.relname=need.relation
          AND need.columns_required=ARRAY(
              SELECT a.attname::text FROM pg_catalog.unnest(i.indkey) WITH ORDINALITY AS k(attnum,n)
              JOIN pg_catalog.pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum
              JOIN pg_catalog.pg_opclass op ON op.oid=i.indclass[k.n::integer-1]
              WHERE NOT a.attisdropped AND a.attcollation=i.indcollation[k.n::integer-1]
                AND op.opcdefault AND op.opcmethod=c.relam AND op.opcintype=a.atttypid
              ORDER BY k.n)
    )<>3 THEN
        RAISE EXCEPTION 'account creation verifier requires complete lookup indexes' USING ERRCODE='42501';
    END IF;
    SELECT kaname.authority_binding_epoch_read(p_accounts),pg_current_snapshot() INTO actual,observed_mvcc;$b$);
    replacement:=replace(replacement,$a$    registered_scopes integer:=0;$a$,
                                      $b$    registered_scopes integer:=0;
    fresh_ids text[];$b$);
    replacement:=replace(replacement,$a$'kaname_reconcile.binding_verification_delta'::regclass)$a$,
                                      $b$'kaname_reconcile.binding_verification_delta'::regclass,
                          'kaname_reconcile.binding_account_create_delta'::regclass)$b$);
    replacement:=replace(replacement,$a$a.grantee<>c.relowner))<>3 THEN$a$,
                                      $b$a.grantee<>c.relowner))<>4 THEN$b$);
    replacement:=replace(replacement,$a$ AS account_bumps,$a$,
                                      $b$ AS account_bumps,
               coalesce(array_agg(d.keys[2]),ARRAY[]::text[]) AS keys,$b$);
    replacement:=replace(replacement,$a$p.disjoint AND f.disjoint AND v.disjoint,v.total$a$,
                                      $b$p.disjoint AND f.disjoint AND v.disjoint,v.total,f.keys$b$);
    replacement:=replace(replacement,$a$registration_bumps,covered,disjoint,verified_count$a$,
                                      $b$registration_bumps,covered,disjoint,verified_count,fresh_ids$b$);
    replacement:=replace(replacement,$a$        -- The ROOT intervals prove every ROOT increment. Account epoch$a$,$b$        -- Standalone account creation contributes a new epoch, without a
        -- ROOT interval. Only the direct global project census can defer a
        -- newly appearing foreign project to the next generation.
        IF project_scope AND p_accounts IS NULL AND
           (actual->>'$count')::bigint-(p_expected->>'$count')::bigint>registered_scopes THEN
            DECLARE
                remaining integer:=p_rows-observed_rows-published_count-registrations-registered_scopes-verified_count;
                births integer;
                scopes integer;
                bumps numeric;
                independent boolean;
            BEGIN
                read_cost:=read_cost+2;
                IF p_reads<read_cost THEN
                    RAISE EXCEPTION 'account creation history read budget exceeded' USING ERRCODE='54000';
                END IF;
                WITH created AS MATERIALIZED (
                    SELECT d.keys,d.account_revision,d.event_xid
                    FROM ONLY kaname_reconcile.binding_account_create_delta d
                    WHERE d.generation=actual->>'$generation'
                      AND d.event_xid>=pg_snapshot_xmin(held_mvcc) AND d.event_xid<pg_snapshot_xmax(observed_mvcc)
                      AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid
                      AND NOT pg_visible_in_snapshot(d.event_xid,held_mvcc)
                      AND pg_visible_in_snapshot(d.event_xid,observed_mvcc)
                    LIMIT remaining+1
                ), current_scopes AS MATERIALIZED (
                    SELECT e.scope,e.revision,e.generation
                    FROM (SELECT DISTINCT keys[2] AS scope FROM created) c
                    CROSS JOIN LATERAL (SELECT scope,revision,generation FROM ONLY kaname.authority_binding_epoch
                                        WHERE scope=c.scope OFFSET 0) e
                    LIMIT greatest(0,remaining+1-(SELECT count(*) FROM created))
                )
                SELECT count(*)::integer,count(e.scope)::integer,coalesce(sum(d.account_revision),0),
                       count(DISTINCT d.keys[2])=count(*) AND count(DISTINCT d.event_xid)=count(*)
                       AND bool_and(e.scope IS NOT NULL AND NOT (dependencies ?| d.keys)
                           AND NOT (d.keys[2]=ANY(fresh_ids))
                           AND e.generation=d.event_xid::text
                           AND e.revision=d.account_revision+coalesce((publication_scopes->>e.scope)::bigint,0))
                INTO births,scopes,bumps,independent
                FROM created d LEFT JOIN current_scopes e ON e.scope=d.keys[2];
                IF births+scopes>remaining THEN
                    RAISE EXCEPTION 'account creation history row budget exceeded' USING ERRCODE='54000';
                END IF;
                IF births<>scopes OR independent IS DISTINCT FROM true THEN
                    RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
                END IF;
                -- Charge both reads to this same attempt. The ordinary
                -- vector equality and single follow-on receipt below apply
                -- to the union of the two kinds of creation.
                registered_scopes:=registered_scopes+scopes;
                registrations:=registrations+births;
                registration_bumps:=registration_bumps+bumps;
            END;
        END IF;
        -- The ROOT intervals prove every ROOT increment. Account epoch$b$);
    IF encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM 'c451a12ad4b65ba9a9470a8c922ae65a802fb3ee03a1f9822c61118e65dd7ab9' THEN
        RAISE EXCEPTION 'unexpected account creation verifier' USING ERRCODE='55000';
    END IF;
    EXECUTE format('CREATE FUNCTION kaname.authority_binding_stage_rebase_publication_v3(
        p_binding text,p_accounts text[],p_expected jsonb,p_generation bigint,p_token uuid,p_rows integer,p_reads integer)
        RETURNS TABLE(epochs jsonb,logical_rows integer,logical_reads integer)
        LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L',replacement);
END;
$rebase$;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_stage_rebase_publication_v3(text,text[],jsonb,bigint,uuid,integer,integer) TO PUBLIC;
DO $acl$
DECLARE grantee name;
BEGIN
    FOR grantee IN SELECT r.rolname FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
        JOIN pg_roles r ON r.oid=a.grantee
        WHERE p.oid='kaname.authority_binding_stage_rebase_publication_v3(text,text[],jsonb,bigint,uuid,integer,integer)'::regprocedure
          AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kaname.authority_binding_stage_rebase_publication_v3(text,text[],jsonb,bigint,uuid,integer,integer) FROM %I CASCADE',grantee);
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $rebase$
DECLARE
    target constant regprocedure:='kaname.authority_binding_stage_rebase_publication_v3(text,text[],jsonb,bigint,uuid,integer,integer)'::regprocedure;
    body text;
BEGIN
    SELECT p.prosrc INTO body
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
    IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM 'c451a12ad4b65ba9a9470a8c922ae65a802fb3ee03a1f9822c61118e65dd7ab9' THEN
        RAISE EXCEPTION 'unexpected binding publication verifier' USING ERRCODE='55000';
    END IF;
END;
$rebase$;
DROP FUNCTION kaname.authority_binding_stage_rebase_publication_v3(text,text[],jsonb,bigint,uuid,integer,integer);
DROP TRIGGER binding_account_create_delta ON kaname.authority_binding_epoch;
DROP FUNCTION kaname._authority_binding_record_account_create_v1();
DROP TABLE kaname_reconcile.binding_account_create_delta;
DROP INDEX kaname.binding_account_create_mirror_parent;
DROP INDEX kaname.binding_account_create_pointer_subject;
-- +goose StatementEnd
