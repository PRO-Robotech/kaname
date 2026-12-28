-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md (S05, S06)
-- Приёмка: docs/engineering/acceptance/workload-federation-r4.md

-- +goose Up
SELECT kaname.authority_protocol_drain();
-- An ordered entrant can already hold the shared key while it queues for
-- its address, before it joins ROOT. With ROOT held here, only try this key.
-- A failed try releases the drain at rollback, before any schema change.
-- +goose StatementBegin
DO $registration_siem_queue$
BEGIN
    IF NOT pg_catalog.pg_try_advisory_xact_lock(1262569344,0) THEN
        RAISE EXCEPTION 'registration SIEM entry queue is busy' USING ERRCODE='55P03';
    END IF;
END;
$registration_siem_queue$;
-- +goose StatementEnd
LOCK TABLE ONLY kaname.audit_outbox, ONLY kaname.audit_outbox_sink_deliveries, ONLY kaname.workload_siem_budget
    IN ACCESS EXCLUSIVE MODE NOWAIT;

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_registration_siem_take_v1() RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $take$
DECLARE
    registration jsonb:=kaname._authority_parallel_registration_state_v1();
    staged bigint:=(registration->>'siem_pending')::bigint;
BEGIN
    IF registration->>'backend' IS DISTINCT FROM pg_backend_pid()::text
       OR registration->>'transaction_id' IS DISTINCT FROM pg_current_xact_id()::text THEN
        RAISE EXCEPTION 'SIEM accounting requires the registration transaction' USING ERRCODE='42501';
    END IF;
    IF staged>0 THEN
        UPDATE ONLY pg_temp.kaname_parallel_registration SET siem_pending=0 WHERE singleton;
    END IF;
    RETURN staged;
END;
$take$;
REVOKE ALL ON FUNCTION kaname._authority_registration_siem_take_v1() FROM PUBLIC;
DO $private$
DECLARE recipient regrole;
BEGIN
    FOR recipient IN SELECT DISTINCT a.grantee::regrole
        FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
        WHERE p.oid='kaname._authority_registration_siem_take_v1()'::regprocedure
          AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kaname._authority_registration_siem_take_v1() FROM %s CASCADE',recipient);
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $registration_siem$
DECLARE
    item record;
    fn regprocedure;
    original text;
    definition text;
    attrs jsonb;
    replacement text;
    delimiter text;
    edit text[];
    entry_edits constant text[][]:=ARRAY[
    ARRAY[$before$        legacy_step text CHECK(legacy_step IN ('account','project'))$before$,
$after$        legacy_step text CHECK(legacy_step IN ('account','project')),
        siem_pending bigint CHECK(siem_pending>=0)$after$],
    ARRAY[$before$    INSERT INTO pg_temp.kaname_parallel_registration(singleton,backend,transaction_id,nonce,invoker_oid,user_id,email,external_id,enrolled)
        VALUES(true,pg_backend_pid(),pg_current_xact_id(),(proof->>'nonce')::uuid,invoker,p_user,p_email,p_external,enrolled);$before$,
$after$    -- The audit queue's ROW EXCLUSIVE lock excludes concurrent activation.
    -- A disabled budget needs neither local increments nor a final charge.
    INSERT INTO pg_temp.kaname_parallel_registration
        (singleton,backend,transaction_id,nonce,invoker_oid,user_id,email,external_id,enrolled,siem_pending)
        SELECT true,pg_backend_pid(),pg_current_xact_id(),(proof->>'nonce')::uuid,invoker,p_user,p_email,p_external,enrolled,
            CASE WHEN EXISTS(SELECT FROM ONLY kaname.workload_siem_budget WHERE singleton) THEN 0::bigint END;$after$]
];
BEGIN
    IF EXISTS (
        SELECT FROM (VALUES
            ('audit_outbox','workload_siem_account_event','workload_siem_account_event()',5,''),
            ('audit_outbox','workload_siem_after_retention','workload_siem_after_retention()',40,''),
            ('audit_outbox_sink_deliveries','workload_siem_account_receipt','workload_siem_account_receipt()',29,
                (SELECT string_agg(a.attnum::text,' ' ORDER BY array_position(ARRAY['status','sink_name'],a.attname::text))
                 FROM pg_attribute a WHERE a.attrelid='kaname.audit_outbox_sink_deliveries'::regclass
                   AND NOT a.attisdropped AND a.attname IN ('status','sink_name'))),
            ('audit_outbox_sink_deliveries','workload_siem_after_receipt_truncation','workload_siem_after_retention()',32,'')
        ) expected(rel,name,signature,bits,attrs)
        WHERE NOT EXISTS (
            SELECT FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
             WHERE t.tgrelid=to_regclass('kaname.'||expected.rel) AND t.tgname=expected.name
               AND c.relowner=current_user::regrole AND c.relkind='r'
               AND t.tgfoid=to_regprocedure('kaname.'||expected.signature)
               AND t.tgtype=expected.bits AND t.tgattr::text=expected.attrs
               AND t.tgenabled='O' AND NOT t.tgisinternal AND t.tgconstraint=0
               AND NOT (t.tgdeferrable OR t.tginitdeferred) AND t.tgnargs=0 AND t.tgqual IS NULL
               AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL)
    ) THEN
        RAISE EXCEPTION 'SIEM accounting trigger contract differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT signature,result,definer,before_hash,after_hash,edits FROM (VALUES
        ('authority_parallel_registration_enter_v1(text,text,text,text,text,text,integer)', 'timestamptz', true,
         '85010d2ea3a419568d5cb11d342d70a6a5843e20532ba18849d3cbaf230f9dfa',
         '992b5dffec63c64dab3c68b79080913cea58cfd31184706edaa5423c9ef0d1c5',
         entry_edits),
        ('authority_parallel_registration_enter_v2(text,text,text,text,text,text,integer)', 'timestamptz', true,
         '49322bd353bc67b90a45c5d77f84ed297af36aeb7aa8de5f77a8a4d57788a1cf',
         '062eab9bee3305703c84e9f1786620120c15861159cff6aad577cd50839ac6a2',
         entry_edits),
        ('_authority_parallel_registration_epoch_flush_v1()', 'trigger', true,
         '6975f9aba07c3d38dd39eca032208b5ab2916093282eb6da8e73b20db24166f1',
         'a2d1717e3c63a2e4e9addfc9449cfc02931f9294024996df2b3bdfb1722452c2',
         ARRAY[
    ARRAY[$before$    removed integer;$before$,
$after$    removed integer;
    staged bigint;$after$],
    ARRAY[$before$       OR OLD.finished OR NOT NEW.finished OR held IS DISTINCT FROM to_jsonb(NEW)$before$,
$after$       OR OLD.finished OR NOT NEW.finished
       OR held-'siem_pending' IS DISTINCT FROM to_jsonb(NEW)-'siem_pending'$after$],
    ARRAY[$before$        RAISE EXCEPTION 'parallel registration epoch requires a sealed transaction' USING ERRCODE='42501';
    END IF;$before$,
$after$        RAISE EXCEPTION 'parallel registration epoch requires a sealed transaction' USING ERRCODE='42501';
    END IF;
    IF NOT (held ? 'siem_pending') THEN
        RAISE EXCEPTION 'registration SIEM schema changed' USING ERRCODE='40001';
    END IF;$after$],
    ARRAY[$before$    IF NOT FOUND THEN RAISE EXCEPTION 'binding root epoch is missing' USING ERRCODE='40001'; END IF;
    PERFORM set_config('lock_timeout',prior,true);$before$,
$after$    IF NOT FOUND THEN RAISE EXCEPTION 'binding root epoch is missing' USING ERRCODE='40001'; END IF;

    IF (held->>'siem_pending')::bigint>0 THEN
        -- Read the count after publication. A same-transaction receipt or
        -- recount can already have applied its outstanding part.
        SELECT siem_pending INTO STRICT staged FROM ONLY pg_temp.kaname_parallel_registration WHERE singleton;
        IF staged>0 THEN
            -- Other producers can take the budget first. Never wait for
            -- that reverse lock order while holding ROOT and its journal.
            BEGIN
                LOCK TABLE ONLY kaname.workload_siem_budget IN ROW EXCLUSIVE MODE NOWAIT;
                PERFORM singleton FROM ONLY kaname.workload_siem_budget WHERE singleton FOR NO KEY UPDATE NOWAIT;
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'registration SIEM budget is missing' USING ERRCODE='40001';
                END IF;
                UPDATE ONLY kaname.workload_siem_budget SET pending=pending+staged WHERE singleton;
                UPDATE ONLY pg_temp.kaname_parallel_registration SET siem_pending=0 WHERE singleton;
            EXCEPTION WHEN lock_not_available THEN
                RAISE EXCEPTION 'registration SIEM budget is busy' USING ERRCODE='40001';
            END;
        END IF;
    END IF;
    PERFORM set_config('lock_timeout',prior,true);$after$]
]),
        ('workload_siem_account_event()', 'trigger', true,
         '78b6d9f3b3aea201cfb8899c3915d65c486e0efe3d61ffd387061625ca02ff1a',
         'fc3837bf7e1f13c4fb968ce411262c7e34b668c51d85a6c531ef96f4936667e6',
         ARRAY[
    ARRAY[$before$    ordinary_limit bigint;
BEGIN
    -- Serialise admission$before$,
$after$    ordinary_limit bigint;
    registration jsonb;
    staged bigint;
BEGIN
    IF TG_RELID IS DISTINCT FROM 'kaname.audit_outbox'::regclass
       OR TG_WHEN<>'AFTER' OR TG_LEVEL<>'ROW' OR TG_OP<>'INSERT' THEN
        RAISE EXCEPTION 'invalid SIEM event trigger' USING ERRCODE='42501';
    END IF;
    IF to_regclass('pg_temp.kaname_parallel_registration') IS NOT NULL THEN
        registration:=kaname._authority_parallel_registration_state_v1();
        IF registration->>'backend' IS DISTINCT FROM pg_backend_pid()::text
           OR registration->>'transaction_id' IS DISTINCT FROM pg_current_xact_id()::text THEN
            RAISE EXCEPTION 'SIEM accounting requires the registration transaction' USING ERRCODE='42501';
        END IF;
        IF NOT (registration ? 'siem_pending') THEN
            -- A trusted entry that began before the migration may have
            -- resumed its original body after waiting for ROOT. Retry it.
            RAISE EXCEPTION 'registration SIEM schema changed' USING ERRCODE='40001';
        END IF;
        staged:=(registration->>'siem_pending')::bigint;
        IF registration->'finished'='false'::jsonb
           AND registration#>'{intent,Fresh}'='true'::jsonb
           AND NEW.tenant_account_id=registration#>>'{intent,AccountID}'
           AND (CASE NEW.event_type
               WHEN 'iam.access_binding.granted' THEN
                   NEW.event_payload->>'binding_id'=registration#>>'{intent,OwnerBindingID}'
                   AND NEW.event_payload->>'subject_id'=registration->>'user_id'
               WHEN 'iam.user.created' THEN NEW.event_payload->>'resource_id'=registration->>'user_id'
               WHEN 'iam.user.registered' THEN NEW.event_payload->>'user_id'=registration->>'user_id'
               ELSE false
           END) THEN
            -- AFTER INSERT counts only realized rows, including inserts
            -- made in a savepoint. Both the event and its local increment
            -- disappear if that savepoint or the transaction rolls back.
            IF staged IS NOT NULL THEN
                UPDATE ONLY pg_temp.kaname_parallel_registration
                   SET siem_pending=siem_pending+1 WHERE singleton;
            END IF;
            RETURN NULL;
        END IF;
    END IF;

    -- Serialise admission$after$],
    ARRAY[$before$    IF depth > ordinary_limit AND ($before$,
$after$    -- A restricted event issued by the same transaction must still
    -- account for earlier staged inserts before claiming R4 capacity.
    IF depth + coalesce(staged,0) > ordinary_limit AND ($after$]
]),
        ('workload_siem_account_receipt()', 'trigger', true,
         'e14096cbbc416f977d7fb4fafc9638f0b5014763b63c5e03512a328709522326',
         '9c0db9768cc1f67bf07dbc602a3431e9ae0d8460da718c94a167fec687422670',
         ARRAY[
    ARRAY[$before$BEGIN
    -- "sent" requires$before$,
$after$DECLARE
    staged bigint;
BEGIN
    IF TG_RELID IS DISTINCT FROM 'kaname.audit_outbox_sink_deliveries'::regclass
       OR TG_WHEN<>'AFTER' OR TG_LEVEL<>'ROW' OR TG_OP NOT IN ('INSERT','UPDATE','DELETE') THEN
        RAISE EXCEPTION 'invalid SIEM receipt trigger' USING ERRCODE='42501';
    END IF;
    -- "sent" requires$after$],
    ARRAY[$before$    IF TG_OP <> 'INSERT' AND OLD.sink_name = 'siem' AND OLD.status = 'sent'
       AND EXISTS$before$,
$after$    -- The ordinary consumer uses another transaction. If a primary
    -- receipt changes in this transaction, account for its earlier inserts
    -- before applying the same receipt adjustments.
    IF to_regclass('pg_temp.kaname_parallel_registration') IS NOT NULL AND (
        (TG_OP <> 'INSERT' AND OLD.sink_name = 'siem' AND OLD.status = 'sent')
        OR (TG_OP <> 'DELETE' AND NEW.sink_name = 'siem' AND NEW.status = 'sent')
    ) THEN
        staged:=kaname._authority_registration_siem_take_v1();
        IF staged>0 THEN
            UPDATE ONLY kaname.workload_siem_budget SET pending=pending+staged WHERE singleton;
        END IF;
    END IF;
    IF TG_OP <> 'INSERT' AND OLD.sink_name = 'siem' AND OLD.status = 'sent'
       AND EXISTS$after$]
]),
        ('workload_siem_after_retention()', 'trigger', true,
         '87df9333734cc55e562d7bdb32f8047b2f3a92460096d3322e1efc15afde5db9',
         '31de318b3b5a2f97e91776ec3038d7cfa88475128c4854d4e3f7a58d56694032',
         ARRAY[
    ARRAY[$before$BEGIN
    PERFORM 1 FROM kaname.workload_siem_budget$before$,
$after$BEGIN
    IF TG_WHEN<>'AFTER' OR TG_LEVEL<>'STATEMENT'
       OR NOT (TG_RELID='kaname.audit_outbox'::regclass AND TG_OP IN ('DELETE','TRUNCATE')
               OR TG_RELID='kaname.audit_outbox_sink_deliveries'::regclass AND TG_OP='TRUNCATE') THEN
        RAISE EXCEPTION 'invalid SIEM retention trigger' USING ERRCODE='42501';
    END IF;
    PERFORM 1 FROM kaname.workload_siem_budget$after$],
    ARRAY[$before$           )
         WHERE singleton;
    END IF;$before$,
$after$           )
         WHERE singleton;
        -- The count includes any staged rows visible to our transaction.
        IF to_regclass('pg_temp.kaname_parallel_registration') IS NOT NULL THEN
            PERFORM kaname._authority_registration_siem_take_v1();
        END IF;
    END IF;$after$]
]),
        ('_authority_output_guards_v1(boolean,boolean)', 'void', false,
         '3ef69533eb05d64b2b0b0d2ecdadda77c10ae04fba2575a25fedfbc727db7d7c',
         '85e56df8fd1d36ce3288a36df4bd12fcb647c4dde108244b810e5c5ce4006b9c',
         ARRAY[
    ARRAY[$before$78b6d9f3b3aea201cfb8899c3915d65c486e0efe3d61ffd387061625ca02ff1a$before$,
$after$fc3837bf7e1f13c4fb968ce411262c7e34b668c51d85a6c531ef96f4936667e6$after$]
])
    ) expected(signature,result,definer,before_hash,after_hash,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid),to_jsonb(p)-'prosrc'
          INTO original,definition,attrs
          FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
         WHERE p.oid=fn AND p.proowner=current_user::regrole AND p.proowner=n.nspowner
           AND p.prokind='f' AND p.prorettype=item.result::regtype
           AND p.prosecdef=item.definer AND p.provolatile='v' AND p.proparallel='u'
           AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
           AND p.pronargdefaults=0 AND p.provariadic=0
           AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
           AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql');
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash THEN
            RAISE EXCEPTION 'registration SIEM predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        replacement:=original;
        FOREACH edit SLICE 1 IN ARRAY item.edits LOOP
            replacement:=replace(replacement,edit[1],edit[2]);
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||original||delimiter)=0
           OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'registration SIEM replacement differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||original||delimiter,quote_literal(replacement));
        IF (SELECT p.prosrc FROM pg_proc p WHERE p.oid=fn AND to_jsonb(p)-'prosrc'=attrs)
           IS DISTINCT FROM replacement THEN
            RAISE EXCEPTION 'registration SIEM catalog differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
END;
$registration_siem$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
-- An ordered entrant can already hold the shared key while it queues for
-- its address, before it joins ROOT. With ROOT held here, only try this key.
-- A failed try releases the drain at rollback, before any schema change.
-- +goose StatementBegin
DO $registration_siem_queue$
BEGIN
    IF NOT pg_catalog.pg_try_advisory_xact_lock(1262569344,0) THEN
        RAISE EXCEPTION 'registration SIEM entry queue is busy' USING ERRCODE='55P03';
    END IF;
END;
$registration_siem_queue$;
-- +goose StatementEnd
LOCK TABLE ONLY kaname.audit_outbox, ONLY kaname.audit_outbox_sink_deliveries, ONLY kaname.workload_siem_budget
    IN ACCESS EXCLUSIVE MODE NOWAIT;

-- +goose StatementBegin
DO $registration_siem$
DECLARE
    item record;
    fn regprocedure;
    original text;
    definition text;
    attrs jsonb;
    replacement text;
    delimiter text;
    entry_edits constant text[][]:=ARRAY[
    ARRAY[$before$        legacy_step text CHECK(legacy_step IN ('account','project'))$before$,
$after$        legacy_step text CHECK(legacy_step IN ('account','project')),
        siem_pending bigint CHECK(siem_pending>=0)$after$],
    ARRAY[$before$    INSERT INTO pg_temp.kaname_parallel_registration(singleton,backend,transaction_id,nonce,invoker_oid,user_id,email,external_id,enrolled)
        VALUES(true,pg_backend_pid(),pg_current_xact_id(),(proof->>'nonce')::uuid,invoker,p_user,p_email,p_external,enrolled);$before$,
$after$    -- The audit queue's ROW EXCLUSIVE lock excludes concurrent activation.
    -- A disabled budget needs neither local increments nor a final charge.
    INSERT INTO pg_temp.kaname_parallel_registration
        (singleton,backend,transaction_id,nonce,invoker_oid,user_id,email,external_id,enrolled,siem_pending)
        SELECT true,pg_backend_pid(),pg_current_xact_id(),(proof->>'nonce')::uuid,invoker,p_user,p_email,p_external,enrolled,
            CASE WHEN EXISTS(SELECT FROM ONLY kaname.workload_siem_budget WHERE singleton) THEN 0::bigint END;$after$]
];
BEGIN
    IF EXISTS (
        SELECT FROM (VALUES
            ('audit_outbox','workload_siem_account_event','workload_siem_account_event()',5,''),
            ('audit_outbox','workload_siem_after_retention','workload_siem_after_retention()',40,''),
            ('audit_outbox_sink_deliveries','workload_siem_account_receipt','workload_siem_account_receipt()',29,
                (SELECT string_agg(a.attnum::text,' ' ORDER BY array_position(ARRAY['status','sink_name'],a.attname::text))
                 FROM pg_attribute a WHERE a.attrelid='kaname.audit_outbox_sink_deliveries'::regclass
                   AND NOT a.attisdropped AND a.attname IN ('status','sink_name'))),
            ('audit_outbox_sink_deliveries','workload_siem_after_receipt_truncation','workload_siem_after_retention()',32,'')
        ) expected(rel,name,signature,bits,attrs)
        WHERE NOT EXISTS (
            SELECT FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
             WHERE t.tgrelid=to_regclass('kaname.'||expected.rel) AND t.tgname=expected.name
               AND c.relowner=current_user::regrole AND c.relkind='r'
               AND t.tgfoid=to_regprocedure('kaname.'||expected.signature)
               AND t.tgtype=expected.bits AND t.tgattr::text=expected.attrs
               AND t.tgenabled='O' AND NOT t.tgisinternal AND t.tgconstraint=0
               AND NOT (t.tgdeferrable OR t.tginitdeferred) AND t.tgnargs=0 AND t.tgqual IS NULL
               AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL)
    ) THEN
        RAISE EXCEPTION 'SIEM accounting trigger contract differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT signature,result,definer,after_hash AS before_hash,before_hash AS after_hash,edits FROM (VALUES
        ('authority_parallel_registration_enter_v1(text,text,text,text,text,text,integer)', 'timestamptz', true,
         '85010d2ea3a419568d5cb11d342d70a6a5843e20532ba18849d3cbaf230f9dfa',
         '992b5dffec63c64dab3c68b79080913cea58cfd31184706edaa5423c9ef0d1c5',
         entry_edits),
        ('authority_parallel_registration_enter_v2(text,text,text,text,text,text,integer)', 'timestamptz', true,
         '49322bd353bc67b90a45c5d77f84ed297af36aeb7aa8de5f77a8a4d57788a1cf',
         '062eab9bee3305703c84e9f1786620120c15861159cff6aad577cd50839ac6a2',
         entry_edits),
        ('_authority_parallel_registration_epoch_flush_v1()', 'trigger', true,
         '6975f9aba07c3d38dd39eca032208b5ab2916093282eb6da8e73b20db24166f1',
         'a2d1717e3c63a2e4e9addfc9449cfc02931f9294024996df2b3bdfb1722452c2',
         ARRAY[
    ARRAY[$before$    removed integer;$before$,
$after$    removed integer;
    staged bigint;$after$],
    ARRAY[$before$       OR OLD.finished OR NOT NEW.finished OR held IS DISTINCT FROM to_jsonb(NEW)$before$,
$after$       OR OLD.finished OR NOT NEW.finished
       OR held-'siem_pending' IS DISTINCT FROM to_jsonb(NEW)-'siem_pending'$after$],
    ARRAY[$before$        RAISE EXCEPTION 'parallel registration epoch requires a sealed transaction' USING ERRCODE='42501';
    END IF;$before$,
$after$        RAISE EXCEPTION 'parallel registration epoch requires a sealed transaction' USING ERRCODE='42501';
    END IF;
    IF NOT (held ? 'siem_pending') THEN
        RAISE EXCEPTION 'registration SIEM schema changed' USING ERRCODE='40001';
    END IF;$after$],
    ARRAY[$before$    IF NOT FOUND THEN RAISE EXCEPTION 'binding root epoch is missing' USING ERRCODE='40001'; END IF;
    PERFORM set_config('lock_timeout',prior,true);$before$,
$after$    IF NOT FOUND THEN RAISE EXCEPTION 'binding root epoch is missing' USING ERRCODE='40001'; END IF;

    IF (held->>'siem_pending')::bigint>0 THEN
        -- Read the count after publication. A same-transaction receipt or
        -- recount can already have applied its outstanding part.
        SELECT siem_pending INTO STRICT staged FROM ONLY pg_temp.kaname_parallel_registration WHERE singleton;
        IF staged>0 THEN
            -- Other producers can take the budget first. Never wait for
            -- that reverse lock order while holding ROOT and its journal.
            BEGIN
                LOCK TABLE ONLY kaname.workload_siem_budget IN ROW EXCLUSIVE MODE NOWAIT;
                PERFORM singleton FROM ONLY kaname.workload_siem_budget WHERE singleton FOR NO KEY UPDATE NOWAIT;
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'registration SIEM budget is missing' USING ERRCODE='40001';
                END IF;
                UPDATE ONLY kaname.workload_siem_budget SET pending=pending+staged WHERE singleton;
                UPDATE ONLY pg_temp.kaname_parallel_registration SET siem_pending=0 WHERE singleton;
            EXCEPTION WHEN lock_not_available THEN
                RAISE EXCEPTION 'registration SIEM budget is busy' USING ERRCODE='40001';
            END;
        END IF;
    END IF;
    PERFORM set_config('lock_timeout',prior,true);$after$]
]),
        ('workload_siem_account_event()', 'trigger', true,
         '78b6d9f3b3aea201cfb8899c3915d65c486e0efe3d61ffd387061625ca02ff1a',
         'fc3837bf7e1f13c4fb968ce411262c7e34b668c51d85a6c531ef96f4936667e6',
         ARRAY[
    ARRAY[$before$    ordinary_limit bigint;
BEGIN
    -- Serialise admission$before$,
$after$    ordinary_limit bigint;
    registration jsonb;
    staged bigint;
BEGIN
    IF TG_RELID IS DISTINCT FROM 'kaname.audit_outbox'::regclass
       OR TG_WHEN<>'AFTER' OR TG_LEVEL<>'ROW' OR TG_OP<>'INSERT' THEN
        RAISE EXCEPTION 'invalid SIEM event trigger' USING ERRCODE='42501';
    END IF;
    IF to_regclass('pg_temp.kaname_parallel_registration') IS NOT NULL THEN
        registration:=kaname._authority_parallel_registration_state_v1();
        IF registration->>'backend' IS DISTINCT FROM pg_backend_pid()::text
           OR registration->>'transaction_id' IS DISTINCT FROM pg_current_xact_id()::text THEN
            RAISE EXCEPTION 'SIEM accounting requires the registration transaction' USING ERRCODE='42501';
        END IF;
        IF NOT (registration ? 'siem_pending') THEN
            -- A trusted entry that began before the migration may have
            -- resumed its original body after waiting for ROOT. Retry it.
            RAISE EXCEPTION 'registration SIEM schema changed' USING ERRCODE='40001';
        END IF;
        staged:=(registration->>'siem_pending')::bigint;
        IF registration->'finished'='false'::jsonb
           AND registration#>'{intent,Fresh}'='true'::jsonb
           AND NEW.tenant_account_id=registration#>>'{intent,AccountID}'
           AND (CASE NEW.event_type
               WHEN 'iam.access_binding.granted' THEN
                   NEW.event_payload->>'binding_id'=registration#>>'{intent,OwnerBindingID}'
                   AND NEW.event_payload->>'subject_id'=registration->>'user_id'
               WHEN 'iam.user.created' THEN NEW.event_payload->>'resource_id'=registration->>'user_id'
               WHEN 'iam.user.registered' THEN NEW.event_payload->>'user_id'=registration->>'user_id'
               ELSE false
           END) THEN
            -- AFTER INSERT counts only realized rows, including inserts
            -- made in a savepoint. Both the event and its local increment
            -- disappear if that savepoint or the transaction rolls back.
            IF staged IS NOT NULL THEN
                UPDATE ONLY pg_temp.kaname_parallel_registration
                   SET siem_pending=siem_pending+1 WHERE singleton;
            END IF;
            RETURN NULL;
        END IF;
    END IF;

    -- Serialise admission$after$],
    ARRAY[$before$    IF depth > ordinary_limit AND ($before$,
$after$    -- A restricted event issued by the same transaction must still
    -- account for earlier staged inserts before claiming R4 capacity.
    IF depth + coalesce(staged,0) > ordinary_limit AND ($after$]
]),
        ('workload_siem_account_receipt()', 'trigger', true,
         'e14096cbbc416f977d7fb4fafc9638f0b5014763b63c5e03512a328709522326',
         '9c0db9768cc1f67bf07dbc602a3431e9ae0d8460da718c94a167fec687422670',
         ARRAY[
    ARRAY[$before$BEGIN
    -- "sent" requires$before$,
$after$DECLARE
    staged bigint;
BEGIN
    IF TG_RELID IS DISTINCT FROM 'kaname.audit_outbox_sink_deliveries'::regclass
       OR TG_WHEN<>'AFTER' OR TG_LEVEL<>'ROW' OR TG_OP NOT IN ('INSERT','UPDATE','DELETE') THEN
        RAISE EXCEPTION 'invalid SIEM receipt trigger' USING ERRCODE='42501';
    END IF;
    -- "sent" requires$after$],
    ARRAY[$before$    IF TG_OP <> 'INSERT' AND OLD.sink_name = 'siem' AND OLD.status = 'sent'
       AND EXISTS$before$,
$after$    -- The ordinary consumer uses another transaction. If a primary
    -- receipt changes in this transaction, account for its earlier inserts
    -- before applying the same receipt adjustments.
    IF to_regclass('pg_temp.kaname_parallel_registration') IS NOT NULL AND (
        (TG_OP <> 'INSERT' AND OLD.sink_name = 'siem' AND OLD.status = 'sent')
        OR (TG_OP <> 'DELETE' AND NEW.sink_name = 'siem' AND NEW.status = 'sent')
    ) THEN
        staged:=kaname._authority_registration_siem_take_v1();
        IF staged>0 THEN
            UPDATE ONLY kaname.workload_siem_budget SET pending=pending+staged WHERE singleton;
        END IF;
    END IF;
    IF TG_OP <> 'INSERT' AND OLD.sink_name = 'siem' AND OLD.status = 'sent'
       AND EXISTS$after$]
]),
        ('workload_siem_after_retention()', 'trigger', true,
         '87df9333734cc55e562d7bdb32f8047b2f3a92460096d3322e1efc15afde5db9',
         '31de318b3b5a2f97e91776ec3038d7cfa88475128c4854d4e3f7a58d56694032',
         ARRAY[
    ARRAY[$before$BEGIN
    PERFORM 1 FROM kaname.workload_siem_budget$before$,
$after$BEGIN
    IF TG_WHEN<>'AFTER' OR TG_LEVEL<>'STATEMENT'
       OR NOT (TG_RELID='kaname.audit_outbox'::regclass AND TG_OP IN ('DELETE','TRUNCATE')
               OR TG_RELID='kaname.audit_outbox_sink_deliveries'::regclass AND TG_OP='TRUNCATE') THEN
        RAISE EXCEPTION 'invalid SIEM retention trigger' USING ERRCODE='42501';
    END IF;
    PERFORM 1 FROM kaname.workload_siem_budget$after$],
    ARRAY[$before$           )
         WHERE singleton;
    END IF;$before$,
$after$           )
         WHERE singleton;
        -- The count includes any staged rows visible to our transaction.
        IF to_regclass('pg_temp.kaname_parallel_registration') IS NOT NULL THEN
            PERFORM kaname._authority_registration_siem_take_v1();
        END IF;
    END IF;$after$]
]),
        ('_authority_output_guards_v1(boolean,boolean)', 'void', false,
         '3ef69533eb05d64b2b0b0d2ecdadda77c10ae04fba2575a25fedfbc727db7d7c',
         '85e56df8fd1d36ce3288a36df4bd12fcb647c4dde108244b810e5c5ce4006b9c',
         ARRAY[
    ARRAY[$before$78b6d9f3b3aea201cfb8899c3915d65c486e0efe3d61ffd387061625ca02ff1a$before$,
$after$fc3837bf7e1f13c4fb968ce411262c7e34b668c51d85a6c531ef96f4936667e6$after$]
])
    ) expected(signature,result,definer,before_hash,after_hash,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid),to_jsonb(p)-'prosrc'
          INTO original,definition,attrs
          FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
         WHERE p.oid=fn AND p.proowner=current_user::regrole AND p.proowner=n.nspowner
           AND p.prokind='f' AND p.prorettype=item.result::regtype
           AND p.prosecdef=item.definer AND p.provolatile='v' AND p.proparallel='u'
           AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
           AND p.pronargdefaults=0 AND p.provariadic=0
           AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
           AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql');
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash THEN
            RAISE EXCEPTION 'registration SIEM predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        replacement:=original;
        FOR position IN REVERSE array_upper(item.edits,1)..array_lower(item.edits,1) LOOP
            replacement:=replace(replacement,item.edits[position][2],item.edits[position][1]);
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||original||delimiter)=0
           OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'registration SIEM replacement differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||original||delimiter,quote_literal(replacement));
        IF (SELECT p.prosrc FROM pg_proc p WHERE p.oid=fn AND to_jsonb(p)-'prosrc'=attrs)
           IS DISTINCT FROM replacement THEN
            RAISE EXCEPTION 'registration SIEM catalog differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
END;
$registration_siem$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_registration_siem_take_v1();
