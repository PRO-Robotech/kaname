-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-role-outputs.md
--
-- Under the same authority gate as Gen1 writers, replace only the two
-- output reservations. Use separate VOLATILE statements for each key and
-- the subsequent absence check, so a preceding commit is visible.
-- +goose Up
SET LOCAL lock_timeout = '10s';
SELECT pg_catalog.pg_advisory_xact_lock(1262569283,0);
-- +goose StatementBegin
-- The role prewait already has the INSERT modes. Acquire them explicitly
-- here too, in producer order, before examining any trigger or allocating
-- an ID. A protocol drain serializes maintenance of trigger functions.
CREATE FUNCTION kaname._authority_output_guards_v1(p_audit boolean, p_reconcile boolean)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $guards$
DECLARE
    audit constant oid := 'kaname.audit_outbox'::regclass;
    reconcile constant oid := 'kaname.resource_reconcile_outbox'::regclass;
    rel oid;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF current_setting('transaction_isolation') <> 'read committed'
       OR current_setting('session_replication_role') NOT IN ('origin','local')
       OR p_audit IS NULL OR p_reconcile IS NULL OR NOT (p_audit OR p_reconcile) THEN
        RAISE EXCEPTION 'unsupported output reservation context' USING ERRCODE='42501';
    END IF;
    IF p_audit THEN
        LOCK TABLE ONLY kaname.audit_outbox IN ROW EXCLUSIVE MODE NOWAIT;
    END IF;
    IF p_reconcile THEN
        LOCK TABLE ONLY kaname.resource_reconcile_outbox IN ROW EXCLUSIVE MODE NOWAIT;
        IF to_regclass(pg_get_serial_sequence('kaname.resource_reconcile_outbox','id'))
           IS DISTINCT FROM 'kaname.resource_reconcile_outbox_id_seq'::regclass THEN
            RAISE EXCEPTION 'reconcile sequence differs' USING ERRCODE='42501';
        END IF;
    END IF;
    FOR rel IN SELECT q.id FROM (VALUES (audit,p_audit),(reconcile,p_reconcile)) AS q(id,needed)
               WHERE q.needed LOOP
        IF NOT EXISTS (
            SELECT FROM pg_class c JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname='id'
            JOIN pg_index i ON i.indrelid=c.oid AND i.indisprimary
            JOIN pg_class ix ON ix.oid=i.indexrelid AND ix.relkind='i'
            JOIN pg_constraint k ON k.conrelid=c.oid AND k.conindid=ix.oid AND k.contype='p'
            JOIN pg_opclass op ON op.oid=i.indclass[0] AND op.opcmethod=ix.relam
             WHERE c.oid=rel AND c.relowner=current_user::regrole AND c.relkind='r'
               AND c.relpersistence='p' AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhasrules)
               AND a.attnotnull AND NOT a.attisdropped AND a.attnum=1
               AND a.atttypid=CASE WHEN rel=audit THEN 'text'::regtype ELSE 'bigint'::regtype END
               AND a.attidentity::text=CASE WHEN rel=audit THEN '' ELSE 'a' END
               AND a.attgenerated='' AND a.atttypmod=-1
               AND a.attcollation=CASE WHEN rel=audit THEN 'pg_catalog."default"'::regcollation::oid ELSE 0::oid END
               AND i.indcollation[0]=a.attcollation AND i.indnatts=1 AND i.indoption[0]=0
               AND ix.relam=(SELECT oid FROM pg_am WHERE amname='btree')
               AND op.opcnamespace='pg_catalog'::regnamespace AND op.opcintype=a.atttypid
               AND op.opcname::text=CASE WHEN rel=audit THEN 'text_ops' ELSE 'int8_ops' END
               AND k.convalidated AND NOT k.condeferrable AND NOT k.condeferred
               AND i.indisunique AND i.indimmediate AND i.indisvalid AND i.indisready AND i.indislive
               AND i.indnkeyatts=1 AND i.indkey[0]=a.attnum AND i.indpred IS NULL AND i.indexprs IS NULL)
           OR EXISTS (SELECT FROM pg_inherits WHERE inhrelid=rel OR inhparent=rel)
           OR EXISTS (SELECT FROM pg_index WHERE indrelid=rel AND (indisexclusion OR (indisunique AND NOT indisprimary)))
           OR EXISTS (SELECT FROM pg_constraint WHERE conrelid=rel AND contype='f') THEN
            RAISE EXCEPTION 'output identity or unique constraint differs' USING ERRCODE='42501';
        END IF;
        -- Check every INSERT hook and every BEFORE ROW UPDATE hook.
        -- An UPDATE trigger without an OF list can also rewrite NEW.id.
        IF EXISTS (
            WITH expected(queue,trigger_name,fn,bits,attrs,body) AS (VALUES
                (audit, 'authority_audit_id_guard_v2', 'authority_audit_id_guard_v2', 23, '1',
                    '0cf104b6afeca23dd8ab6932ae5d48383132b08ce8feccf7a4cf320eac2fdc84'),
                (audit, 'authority_audit_applied_v2', 'authority_audit_applied_v2', 5, '',
                    'b43a45a017d3b646301d3b0eb746d46ae7ee7d3a0539b2c8b91600c5a4c697a3'),
                (audit, 'workload_siem_account_event', 'workload_siem_account_event', 5, '',
                    '78b6d9f3b3aea201cfb8899c3915d65c486e0efe3d61ffd387061625ca02ff1a'),
                (reconcile, 'authority_reconcile_id_guard_v2', 'authority_reconcile_id_guard_v2', 23, '1',
                    '65a082068a1279c640a8c57d002ef4ef31c4e8dd4a146006ce70bbdcc86c558b'),
                (reconcile, 'authority_reconcile_applied_v2', 'authority_reconcile_applied_v2', 5, '',
                    '9c8514fc851017709d8dc63db0b71599df6681f04091dd7672cdc12f99045482'),
                (reconcile, 'resource_reconcile_attempt_guard', '_resource_reconcile_attempt_guard_v1', 19, '6 8 7',
                    'edfd0769b709a53d927654cea35def397e2ebd6f25bb08abdf774098e72fa649'),
                (reconcile, 'resource_reconcile_outbox_notify_trigger', 'resource_reconcile_outbox_notify', 5, '',
                    'e4c9b8e7cbbdb4d5661c0e7d5bcc239ffeb718cdc1a0225010f6a62f62e8a869'),
                (rel, 'aaa_parallel_registration_callback', '_authority_parallel_registration_callback_v1', 23, '',
                    'ef7c6907242f741fc12423440a943ce84a23004ad6172773bd26e4ce11af02b9')
            ), actual AS (
                SELECT t.tgname, t.tgtype, t.tgattr, t.tgenabled, t.tgisinternal, t.tgqual IS NULL AS unconditional,
                       t.tgnargs, p.proname, p.pronamespace, p.proowner, p.prosecdef, p.provolatile,
                       p.proconfig, p.prolang, p.prosrc, p.pronargs, p.prorettype
                  FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid
                 WHERE t.tgrelid=rel AND (t.tgtype & 4 <> 0 OR t.tgtype & 19 = 19)
            )
            SELECT FROM (SELECT * FROM expected WHERE queue=rel) e FULL JOIN actual a ON a.tgname::text=e.trigger_name
            WHERE e.trigger_name IS NULL OR a.tgname IS NULL OR a.tgtype<>e.bits OR a.tgattr::text<>e.attrs
               OR a.tgenabled NOT IN ('O','A') OR a.tgisinternal OR NOT a.unconditional OR a.tgnargs<>0
               OR a.pronamespace<>'kaname'::regnamespace OR a.proname::text<>e.fn OR a.pronargs<>0
               OR a.proowner<>current_user::regrole OR a.provolatile<>'v' OR a.prorettype<>'trigger'::regtype
               OR a.prolang<>(SELECT oid FROM pg_language WHERE lanname='plpgsql')
               OR a.prosecdef IS DISTINCT FROM (e.fn<>'resource_reconcile_outbox_notify')
               OR a.proconfig IS DISTINCT FROM CASE WHEN e.fn<>'resource_reconcile_outbox_notify'
                                                    THEN ARRAY['search_path=pg_catalog, pg_temp'] END
               OR encode(sha256(convert_to(a.prosrc,'UTF8')),'hex')<>e.body
        ) THEN
            RAISE EXCEPTION 'output identity trigger contract differs' USING ERRCODE='42501';
        END IF;
    END LOOP;
END
$guards$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname._authority_output_guards_v1(boolean,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kaname._authority_output_guards_v1(boolean,boolean) TO CURRENT_USER;
-- +goose StatementBegin
DO $private$
DECLARE recipient name;
BEGIN
    FOR recipient IN SELECT r.rolname FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
          JOIN pg_roles r ON r.oid=a.grantee
         WHERE p.oid='kaname._authority_output_guards_v1(boolean,boolean)'::regprocedure AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kaname._authority_output_guards_v1(boolean,boolean) FROM %I CASCADE',recipient);
    END LOOP;
END
$private$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $role_outputs$
DECLARE
    target constant regprocedure := 'kaname._authority_role_gen1_outputs_v1(jsonb,jsonb,text,jsonb,jsonb)'::regprocedure;
    original text;
    definition text;
    attrs jsonb;
    patched text;
    tag text;
BEGIN
    IF NOT pg_catalog.pg_try_advisory_xact_lock(1262569283,0) THEN
        RAISE EXCEPTION 'role output protocol is busy' USING ERRCODE='55P03';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang
         WHERE p.oid='kaname._authority_output_guards_v1(boolean,boolean)'::regprocedure
           AND p.proowner=current_user::regrole AND p.prokind='f' AND l.lanname='plpgsql'
           AND NOT (p.prosecdef OR p.proisstrict OR p.proretset OR p.proleakproof)
           AND p.provolatile='v' AND p.proparallel='u' AND p.prorettype='void'::regtype
           AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
           AND p.proargnames=ARRAY['p_audit','p_reconcile'] AND p.pronargdefaults=0
           AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.provariadic=0
           AND p.prosupport=0 AND p.procost=100 AND p.prorows=0 AND p.probin IS NULL AND p.prosqlbody IS NULL
           AND EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee=p.proowner AND a.grantor=p.proowner
                       AND a.privilege_type='EXECUTE')
           AND NOT EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee<>p.proowner)
           AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='3ef69533eb05d64b2b0b0d2ecdadda77c10ae04fba2575a25fedfbc727db7d7c'
           AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc s WHERE s.pronamespace=p.pronamespace
                           AND s.proname=p.proname AND s.oid<>p.oid)) THEN
        RAISE EXCEPTION 'unexpected queue guard catalog' USING ERRCODE='55000';
    END IF;
    SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid), to_jsonb(p)-'prosrc'
      INTO original, definition, attrs
      FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
      JOIN pg_catalog.pg_language l ON l.oid=p.prolang
     WHERE p.oid=target AND p.proowner=current_user::regrole AND n.nspowner=p.proowner
       AND p.prokind='f' AND NOT (p.prosecdef OR p.proisstrict OR p.proretset OR p.proleakproof)
       AND l.lanname='plpgsql' AND p.provolatile='v' AND p.prorettype='jsonb'::regtype
       AND p.proargnames=ARRAY['p_request','p_actor','p_audit','p_old','p_new']
       AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.pronargdefaults=0 AND p.provariadic=0
       AND p.proparallel='u' AND p.prosupport=0 AND p.procost=100 AND p.prorows=0
       AND p.probin IS NULL AND p.prosqlbody IS NULL
       AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
       AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc s WHERE s.pronamespace=p.pronamespace
                       AND s.proname=p.proname AND s.oid<>p.oid)
       AND EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee=p.proowner AND a.grantor=p.proowner
                   AND a.privilege_type='EXECUTE')
       AND NOT EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee<>p.proowner);
    IF NOT FOUND OR encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM
            'f50577f0f351a25f3d536b985f4d70eadd77bdbdda293d8646f955e2a3127529' THEN
        RAISE EXCEPTION 'unexpected Gen1 role output predecessor' USING ERRCODE='55000';
    END IF;
    patched := original;
    patched := replace(patched,$old$    LOCK TABLE ONLY kaname.audit_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    IF NOT pg_try_advisory_xact_lock(1262569298,hashtext(p_audit))
      OR EXISTS(SELECT FROM ONLY kaname.audit_outbox a WHERE a.id=p_audit) THEN$old$,
$new$    PERFORM kaname._authority_output_guards_v1(true,need_reconcile);
    IF NOT pg_try_advisory_xact_lock(1262569298,hashtext(p_audit)) THEN
        RAISE EXCEPTION 'Gen1 role audit slot busy' USING ERRCODE='40001';
    END IF;
    IF EXISTS(SELECT FROM ONLY kaname.audit_outbox a WHERE a.id=p_audit) THEN$new$);
    patched := replace(patched,$old$        LOCK TABLE ONLY kaname.resource_reconcile_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;
        reconcile.id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        IF reconcile.id<=0 OR NOT pg_try_advisory_xact_lock(1262569299,hashtext(reconcile.id::text))
           OR EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox r WHERE r.id=reconcile.id) THEN$old$,
$new$        reconcile.id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        IF reconcile.id<=0 OR NOT pg_try_advisory_xact_lock(1262569299,hashtext(reconcile.id::text)) THEN
            RAISE EXCEPTION 'Gen1 role reconcile slot busy' USING ERRCODE='40001';
        END IF;
        IF EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox r WHERE r.id=reconcile.id) THEN$new$);
    tag := substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
    IF tag IS NULL OR strpos(definition,tag||original||tag)=0 OR encode(sha256(convert_to(patched,'UTF8')),'hex')<>
            'a0cfea3aae85be5492c9f48a3c99fd24229cdf9fc3a77aae1ef0132c7724a3ee' THEN
        RAISE EXCEPTION 'unexpected role output definition' USING ERRCODE='55000';
    END IF;
    EXECUTE replace(definition,tag||original||tag,quote_literal(patched));
    IF (SELECT p.prosrc FROM pg_catalog.pg_proc p WHERE p.oid=target AND to_jsonb(p)-'prosrc'=attrs)
       IS DISTINCT FROM patched THEN
        RAISE EXCEPTION 'role output installation differs' USING ERRCODE='55000';
    END IF;
END
$role_outputs$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $role_outputs$
DECLARE
    target constant regprocedure := 'kaname._authority_role_gen1_outputs_v1(jsonb,jsonb,text,jsonb,jsonb)'::regprocedure;
    original text;
    definition text;
    attrs jsonb;
    patched text;
    tag text;
BEGIN
    IF NOT pg_catalog.pg_try_advisory_xact_lock(1262569283,0) THEN
        RAISE EXCEPTION 'role output protocol is busy' USING ERRCODE='55P03';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang
         WHERE p.oid='kaname._authority_output_guards_v1(boolean,boolean)'::regprocedure
           AND p.proowner=current_user::regrole AND p.prokind='f' AND l.lanname='plpgsql'
           AND NOT (p.prosecdef OR p.proisstrict OR p.proretset OR p.proleakproof)
           AND p.provolatile='v' AND p.proparallel='u' AND p.prorettype='void'::regtype
           AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
           AND p.proargnames=ARRAY['p_audit','p_reconcile'] AND p.pronargdefaults=0
           AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.provariadic=0
           AND p.prosupport=0 AND p.procost=100 AND p.prorows=0 AND p.probin IS NULL AND p.prosqlbody IS NULL
           AND EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee=p.proowner AND a.grantor=p.proowner
                       AND a.privilege_type='EXECUTE')
           AND NOT EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee<>p.proowner)
           AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='3ef69533eb05d64b2b0b0d2ecdadda77c10ae04fba2575a25fedfbc727db7d7c'
           AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc s WHERE s.pronamespace=p.pronamespace
                           AND s.proname=p.proname AND s.oid<>p.oid)) THEN
        RAISE EXCEPTION 'unexpected queue guard catalog' USING ERRCODE='55000';
    END IF;
    SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid), to_jsonb(p)-'prosrc'
      INTO original, definition, attrs
      FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
      JOIN pg_catalog.pg_language l ON l.oid=p.prolang
     WHERE p.oid=target AND p.proowner=current_user::regrole AND n.nspowner=p.proowner
       AND p.prokind='f' AND NOT (p.prosecdef OR p.proisstrict OR p.proretset OR p.proleakproof)
       AND l.lanname='plpgsql' AND p.provolatile='v' AND p.prorettype='jsonb'::regtype
       AND p.proargnames=ARRAY['p_request','p_actor','p_audit','p_old','p_new']
       AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.pronargdefaults=0 AND p.provariadic=0
       AND p.proparallel='u' AND p.prosupport=0 AND p.procost=100 AND p.prorows=0
       AND p.probin IS NULL AND p.prosqlbody IS NULL
       AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
       AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc s WHERE s.pronamespace=p.pronamespace
                       AND s.proname=p.proname AND s.oid<>p.oid)
       AND EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee=p.proowner AND a.grantor=p.proowner
                   AND a.privilege_type='EXECUTE')
       AND NOT EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee<>p.proowner);
    IF NOT FOUND OR encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM
            'a0cfea3aae85be5492c9f48a3c99fd24229cdf9fc3a77aae1ef0132c7724a3ee' THEN
        RAISE EXCEPTION 'unexpected Gen1 role output predecessor' USING ERRCODE='55000';
    END IF;
    patched := original;
    patched := replace(patched,$old$    PERFORM kaname._authority_output_guards_v1(true,need_reconcile);
    IF NOT pg_try_advisory_xact_lock(1262569298,hashtext(p_audit)) THEN
        RAISE EXCEPTION 'Gen1 role audit slot busy' USING ERRCODE='40001';
    END IF;
    IF EXISTS(SELECT FROM ONLY kaname.audit_outbox a WHERE a.id=p_audit) THEN$old$,
$new$    LOCK TABLE ONLY kaname.audit_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    IF NOT pg_try_advisory_xact_lock(1262569298,hashtext(p_audit))
      OR EXISTS(SELECT FROM ONLY kaname.audit_outbox a WHERE a.id=p_audit) THEN$new$);
    patched := replace(patched,$old$        reconcile.id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        IF reconcile.id<=0 OR NOT pg_try_advisory_xact_lock(1262569299,hashtext(reconcile.id::text)) THEN
            RAISE EXCEPTION 'Gen1 role reconcile slot busy' USING ERRCODE='40001';
        END IF;
        IF EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox r WHERE r.id=reconcile.id) THEN$old$,
$new$        LOCK TABLE ONLY kaname.resource_reconcile_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;
        reconcile.id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        IF reconcile.id<=0 OR NOT pg_try_advisory_xact_lock(1262569299,hashtext(reconcile.id::text))
           OR EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox r WHERE r.id=reconcile.id) THEN$new$);
    tag := substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
    IF tag IS NULL OR strpos(definition,tag||original||tag)=0 OR encode(sha256(convert_to(patched,'UTF8')),'hex')<>
            'f50577f0f351a25f3d536b985f4d70eadd77bdbdda293d8646f955e2a3127529' THEN
        RAISE EXCEPTION 'unexpected role output definition' USING ERRCODE='55000';
    END IF;
    EXECUTE replace(definition,tag||original||tag,quote_literal(patched));
    IF (SELECT p.prosrc FROM pg_catalog.pg_proc p WHERE p.oid=target AND to_jsonb(p)-'prosrc'=attrs)
       IS DISTINCT FROM patched THEN
        RAISE EXCEPTION 'role output installation differs' USING ERRCODE='55000';
    END IF;
END
$role_outputs$;
-- +goose StatementEnd
DROP FUNCTION kaname._authority_output_guards_v1(boolean,boolean);
