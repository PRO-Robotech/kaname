-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-invitation-delivery.md
--
-- Prehold the queue modes used by the inserts. Preserve the predecessor's
-- lock set for every authority source, including the entire FGA outbox.
-- Three dependent checks attest the exact function bodies in sequence.
-- +goose Up
SET LOCAL lock_timeout = '10s';
-- +goose StatementBegin
DO $personal_delivery$
DECLARE
    account_executor oid;
    project_executor oid;
    target record;
    original text;
    definition text;
    attributes jsonb;
    replacement text;
    fragment text[];
    quote_tag text;
BEGIN
    PERFORM pg_catalog.pg_advisory_xact_lock(1262569283,0);
    -- Enrollment uses the same authority gate. The two exporters may
    -- already belong to an enrolled pair, or neither may be installed.
    LOCK TABLE ONLY kaname.authority_account_create_executor,
        ONLY kaname.authority_project_create_executor IN SHARE MODE NOWAIT;
    SELECT executor_oid INTO account_executor FROM ONLY kaname.authority_account_create_executor WHERE singleton;
    SELECT executor_oid INTO project_executor FROM ONLY kaname.authority_project_create_executor WHERE singleton;
    IF EXISTS (SELECT FROM (
          SELECT * FROM ONLY kaname.authority_account_create_executor
          UNION ALL SELECT * FROM ONLY kaname.authority_project_create_executor
       ) e WHERE NOT e.singleton OR NOT EXISTS (
          SELECT FROM pg_catalog.pg_roles app, pg_catalog.pg_roles writer
          WHERE app.oid=e.runtime_oid AND app.rolname=e.runtime_name AND app.rolcanlogin
            AND writer.oid=e.executor_oid AND writer.rolname=e.executor_name AND writer.rolcanlogin
            AND app.oid<>writer.oid AND writer.oid<>current_user::regrole AND app.oid<>current_user::regrole))
       OR (project_executor IS NOT NULL AND project_executor IS DISTINCT FROM account_executor) THEN
        RAISE EXCEPTION 'personal activation enrollment differs' USING ERRCODE='55000';
    END IF;

    FOR target IN SELECT * FROM (VALUES
        (1, 'kaname._authority_personal_bootstrap_frontier_v1(jsonb)'::regprocedure,
         '94642272750d2587b19d1a019128aa657f79eff3535fece237a051f497aca377',
         'c6105da179be622c7156cd4dc729c5263faf06e86dae7fbcdcff9e1d188a4f9e',
         true, 'v', 'void'::regtype, ARRAY['p_intent']::text[], NULL::oid,
         ARRAY[ARRAY[$old$ONLY kaname.audit_outbox, ONLY kaname.authority_binding_epoch,$old$, $new$ONLY kaname.authority_binding_epoch,$new$],
               ARRAY[$old$ONLY kaname.invite_mail_outbox, ONLY kaname.invite_mail_windows,$old$, $new$ONLY kaname.invite_mail_windows,$new$],
               ARRAY[$old$    LOCK TABLE kaname.resource_scope_edge IN ACCESS SHARE MODE NOWAIT;$old$, $new$    -- The sender can only claim committed events. Neither queue is a
    -- grant source. Keep the actual INSERT locks across the decision
    -- without excluding unrelated claim, retry and ACK transactions.
    LOCK TABLE ONLY kaname.audit_outbox, ONLY kaname.invite_mail_outbox IN ROW EXCLUSIVE MODE NOWAIT;
    LOCK TABLE kaname.resource_scope_edge IN ACCESS SHARE MODE NOWAIT;$new$]]),
        (2, 'kaname.authority_personal_bootstrap_ready_v1()'::regprocedure,
         '4586070d6a0442f8cddf943e7a39038f4bcb3137dd325bcde59b67a0ede53f09',
         '17adaa5e4f17c204ff071b1cc6e2d34296911f53d0c7f432a5a9478dc4b3a015',
         true, 's', 'boolean'::regtype, NULL::text[], account_executor,
         ARRAY[ARRAY[$old$94642272750d2587b19d1a019128aa657f79eff3535fece237a051f497aca377$old$, $new$c6105da179be622c7156cd4dc729c5263faf06e86dae7fbcdcff9e1d188a4f9e$new$]]),
        (3, 'kaname._authority_project_create_gen1_dependencies_v1(oid)'::regprocedure,
         'ca80415f2c75e958b4de887c8bae37713c011d6a222668fb2885a93ba2b56061',
         'd6b5243743798d9cd545801b82244941a98f49a8bd16c0491fc83ddcada5875c',
         false, 's', 'boolean'::regtype, ARRAY['p_executor']::text[], NULL::oid,
         ARRAY[ARRAY[$old$4586070d6a0442f8cddf943e7a39038f4bcb3137dd325bcde59b67a0ede53f09$old$, $new$17adaa5e4f17c204ff071b1cc6e2d34296911f53d0c7f432a5a9478dc4b3a015$new$]]),
        (4, 'kaname.authority_project_create_gen1_ready_v1(oid,text)'::regprocedure,
         'f7746b5cae1316ed78f7adeb34d9d25bc65c47bcb2570b883715af9d289cefb4',
         '21623349e73a8b08f0672b1849c9769f5167abff1ffdf18d5eda098e33a13598',
         true, 's', 'boolean'::regtype, ARRAY['p_runtime','p_runtime_name']::text[], project_executor,
         ARRAY[ARRAY[$old$ca80415f2c75e958b4de887c8bae37713c011d6a222668fb2885a93ba2b56061$old$, $new$d6b5243743798d9cd545801b82244941a98f49a8bd16c0491fc83ddcada5875c$new$]])
    ) AS edits(step, routine, expected, installed, definer, volatility, returns_type, arg_names, executor, fragments)
    ORDER BY step
    LOOP
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid), to_jsonb(p)-'prosrc'
          INTO original, definition, attributes
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
          JOIN pg_catalog.pg_language l ON l.oid=p.prolang
         WHERE p.oid=target.routine AND p.proowner=current_user::regrole
           AND n.nspname='kaname' AND n.nspowner=p.proowner
           AND p.prokind='f' AND p.prosecdef=target.definer
           AND NOT (p.proisstrict OR p.proretset OR p.proleakproof)
           AND l.lanname='plpgsql' AND p.provolatile::text=target.volatility
           AND p.prorettype=target.returns_type AND p.proargnames IS NOT DISTINCT FROM target.arg_names
           AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.pronargdefaults=0 AND p.provariadic=0
           AND p.proparallel='u' AND p.prosupport=0 AND p.procost=100 AND p.prorows=0
           AND p.probin IS NULL AND p.prosqlbody IS NULL
           AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
           AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc sibling WHERE sibling.pronamespace=p.pronamespace
                           AND sibling.proname=p.proname AND sibling.oid<>p.oid)
           AND EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee=p.proowner AND a.grantor=p.proowner
                       AND a.privilege_type='EXECUTE')
           AND NOT EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee<>p.proowner AND
                 (a.grantee IS DISTINCT FROM target.executor OR a.grantor<>p.proowner
                  OR a.is_grantable OR a.privilege_type<>'EXECUTE'))
           AND (target.executor IS NULL OR EXISTS (
                 SELECT FROM aclexplode(p.proacl) a WHERE a.grantee=target.executor));
        IF NOT FOUND OR encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM target.expected THEN
            RAISE EXCEPTION 'unexpected personal activation predecessor %', target.routine USING ERRCODE='55000';
        END IF;
        replacement := original;
        FOREACH fragment SLICE 1 IN ARRAY target.fragments LOOP
            replacement := replace(replacement, fragment[1], fragment[2]);
        END LOOP;
        IF encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM target.installed THEN
            RAISE EXCEPTION 'invalid personal activation patch %', target.routine USING ERRCODE='55000';
        END IF;
        quote_tag := substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF quote_tag IS NULL OR strpos(definition,quote_tag||original||quote_tag)=0 THEN
            RAISE EXCEPTION 'unexpected personal activation definition %', target.routine USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,quote_tag||original||quote_tag,quote_literal(replacement));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=target.routine AND to_jsonb(p)-'prosrc'=attributes)
           IS DISTINCT FROM target.installed THEN
            RAISE EXCEPTION 'invalid personal activation installation %', target.routine USING ERRCODE='55000';
        END IF;
    END LOOP;
END
$personal_delivery$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $personal_delivery$
DECLARE
    account_executor oid;
    project_executor oid;
    target record;
    original text;
    definition text;
    attributes jsonb;
    replacement text;
    fragment text[];
    quote_tag text;
BEGIN
    IF NOT pg_catalog.pg_try_advisory_xact_lock(1262569283,0) THEN
        RAISE EXCEPTION 'personal activation authority protocol is busy' USING ERRCODE='55P03';
    END IF;
    -- Enrollment uses the same authority gate. The two exporters may
    -- already belong to an enrolled pair, or neither may be installed.
    LOCK TABLE ONLY kaname.authority_account_create_executor,
        ONLY kaname.authority_project_create_executor IN SHARE MODE NOWAIT;
    SELECT executor_oid INTO account_executor FROM ONLY kaname.authority_account_create_executor WHERE singleton;
    SELECT executor_oid INTO project_executor FROM ONLY kaname.authority_project_create_executor WHERE singleton;
    IF EXISTS (SELECT FROM (
          SELECT * FROM ONLY kaname.authority_account_create_executor
          UNION ALL SELECT * FROM ONLY kaname.authority_project_create_executor
       ) e WHERE NOT e.singleton OR NOT EXISTS (
          SELECT FROM pg_catalog.pg_roles app, pg_catalog.pg_roles writer
          WHERE app.oid=e.runtime_oid AND app.rolname=e.runtime_name AND app.rolcanlogin
            AND writer.oid=e.executor_oid AND writer.rolname=e.executor_name AND writer.rolcanlogin
            AND app.oid<>writer.oid AND writer.oid<>current_user::regrole AND app.oid<>current_user::regrole))
       OR (project_executor IS NOT NULL AND project_executor IS DISTINCT FROM account_executor) THEN
        RAISE EXCEPTION 'personal activation enrollment differs' USING ERRCODE='55000';
    END IF;

    FOR target IN SELECT * FROM (VALUES
        (1, 'kaname.authority_project_create_gen1_ready_v1(oid,text)'::regprocedure,
         '21623349e73a8b08f0672b1849c9769f5167abff1ffdf18d5eda098e33a13598',
         'f7746b5cae1316ed78f7adeb34d9d25bc65c47bcb2570b883715af9d289cefb4',
         true, 's', 'boolean'::regtype, ARRAY['p_runtime','p_runtime_name']::text[], project_executor,
         ARRAY[ARRAY[$old$d6b5243743798d9cd545801b82244941a98f49a8bd16c0491fc83ddcada5875c$old$, $new$ca80415f2c75e958b4de887c8bae37713c011d6a222668fb2885a93ba2b56061$new$]]),
        (2, 'kaname._authority_project_create_gen1_dependencies_v1(oid)'::regprocedure,
         'd6b5243743798d9cd545801b82244941a98f49a8bd16c0491fc83ddcada5875c',
         'ca80415f2c75e958b4de887c8bae37713c011d6a222668fb2885a93ba2b56061',
         false, 's', 'boolean'::regtype, ARRAY['p_executor']::text[], NULL::oid,
         ARRAY[ARRAY[$old$17adaa5e4f17c204ff071b1cc6e2d34296911f53d0c7f432a5a9478dc4b3a015$old$, $new$4586070d6a0442f8cddf943e7a39038f4bcb3137dd325bcde59b67a0ede53f09$new$]]),
        (3, 'kaname.authority_personal_bootstrap_ready_v1()'::regprocedure,
         '17adaa5e4f17c204ff071b1cc6e2d34296911f53d0c7f432a5a9478dc4b3a015',
         '4586070d6a0442f8cddf943e7a39038f4bcb3137dd325bcde59b67a0ede53f09',
         true, 's', 'boolean'::regtype, NULL::text[], account_executor,
         ARRAY[ARRAY[$old$c6105da179be622c7156cd4dc729c5263faf06e86dae7fbcdcff9e1d188a4f9e$old$, $new$94642272750d2587b19d1a019128aa657f79eff3535fece237a051f497aca377$new$]]),
        (4, 'kaname._authority_personal_bootstrap_frontier_v1(jsonb)'::regprocedure,
         'c6105da179be622c7156cd4dc729c5263faf06e86dae7fbcdcff9e1d188a4f9e',
         '94642272750d2587b19d1a019128aa657f79eff3535fece237a051f497aca377',
         true, 'v', 'void'::regtype, ARRAY['p_intent']::text[], NULL::oid,
         ARRAY[ARRAY[$old$ONLY kaname.authority_binding_epoch,$old$, $new$ONLY kaname.audit_outbox, ONLY kaname.authority_binding_epoch,$new$],
               ARRAY[$old$ONLY kaname.invite_mail_windows,$old$, $new$ONLY kaname.invite_mail_outbox, ONLY kaname.invite_mail_windows,$new$],
               ARRAY[$old$    -- The sender can only claim committed events. Neither queue is a
    -- grant source. Keep the actual INSERT locks across the decision
    -- without excluding unrelated claim, retry and ACK transactions.
    LOCK TABLE ONLY kaname.audit_outbox, ONLY kaname.invite_mail_outbox IN ROW EXCLUSIVE MODE NOWAIT;
    LOCK TABLE kaname.resource_scope_edge IN ACCESS SHARE MODE NOWAIT;$old$, $new$    LOCK TABLE kaname.resource_scope_edge IN ACCESS SHARE MODE NOWAIT;$new$]])
    ) AS edits(step, routine, expected, installed, definer, volatility, returns_type, arg_names, executor, fragments)
    ORDER BY step
    LOOP
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid), to_jsonb(p)-'prosrc'
          INTO original, definition, attributes
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
          JOIN pg_catalog.pg_language l ON l.oid=p.prolang
         WHERE p.oid=target.routine AND p.proowner=current_user::regrole
           AND n.nspname='kaname' AND n.nspowner=p.proowner
           AND p.prokind='f' AND p.prosecdef=target.definer
           AND NOT (p.proisstrict OR p.proretset OR p.proleakproof)
           AND l.lanname='plpgsql' AND p.provolatile::text=target.volatility
           AND p.prorettype=target.returns_type AND p.proargnames IS NOT DISTINCT FROM target.arg_names
           AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.pronargdefaults=0 AND p.provariadic=0
           AND p.proparallel='u' AND p.prosupport=0 AND p.procost=100 AND p.prorows=0
           AND p.probin IS NULL AND p.prosqlbody IS NULL
           AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
           AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc sibling WHERE sibling.pronamespace=p.pronamespace
                           AND sibling.proname=p.proname AND sibling.oid<>p.oid)
           AND EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee=p.proowner AND a.grantor=p.proowner
                       AND a.privilege_type='EXECUTE')
           AND NOT EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee<>p.proowner AND
                 (a.grantee IS DISTINCT FROM target.executor OR a.grantor<>p.proowner
                  OR a.is_grantable OR a.privilege_type<>'EXECUTE'))
           AND (target.executor IS NULL OR EXISTS (
                 SELECT FROM aclexplode(p.proacl) a WHERE a.grantee=target.executor));
        IF NOT FOUND OR encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM target.expected THEN
            RAISE EXCEPTION 'unexpected personal activation predecessor %', target.routine USING ERRCODE='55000';
        END IF;
        replacement := original;
        FOREACH fragment SLICE 1 IN ARRAY target.fragments LOOP
            replacement := replace(replacement, fragment[1], fragment[2]);
        END LOOP;
        IF encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM target.installed THEN
            RAISE EXCEPTION 'invalid personal activation patch %', target.routine USING ERRCODE='55000';
        END IF;
        quote_tag := substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF quote_tag IS NULL OR strpos(definition,quote_tag||original||quote_tag)=0 THEN
            RAISE EXCEPTION 'unexpected personal activation definition %', target.routine USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,quote_tag||original||quote_tag,quote_literal(replacement));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=target.routine AND to_jsonb(p)-'prosrc'=attributes)
           IS DISTINCT FROM target.installed THEN
            RAISE EXCEPTION 'invalid personal activation installation %', target.routine USING ERRCODE='55000';
        END IF;
    END LOOP;
END
$personal_delivery$;
-- +goose StatementEnd
