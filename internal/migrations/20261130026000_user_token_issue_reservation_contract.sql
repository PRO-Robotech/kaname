-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- Контракт частных шагов ожидания и резервирования UserToken.Issue.
-- Проверка только читает каталоги. Вызывающий исполнитель должен отдельно
-- подтвердить свой LOGIN, поколение решения и право на конкретную выдачу.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_token_issue_reservation_contract_v1() RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $contract$
DECLARE
    owner_oid oid := current_user::regrole;
    schema_oid oid := 'kaname'::regnamespace;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    RETURN EXISTS (
        SELECT FROM pg_namespace WHERE oid=schema_oid AND nspowner=owner_oid
    ) AND NOT EXISTS (
        SELECT FROM (VALUES
            ('_authority_user_token_issue_storage_wait_v1(text,text,text,text)', 'void'::regtype, 'plpgsql', 'v', false, false,
             ARRAY['p_actor_type','p_actor_id','p_owner','p_audit'], 'eda235d2c7faba44086e9ec2a4f10d3c68f970c16cc0d92f62acbd489d0161da'),
            ('_authority_user_token_unique_keys_v1(text,text,bytea)', 'record'::regtype, 'sql', 'i', false, true,
             ARRAY['p_id','p_kind','p_hash','space','key_value'], '48377350221efadc4da44b9caece72218089651ca5b01afe51d0eb88f5d63a8e'),
            ('_authority_user_token_unique_reserve_v1(text,text,bytea)', 'void'::regtype, 'plpgsql', 'v', false, false,
             ARRAY['p_id','p_kind','p_hash'], '84f4b3c72e231846c274e6bea0ef492adc184aedf64dc14b22832f228c4cc081'),
            ('_authority_user_token_unique_guard_v1()', 'trigger'::regtype, 'plpgsql', 'v', true, false,
             NULL::text[], 'e90040bba032fb5d30db3afb429071ae48aa74abc8fa5858eb02168ea98b0b01')
        ) AS expected(signature,result_type,language,volatility,is_definer,returns_table,arg_names,body_digest)
        WHERE NOT EXISTS (
            SELECT FROM pg_proc p JOIN pg_language l ON l.oid=p.prolang
            WHERE p.oid=to_regprocedure('kaname.'||expected.signature)
              AND p.pronamespace=schema_oid AND p.proowner=owner_oid AND p.prokind='f'
              AND p.prorettype=expected.result_type AND l.lanname=expected.language
              AND p.provolatile::text=expected.volatility AND p.prosecdef=expected.is_definer
              AND p.proretset=expected.returns_table AND p.proargnames IS NOT DISTINCT FROM expected.arg_names
              AND CASE WHEN expected.returns_table THEN
                    p.proargmodes=ARRAY['i','i','i','t','t']::"char"[] AND
                    p.proallargtypes=ARRAY['text'::regtype,'text'::regtype,'bytea'::regtype,'integer'::regtype,'text'::regtype]::oid[]
                  ELSE p.proargmodes IS NULL AND p.proallargtypes IS NULL END
              AND NOT (p.proisstrict OR p.proleakproof) AND p.proparallel='u'
              AND p.provariadic=0 AND p.pronargdefaults=0 AND p.prosupport=0
              AND p.probin IS NULL AND p.prosqlbody IS NULL
              AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
              AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=expected.body_digest
              AND NOT EXISTS (SELECT FROM pg_proc other
                  WHERE other.pronamespace=schema_oid AND other.proname=p.proname AND other.oid<>p.oid)
              AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',owner_oid))) a
                  WHERE a.grantee<>owner_oid)
        )
    ) AND EXISTS (
        SELECT FROM pg_class c JOIN pg_trigger t ON t.tgrelid=c.oid
        WHERE c.oid=to_regclass('kaname.user_oauth_clients') AND c.relowner=owner_oid
          AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relispartition
          AND t.tgname='authority_user_token_unique'
          AND t.tgfoid=to_regprocedure('kaname._authority_user_token_unique_guard_v1()')
          AND t.tgtype=23 AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal
          AND t.tgparentid=0 AND t.tgconstraint=0 AND NOT (t.tgdeferrable OR t.tginitdeferred)
          AND t.tgnargs=0 AND t.tgargs=''::bytea AND t.tgqual IS NULL
          AND ARRAY(SELECT a.attname::text FROM unnest(t.tgattr) WITH ORDINALITY x(num,pos)
              JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=x.num AND NOT a.attisdropped
              ORDER BY x.pos)=ARRAY['id','credential_kind','secret_hash']
    );
END;
$contract$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname._authority_user_token_issue_reservation_contract_v1() FROM PUBLIC;

-- +goose StatementBegin
DO $install$
BEGIN
    IF kaname._authority_user_token_issue_reservation_contract_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user token issue reservation contract differs' USING ERRCODE='55000';
    END IF;
END;
$install$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
DROP FUNCTION kaname._authority_user_token_issue_reservation_contract_v1();
