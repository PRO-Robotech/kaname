-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Обычная регистрация пишет зеркало от роли приложения. PostgreSQL проверяет
-- EXECUTE функций при подготовке выражения, даже если условие роли ложно.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('resource_mirror_keeps_the_bound_project()','78b2480af1d4597adba99929856dfa58b95e2d8c5645b962725fde4aa0579cfd','839078e8a7dd59342c86dceb800b9634a606cc5214a2614ddd377eb085fc32b7',
          jsonb_build_array(
            jsonb_build_array($was$    approved jsonb;$was$,$becomes$    approved jsonb;
    ordinary_owner_frame boolean := false;$becomes$),
            jsonb_build_array($was$       AND pg_my_temp_schema()<>0 AND to_regclass('pg_temp.kaname_authority_sequence_program') IS NOT NULL
       AND kaname.authority_protocol_attestation() IS NOT NULL THEN$was$,$becomes$       AND pg_my_temp_schema()<>0 AND to_regclass('pg_temp.kaname_authority_sequence_program') IS NOT NULL THEN
        -- INVOKER: закрытая аттестация доступна владельцу после проверки роли.
        ordinary_owner_frame := kaname.authority_protocol_attestation() IS NOT NULL;
    END IF;
    IF ordinary_owner_frame THEN$becomes$))),
        ('_authority_crud_storage_v3()','ff6d3e8935ab1c82c09292ae9a712e581d80a60b422824f52f30a6e6eae12fc6','bd95d820a1daea648c24141c91dcd8234ec34044c6f2f00ff814203e5d5f883d',
          jsonb_build_array(
            jsonb_build_array($was$78b2480af1d4597adba99929856dfa58b95e2d8c5645b962725fde4aa0579cfd$was$,$becomes$839078e8a7dd59342c86dceb800b9634a606cc5214a2614ddd377eb085fc32b7$becomes$))),
        ('_authority_full_contract_storage_v3()','979974cd4bbaeb51824b684816c90fac127f52dff920fdee0c8029dfb460281b','13b6fe39b5f27d7cd8778da7fa3af8dec67859522a2c1ce50d460d34b2fbe2d1',
          jsonb_build_array(
            jsonb_build_array($was$ff6d3e8935ab1c82c09292ae9a712e581d80a60b422824f52f30a6e6eae12fc6$was$,$becomes$bd95d820a1daea648c24141c91dcd8234ec34044c6f2f00ff814203e5d5f883d$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()','000ada8e7e6e4e542bb3eeed5a1ba0e50a3a6842dbc9c3342af3b48a6d95c99a','32f9bee017a9e4edb5ff775c368c87615c94c9470af69ca1ede39c15dc0662b4',
          jsonb_build_array(
            jsonb_build_array($was$ff6d3e8935ab1c82c09292ae9a712e581d80a60b422824f52f30a6e6eae12fc6$was$,$becomes$bd95d820a1daea648c24141c91dcd8234ec34044c6f2f00ff814203e5d5f883d$becomes$),
            jsonb_build_array($was$979974cd4bbaeb51824b684816c90fac127f52dff920fdee0c8029dfb460281b$was$,$becomes$13b6fe39b5f27d7cd8778da7fa3af8dec67859522a2c1ce50d460d34b2fbe2d1$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','1a893a41ccef076678aab5e9aefcefc22110e3e7a86467525db0464c5cb18ef5','e6f0c34bddb4110ccf7a93a5e3468025c785d2f0b257217cc72abf211adfdb9c',
          jsonb_build_array(
            jsonb_build_array($was$979974cd4bbaeb51824b684816c90fac127f52dff920fdee0c8029dfb460281b$was$,$becomes$13b6fe39b5f27d7cd8778da7fa3af8dec67859522a2c1ce50d460d34b2fbe2d1$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','b49d79000f74724b6cc94ea350b4bb751dbd2a1779ad92f05b86646684424645','7c9768c0567db2509e0f0249a5a6009008ff67102c843e4877a9ba9ad8bda085',
          jsonb_build_array(
            jsonb_build_array($was$1a893a41ccef076678aab5e9aefcefc22110e3e7a86467525db0464c5cb18ef5$was$,$becomes$e6f0c34bddb4110ccf7a93a5e3468025c785d2f0b257217cc72abf211adfdb9c$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'mirror trigger attestation predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'mirror trigger attestation replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'mirror trigger attestation body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'mirror trigger attestation installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'mirror trigger attestation storage graph differs' USING ERRCODE='55000';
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
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','7c9768c0567db2509e0f0249a5a6009008ff67102c843e4877a9ba9ad8bda085','b49d79000f74724b6cc94ea350b4bb751dbd2a1779ad92f05b86646684424645',
          jsonb_build_array(
            jsonb_build_array($was$e6f0c34bddb4110ccf7a93a5e3468025c785d2f0b257217cc72abf211adfdb9c$was$,$becomes$1a893a41ccef076678aab5e9aefcefc22110e3e7a86467525db0464c5cb18ef5$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','e6f0c34bddb4110ccf7a93a5e3468025c785d2f0b257217cc72abf211adfdb9c','1a893a41ccef076678aab5e9aefcefc22110e3e7a86467525db0464c5cb18ef5',
          jsonb_build_array(
            jsonb_build_array($was$13b6fe39b5f27d7cd8778da7fa3af8dec67859522a2c1ce50d460d34b2fbe2d1$was$,$becomes$979974cd4bbaeb51824b684816c90fac127f52dff920fdee0c8029dfb460281b$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()','32f9bee017a9e4edb5ff775c368c87615c94c9470af69ca1ede39c15dc0662b4','000ada8e7e6e4e542bb3eeed5a1ba0e50a3a6842dbc9c3342af3b48a6d95c99a',
          jsonb_build_array(
            jsonb_build_array($was$13b6fe39b5f27d7cd8778da7fa3af8dec67859522a2c1ce50d460d34b2fbe2d1$was$,$becomes$979974cd4bbaeb51824b684816c90fac127f52dff920fdee0c8029dfb460281b$becomes$),
            jsonb_build_array($was$bd95d820a1daea648c24141c91dcd8234ec34044c6f2f00ff814203e5d5f883d$was$,$becomes$ff6d3e8935ab1c82c09292ae9a712e581d80a60b422824f52f30a6e6eae12fc6$becomes$))),
        ('_authority_full_contract_storage_v3()','13b6fe39b5f27d7cd8778da7fa3af8dec67859522a2c1ce50d460d34b2fbe2d1','979974cd4bbaeb51824b684816c90fac127f52dff920fdee0c8029dfb460281b',
          jsonb_build_array(
            jsonb_build_array($was$bd95d820a1daea648c24141c91dcd8234ec34044c6f2f00ff814203e5d5f883d$was$,$becomes$ff6d3e8935ab1c82c09292ae9a712e581d80a60b422824f52f30a6e6eae12fc6$becomes$))),
        ('_authority_crud_storage_v3()','bd95d820a1daea648c24141c91dcd8234ec34044c6f2f00ff814203e5d5f883d','ff6d3e8935ab1c82c09292ae9a712e581d80a60b422824f52f30a6e6eae12fc6',
          jsonb_build_array(
            jsonb_build_array($was$839078e8a7dd59342c86dceb800b9634a606cc5214a2614ddd377eb085fc32b7$was$,$becomes$78b2480af1d4597adba99929856dfa58b95e2d8c5645b962725fde4aa0579cfd$becomes$))),
        ('resource_mirror_keeps_the_bound_project()','839078e8a7dd59342c86dceb800b9634a606cc5214a2614ddd377eb085fc32b7','78b2480af1d4597adba99929856dfa58b95e2d8c5645b962725fde4aa0579cfd',
          jsonb_build_array(
            jsonb_build_array($was$       AND pg_my_temp_schema()<>0 AND to_regclass('pg_temp.kaname_authority_sequence_program') IS NOT NULL THEN
        -- INVOKER: закрытая аттестация доступна владельцу после проверки роли.
        ordinary_owner_frame := kaname.authority_protocol_attestation() IS NOT NULL;
    END IF;
    IF ordinary_owner_frame THEN$was$,$becomes$       AND pg_my_temp_schema()<>0 AND to_regclass('pg_temp.kaname_authority_sequence_program') IS NOT NULL
       AND kaname.authority_protocol_attestation() IS NOT NULL THEN$becomes$),
            jsonb_build_array($was$    approved jsonb;
    ordinary_owner_frame boolean := false;$was$,$becomes$    approved jsonb;$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'mirror trigger attestation predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'mirror trigger attestation replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'mirror trigger attestation body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'mirror trigger attestation installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'mirror trigger attestation storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd
