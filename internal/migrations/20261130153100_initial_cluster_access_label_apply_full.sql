-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Reuse the exact cluster iam.account issuance and receipt in the owner's
-- signed installation entry under either Gen1 or FULL.

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $repin$
DECLARE item record; change jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'initial cluster Apply predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_initial_cluster_apply_target_v1(uuid,bigint,text)',
         'b7502aada1e59652acf40e2a690bd2445e51f25d6a3777bc0d9761d42b75f5df',
         '00ccfc4c31165ad8e3920d7ee8a83c76c9a1e46b73403b2cc6234bee6f4b8a4d',
         $edits$[
  [
    "OR proof->>'purpose' IS DISTINCT FROM 'participant' OR proof->>'writer_contract' IS DISTINCT FROM '1'",
    "OR proof->>'purpose' IS DISTINCT FROM 'participant'"
  ],
  [
    "WHERE w.singleton AND w.required_contract=1 AND w.staged_contract=1) THEN",
    "WHERE w.singleton AND w.required_contract IN (1,2) AND w.staged_contract=w.required_contract\n                AND proof->>'writer_contract'=w.required_contract::text) THEN"
  ],
  [
    "cluster Apply requires the signed owner Gen1 installation entry",
    "cluster Apply requires the signed owner installation entry"
  ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()',
         '44b8dc4b5b2c78782d96c68bfc34cc51e1a2130cdccae8e6c4463476227654fc',
         '423eff94f0dafbde59d0e713c4c233a9bead68149c142b192d9e9b3cd321a6b5',
         $edits$[
  [
    "b7502aada1e59652acf40e2a690bd2445e51f25d6a3777bc0d9761d42b75f5df",
    "00ccfc4c31165ad8e3920d7ee8a83c76c9a1e46b73403b2cc6234bee6f4b8a4d"
  ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '8b949e8fa01fd8ec8b30571f6fa863da63044a3a3d29ad3351b9dd7219502780',
         '05d3451f3cfb9d482d6d1ed52db738ab5afd00123c22cef521551b6d77471a23',
         $edits$[
  [
    "44b8dc4b5b2c78782d96c68bfc34cc51e1a2130cdccae8e6c4463476227654fc",
    "423eff94f0dafbde59d0e713c4c233a9bead68149c142b192d9e9b3cd321a6b5"
  ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'ad0e2f27ed9ce50617e0a251c7140bb7a55dadd989c496f8b205379a11f899a9',
         '2be689dd3c310448c510b91e5bf6be42e4502ff5a630122778ce83624be1507a',
         $edits$[
  [
    "44b8dc4b5b2c78782d96c68bfc34cc51e1a2130cdccae8e6c4463476227654fc",
    "423eff94f0dafbde59d0e713c4c233a9bead68149c142b192d9e9b3cd321a6b5"
  ],
  [
    "8b949e8fa01fd8ec8b30571f6fa863da63044a3a3d29ad3351b9dd7219502780",
    "05d3451f3cfb9d482d6d1ed52db738ab5afd00123c22cef521551b6d77471a23"
  ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '44db4be20e51170d55dd827dad5643f488af0e8d0ab65c2cc266471504fd3cef',
         '346615a24e1d733eab5a62465e8d598cedbeb6f4d50976ad580f9f8bbd91ea35',
         $edits$[
  [
    "8b949e8fa01fd8ec8b30571f6fa863da63044a3a3d29ad3351b9dd7219502780",
    "05d3451f3cfb9d482d6d1ed52db738ab5afd00123c22cef521551b6d77471a23"
  ]
]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'a14996567640e36ed8622824151624610d7c0cf805582eb7ed4abb1a1716b768',
         '60c99114cff62e9085c54f328d8fed041367306ac401020e752493e2629a8e07',
         $edits$[
  [
    "44db4be20e51170d55dd827dad5643f488af0e8d0ab65c2cc266471504fd3cef",
    "346615a24e1d733eab5a62465e8d598cedbeb6f4d50976ad580f9f8bbd91ea35"
  ]
]$edits$::jsonb)
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'initial cluster Apply predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'initial cluster Apply edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'initial cluster Apply intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'initial cluster Apply installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'initial cluster Apply installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$repin$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $repin$
DECLARE item record; change jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'initial cluster Apply predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '60c99114cff62e9085c54f328d8fed041367306ac401020e752493e2629a8e07',
         'a14996567640e36ed8622824151624610d7c0cf805582eb7ed4abb1a1716b768',
         $edits$[
  [
    "346615a24e1d733eab5a62465e8d598cedbeb6f4d50976ad580f9f8bbd91ea35",
    "44db4be20e51170d55dd827dad5643f488af0e8d0ab65c2cc266471504fd3cef"
  ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '346615a24e1d733eab5a62465e8d598cedbeb6f4d50976ad580f9f8bbd91ea35',
         '44db4be20e51170d55dd827dad5643f488af0e8d0ab65c2cc266471504fd3cef',
         $edits$[
  [
    "05d3451f3cfb9d482d6d1ed52db738ab5afd00123c22cef521551b6d77471a23",
    "8b949e8fa01fd8ec8b30571f6fa863da63044a3a3d29ad3351b9dd7219502780"
  ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '2be689dd3c310448c510b91e5bf6be42e4502ff5a630122778ce83624be1507a',
         'ad0e2f27ed9ce50617e0a251c7140bb7a55dadd989c496f8b205379a11f899a9',
         $edits$[
  [
    "05d3451f3cfb9d482d6d1ed52db738ab5afd00123c22cef521551b6d77471a23",
    "8b949e8fa01fd8ec8b30571f6fa863da63044a3a3d29ad3351b9dd7219502780"
  ],
  [
    "423eff94f0dafbde59d0e713c4c233a9bead68149c142b192d9e9b3cd321a6b5",
    "44b8dc4b5b2c78782d96c68bfc34cc51e1a2130cdccae8e6c4463476227654fc"
  ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '05d3451f3cfb9d482d6d1ed52db738ab5afd00123c22cef521551b6d77471a23',
         '8b949e8fa01fd8ec8b30571f6fa863da63044a3a3d29ad3351b9dd7219502780',
         $edits$[
  [
    "423eff94f0dafbde59d0e713c4c233a9bead68149c142b192d9e9b3cd321a6b5",
    "44b8dc4b5b2c78782d96c68bfc34cc51e1a2130cdccae8e6c4463476227654fc"
  ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()',
         '423eff94f0dafbde59d0e713c4c233a9bead68149c142b192d9e9b3cd321a6b5',
         '44b8dc4b5b2c78782d96c68bfc34cc51e1a2130cdccae8e6c4463476227654fc',
         $edits$[
  [
    "00ccfc4c31165ad8e3920d7ee8a83c76c9a1e46b73403b2cc6234bee6f4b8a4d",
    "b7502aada1e59652acf40e2a690bd2445e51f25d6a3777bc0d9761d42b75f5df"
  ]
]$edits$::jsonb),
        ('_authority_initial_cluster_apply_target_v1(uuid,bigint,text)',
         '00ccfc4c31165ad8e3920d7ee8a83c76c9a1e46b73403b2cc6234bee6f4b8a4d',
         'b7502aada1e59652acf40e2a690bd2445e51f25d6a3777bc0d9761d42b75f5df',
         $edits$[
  [
    "cluster Apply requires the signed owner installation entry",
    "cluster Apply requires the signed owner Gen1 installation entry"
  ],
  [
    "WHERE w.singleton AND w.required_contract IN (1,2) AND w.staged_contract=w.required_contract\n                AND proof->>'writer_contract'=w.required_contract::text) THEN",
    "WHERE w.singleton AND w.required_contract=1 AND w.staged_contract=1) THEN"
  ],
  [
    "OR proof->>'purpose' IS DISTINCT FROM 'participant'",
    "OR proof->>'purpose' IS DISTINCT FROM 'participant' OR proof->>'writer_contract' IS DISTINCT FROM '1'"
  ]
]$edits$::jsonb)
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'initial cluster Apply predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'initial cluster Apply edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'initial cluster Apply intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'initial cluster Apply installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'initial cluster Apply installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$repin$;
-- +goose StatementEnd
