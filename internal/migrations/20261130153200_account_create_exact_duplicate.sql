-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Acceptance: docs/engineering/acceptance/account-id-may-be-supplied-at-create.md §2, Р4.

-- Keep occupied Account.Create on its authorized INSERT refusal path. The
-- captured OLD row and prospective INSERT have the same ID but different images.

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
        RAISE EXCEPTION 'account Create collision predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_crud_graph_index_v3(jsonb,jsonb,jsonb)',
         '6402a8ddbf72280f803ced92f33536a500e49252d15159223bd8bafa98c694dd',
         '5c0bf40361c3bdb9928f9a54966d1e1bc06b3d1ab004f0259fccc4e6b5752ecc',
         $edits$[
  [
    " IF p_sources#>'{primary,row}'<>'null'::jsonb THEN\n  tables:=kaname._authority_crud_merge_tables_v3(tables,jsonb_build_object(descriptor->>'table',jsonb_build_array(p_sources->'primary')));END IF;",
    " -- Account.Create indexes the exact prospective INSERT for dependency metadata.\n -- The occupied OLD anchor still participates in capture, tuple/key holds and\n -- recheck. Only the signed writer arbitrates uniqueness after authorization.\n IF p_sources#>'{primary,row}'<>'null'::jsonb AND (\n   descriptor->>'command'='account.create'\n   AND p_sources#>>'{primary,row,id}'=descriptor->>'id'\n   AND p_domain#>'{0,command}'='1'::jsonb\n   AND p_domain#>>'{0,table}'='accounts'\n   AND p_domain#>>'{0,operation}'='INSERT'\n   AND p_domain#>'{0,old}'='null'::jsonb\n   AND p_domain#>'{0,required}'='true'::jsonb\n   AND p_domain#>>'{0,new,id}'=descriptor->>'id'\n  ) IS NOT TRUE THEN\n  tables:=kaname._authority_crud_merge_tables_v3(tables,jsonb_build_object(descriptor->>'table',jsonb_build_array(p_sources->'primary')));END IF;"
  ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()',
         '423eff94f0dafbde59d0e713c4c233a9bead68149c142b192d9e9b3cd321a6b5',
         '7502a15164f2ef1fcccedcdf7948c1815643cda5090ddd64d76684c99206b0be',
         $edits$[
  [
    "6402a8ddbf72280f803ced92f33536a500e49252d15159223bd8bafa98c694dd",
    "5c0bf40361c3bdb9928f9a54966d1e1bc06b3d1ab004f0259fccc4e6b5752ecc"
  ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '05d3451f3cfb9d482d6d1ed52db738ab5afd00123c22cef521551b6d77471a23',
         '579c24e2a8a7602c06d417ea3a28ff3578c643302c655b600a16117632d6d771',
         $edits$[
  [
    "423eff94f0dafbde59d0e713c4c233a9bead68149c142b192d9e9b3cd321a6b5",
    "7502a15164f2ef1fcccedcdf7948c1815643cda5090ddd64d76684c99206b0be"
  ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '2be689dd3c310448c510b91e5bf6be42e4502ff5a630122778ce83624be1507a',
         'a88bdf4e0e314c73822b6ff1e9091771c707e2af948ff5e821078b06656c1477',
         $edits$[
  [
    "423eff94f0dafbde59d0e713c4c233a9bead68149c142b192d9e9b3cd321a6b5",
    "7502a15164f2ef1fcccedcdf7948c1815643cda5090ddd64d76684c99206b0be"
  ],
  [
    "05d3451f3cfb9d482d6d1ed52db738ab5afd00123c22cef521551b6d77471a23",
    "579c24e2a8a7602c06d417ea3a28ff3578c643302c655b600a16117632d6d771"
  ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '346615a24e1d733eab5a62465e8d598cedbeb6f4d50976ad580f9f8bbd91ea35',
         'b8604e46d7949f405f576370215d1b2a396f7d5e5269cba443f5f417551ddde1',
         $edits$[
  [
    "05d3451f3cfb9d482d6d1ed52db738ab5afd00123c22cef521551b6d77471a23",
    "579c24e2a8a7602c06d417ea3a28ff3578c643302c655b600a16117632d6d771"
  ]
]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '60c99114cff62e9085c54f328d8fed041367306ac401020e752493e2629a8e07',
         '4ce89be393195395631932e419709f5fe4ffbb22b4d15e7a17ac2318038fa2ec',
         $edits$[
  [
    "346615a24e1d733eab5a62465e8d598cedbeb6f4d50976ad580f9f8bbd91ea35",
    "b8604e46d7949f405f576370215d1b2a396f7d5e5269cba443f5f417551ddde1"
  ]
]$edits$::jsonb)
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'account Create collision predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'account Create collision edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'account Create collision intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'account Create collision installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'account Create collision installed storage differs' USING ERRCODE='55000';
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
        RAISE EXCEPTION 'account Create collision predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '4ce89be393195395631932e419709f5fe4ffbb22b4d15e7a17ac2318038fa2ec',
         '60c99114cff62e9085c54f328d8fed041367306ac401020e752493e2629a8e07',
         $edits$[
  [
    "b8604e46d7949f405f576370215d1b2a396f7d5e5269cba443f5f417551ddde1",
    "346615a24e1d733eab5a62465e8d598cedbeb6f4d50976ad580f9f8bbd91ea35"
  ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'b8604e46d7949f405f576370215d1b2a396f7d5e5269cba443f5f417551ddde1',
         '346615a24e1d733eab5a62465e8d598cedbeb6f4d50976ad580f9f8bbd91ea35',
         $edits$[
  [
    "579c24e2a8a7602c06d417ea3a28ff3578c643302c655b600a16117632d6d771",
    "05d3451f3cfb9d482d6d1ed52db738ab5afd00123c22cef521551b6d77471a23"
  ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'a88bdf4e0e314c73822b6ff1e9091771c707e2af948ff5e821078b06656c1477',
         '2be689dd3c310448c510b91e5bf6be42e4502ff5a630122778ce83624be1507a',
         $edits$[
  [
    "579c24e2a8a7602c06d417ea3a28ff3578c643302c655b600a16117632d6d771",
    "05d3451f3cfb9d482d6d1ed52db738ab5afd00123c22cef521551b6d77471a23"
  ],
  [
    "7502a15164f2ef1fcccedcdf7948c1815643cda5090ddd64d76684c99206b0be",
    "423eff94f0dafbde59d0e713c4c233a9bead68149c142b192d9e9b3cd321a6b5"
  ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '579c24e2a8a7602c06d417ea3a28ff3578c643302c655b600a16117632d6d771',
         '05d3451f3cfb9d482d6d1ed52db738ab5afd00123c22cef521551b6d77471a23',
         $edits$[
  [
    "7502a15164f2ef1fcccedcdf7948c1815643cda5090ddd64d76684c99206b0be",
    "423eff94f0dafbde59d0e713c4c233a9bead68149c142b192d9e9b3cd321a6b5"
  ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()',
         '7502a15164f2ef1fcccedcdf7948c1815643cda5090ddd64d76684c99206b0be',
         '423eff94f0dafbde59d0e713c4c233a9bead68149c142b192d9e9b3cd321a6b5',
         $edits$[
  [
    "5c0bf40361c3bdb9928f9a54966d1e1bc06b3d1ab004f0259fccc4e6b5752ecc",
    "6402a8ddbf72280f803ced92f33536a500e49252d15159223bd8bafa98c694dd"
  ]
]$edits$::jsonb),
        ('_authority_crud_graph_index_v3(jsonb,jsonb,jsonb)',
         '5c0bf40361c3bdb9928f9a54966d1e1bc06b3d1ab004f0259fccc4e6b5752ecc',
         '6402a8ddbf72280f803ced92f33536a500e49252d15159223bd8bafa98c694dd',
         $edits$[
  [
    " -- Account.Create indexes the exact prospective INSERT for dependency metadata.\n -- The occupied OLD anchor still participates in capture, tuple/key holds and\n -- recheck. Only the signed writer arbitrates uniqueness after authorization.\n IF p_sources#>'{primary,row}'<>'null'::jsonb AND (\n   descriptor->>'command'='account.create'\n   AND p_sources#>>'{primary,row,id}'=descriptor->>'id'\n   AND p_domain#>'{0,command}'='1'::jsonb\n   AND p_domain#>>'{0,table}'='accounts'\n   AND p_domain#>>'{0,operation}'='INSERT'\n   AND p_domain#>'{0,old}'='null'::jsonb\n   AND p_domain#>'{0,required}'='true'::jsonb\n   AND p_domain#>>'{0,new,id}'=descriptor->>'id'\n  ) IS NOT TRUE THEN\n  tables:=kaname._authority_crud_merge_tables_v3(tables,jsonb_build_object(descriptor->>'table',jsonb_build_array(p_sources->'primary')));END IF;",
    " IF p_sources#>'{primary,row}'<>'null'::jsonb THEN\n  tables:=kaname._authority_crud_merge_tables_v3(tables,jsonb_build_object(descriptor->>'table',jsonb_build_array(p_sources->'primary')));END IF;"
  ]
]$edits$::jsonb)
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'account Create collision predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'account Create collision edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'account Create collision intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'account Create collision installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'account Create collision installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$repin$;
-- +goose StatementEnd
