// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

const (
	bindingProjectionCapture = "kaname.authority_binding_stage_capture_scoped_delta_v2(jsonb,text[],jsonb,integer,integer)"
	bindingProjectionRebase  = "kaname.authority_binding_stage_rebase_publication_v5(text,text[],jsonb,bigint,uuid,integer,integer)"
	bindingProjectionProof   = "kaname._authority_binding_confirm_projection_v1(text,jsonb,integer,integer)"

	// The migration defines these bodies. Pin SHA-256 of each installed prosrc.
	bindingProjectionCaptureBody = "00afeabddea32dfcaa470d836d015a875c8a434aea99653c378e08b2bb6baf17"
	bindingProjectionRebaseBody  = "ac3fc4bff58677fb7901fb078634d50ff703b03daa32b891d0115d5435c5b8f5"
	bindingProjectionProofBody   = "a58fee558a4f52a5b355fa38fae6aee59224eb16a25f7292ebea73b0d6ee3090"
)

// All three functions are part of the same migration. Count every entry with
// one of their names in kaname, including remnants with other signatures.
const bindingProjectionCatalog = `CASE WHEN NOT $7::boolean THEN 'absent' ELSE
    (SELECT ` + bindingProjectionSet + `
     FROM (VALUES ($20::text,$21::text,$22::text,$23::text,$24::text,$25::text))
     v5(capture,capture_body,rebase,rebase_body,proof,proof_body))
  END`

// The point reader and the earlier publication path must agree on what
// constitutes the complete predecessor during a rolling downgrade.
const bindingProjectionSet = `(SELECT CASE WHEN count(*)=0 THEN 'absent'
                 WHEN count(*)=3 AND bool_and(valid IS TRUE) THEN 'valid'
                 ELSE 'invalid' END
     FROM (
       SELECT p.oid=pg_catalog.to_regprocedure(w.signature)
          AND p.proowner=n.nspowner AND p.prokind='f'
          AND p.prolang=(SELECT l.oid FROM pg_catalog.pg_language l WHERE l.lanname='plpgsql')
          AND p.prosecdef=w.public_entry AND p.provolatile::text=w.volatility AND p.proparallel='u'
          AND NOT (p.proisstrict OR p.proleakproof) AND p.proretset AND p.prorettype='record'::regtype
          AND p.pronargdefaults=0 AND p.provariadic=0 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND p.proargnames[p.pronargs+1:]=w.output_names AND p.proallargtypes[p.pronargs+1:]=w.output_types
          AND p.proargmodes=pg_catalog.array_fill('i'::"char",ARRAY[p.pronargs::integer])
                         || pg_catalog.array_fill('t'::"char",ARRAY[pg_catalog.cardinality(w.output_names)])
          AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=w.body_sha
          AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
                          WHERE a.grantee<>p.proowner AND
                                (NOT w.public_entry OR a.grantee<>0 OR a.grantor<>p.proowner
                                 OR a.privilege_type<>'EXECUTE' OR a.is_grantable))
          AND (NOT w.public_entry OR (
            pg_catalog.has_function_privilege(p.oid,'EXECUTE')
            AND EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
                        WHERE a.grantee=0 AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)
          )) AS valid
       FROM (VALUES
         ('authority_binding_stage_capture_scoped_delta_v2',v5.capture,v5.capture_body,true,'v',
           ARRAY['logical_rows','logical_reads','delta_ready','projection_ready'],
           ARRAY['integer'::regtype::oid,'integer'::regtype::oid,'boolean'::regtype::oid,'boolean'::regtype::oid]),
         ('authority_binding_stage_rebase_publication_v5',v5.rebase,v5.rebase_body,true,'v',
           ARRAY['epochs','logical_rows','logical_reads'],
           ARRAY['jsonb'::regtype::oid,'integer'::regtype::oid,'integer'::regtype::oid]),
         ('_authority_binding_confirm_projection_v1',v5.proof,v5.proof_body,false,'s',
           ARRAY['logical_rows','logical_reads'],
           ARRAY['integer'::regtype::oid,'integer'::regtype::oid])
       ) w(name,signature,body_sha,public_entry,volatility,output_names,output_types)
       JOIN pg_catalog.pg_proc p ON p.proname=w.name
       JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace AND n.nspname='kaname'
     ) functions)`
