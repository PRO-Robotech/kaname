-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- Owner-side input to a future Grant decision. The existing manifest getter
-- checks the signed identity, backend, transaction, nonce and held locks.
-- This function exposes only the prospective child image before body entry.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_child_registration_grant_projection_v1(
 p_intent jsonb,p_rows integer,p_reads integer,p_bytes integer
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE m jsonb; chosen jsonb; cert jsonb; command jsonb; projection jsonb; used_rows integer;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 IF p_rows IS NULL OR p_rows NOT BETWEEN 1 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 1 AND 4096
  OR p_bytes IS NULL OR p_bytes NOT BETWEEN 1 AND 8388608 THEN
  RAISE EXCEPTION 'child registration Grant projection budget exceeded' USING ERRCODE='54000';
 END IF;
 m:=kaname._authority_resource_manifest_v2();
 chosen:=m#>'{registration_body,selected}';
 IF m->>'state' IS DISTINCT FROM 'final' OR m->>'consumer_profile' IS DISTINCT FROM 'resource_source_pending'
  OR m->>'mode' IS DISTINCT FROM 'global' OR current_setting('transaction_isolation')<>'read committed'
  OR m#>>'{intent,kind}' IS DISTINCT FROM 'child_registration' OR p_intent IS DISTINCT FROM m->'intent'
  OR m#>'{registration_body,prepared,intent}' IS DISTINCT FROM p_intent
  OR m->>'decision_at' IS NULL OR chosen->'decision_at' IS DISTINCT FROM m->'decision_at'
  OR m->'writes' IS DISTINCT FROM '[]'::jsonb OR m->'registration_program_claimed' IS DISTINCT FROM 'false'::jsonb
  OR m->>'registration_program' IS NOT NULL THEN
  RAISE EXCEPTION 'child registration Grant projection needs the same final unopened intent' USING ERRCODE='42501';
 END IF;
 IF chosen->>'outcome'='create' THEN
  cert:=chosen->'certificate';
  IF jsonb_typeof(cert) IS DISTINCT FROM 'object'
   OR chosen->>'source_version' IS NULL OR cert#>'{command,source_version}' IS DISTINCT FROM chosen->'source_version'
   OR jsonb_typeof(cert->'hierarchies') IS DISTINCT FROM 'array' OR jsonb_typeof(cert->'old_scopes') IS DISTINCT FROM 'array'
   OR jsonb_typeof(cert->'new_scopes') IS DISTINCT FROM 'array' THEN
   RAISE EXCEPTION 'child registration Grant projection lacks a create image' USING ERRCODE='42501';
  END IF;
  used_rows:=1+jsonb_array_length(cert->'hierarchies')+jsonb_array_length(cert->'old_scopes')+jsonb_array_length(cert->'new_scopes');
  -- Project the selected certificate onto the typed child image. The full
  -- certificate additionally contains catalog and physical source data.
  command:=cert->'command';
  command:=jsonb_build_object('dotted_type',command->'dotted_type','object_id',command->'object_id',
   'parent_project_id',command->'parent_project_id','parent_account_id',command->'parent_account_id',
   'parent_chain',command->'parent_chain','labels',command->'labels','access_labels',command->'access_labels',
   'source_version',command->'source_version');
  cert:=jsonb_build_object('action',cert->'action','model_type',cert->'model_type','object_type',cert->'object_type',
   'object_id',cert->'object_id','tuple',cert->'tuple','command',command,'hierarchies',cert->'hierarchies',
   'old_scopes',cert->'old_scopes','new_scopes',cert->'new_scopes','initial_access_labels',cert->'initial_access_labels');
 ELSIF chosen->>'outcome' IN ('replay','parent_missing','parent_closed','child_occupied','capacity','rate') THEN
  used_rows:=1;
 ELSE
  RAISE EXCEPTION 'child registration Grant projection has no selected outcome' USING ERRCODE='42501';
 END IF;
 projection:=jsonb_build_object('outcome',chosen->'outcome','source_version',chosen->'source_version',
  'decision_at',m->'decision_at','model_id',m->'model_id','catalog_id',m->'catalog_id','projector_version',m->'projector_version',
  'certificate',cert,'rows',used_rows,'reads',1);
 IF used_rows>p_rows OR octet_length(projection::text)>p_bytes THEN
  RAISE EXCEPTION 'child registration Grant projection budget exceeded' USING ERRCODE='54000';
 END IF;
 RETURN projection;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $$ DECLARE principal record; BEGIN
 REVOKE ALL ON FUNCTION kaname._authority_child_registration_grant_projection_v1(jsonb,integer,integer,integer) FROM PUBLIC;
 FOR principal IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
  CROSS JOIN LATERAL aclexplode(p.proacl) a JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
  WHERE p.oid='kaname._authority_child_registration_grant_projection_v1(jsonb,integer,integer,integer)'::regprocedure
   AND a.grantee<>p.proowner LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION kaname._authority_child_registration_grant_projection_v1(jsonb,integer,integer,integer) FROM %I',principal.rolname);
 END LOOP;
END $$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
DROP FUNCTION kaname._authority_child_registration_grant_projection_v1(jsonb,integer,integer,integer);
