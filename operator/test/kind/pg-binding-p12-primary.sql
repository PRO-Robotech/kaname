-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

SELECT json_build_object(
    'server', current_setting('server_version_num')::int,
    'writable', NOT pg_is_in_recovery() AND current_setting('default_transaction_read_only')='off',
    'postmaster', pg_postmaster_start_time(), 'timeline', (pg_control_checkpoint()).timeline_id,
    'instance', (SELECT instance_id FROM kaname.operation_execution_instance),
    'ledger', (SELECT json_agg(version_id ORDER BY id)
               FROM public.goose_db_version WHERE is_applied AND version_id <> 0),
    'max', current_setting('max_connections')::int,
    'ordinary', current_setting('max_connections')::int
         - current_setting('superuser_reserved_connections')::int - current_setting('reserved_connections')::int,
    'fsync', current_setting('fsync'), 'sync', current_setting('synchronous_commit'),
    'full_pages', current_setting('full_page_writes'),
    'mode', json_build_array(c.required_contract, c.staged_contract),
    'contract_valid', CASE WHEN c.required_contract=2
        THEN kaname.authority_full_contract_validate_v3(i.model_id, i.catalog_id, i.projector_version)
        ELSE kaname.authority_staged_contract_validate_v3() END,
    'versions', json_build_array(
         concat_ws('/',i.tableoid,i.xmin,i.ctid), concat_ws('/',p.tableoid,p.xmin,p.ctid),
         concat_ws('/',c.tableoid,c.xmin,c.ctid), concat_ws('/',h.tableoid,h.xmin,h.ctid)),
    'model', json_build_array(i.model_id, i.catalog_id, i.projector_version))
FROM ONLY kaname.authority_semantic_identity i
CROSS JOIN ONLY kaname.authority_writer_contract c
CROSS JOIN ONLY kaname.authority_writer_protocol p
CROSS JOIN ONLY kaname.authority_bundle_handoff h
WHERE i.singleton AND c.singleton AND p.singleton AND h.singleton
  AND (i.model_id,i.catalog_id,i.projector_version)=(h.model_id,h.catalog_id,h.projector_version)
  AND i.phase='active' AND p.enforcement='strict'
  AND i.protocol_version=1 AND p.protocol_version=1;
