-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A pending public operation can lack metadata. Its accepted target is
-- suitable for a read probe, never as evidence of a successful write.
WITH requested(ordinal, operation_id, account_id, grantor) AS (
    VALUES /* P12_LOOKUPS */
)
SELECT json_agg(json_build_array(i.ordinal, a.target_id) ORDER BY i.ordinal)
FROM requested i
LEFT JOIN ONLY kaname.operations o
  ON (o.id, o.principal_type, o.principal_id, o.account_id)
     = (i.operation_id, 'user', i.grantor, i.account_id)
 AND o.metadata_type = 'type.googleapis.com/kaname.cloud.iam.v1.CreateAccessBindingMetadata'
LEFT JOIN ONLY kaname.operation_admissions a
  ON a.operation_id = o.id AND a.issued_at = o.created_at
 AND (a.principal_type, a.principal_id, a.account_id, a.metadata_type)
     = (o.principal_type, o.principal_id, o.account_id, o.metadata_type)
 AND a.target_type = 'iam.accessBinding' AND a.target_id = o.resource_id
 AND a.project_id IS NULL AND NOT a.mirror AND a.proposed;
