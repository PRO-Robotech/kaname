-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- One MVCC snapshot per poll. The driver substitutes a validated VALUES list
-- tagged with a sequence number, never an authorization header or a request.
-- The project grant comes from the binding and role. The ledger is a separate,
-- asynchronous record. A direct relation_fact row is not required for this verb.
WITH requested(ordinal, account_id, grantor, reader, role_id, project_id) AS (
    VALUES /* PROBE_PAIRS */
)
SELECT json_agg(json_build_array(
    req.ordinal, b.id, s.binding_id IS NOT NULL, b.xmin = s.xmin,
    t.binding_id IS NOT NULL,
    EXISTS (
        SELECT FROM kaname.access_binding_emitted_tuples obj
        JOIN ONLY kaname.access_bindings parent ON parent.id = obj.binding_id
        WHERE obj.source = 'member' AND obj.member_object_type = 'iam.accessBinding'
          AND obj.member_object_id = b.id AND obj.fga_user = 'user:' || req.grantor
          AND obj.relation = 'admin' AND obj.object = 'iam_access_binding:' || b.id
          AND parent.resource_type = 'account' AND parent.resource_id = req.account_id
          AND parent.subject_type = 'user' AND parent.subject_id = req.grantor
          AND parent.status = 'ACTIVE'
    )
) ORDER BY req.ordinal)
FROM requested req
LEFT JOIN ONLY kaname.access_bindings b
    ON b.role_id = req.role_id AND b.status = 'ACTIVE'
   AND b.subject_type = 'user' AND b.subject_id = req.reader
   AND b.resource_type = 'account' AND b.resource_id = req.account_id
   AND b.granted_by_user_id = req.grantor
   AND b.target->'resources' = jsonb_build_array(jsonb_build_object('type','iam.project','id',req.project_id))
LEFT JOIN kaname.access_binding_subjects s
    ON s.binding_id = b.id AND s.resource_type = 'account' AND s.resource_id = req.account_id
   AND s.subject_type = 'user' AND s.subject_id = req.reader
LEFT JOIN kaname.access_binding_emitted_tuples t
    ON t.binding_id = b.id AND t.source = 'member'
   AND t.member_object_type = 'iam.project' AND t.member_object_id = req.project_id
   AND t.fga_user = 'user:' || req.reader AND t.relation = 'v_get' AND t.object = 'project:' || req.project_id;
