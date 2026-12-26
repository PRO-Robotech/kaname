-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

WITH keys AS (
    SELECT key AS email,value->>'acknowledged' AS receipt,
        (value->>'lost_reply')::bool AS lost_reply,(value->>'lost_before')::bool AS lost_before
    FROM jsonb_each(current_setting('kind_aa.requests')::jsonb)
), observed AS (
    SELECT k.*,u.id,a.id AS account,p.id AS project
    FROM keys k
    LEFT JOIN kaname.users u ON u.email=k.email
    LEFT JOIN kaname.accounts a ON a.id=u.account_id AND a.owner_user_id=u.id
    LEFT JOIN kaname.projects p ON p.account_id=a.id AND p.name='default'
), verified AS (
    SELECT o.*,
        CASE WHEN id IS NULL THEN receipt IS NULL AND NOT lost_before
        ELSE (receipt IS NULL OR receipt=id) AND account IS NOT NULL AND project IS NOT NULL
          AND EXISTS (SELECT FROM kaname.user_login_methods m WHERE m.user_id=o.id)
          AND EXISTS (SELECT FROM kaname.memberships m WHERE (m.user_id,m.account_id,m.state)=(o.id,o.account,'ACTIVE'))
          AND (SELECT count(*)=1 AND bool_and(a.tenant_account_id=o.account AND EXISTS (
                  SELECT FROM kaname.human_sessions s WHERE s.user_id=o.id
                    AND s.id=a.event_payload->>'session_id' AND s.assurance_level='1'))
              FROM kaname.audit_outbox a WHERE a.event_type='iam.user.registered'
              AND a.event_payload->>'user_id'=o.id)
          AND (SELECT count(*)=1 FROM kaname.access_bindings b
              WHERE b.subject_id=o.id AND b.resource_type='project' AND b.resource_id=o.project
              AND b.status='ACTIVE' AND b.role_id='rol21232f297a57a5a74'
              AND EXISTS (SELECT FROM kaname.access_binding_emitted_tuples t WHERE t.binding_id=b.id
                  AND (t.fga_user,t.relation,t.object)=('user:'||o.id,'admin','project:'||o.project))
              AND NOT EXISTS (SELECT FROM kaname.access_binding_emitted_tuples t WHERE t.binding_id=b.id
                  AND t.fga_user='user:'||o.id AND t.relation='admin' AND t.object LIKE 'project:%'
                  AND t.object<>'project:'||o.project))
        END AS valid
    FROM observed o
)
SELECT jsonb_build_object(
    'verified',count(*)=(SELECT count(*) FROM keys) AND coalesce(bool_and(valid),false)
        AND count(*) FILTER(WHERE lost_reply)=1 AND count(*) FILTER(WHERE lost_before AND id IS NOT NULL)=1,
    'acknowledged',count(*) FILTER(WHERE receipt IS NOT NULL),
    'unknownCommitted',count(*) FILTER(WHERE receipt IS NULL AND id IS NOT NULL),
    'unknownAbsent',count(*) FILTER(WHERE receipt IS NULL AND id IS NULL),
    'discardedReplyCommitted',coalesce(bool_or(lost_reply AND id IS NOT NULL),false)
) FROM verified;
