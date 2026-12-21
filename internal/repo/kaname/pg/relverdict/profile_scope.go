// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package relverdict

// The person is global. Remove only suspended account parents from
// effective decisions, before the fanout cap. Keep the physical edges
// intact for ownership, capture and reconciliation.
const profileParentSQL = `CASE WHEN s.s_type = 'iam_user' AND pe.parent_type = 'account'
    THEN EXISTS (SELECT FROM kaname.active_account_ids a WHERE a.account_id = pe.parent_id)
    ELSE true END`

// A tier tuple on the profile can be emitted by several bindings.
// Resolve its exact holders through the indexed (object, relation, fga_user)
// key. An independent native fact has no binding rows. An orphaned
// ledger row, unlike a native fact, cannot grant access.
const profileFactSQL = `CASE WHEN f.object_type = 'iam_user' THEN (
    SELECT count(*) = 0 OR bool_or(
        holder.status = 'ACTIVE' AND (holder.expires_at IS NULL OR holder.expires_at > now())
        AND CASE
            WHEN holder.scope = 1 AND holder.resource_type = 'cluster' THEN holder.resource_id = (SELECT id FROM ONLY kaname.clusters)
            WHEN holder.scope = 2 AND holder.resource_type = 'account' THEN EXISTS (
                SELECT FROM kaname.active_account_ids a WHERE a.account_id = holder.resource_id)
            WHEN holder.scope = 3 AND holder.resource_type = 'project' THEN EXISTS (
                SELECT FROM kaname.projects p JOIN kaname.active_account_ids a ON a.account_id = p.account_id
                WHERE p.id = holder.resource_id)
            ELSE false END
    ) IS TRUE
    FROM (SELECT 'iam_user:' || f.object_id AS object, f.relation, f.subject AS fga_user) wanted
    JOIN kaname.access_binding_emitted_tuples e USING (object, relation, fga_user)
    LEFT JOIN kaname.access_bindings holder ON holder.id = e.binding_id
) ELSE true END`

// Bind the ordinary grant and any emitters of a profile fact to the
// very same post-lock decision time.
func bindDecisionTime(sql string) (string, error) {
	sql, err := replaceOnce(sql, "b.expires_at > now()", "b.expires_at > $13::timestamptz")
	if err != nil {
		return "", err
	}
	return replaceOnce(sql, "holder.expires_at > now()", "holder.expires_at > $13::timestamptz")
}
