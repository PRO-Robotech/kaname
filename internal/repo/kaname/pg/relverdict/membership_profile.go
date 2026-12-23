// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package relverdict

import (
	"errors"
	"fmt"
	"strings"
)

var errMembershipEnumeration = errors.New("relverdict: membership only supports directed profile reads")

// Only a row in memberships can name the user or account. In particular,
// neither the user's other parents nor a cached tuple at a reusable mbr ID
// is a source. The two scopes below are *ancestors*, so the shared fact
// arm cannot match any direct fact on the root. Keep the question ordinal
// for duplicate inputs, but avoid duplicating scopes on the join back.
const membershipProfileSQL = `
WITH ids(object_id, ord, user_id, account_id) AS (
    SELECT r.id, r.ord, m.user_id, m.account_id
      FROM unnest($3::text[]) WITH ORDINALITY AS r(id,ord)
      JOIN ONLY kaname.memberships m ON m.id = r.id
      JOIN kaname.active_account_ids a ON a.account_id = m.account_id
),
scope_distinct(object_id, s_type, s_id, depth) AS (
    SELECT DISTINCT object_id, 'account', account_id, 1 FROM ids
    UNION ALL
    SELECT DISTINCT object_id, 'cluster', c.id, 2 FROM ids CROSS JOIN ONLY kaname.clusters c
),
` + batchSourcesSQL + `,
accounts AS (
    SELECT account_id, array_agg(ord) AS positions FROM ids GROUP BY account_id
),
ancestors(account_id, s_type, s_id, depth) AS (
    SELECT account_id, 'account', account_id, 1 FROM accounts
    UNION ALL
    SELECT account_id, 'cluster', c.id, 2 FROM accounts CROSS JOIN ONLY kaname.clusters c
),
native AS (
    SELECT o.account_id, src.cond_name, src.cond_params, src.arm AS freshness
      FROM accounts o
      CROSS JOIN LATERAL (
{{fact_arm}}
       WHERE (f.object_type='account' AND f.relation='owner' AND EXISTS (
                  SELECT FROM ONLY kaname.accounts a WHERE a.id=f.object_id AND f.subject='user:' || a.owner_user_id))
          OR (f.object_type='cluster' AND f.relation='system_admin' AND EXISTS (
                  SELECT FROM ONLY kaname.cluster_admin_grants g
                   WHERE g.cluster_id=f.object_id AND g.subject_type=split_part(f.subject,':',1)
                     AND g.subject_id=split_part(split_part(f.subject,':',2),'#',1)
                     AND (g.granted_until IS NULL OR (isfinite(g.granted_until) AND g.granted_until > now()))))
      ) src
),
remaining AS (
    SELECT i.* FROM ids i WHERE NOT EXISTS (
        SELECT FROM native n WHERE n.account_id=i.account_id AND n.cond_name='' AND n.freshness=''
    )
),
granted AS (
    SELECT o.ord, g.cond_name, g.cond_params, g.arm
      FROM remaining o
      CROSS JOIN LATERAL (
{{grant_arm}}
        LIMIT 1
      ) g
),
unresolved AS (
    SELECT account_id, array_agg(ord) AS positions FROM remaining
     WHERE NOT EXISTS (SELECT FROM granted g WHERE g.ord=remaining.ord)
     GROUP BY account_id
)
SELECT a.positions, n.cond_name, n.cond_params, n.freshness AS arm, NULL::jsonb AS proof
  FROM native n JOIN accounts a USING (account_id)
UNION ALL
SELECT ARRAY[g.ord], g.cond_name, g.cond_params, g.arm, NULL::jsonb FROM granted g
UNION ALL
SELECT o.positions, f.cond_name, f.cond_params, f.arm, holder.proof
  FROM unresolved o
  CROSS JOIN LATERAL (
{{fact_arm}}
  ) f
` + membershipAncestorSQL

const membershipScopeJoin = `JOIN ancestors sc ON sc.account_id=o.account_id
        AND sc.s_type=f.object_type AND sc.s_id=f.object_id`

// Stream unresolved accounts' producers without sorting their JSON or
// cutting off valid grants behind obsolete ones. A folded administrator
// fact can outlive its binding until reconciliation.
const membershipAncestorSQL = `
      JOIN LATERAL (
        SELECT b.expires_at, CASE WHEN b.role_id IS NOT NULL THEN jsonb_build_object(
            'BindingID', b.id, 'Scope', b.scope, 'Target', b.target,
            'Anchor', jsonb_build_object('Type', b.resource_type, 'ID', b.resource_id),
            'Recipient', jsonb_build_object('Type', bs.subject_type, 'ID', bs.subject_id),
            'Tuple', jsonb_build_object('User', f.subject, 'Relation', f.relation, 'Object', e.object),
            'Rules', r.rules, 'Role', jsonb_build_object('ID', r.id, 'Permissions', r.permissions,
                                      'IsSystem', r.is_system, 'OwnerModule', r.owner_module),
            'Account', jsonb_build_object('ObjectType', 'iam.account', 'ObjectID', a.id,
                         'ParentAccountIDs', jsonb_build_array(a.id), 'Labels', a.labels, 'AccessLabels', a.access_labels),
            'AccountVerbs', ARRAY(SELECT verb FROM kaname.catalog_verb WHERE live AND per_object
                                    AND module='iam' AND resource='account' ORDER BY verb)
        ) END AS proof
          FROM ONLY kaname.access_binding_emitted_tuples e
          JOIN ONLY kaname.access_bindings b ON b.id=e.binding_id
          JOIN ONLY kaname.access_binding_subjects bs ON bs.binding_id=b.id
          LEFT JOIN ONLY kaname.roles r ON r.id=b.role_id AND r.live
          LEFT JOIN ONLY kaname.accounts a ON f.object_type='account' AND a.id=f.object_id
         WHERE e.object=f.object_type || ':' || f.object_id
           AND e.relation=f.relation AND e.fga_user=f.subject
           AND bs.subject_type=split_part(f.subject,':',1)
           AND bs.subject_id=split_part(split_part(f.subject,':',2),'#',1)
           AND b.status='ACTIVE' AND b.revoked_at IS NULL
           AND ((b.scope=2 AND b.resource_type='account' AND f.object_type='account' AND b.resource_id=f.object_id)
             OR (b.scope=1 AND b.resource_type='cluster' AND b.resource_id=(SELECT id FROM ONLY kaname.clusters)))
           AND ((b.role_id IS NULL AND b.is_system AND b.granted_relation=f.relation
                 AND b.resource_type=f.object_type AND b.resource_id=f.object_id
                 AND b.target='{"allInScope":true}'::jsonb)
             OR r.id IS NOT NULL)
         OFFSET 0
      ) holder ON holder.expires_at IS NULL OR (isfinite(holder.expires_at) AND holder.expires_at > now())`

// A membership has no independent verbs. A delegate needs the same live
// get binding as for the linked iam.user, constrained to these scopes.
// Read the delegate and self inputs from the selected plan. Suppressing
// either input must actually remove that path. The ordinary grant arm
// checks the user ID, labels, target, group, revocation and expiry in one
// place. A nested selector over an external parent cannot attest to a
// native membership, so only top-level user selectors are eligible.
func membershipProfileQuery(in QueryMany, parents, relations []string) (string, []any, string, error) {
	var self, delegate bool
	for i, parent := range parents {
		if parent == "" {
			switch relations[i] {
			case "subject":
				self = true
			case "profile_grantee":
				delegate = true
			}
		}
	}
	_, _, verbs, err := sourcesOfPrepared(in.PreparedPlans, "iam_user", "v_get")
	if err != nil {
		return "", nil, "", err
	}
	if len(verbs) != 1 || verbs[0] != "get" {
		return "", nil, "", fmt.Errorf("relverdict: membership needs the iam_user.v_get binding plan")
	}
	const modelType, catalogType = "iam_user", "iam.user"
	table, err := labelAxisOf(catalogType, modelType)
	if err != nil || table == "" {
		return "", nil, "", fmt.Errorf("relverdict: membership needs the native user label source")
	}
	grant, fact, err := armsFor("o.user_id", scopeJoinGrantMany, membershipScopeJoin, false)
	if err != nil {
		return "", nil, "", err
	}
	fact, err = replaceOnce(fact, profileFactSQL, "true")
	if err != nil {
		return "", nil, "", err
	}
	fact, err = replaceOnce(fact, factFreshnessArmSQL, factFreshnessArmSQL+", f.object_type, f.object_id, f.relation, f.subject")
	if err != nil {
		return "", nil, "", err
	}
	grant = `
    SELECT ''::text AS cond_name, '{}'::jsonb AS cond_params, ''::text AS arm
     WHERE $7::boolean AND $1::text = 'user:' || o.user_id
    UNION ALL
` + grant + `
       AND $12::boolean
       AND EXISTS (SELECT FROM kaname.catalog_resource r
                    WHERE r.live AND r.module='iam' AND r.object_type=$2::text AND r.dotted=$9::text)
`
	sql := strings.Replace(membershipProfileSQL, "{{grant_arm}}", grant, 1)
	sql = strings.ReplaceAll(sql, "{{fact_arm}}", fact)
	sql = strings.ReplaceAll(sql, labelsJoinMark, labelsJoinPinned(table, "$9", "o.user_id"))
	// All three paths must use the same decision time after writer waits.
	var at any
	if !in.DecisionAt.IsZero() {
		at = in.DecisionAt
	}
	sql = strings.ReplaceAll(sql, "now()", "COALESCE($8::timestamptz, now())")
	args := []any{in.Subject, modelType, in.ObjectIDs, parents, relations, verbs, self, at,
		catalogType, classSlot(in.Subject, 0), classSlot(in.Subject, 1), delegate}
	return sql, args, table, nil
}
