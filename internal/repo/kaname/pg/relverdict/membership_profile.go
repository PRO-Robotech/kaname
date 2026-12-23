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
` + batchSourcesSQL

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
	grant, fact, err := armsFor("o.user_id", scopeJoinGrantMany, scopeJoinFactMany, false)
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
	sql = strings.Replace(sql, "{{fact_arm}}", fact, 1)
	sql = strings.ReplaceAll(sql, labelsJoinMark, labelsJoinPinned(table, "$9", "o.user_id"))
	args := []any{in.Subject, modelType, in.ObjectIDs, parents, relations, verbs, self, maxConditionRows,
		catalogType, classSlot(in.Subject, 0), classSlot(in.Subject, 1), delegate}
	return sql, args, table, nil
}
