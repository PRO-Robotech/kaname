// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"strings"
	"testing"
)

// The transition in kaname#1248 covers only these resource lists. A change
// on either side, including convergence, must be reported for that method.
func TestCatalogOperationHistoryTransition(t *testing.T) {
	t.Parallel()
	want := map[string]bool{}
	for _, service := range []string{"AccessBinding", "Account", "Group", "Project", "Role", "ServiceAccount", "User"} {
		want["kaname.cloud.iam.v1."+service+"Service/ListOperations"] = true
	}
	for _, e := range CatalogReannotatedEntries() {
		if e.Refs != "PRO-Robotech/kaname#1248" {
			continue
		}
		if !want[e.FQN] {
			t.Fatalf("unexpected or repeated entry %s", e.FQN)
		}
		delete(want, e.FQN)
		t.Run(e.FQN, func(t *testing.T) {
			compare := func(old, current string) ([]CatalogParityFinding, error) {
				findings, _, err := compareCatalogCopiesWithEveryLedger(nil, nil, nil, nil, []CatalogReannotatedEntry{e}, catalogFile(old), catalogFile(current))
				return findings, err
			}
			findings, err := compare(e.EdgeBody, e.OwnBody)
			requireSilent(t, findings, err)
			for _, pair := range [][2]string{
				{strings.Replace(e.EdgeBody, `"v_list"`, `"v_get"`, 1), e.OwnBody},
				{e.EdgeBody, strings.Replace(e.OwnBody, `"scope_filtered": true`, `"scope_filtered": false`, 1)},
				{e.EdgeBody, strings.Replace(e.OwnBody, `"required_acr_min": "1"`, `"required_acr_min": "0"`, 1)},
				{e.OwnBody, e.OwnBody},
			} {
				findings, err = compare(pair[0], pair[1])
				requireFinding(t, findings, err, e.FQN, CatalogFindingLedger)
			}
		})
	}
	if len(want) != 0 {
		t.Errorf("missing operation history transitions %v", want)
	}
}
