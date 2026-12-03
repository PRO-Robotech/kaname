// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestUserChildCreateProjectionMatchesAllHeldBranches(t *testing.T) {
	stage := &resourceChildStage{parentRegistered: true,
		hierarchies: []domain.ParentHierarchy{
			{Links: []string{"registry_repo:ns/repo", "registry:ns", "project:prj-a---------------", "account:acc-a---------------"}, ProjectID: "prj-a---------------", AccountID: "acc-a---------------"},
			{Links: []string{"registry_repo:ns/repo", "registry:other", "project:prj-a---------------", "account:acc-a---------------"}, ProjectID: "prj-a---------------", AccountID: "acc-a---------------"},
		},
		newScopes: []domain.ContainerScope{
			{Registered: true, ProjectID: "prj-a---------------", AccountID: "acc-a---------------"},
			{Registered: true, ProjectID: "prj-a---------------", AccountID: "acc-a---------------"},
		},
	}
	const selected = `{"command":{"parent_project_id":"prj-a---------------","parent_account_id":"acc-a---------------",
 "parent_chain":["registry_repo:ns/repo","registry:ns","project:prj-a---------------","account:acc-a---------------"],"labels":{}},
 "old_scopes":[],"new_scopes":[{"Registered":true,"ProjectID":"prj-a---------------","AccountID":"acc-a---------------"},
 {"Registered":true,"ProjectID":"prj-a---------------","AccountID":"acc-a---------------"}],"hierarchies":[
 {"Links":["registry_repo:ns/repo","registry:ns","project:prj-a---------------","account:acc-a---------------"],"ProjectID":"prj-a---------------","AccountID":"acc-a---------------"},
 {"Links":["registry_repo:ns/repo","registry:other","project:prj-a---------------","account:acc-a---------------"],"ProjectID":"prj-a---------------","AccountID":"acc-a---------------"}]}`
	for _, tc := range []struct {
		name  string
		alter func(*resourceChildCreateCertificate)
	}{
		{"held certificate", nil},
		{"scope census omitted", func(c *resourceChildCreateCertificate) { c.NewScopes = c.NewScopes[:1] }},
		{"old scope census omitted", func(c *resourceChildCreateCertificate) { c.OldScopes = nil }},
		{"branch omitted", func(c *resourceChildCreateCertificate) { c.Hierarchies = c.Hierarchies[:1] }},
		{"secondary branch differs", func(c *resourceChildCreateCertificate) { c.Hierarchies[1].Links[1] = "registry:third" }},
		{"project differs", func(c *resourceChildCreateCertificate) { c.Command.ParentProjectID = "prj-b---------------" }},
		{"account differs", func(c *resourceChildCreateCertificate) { c.Command.ParentAccountID = "acc-b---------------" }},
		{"same immediate parent with different chain", func(c *resourceChildCreateCertificate) { c.Command.ParentChain[1] = "registry:third" }},
		{"labels map omitted", func(c *resourceChildCreateCertificate) { c.Command.Labels = nil }},
		{"access label in command", func(c *resourceChildCreateCertificate) { c.Command.AccessLabels = map[string]string{"team": "a"} }},
		{"access label in certificate", func(c *resourceChildCreateCertificate) { c.InitialAccessLabels = map[string]string{"team": "a"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var certificate resourceChildCreateCertificate
			require.NoError(t, json.Unmarshal([]byte(selected), &certificate))
			if tc.alter == nil {
				require.NoError(t, stage.checkCreateProjection(certificate))
				return
			}
			tc.alter(&certificate)
			require.ErrorIs(t, stage.checkCreateProjection(certificate), kaname.ErrSourceUnconfirmed)
		})
	}
}

func TestUserChildCreateProjectionKeepsSavedScopeOfUnscopedParent(t *testing.T) {
	stage := &resourceChildStage{parentRegistered: true,
		hierarchies: []domain.ParentHierarchy{{Links: []string{"registry:ns"}}},
		newScopes:   []domain.ContainerScope{{Registered: true, ProjectID: "prj-a---------------", AccountID: "acc-a---------------"}},
	}
	var certificate resourceChildCreateCertificate
	require.NoError(t, json.Unmarshal([]byte(`{"command":{"parent_project_id":"","parent_account_id":"",
 "parent_chain":["registry:ns"],"labels":{}},"old_scopes":[],
 "new_scopes":[{"Registered":true,"ProjectID":"prj-a---------------","AccountID":"acc-a---------------"}],
 "hierarchies":[{"Links":["registry:ns"],"ProjectID":"","AccountID":""}]}`), &certificate))
	require.NoError(t, stage.checkCreateProjection(certificate))
	stage.childRegistered = true
	require.ErrorIs(t, stage.checkCreateProjection(certificate), kaname.ErrSourceUnconfirmed)
}
