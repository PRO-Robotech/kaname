// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package moduleidentity

import (
	"fmt"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	iamdomain "github.com/PRO-Robotech/kaname/internal/domain"
)

// IORIProjectGrants binds each dedicated reader to exact Project and Account pairs.
type IORIProjectGrants struct {
	accounts map[string]map[string]string
}

// ParseIORIProjectGrants accepts namespace/service-account=project/account entries.
func ParseIORIProjectGrants(roster Roster, entries []string) (IORIProjectGrants, error) {
	dedicated := make(map[string]struct{})
	for _, identity := range roster.Identities() {
		if identity.Profile.IORIRead() {
			dedicated[identity.Namespace+"/"+identity.Account] = struct{}{}
		}
	}

	grants := IORIProjectGrants{accounts: make(map[string]map[string]string)}
	projectOwners := make(map[string]string)
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		peer, scope, found := strings.Cut(entry, "=")
		project, account, scoped := strings.Cut(scope, "/")
		if !found || !scoped || !ids.IsValid(project, "prj") || !iamdomain.IsAccountID(account) {
			return IORIProjectGrants{}, fmt.Errorf("project grant %q for Iori must be namespace/service-account=project/account", entry)
		}
		if _, ok := dedicated[peer]; !ok {
			return IORIProjectGrants{}, fmt.Errorf("project grant for Iori names undeclared reader %q", peer)
		}
		if previous, ok := projectOwners[project]; ok && previous != account {
			return IORIProjectGrants{}, fmt.Errorf("project %q has conflicting accounts for Iori", project)
		}
		projectOwners[project] = account
		scopes := grants.accounts[peer]
		if scopes == nil {
			scopes = make(map[string]string)
			grants.accounts[peer] = scopes
		}
		if _, ok := scopes[project]; ok {
			return IORIProjectGrants{}, fmt.Errorf("reader %q for Iori declares project %q twice", peer, project)
		}
		scopes[project] = account
	}
	for peer := range dedicated {
		if len(grants.accounts[peer]) == 0 {
			return IORIProjectGrants{}, fmt.Errorf("reader %q for Iori has no project grants", peer)
		}
	}
	return grants, nil
}

// AccountFor returns the configured owner of a Project for this reader.
func (g IORIProjectGrants) AccountFor(reader Identity, project string) (string, bool) {
	if !reader.Profile.IORIRead() || reader.Service != "iori" || reader.Issuer == "" {
		return "", false
	}
	account, ok := g.accounts[reader.Namespace+"/"+reader.Account][project]
	return account, ok
}
