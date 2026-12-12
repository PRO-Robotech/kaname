// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/PRO-Robotech/corelib/grpcsrv"

	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// IORIObjectScopeReader reads the active scope from the primary registration authority.
type IORIObjectScopeReader interface {
	ReadIORIObjectScope(ctx context.Context, objectType, objectID string) (projectID, accountID string, active bool, err error)
}

type IORIReadGate struct {
	modules moduleidentity.Roster
	grants  moduleidentity.IORIProjectGrants
	scope   IORIObjectScopeReader
}

func NewIORIReadGate(modules moduleidentity.Roster, grants moduleidentity.IORIProjectGrants, scope IORIObjectScopeReader) *IORIReadGate {
	return &IORIReadGate{modules: modules, grants: grants, scope: scope}
}

// WithObjectScope sets the request's scope reader without changing its caller policy.
func (g *IORIReadGate) WithObjectScope(scope IORIObjectScopeReader) IORIReadGate {
	return IORIReadGate{modules: g.modules, grants: g.grants, scope: scope}
}

func (g *IORIReadGate) AuthorizeRegistrationRead(ctx context.Context, projectID string) (string, bool) {
	reader, ok := g.modules.FromContext(ctx)
	if !ok || reader.Profile != moduleidentity.ProfileIORIRegistrationRead {
		return "", false
	}
	return g.grants.AccountFor(reader, projectID)
}

func (g *IORIReadGate) Check(ctx context.Context, subject, object, relation string) (matched, allowed bool, err error) {
	reader, ok := g.modules.FromContext(ctx)
	if !ok || !reader.Profile.IORIRead() {
		san, _ := grpcsrv.CertIdentityFromContext(ctx)
		return g.modules.DeclaredIORI(grpcsrv.CertIdentityDomainFromContext(ctx), san), false, nil
	}
	if err := ctx.Err(); err != nil {
		return true, false, err
	}
	if reader.Profile != moduleidentity.ProfileIORICheck || !ioriSubject(subject, relation) {
		return true, false, nil
	}
	target, valid := kaname.ParseRegistrationTarget(object)
	if !valid || !ioriRelations[target.Type][relation] {
		return true, false, nil
	}
	if target.Type == "project" {
		if _, configured := g.grants.AccountFor(reader, target.ID); !configured {
			return true, false, nil
		}
	}
	if g.scope == nil {
		return true, false, errIORIScopeUnavailable
	}
	projectID, accountID, active, err := g.scope.ReadIORIObjectScope(ctx, target.Type, target.ID)
	if err != nil {
		return true, false, err
	}
	if err := ctx.Err(); err != nil {
		return true, false, err
	}
	if !active || target.Type == "project" && projectID != target.ID {
		return true, false, nil
	}
	account, configured := g.grants.AccountFor(reader, projectID)
	return true, configured && account == accountID, nil
}

var errIORIScopeUnavailable = errors.New("iori object scope reader unavailable")

var ioriIdentifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)

func ioriSubject(subject, relation string) bool {
	kind, id, ok := strings.Cut(subject, ":")
	if !ok || !ioriIdentifier.MatchString(id) {
		return false
	}
	switch relation {
	case "v_readcontrollertarget", "v_reportassignmentbarrier", "v_reportstatus":
		return kind == "service_account"
	default:
		return kind == "user" || kind == "service_account"
	}
}

// This is the reader's ceiling. Every allowed question still goes to the IAM
// resolver. The four Iori relation sets follow deploy/kaname/iori.iam.yaml.
var ioriRelations = map[string]map[string]bool{
	"project": {
		"viewer": true, "editor": true, "admin": true, "v_get": true,
	},
	"iori_application": {
		"v_confirmapplicationregistration": true, "v_confirmenvironmentregistration": true,
		"v_listenvironments": true, "v_readapplication": true, "v_readdraft": true,
		"v_reserveenvironment": true, "v_supportdraft": true,
	},
	"iori_environment": {
		"v_assigncontroller": true, "v_closevaultintent": true, "v_createconfig": true, "v_createsecret": true,
		"v_listconfigs": true, "v_listsecrets": true, "v_readassignment": true, "v_readaudit": true,
		"v_readcontrollertarget": true, "v_readenvironment": true, "v_readrevisionstatus": true,
		"v_readspechistory": true, "v_reportassignmentbarrier": true, "v_reportstatus": true, "v_requestdatabase": true,
		"v_writespec": true,
	},
	"iori_secret": {
		"v_deletesecret": true, "v_readsecret": true, "v_readsecretvalue": true, "v_updatesecret": true, "v_usesecret": true,
	},
	"iori_config": {
		"v_deleteconfig": true, "v_readconfig": true, "v_readconfigvalues": true, "v_updateconfig": true, "v_useconfig": true,
	},
}
