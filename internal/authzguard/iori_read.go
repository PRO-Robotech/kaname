// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/PRO-Robotech/corelib/grpcsrv"

	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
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
	kind, id, named := strings.Cut(subject, ":")
	if reader.Profile != moduleidentity.ProfileIORICheck || !named || !ioriIdentifier.MatchString(id) ||
		(kind != string(domain.SubjectTypeUser) && kind != string(domain.SubjectTypeServiceAccount)) {
		return true, false, nil
	}
	target, valid := kaname.ParseRegistrationTarget(object)
	if !valid || target.Type == "account" {
		return true, false, nil
	}
	snapshot, pinned := authzsnapshot.FromContext(ctx)
	if !pinned {
		return true, false, authzsnapshot.ErrUnconfirmed
	}
	if !ioriCheckRelation(snapshot, reader.CatalogModule, target.Type, relation, kind) {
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

func ioriCheckRelation(snapshot *authzsnapshot.Snapshot, module, objectType, relation, kind string) bool {
	// The reader may also ask about these native relations on its enrolled Project.
	if objectType == "project" {
		switch relation {
		case "viewer", "editor", "admin", "v_get":
			return snapshot.Plans.Declares(objectType, relation)
		default:
			return false
		}
	}
	verb, perObject := strings.CutPrefix(relation, authzmap.VerbRelationPrefix)
	return perObject && snapshot.Facts.HasModuleObjectVerb(module, objectType, verb) &&
		snapshot.Plans.EffectDirectAccepts(objectType, relation, kind, "", "")
}
