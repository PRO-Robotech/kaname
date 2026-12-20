// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// registrationInitialPoint is derived from the admitted catalog row and
// canonical hierarchy. A requested project by itself cannot select a grant.
type registrationInitialPoint struct {
	account             domain.AccountID
	project, dotted     string
	modelType, objectID string
	sourceVersion       time.Time
}

func (p registrationSemanticProgram) provesInitialRegistration(point *registrationInitialPoint, tuple service.RelationTuple) (bool, error) {
	if point == nil || p.WithdrawalCustody != nil || !p.absentGrantDestinationEligible() ||
		len(p.Before.Scopes) != 0 || len(p.After.Scopes) != 1 ||
		p.After.Pointers == nil || p.After.Receipts == nil || len(p.After.Pointers) != 0 || len(p.After.Receipts) != 0 {
		return false, nil
	}
	coordinate := registrationProgramCoordinate{Type: point.modelType, ID: point.objectID}
	scope := p.After.Scopes[0]
	if scope.registrationProgramCoordinate != coordinate ||
		scope.Project != point.project || scope.Account != string(point.account) {
		return false, nil
	}
	var mirror *registrationProgramMirror
	if json.Unmarshal(p.After.Mirror, &mirror) != nil || mirror == nil ||
		mirror.Type != point.dotted || mirror.ID != point.objectID ||
		mirror.Project != point.project || mirror.Account != string(point.account) ||
		mirror.Labels == nil || len(mirror.Labels) != 0 || mirror.AccessLabels == nil || len(mirror.AccessLabels) != 0 {
		return false, nil
	}
	version, err := time.Parse(time.RFC3339Nano, mirror.Version)
	if err != nil || !version.Equal(point.sourceVersion) {
		return false, nil
	}
	var binding *registrationProgramScope
	if json.Unmarshal(p.After.Binding, &binding) != nil || (binding != nil &&
		(binding.registrationProgramCoordinate != coordinate || binding.Project != point.project)) {
		return false, nil
	}
	mirrorInserts, scopeInserts := 0, 0
	for _, image := range p.Images {
		if image.Required == nil {
			return false, kaname.ErrSourceUnconfirmed
		}
		switch image.Table {
		case "resource_mirror", "resource_registration_scope", "resource_parent_edge", "fga_outbox":
		default:
			return false, nil
		}
		if !*image.Required {
			continue
		}
		if image.Operation != "INSERT" || string(image.Old) != "null" {
			return false, nil
		}
		switch image.Table {
		case "resource_mirror":
			var inserted *registrationProgramMirror
			if json.Unmarshal(image.New, &inserted) != nil || inserted == nil ||
				!sameRegistrationMirrorProjection(mirror, inserted) || mirror.Version != inserted.Version {
				return false, nil
			}
			mirrorInserts++
		case "resource_registration_scope":
			var inserted *registrationProgramScope
			if json.Unmarshal(image.New, &inserted) != nil || inserted == nil || *inserted != scope {
				return false, nil
			}
			scopeInserts++
		}
	}
	if mirrorInserts != 1 || scopeInserts != 1 {
		return false, nil
	}
	before, after, err := registrationFoldProjection(coordinate, tuple, p.Before.Facts, p.FoldImages)
	if err != nil {
		return false, err
	}
	return before == nil && after != nil && after.Condition != nil && *after.Condition == "" && len(after.Params) == 0, nil
}

func canonicalInitialRegistrationOwner(owner granteffect.Direct, account domain.AccountID) bool {
	return owner.SourceID == string(kaname.CanonicalAccountOwner)+":"+string(account) &&
		owner.ObjectType == "account" && owner.ObjectID == string(account) && owner.Relation == "owner" &&
		owner.Recipient.Type == domain.SubjectTypeUser && owner.Recipient.Validate() == nil &&
		owner.Condition == (granteffect.Condition{})
}

// Match the held owner ledger and the personal Project's native admin carrier.
// A built-in role by itself is insufficient. Both bindings must name the
// canonical Account owner and the exact scope in the admitted hierarchy.
func (c *initialRegistrationCapture) canonicalRegistrationOwnerBindings(point *registrationInitialPoint, at time.Time, work *granteffect.ProofBudget) (map[string]bool, error) {
	ids := make(map[string]bool)
	owner := c.accountOwner
	if point == nil || !canonicalInitialRegistrationOwner(owner, point.account) {
		return ids, nil
	}
	if !work.Charge(1 + len(c.ledgerHolders)) {
		return nil, kaname.ErrSourceReadLimit
	}
	accountTuple := initialRelationTuple(owner)
	project := domain.ScopeAnchor{Type: "project", ID: point.project}
	projectTuple := domain.MembershipTuple{Object: "project:" + project.ID, Relation: "admin", User: accountTuple.User}
	var foldedProjectAdmin bool
	for _, ancestor := range c.ancestors {
		if ancestor.coordinate != project {
			continue
		}
		if !work.Charge(len(ancestor.facts)) {
			return nil, kaname.ErrSourceReadLimit
		}
		for _, row := range ancestor.facts {
			var fact initialRegistrationFact
			if json.Unmarshal(row.value, &fact) != nil || fact.ObjectType != project.Type || fact.ObjectID != project.ID {
				return nil, kaname.ErrSourceUnconfirmed
			}
			if fact.Relation == projectTuple.Relation && fact.Subject == projectTuple.User &&
				fact.Condition != nil && *fact.Condition == "" && fact.Params != nil && len(fact.Params) == 0 {
				foldedProjectAdmin = true
			}
		}
	}
	for _, holder := range c.ledgerHolders {
		binding := holder.binding
		if holder.member != (domain.ResourceRef{}) || holder.recipient != owner.Recipient ||
			binding.RoleID != holder.role.ID || binding.GrantedRelation != "" ||
			!registrationActiveBinding(binding, at) || binding.DelegationID != "" ||
			binding.ExpiresAt != nil || !binding.Target.AllInScope || len(binding.Target.Resources) != 0 ||
			!bindingProjectionInSubjects(binding) || !slices.Equal(binding.Subjects, []domain.Subject{owner.Recipient}) {
			continue
		}
		scope := scopeAnchorFor(binding)
		switch {
		case holder.tuple == accountTuple && binding.Scope == domain.ScopeAccount &&
			scope == (domain.ScopeAnchor{Type: "account", ID: string(point.account)}) &&
			binding.DeletionProtection && isServiceAccountStandingOwnerRole(holder.role):
			ids[string(binding.ID)] = true
		case foldedProjectAdmin && holder.tuple == projectTuple && binding.Scope == domain.ScopeProject && scope == project &&
			!binding.System && !binding.DeletionProtection && binding.GrantedByUserID == "" && len(binding.Labels) == 0 &&
			canonicalRegistrationProjectAdmin(holder.role):
			ids[string(binding.ID)] = true
		}
	}
	return ids, nil
}

func canonicalRegistrationProjectAdmin(role domain.Role) bool {
	rule, platform := granteffect.PlatformRoleWildcard(role)
	return platform && role.ID == domain.ClusterAdminRoleID && role.Lifecycle.State == domain.RoleLifecycleDeclared &&
		role.ClusterID == domain.ClusterSingletonID && role.AccountID == "" && role.ProjectID == "" &&
		slices.Equal(rule.Verbs, []string{"*"})
}

// Use on a descendant path is confined at creation only while the same
// writer excludes all incoming edges to the exact root.
func registrationUseConfinedToRoot(work *granteffect.ProofBudget, after granteffect.Set, root domain.ScopeAnchor, noIncomingEdges bool) (bool, error) {
	count, size, _ := after.Cost()
	if !work.Charge(1 + count + size/64) {
		return false, kaname.ErrSourceReadLimit
	}
	if count == 0 || !after.Complete() {
		return false, nil
	}
	for _, effect := range after.Effects() {
		if effect.Kind != granteffect.Use || !slices.ContainsFunc(effect.Constraints, func(constraint granteffect.Constraint) bool {
			objects := constraint.Region.Objects
			if constraint.Type != root.Type || objects.Kind != grantcoverage.ObjectIDs ||
				len(objects.IDs) != 1 || objects.IDs[0] != root.ID {
				return false
			}
			if len(constraint.Path) == 0 {
				return effect.Type == root.Type
			}
			return noIncomingEdges && constraint.Path[len(constraint.Path)-1].To == root.Type
		}) {
			return false, nil
		}
	}
	return true, nil
}

func (p *resourceRegistrationPreparation) initialRegistrationPoint() *registrationInitialPoint {
	if p == nil || p.input.Action != kaname.ResourceDecisionRegister || !p.catalog.live ||
		!p.module.valid() || p.catalog.identity.Module != p.module.catalogModule ||
		p.catalog.identity.Module == "iam" || p.row.ObjectType != p.catalog.identity.Dotted ||
		!p.catalog.policy.PermanentProject || domain.FeedSourceForType(p.row.ObjectType) != domain.FeedMirror ||
		len(p.row.Labels) != 0 || len(p.input.InitialAccessLabels) != 0 ||
		p.row.SourceVersion.IsZero() || p.bindingRefuses || len(p.oldScopes) != 0 ||
		len(p.newScopes) != 1 || len(p.hierarchies) != 1 || !nativeQuestionToken(p.row.ObjectID) {
		return nil
	}
	scope, hierarchy := p.newScopes[0], p.hierarchies[0]
	if !scope.Registered || domain.ScopeProject.ValidateAgainst("project", scope.ProjectID) != nil ||
		domain.ScopeAccount.ValidateAgainst("account", scope.AccountID) != nil ||
		p.row.ParentProjectID != scope.ProjectID || p.row.ParentAccountID != scope.AccountID ||
		hierarchy.ProjectID != scope.ProjectID || hierarchy.AccountID != scope.AccountID ||
		len(hierarchy.Links) < 2 || p.input.Tuple.User != hierarchy.Links[0] ||
		p.input.Tuple.Object != p.catalog.identity.ObjectType+":"+p.row.ObjectID ||
		!slices.Equal(hierarchy.Links, p.row.ParentChain) ||
		!slices.Equal(hierarchy.Links[len(hierarchy.Links)-2:], domain.ProjectHierarchy(scope.ProjectID, scope.AccountID).Links) {
		return nil
	}
	switch p.input.Tuple.Relation {
	case "project":
		if len(hierarchy.Links) != 2 {
			return nil
		}
	case "parent":
		if len(hierarchy.Links) <= 2 {
			return nil
		}
	default:
		return nil
	}
	return &registrationInitialPoint{
		account: domain.AccountID(scope.AccountID), project: scope.ProjectID,
		dotted: p.catalog.identity.Dotted, modelType: p.catalog.identity.ObjectType, objectID: p.row.ObjectID,
		sourceVersion: p.row.SourceVersion,
	}
}
