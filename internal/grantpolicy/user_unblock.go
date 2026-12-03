// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// UserUnblockFoldedGrant is an exact live fact with a confirmed binding
// producer and its scope. It can have effects beyond the authored grant.
type UserUnblockFoldedGrant struct {
	Scope  domain.ScopeAnchor
	Source granteffect.Direct
}

// UserUnblockStaticBinding identifies a canonical binding proved by the
// signed writer's held account, recipient and binding ledger.
type UserUnblockStaticBinding struct {
	Scope domain.ScopeAnchor
	Role  domain.RoleID
}

// RequireUserUnblockGrant checks the exact method and then the named effects
// of resuming a blocked human. The caller holds the complete source set, has
// closed membership and class effects, and binds w to the same final clock.
func RequireUserUnblockGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor, target domain.Subject,
	bindings []grantsource.BindingSource, staticRoles map[domain.AccessBindingID]UserUnblockStaticBinding,
	direct []kaname.CanonicalDirectSource, owned []kaname.ProducerSource,
	folded []UserUnblockFoldedGrant, implicit []domain.AccountID, work *granteffect.ProofBudget,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if w == nil || w.SemanticBundle().Validate() != nil || w.AuthorityFence() == nil ||
		w.AuthorityFence().Mode() != kaname.AuthorityFenceGlobal || w.AuthorityFence().DecisionAt().IsZero() ||
		target.Type != domain.SubjectTypeUser || target.ID == "*" || target.Validate() != nil || actor == target || work == nil {
		return unavailable()
	}
	allowed, err := check(ctx, w, actor, "identity_suspender", "iam_user:"+string(target.ID))
	if err != nil {
		return err
	}
	if !allowed {
		return denied()
	}
	total := len(bindings) + len(direct) + len(owned) + len(folded) + len(implicit)
	if total > granteffect.MaxEffects || !work.Charge(total) {
		return kaname.ErrSourceReadLimit
	}
	bundle, at := w.SemanticBundle(), w.AuthorityFence().DecisionAt()
	var proof *initialRegistrationProof
	issuer := func() error {
		if proof != nil {
			return nil
		}
		census, err := CollectWitnessedLowerBound(ctx, w, actor)
		if err != nil {
			return err
		}
		proof = &initialRegistrationProof{
			WitnessedLowerBound: census, standing: make(map[registrationGrantCoordinate]bool),
			apply: make(map[registrationLabelCoordinate]bool),
		}
		return nil
	}
	grant := func(scope domain.ScopeAnchor, role domain.RoleID, effect granteffect.Set) error {
		if !domain.IsScopeAnchorKind(scope.Type) || domain.DeriveFromResourceType(scope.Type).ValidateAgainst(scope.Type, scope.ID) != nil {
			return kaname.ErrCanonicalSourceInvalid
		}
		if !effect.Complete() || effect.Identity() != bundle.Identity() {
			// An open-ended wildcard cannot be proven by enumerating its live types.
			return kaname.ErrSourceUnconfirmed
		}
		n, _, steps := effect.Cost()
		if n == 0 {
			return nil
		}
		if !work.Charge(steps + n) {
			return kaname.ErrSourceReadLimit
		}
		for _, cell := range effect.Effects() {
			if cell.Kind == granteffect.ApplyAccessLabel && !userUnblockExactApplyReader(w) {
				return kaname.ErrSourceUnconfirmed
			}
		}
		if err := issuer(); err != nil {
			return err
		}
		return requireInitialRegistrationEffect(ctx, w, proof, work, scope, role, effect)
	}

	seen := make(map[domain.AccessBindingID]bool, len(bindings))
	for _, source := range bindings {
		if err := ctx.Err(); err != nil {
			return err
		}
		b := source.Binding
		if b.ID == "" || b.Status.Validate() != nil || (source.Recipient != target && source.Recipient.Type != domain.SubjectTypeGroup) {
			return kaname.ErrCanonicalSourceInvalid
		}
		if seen[b.ID] || b.Status == domain.AccessBindingStatusRevoked || b.RevokedAt != nil ||
			(b.ExpiresAt != nil && !b.ExpiresAt.After(at)) {
			continue
		}
		seen[b.ID] = true
		scope := domain.ScopeAnchor{Type: string(b.ResourceType), ID: b.ResourceID}
		effect, proposed, err := compileIdentityRestoreBinding(bundle, target, source, scope, work)
		if err != nil {
			return err
		}
		if !effect.Complete() && staticRoles[b.ID] == (UserUnblockStaticBinding{Scope: scope, Role: b.RoleID}) {
			obligations := effect.Obligations()
			if !work.Charge(len(obligations)) {
				return kaname.ErrSourceReadLimit
			}
			if effect.Identity() != bundle.Identity() || !serviceAccountRestoreWildcard(proposed, obligations) {
				return kaname.ErrSourceUnconfirmed
			}
			if err = issuer(); err != nil {
				return err
			}
			count, _, steps := effect.Cost()
			issuerEffects, _, _ := proof.effects.Cost()
			if !work.Charge(count + steps + 1 + 3*issuerEffects + len(proof.admin) + len(proof.census.Structural.Direct)) {
				return kaname.ErrSourceReadLimit
			}
			// Require authority for this exact named role and scope, including
			// the open-ended part of its wildcard.
			explicit, err := bindingAuthority(ctx, w, proof.WitnessedLowerBound, *proposed)
			if err != nil {
				return err
			}
			if !explicit {
				return proof.insufficient()
			}
			continue
		}
		if err = grant(scope, b.RoleID, effect); err != nil {
			return err
		}
	}

	self := false
	for _, source := range direct {
		if source.Recipient != target || source.Condition != (kaname.CanonicalSourceCondition{}) ||
			(source.ExpiresAt != nil && !source.ExpiresAt.After(at)) {
			return kaname.ErrCanonicalSourceInvalid
		}
		effect := bundle.CompileDirect(granteffect.Direct{
			SourceID: source.SourceID, ObjectType: source.ObjectType, ObjectID: source.ObjectID,
			Relation: source.Relation, Recipient: source.Recipient,
		})
		scope := domain.ScopeAnchor{Type: source.ObjectType, ID: source.ObjectID}
		switch source.SourceKind {
		case kaname.CanonicalUserSelf:
			if self {
				return kaname.ErrSourceUnconfirmed
			}
			if err := requireCanonicalUnblockSelf(effect, source, target, work); err != nil {
				return err
			}
			self = true
			continue
		case kaname.CanonicalAccountOwner:
			if source.ObjectType != "account" || source.Relation != "owner" || source.AccountID != domain.AccountID(source.ObjectID) ||
				source.SourceID != source.ObjectID || source.ExpiresAt != nil {
				return kaname.ErrCanonicalSourceInvalid
			}
		case kaname.CanonicalClusterAdmin:
			if source.ObjectType != "cluster" || source.ObjectID != domain.ClusterSingletonID || source.Relation != "system_admin" ||
				source.AccountID != "" || source.SourceID == "" {
				return kaname.ErrCanonicalSourceInvalid
			}
			// Restore the canonical administrator tier under the same authority
			// ceiling as GrantAdmin, never through a named binding shortcut.
			if err := issuer(); err != nil {
				return err
			}
			ok, err := administrative(ctx, w, proof.WitnessedLowerBound, scope)
			if err != nil {
				return err
			}
			if !ok {
				return proof.insufficient()
			}
		default:
			return kaname.ErrCanonicalSourceInvalid
		}
		if err := grant(scope, "", effect); err != nil {
			return err
		}
	}
	if !self {
		return kaname.ErrSourceUnconfirmed
	}

	for _, source := range owned {
		r := source.Receipt
		if r.Kind != domain.RegistrationOwnerReceipt || r.Subject != target || r.Validate() != nil ||
			source.Identity != bundle.Identity() || source.Issue != "" || r.ConditionName != "" || r.ConditionParameters != "" {
			return kaname.ErrCanonicalSourceInvalid
		}
		effect := bundle.CompileDirect(granteffect.Direct{
			SourceID:   r.Kind + ":" + r.Module + ":" + r.ObjectType + ":" + r.ObjectID,
			ObjectType: r.ObjectType, ObjectID: r.ObjectID, Relation: r.Relation, Recipient: target,
		})
		for _, registered := range r.Scopes {
			scope := domain.ScopeAnchor{Type: "account", ID: registered.AccountID}
			if registered.ProjectID != "" {
				scope = domain.ScopeAnchor{Type: "project", ID: registered.ProjectID}
			}
			if err := grant(scope, "", effect); err != nil {
				return err
			}
		}
	}

	for _, row := range folded {
		if (row.Source.Recipient != target && row.Source.Recipient.Type != domain.SubjectTypeGroup) ||
			row.Source.Condition != (granteffect.Condition{}) {
			return kaname.ErrCanonicalSourceInvalid
		}
		// A BindRole shortcut endorses the authored role. The physical
		// fact separately needs a scoped or effect-based Grant proof.
		if err := grant(row.Scope, "", bundle.CompileDirect(row.Source)); err != nil {
			return err
		}
	}
	for _, account := range implicit {
		if err := ctx.Err(); err != nil {
			return err
		}
		scope := domain.ScopeAnchor{Type: "account", ID: string(account)}
		if domain.ScopeAccount.ValidateAgainst(scope.Type, scope.ID) != nil {
			return kaname.ErrCanonicalSourceInvalid
		}
		if err := issuer(); err != nil {
			return err
		}
		if !work.Charge(1 + len(proof.admin) + len(proof.census.Structural.Direct)) {
			return kaname.ErrSourceReadLimit
		}
		ok, err := administrative(ctx, w, proof.WitnessedLowerBound, scope)
		if err != nil {
			return err
		}
		if !ok {
			return proof.insufficient()
		}
	}

	return ctx.Err()
}

func userUnblockExactApplyReader(w kaname.SemanticAuthorityWriter) bool {
	_, exact := w.(kaname.AccessLabelSourceReader)
	_, roles := w.(kaname.RoleProjectionSourceReader)
	bindings, captured := w.(kaname.AccessLabelBindingSourceReader)
	return exact && roles && captured && bindings.AccessLabelBindingSourcesEnabled()
}

// The model entails these relations only on the same exact user. Changes to
// a relation, subject, condition, or model path require a new reviewed proof.
func requireCanonicalUnblockSelf(set granteffect.Set, source kaname.CanonicalDirectSource, target domain.Subject, work *granteffect.ProofBudget) error {
	if source.SourceID != string(target.ID) || source.ObjectType != "iam_user" || source.ObjectID != string(target.ID) ||
		source.Relation != "subject" || source.AccountID != "" || source.ExpiresAt != nil || !set.Complete() {
		return kaname.ErrSourceUnconfirmed
	}
	n, _, steps := set.Cost()
	if !work.Charge(n + steps) {
		return kaname.ErrSourceReadLimit
	}
	self := false
	for _, cell := range set.Effects() {
		if cell.Kind != granteffect.Use || cell.Type != "iam_user" || cell.Condition != (granteffect.Condition{}) || len(cell.Constraints) != 1 {
			return kaname.ErrSourceUnconfirmed
		}
		c := cell.Constraints[0]
		r := c.Region
		if c.Type != cell.Type || len(c.Path) != 0 || c.Within != nil || r.Objects.Kind != grantcoverage.ObjectIDs ||
			len(r.Objects.IDs) != 1 || r.Objects.IDs[0] != string(target.ID) ||
			r.Creator.Kind != grantcoverage.AnyCreator || len(r.Labels) != 0 || len(r.AccessLabels) != 0 {
			return kaname.ErrSourceUnconfirmed
		}
		switch cell.Action {
		case grantcoverage.Action{Kind: grantcoverage.Relation, Name: "subject"}:
			self = true
		case grantcoverage.Action{Kind: grantcoverage.Verb, Name: "get"},
			grantcoverage.Action{Kind: grantcoverage.Relation, Name: "viewer"},
			grantcoverage.Action{Kind: grantcoverage.Relation, Name: "token_issuer"},
			grantcoverage.Action{Kind: grantcoverage.Relation, Name: "token_reader"},
			grantcoverage.Action{Kind: grantcoverage.Relation, Name: "session_reader"},
			grantcoverage.Action{Kind: grantcoverage.Relation, Name: "identity_remover"}:
		default:
			return kaname.ErrSourceUnconfirmed
		}
	}
	if !self {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}
