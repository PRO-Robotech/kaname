// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
)

type ordinaryRegistrationEffectCensus struct {
	recipients          *ordinaryRegistrationRecipients
	change              *granteffect.ResourceRegistrationChange
	destinationAccounts []domain.ScopeAnchor
	before              map[domain.ScopeAnchor]bool
	after               map[domain.ScopeAnchor]bool
	foldedBefore        map[registrationFoldSource]bool
	foldedAfter         map[registrationFoldSource]bool
	explained           map[registrationFoldSource]bool
	roles               map[registrationCarrierKey]ordinaryRegistrationRoleEffect
	effects             []grantpolicy.RegistrationGrantEffect
	work                *granteffect.ProofBudget
	at                  time.Time
	effectCount         int
	effectBytes         int
}

type ordinaryRegistrationRoleEffect struct {
	authored, materialized granteffect.MetadataDelta
	binding                granteffect.Binding
}

func (c *ordinaryRegistrationRecipients) compileRegistrationEffects(ctx context.Context, w *authorityWriteTx, tuple service.RelationTuple,
	program registrationSemanticProgram, work *granteffect.ProofBudget,
) ([]grantpolicy.RegistrationGrantEffect, error) {
	if c == nil || c.topology == nil || c.initialRegistrationCapture == nil || c.source == nil || c.source.lifetime == nil ||
		c.topology.source != c.source || c.heldBy != w || !c.source.lifetime.valid(w, c.source.lifetime.bundle) || work == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	flags, err := classifyRegistrationProgram(c.topology.root, tuple, program)
	if err != nil || flags == 0 {
		return nil, err
	}
	custody, err := c.confirmWithdrawalCustody(tuple, program)
	if err != nil || !sameRegistrationWithdrawalCustody(c.withdrawalCustody, custody) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	old, next, err := c.topology.effectImages(tuple, program)
	if err != nil {
		return nil, err
	}
	if flags&registrationTopologyEffect != 0 {
		if err := confirmOrdinaryStoredTopology(old, &next, program, custody); err != nil {
			return nil, err
		}
	}
	change, err := c.source.lifetime.bundle.PrepareResourceRegistrationChange(c.topology.root, old, next)
	if err != nil {
		return nil, errors.Join(kaname.ErrSourceUnconfirmed, err)
	}
	out := &ordinaryRegistrationEffectCensus{
		recipients: c, change: change, before: c.topology.imageCoordinates(old), after: c.topology.imageCoordinates(&next),
		explained: make(map[registrationFoldSource]bool), roles: make(map[registrationCarrierKey]ordinaryRegistrationRoleEffect),
		work: work, at: c.source.lifetime.at,
	}
	if old == nil && program.absentGrantDestinationEligible() {
		out.destinationAccounts = registrationDestinationAccounts(next, program.After.Scopes)
	}
	if custody != nil {
		account, confirmed := custody.destinationAccount(&next, program.After.Scopes[0])
		if !confirmed || old != nil || !c.noIncomingEdges || out.after[domain.ScopeAnchor{Type: "project", ID: custody.Project}] ||
			(account.ID != custody.Account && out.after[domain.ScopeAnchor{Type: "account", ID: custody.Account}]) {
			return nil, kaname.ErrSourceUnconfirmed
		}
		out.destinationAccounts = []domain.ScopeAnchor{account}
	}
	if err := out.compileBindingEffects(ctx); err != nil {
		return nil, err
	}
	if err := out.captureFoldedEffects(ctx, tuple, program); err != nil {
		return nil, err
	}
	if err := out.compileNativeEffects(ctx); err != nil {
		return nil, err
	}
	if err := out.compileExternalReceipts(ctx, program); err != nil {
		return nil, err
	}
	if err := out.confirmFoldedSources(ctx); err != nil {
		return nil, err
	}
	if custody != nil && !out.hasDestinationOwnerGrant() {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return out.effects, ctx.Err()
}

func (c *ordinaryRegistrationEffectCensus) hasDestinationOwnerGrant() bool {
	account := c.destinationAccounts[0]
	held := c.recipients.initialRegistrationCapture
	for _, owner := range append([]granteffect.Direct{held.accountOwner}, held.additionalAccountOwners...) {
		if owner.ObjectType == account.Type && owner.ObjectID == account.ID {
			return slices.ContainsFunc(c.effects, func(effect grantpolicy.RegistrationGrantEffect) bool {
				before, _, _ := effect.Delta.Before.Cost()
				after, _, _ := effect.Delta.After.Cost()
				return effect.SourceID == owner.SourceID && effect.Recipient == owner.Recipient && effect.Scope == account && before == 0 && after > 0
			})
		}
	}
	return false
}

func (t *ordinaryRegistrationTopology) imageCoordinates(image *granteffect.ResourceRegistrationImage) map[domain.ScopeAnchor]bool {
	coordinates := make(map[domain.ScopeAnchor]bool)
	if image == nil {
		return coordinates
	}
	coordinates[t.coordinate] = true
	for _, ancestor := range image.Ancestors {
		last := ancestor.Path[len(ancestor.Path)-1]
		coordinates[domain.ScopeAnchor{Type: last.To, ID: ancestor.Object.ObjectID}] = true
	}
	return coordinates
}

// The signed mirror and stored program must agree with the independently
// read project-to-account path. An optional mirror project may be omitted.
func registrationDestinationAccounts(next granteffect.ResourceRegistrationImage, scopes []registrationProgramScope) []domain.ScopeAnchor {
	var accounts []domain.ScopeAnchor
	for _, scope := range scopes {
		account := domain.ScopeAnchor{Type: "account", ID: scope.Account}
		project := domain.ScopeAnchor{Type: "project", ID: scope.Project}
		if domain.ScopeAccount.ValidateAgainst(account.Type, account.ID) != nil ||
			domain.ScopeProject.ValidateAgainst(project.Type, project.ID) != nil ||
			!next.Object.IsContainedIn(account) ||
			(next.Object.ParentProjectID != "" && next.Object.ParentProjectID != project.ID) ||
			!registrationDestinationPath(next.Ancestors, project, account) {
			return nil
		}
		if !slices.Contains(accounts, account) {
			accounts = append(accounts, account)
		}
	}
	return accounts
}

func registrationDestinationPath(ancestors []granteffect.RegistrationAncestor, project, account domain.ScopeAnchor) bool {
	ownerHop := authzmodel.EffectHop{From: "project", Pointer: "account", To: "account"}
	for _, parent := range ancestors {
		if parent.Object.ObjectType != domain.ScopeTypeProjectDotted || parent.Object.ObjectID != project.ID ||
			!parent.Object.IsContainedIn(account) {
			continue
		}
		accountPath := append(slices.Clone(parent.Path), ownerHop)
		if slices.ContainsFunc(ancestors, func(a granteffect.RegistrationAncestor) bool {
			return a.Object.ObjectType == domain.ScopeTypeAccountDotted && a.Object.ObjectID == account.ID &&
				slices.Equal(a.Path, accountPath)
		}) {
			return true
		}
	}
	return false
}

func (c *ordinaryRegistrationEffectCensus) append(effect grantpolicy.RegistrationGrantEffect) error {
	beforeCount, beforeBytes, beforeSteps := effect.Delta.Before.Cost()
	afterCount, afterBytes, afterSteps := effect.Delta.After.Cost()
	c.effectCount += beforeCount + afterCount
	c.effectBytes += beforeBytes + afterBytes
	if len(c.effects) >= granteffect.MaxEffects || c.effectCount > granteffect.MaxEffects ||
		c.effectBytes > granteffect.MaxInputBytes || !c.work.Charge(1+beforeSteps+afterSteps) {
		return kaname.ErrSourceReadLimit
	}
	if !effect.Delta.Before.Complete() || !effect.Delta.After.Complete() {
		return kaname.ErrSourceUnconfirmed
	}
	c.effects = append(c.effects, effect)
	return nil
}

func (c *ordinaryRegistrationEffectCensus) compileBindingEffects(ctx context.Context) error {
	for _, carrier := range c.recipients.bindings {
		if err := ctx.Err(); err != nil {
			return err
		}
		if carrier.expiresAt != nil && !carrier.expiresAt.After(c.at) {
			continue
		}
		if !c.recipients.projections[carrier.binding.Role.ID] {
			return kaname.ErrSourceUnconfirmed
		}
		recipients, err := domain.NormalizeSubjects(carrier.binding.Subjects, "", "")
		if err != nil || len(recipients) == 0 {
			return kaname.ErrSourceUnconfirmed
		}
		same := reflect.DeepEqual(carrier.authoredRules, carrier.binding.Role.Rules)
		for _, recipient := range recipients {
			if !c.work.Charge(1) {
				return kaname.ErrSourceReadLimit
			}
			binding := carrier.binding
			binding.Recipient, binding.Subjects = recipient, recipients
			projected := c.change.Binding(binding)
			authored := projected
			if !same {
				binding.Role.Rules = carrier.authoredRules
				authored = c.change.Binding(binding)
			}
			if err := c.addRoleEffect(binding, authored, projected, carrier.expiresAt, carrier.pending, same); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func (c *ordinaryRegistrationEffectCensus) addRoleEffect(binding granteffect.Binding, authored, projected granteffect.MetadataDelta,
	expiry *time.Time, pending, same bool,
) error {
	effect := grantpolicy.RegistrationGrantEffect{
		Binding: &binding, SourceID: binding.SourceID, Recipient: binding.Recipient, Scope: binding.Scope,
		Delta: authored, ExpiresAt: expiry, Pending: pending,
	}
	key := registrationCarrierKey{id: domain.AccessBindingID(binding.SourceID), recipient: binding.Recipient}
	if _, found := c.roles[key]; found {
		return kaname.ErrSourceUnconfirmed
	}
	c.roles[key] = ordinaryRegistrationRoleEffect{authored: authored, materialized: projected, binding: binding}
	if err := c.append(effect); err != nil {
		return err
	}
	if same {
		return nil
	}
	effect.Delta, effect.Projected = projected, true
	return c.append(effect)
}

func (c *ordinaryRegistrationEffectCensus) compileNativeEffects(ctx context.Context) error {
	held := c.recipients.initialRegistrationCapture
	for _, owner := range append([]granteffect.Direct{held.accountOwner}, held.additionalAccountOwners...) {
		if owner == (granteffect.Direct{}) {
			return kaname.ErrSourceUnconfirmed
		}
		scope := domain.ScopeAnchor{Type: owner.ObjectType, ID: owner.ObjectID}
		if err := c.addDirectEffect(owner, scope, nil, true, true, false); err != nil {
			return err
		}
	}
	admins, _, err := held.clusterAdminSources(ctx, c.work)
	if err != nil {
		return err
	}
	cluster := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	inherited := make(map[domain.MembershipTuple]*time.Time)
	for _, grant := range admins {
		effect, present := c.directEffect(grant.source, cluster, grant.expiresAt, grant.folded, true, false)
		if !present {
			continue
		}
		if grant.folded && len(c.destinationAccounts) != 0 {
			tuple := initialRelationTuple(grant.source)
			if !c.foldedAfter[registrationFoldSource{MembershipTuple: tuple}] {
				return kaname.ErrSourceUnconfirmed
			}
			scoped, err := c.clusterEffectConfinedToRoot(effect.Delta.After)
			if err != nil {
				return err
			}
			if scoped {
				// The held cluster fact supplies the unchanged source. Check
				// its new effect under the exact destination account's Grant.
				for _, account := range c.destinationAccounts {
					effect.Scope = account
					if err := c.append(effect); err != nil {
						return err
					}
				}
				inherited[tuple] = grant.expiresAt
				continue
			}
		}
		if err := c.append(effect); err != nil {
			return err
		}
	}
	relations, err := held.relationGrantCandidates(ctx, c.work)
	if err != nil {
		return err
	}
	for _, grant := range relations {
		if grant.binding.Status == domain.AccessBindingStatusRevoked {
			continue
		}
		if c.canonicalClusterEffectCovers(grant, inherited) {
			continue
		}
		scope := scopeAnchorFor(grant.binding)
		pending := grant.binding.Status == domain.AccessBindingStatusPending
		if err := c.addDirectEffect(grant.source, scope, grant.binding.ExpiresAt, grant.folded && grant.emitted, true, pending); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (c *ordinaryRegistrationEffectCensus) clusterEffectConfinedToRoot(after granteffect.Set) (bool, error) {
	count, size, _ := after.Cost()
	if !c.work.Charge(1 + count + size/64) {
		return false, kaname.ErrSourceReadLimit
	}
	root := c.recipients.topology.coordinate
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
			// The bundle compiler supplies the admitted model path. A
			// descendant can reach this root only through its last incoming
			// pointer, whose absence is held in the same writer.
			return c.recipients.noIncomingEdges && constraint.Path[len(constraint.Path)-1].To == root.Type
		}) {
			return false, nil
		}
	}
	return true, nil
}

func (c *ordinaryRegistrationEffectCensus) canonicalClusterEffectCovers(grant initialRegistrationRelationGrant,
	inherited map[domain.MembershipTuple]*time.Time,
) bool {
	// A separately pending, authored, conditional, longer-lived or unfolded
	// carrier keeps its own Grant check.
	until, found := inherited[initialRelationTuple(grant.source)]
	return found && grant.binding.RoleID == "" && grant.source.Condition == (granteffect.Condition{}) &&
		grant.folded && grant.emitted && registrationActiveBinding(grant.binding, c.at) &&
		(until == nil || (grant.binding.ExpiresAt != nil && !until.Before(*grant.binding.ExpiresAt)))
}

func (c *ordinaryRegistrationEffectCensus) addDirectEffect(source granteffect.Direct, scope domain.ScopeAnchor, expiry *time.Time,
	before, after, pending bool,
) error {
	effect, present := c.directEffect(source, scope, expiry, before, after, pending)
	if !present {
		return nil
	}
	return c.append(effect)
}

func (c *ordinaryRegistrationEffectCensus) directEffect(source granteffect.Direct, scope domain.ScopeAnchor, expiry *time.Time,
	before, after, pending bool,
) (grantpolicy.RegistrationGrantEffect, bool) {
	if expiry != nil && !expiry.After(c.at) {
		return grantpolicy.RegistrationGrantEffect{}, false
	}
	coordinate := domain.ScopeAnchor{Type: source.ObjectType, ID: source.ObjectID}
	before, after = before && c.before[coordinate], after && c.after[coordinate]
	if !before && !after {
		return grantpolicy.RegistrationGrantEffect{}, false
	}
	key := registrationFoldSource{MembershipTuple: initialRelationTuple(source), condition: source.Condition}
	if after && !pending && c.foldedAfter[key] {
		c.explained[key] = true
	}
	return grantpolicy.RegistrationGrantEffect{
		SourceID: source.SourceID, Recipient: source.Recipient, Scope: scope,
		Delta: c.change.ScopedDirect(source, scope, before, after), ExpiresAt: expiry, Pending: pending,
	}, true
}

func (c *ordinaryRegistrationEffectCensus) prove(have, want granteffect.Set) (bool, error) {
	if !have.Complete() || !want.Complete() {
		return false, kaname.ErrSourceUnconfirmed
	}
	if size, _, _ := want.Cost(); size == 0 {
		return true, nil
	}
	result := c.work.Prove(have, want)
	if result.Reason == grantcoverage.ReasonWorkLimit || result.Reason == grantcoverage.ReasonLimit {
		return false, kaname.ErrSourceReadLimit
	}
	return result.Status == grantcoverage.Proved, nil
}
