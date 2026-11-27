// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

// A personal command runs inside the existing global HumanAdmission transaction.
// Keep its capture private to that transaction, consume it once, and finish all
// database reads before the final decision clock. No projected self authority
// reaches the issuer side of a coverage check.
type personalBootstrapGrant struct {
	tx                  pgx.Tx
	in                  kaname.PersonalBootstrapIntent
	bundle              *granteffect.Bundle
	held                *initialRegistrationCapture
	parents             *resourceParentCapture
	scopes              []domain.ScopeAnchor
	pointers            map[domain.MembershipTuple]bool
	owners              []granteffect.Direct
	nativeOwners        []granteffect.Direct
	effects             initialRegistrationGrantEffects
	image               *granteffect.PersonalBootstrapEffects
	work                *granteffect.ProofBudget
	catalogViewer       bool
	oldAccountPointer   bool
	rechecked, consumed bool
}

func preparePersonalBootstrapGrant(ctx context.Context, tx pgx.Tx, bundle *granteffect.Bundle, in kaname.PersonalBootstrapIntent, budget *relverdict.AdministrativeReadBudget) (*personalBootstrapGrant, error) {
	if tx == nil || tx.Conn() == nil || budget == nil || bundle.Validate() != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err := personalBootstrapLocks(ctx, tx, budget); err != nil {
		return nil, err
	}
	life, err := newResourceAttemptLifetime(tx.Conn(), bundle)
	if err != nil {
		return nil, err
	}
	source, err := newResourceSourceCapture(tx, budget, life)
	if err != nil {
		return nil, err
	}
	remaining := granteffect.MaxInputBytes
	source.remainingBytes = &remaining
	parents, err := newResourceParentCapture(tx, source)
	if err != nil {
		return nil, err
	}
	catalogViewer, err := capturePersonalBootstrapCatalogViewer(ctx, parents)
	if err != nil {
		return nil, err
	}
	groupMembershipsAbsent, err := personalBootstrapResidue(ctx, tx, in, budget, catalogViewer)
	if err != nil {
		return nil, fmt.Errorf("check global recipient and object residue: %w", err)
	}
	user, err := personalBootstrapPerson(ctx, parents, in)
	if err != nil {
		return nil, err
	}
	account := domain.Account{ID: in.AccountID, OwnerUserID: user.ID, Name: in.Names[0]}
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(user.ID)}
	held := &initialRegistrationCapture{actor: actor, accountOwner: granteffect.Direct{SourceID: "personal.account.owner", ObjectType: "account", ObjectID: string(account.ID), Relation: "owner", Recipient: actor}}
	g := &personalBootstrapGrant{tx: tx, in: in, bundle: bundle, held: held, parents: parents, work: granteffect.NewProofBudget(),
		pointers: map[domain.MembershipTuple]bool{}, catalogViewer: catalogViewer}
	refs := []domain.ResourceRef{{Type: "iam.account", ID: string(in.AccountID)}, {Type: "iam.project", ID: string(in.ProjectID)}, {Type: "iam.accessBinding", ID: string(in.OwnerBindingID)}, {Type: "iam.accessBinding", ID: string(in.ProjectBindingID)}}
	models := [...]string{"account", "project", "iam_access_binding", "iam_access_binding"}
	for i, ref := range refs {
		if err := personalBootstrapAbsent(ctx, parents, ref, models[i]); err != nil {
			return nil, err
		}
	}
	cluster := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	clusterRows, err := source.read(ctx, tx, resourceSourceKey{kind: resourceSourceRegistrationCluster, typ: cluster.Type, id: cluster.ID})
	if err != nil {
		return nil, err
	}
	if len(clusterRows) != 1 {
		return nil, kaname.ErrSourceUnconfirmed
	}
	clusterParents, err := parents.initialRegistrationParents(ctx, cluster, nil)
	if err != nil {
		return nil, err
	}
	if len(clusterParents) != 0 {
		return nil, kaname.ErrSourceUnconfirmed
	}
	g.scopes = []domain.ScopeAnchor{cluster}
	previous := []domain.Account{}
	if !in.Fresh {
		g.scopes = append(g.scopes, domain.ScopeAnchor{Type: "account", ID: string(in.PreviousAccount)})
	}
	for _, scope := range g.scopes {
		ancestor, err := captureInitialRegistrationAncestorSources(ctx, parents, scope)
		if err != nil {
			return nil, err
		}
		held.ancestors = append(held.ancestors, ancestor)
		if scope.Type == "account" {
			if err := parents.captureInitialAccountClusterPath(ctx, ancestor, cluster); err != nil {
				return nil, err
			}
			a, owner, err := personalBootstrapPreviousAccount(ctx, parents, ancestor)
			if err != nil {
				return nil, err
			}
			previous = append(previous, a)
			g.nativeOwners = append(g.nativeOwners, granteffect.Direct{SourceID: string(kaname.CanonicalAccountOwner) + ":" + string(a.ID),
				ObjectType: "account", ObjectID: string(a.ID), Relation: "owner", Recipient: domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(a.OwnerUserID)}})
			if owner != nil {
				g.owners = append(g.owners, *owner)
			}
			g.pointers[domain.MembershipTuple{Object: "account:" + scope.ID, Relation: "cluster", User: "cluster:" + cluster.ID}] = true
		}
	}
	if !in.Fresh {
		if err := g.checkPendingObject(ctx); err != nil {
			return nil, fmt.Errorf("check pending user object sources: %w", err)
		}
	}
	// The residue census proved this user has no group membership under
	// the held group_members lock. Personal bootstrap does not insert one.
	g.image, err = bundle.PreparePersonalBootstrap(user, !in.Fresh, groupMembershipsAbsent, previous, account, in.ProjectID, in.OwnerBindingID, in.ProjectBindingID)
	if err != nil {
		return nil, fmt.Errorf("prepare Personal object image: %w: %w", kaname.ErrSourceUnconfirmed, err)
	}
	axes := append(slices.Clone(g.scopes), domain.ScopeAnchor{Type: "account", ID: string(in.AccountID)}, domain.ScopeAnchor{Type: "project", ID: string(in.ProjectID)})
	held.ledgerHolders, err = parents.captureInitialRegistrationLedgerHolders(ctx, held.ancestors)
	if err != nil {
		return nil, fmt.Errorf("capture ancestor ledger holders: %w", err)
	}
	if err := captureInitialObjectRelationBindings(ctx, parents, held, axes); err != nil {
		return nil, fmt.Errorf("capture scope relation bindings: %w", err)
	}
	held.initialRegistrationBindingCensus, err = captureInitialObjectRoleBindings(ctx, parents, refs[0], axes)
	if err != nil {
		return nil, fmt.Errorf("capture scope role bindings: %w", err)
	}
	for _, ref := range append(refs[1:], domain.ResourceRef{Type: "iam.user", ID: string(in.UserID)}) {
		if _, err = source.read(ctx, tx, resourceSourceKey{kind: resourceSourceBindingsNamingObject, typ: ref.Type, id: ref.ID}); err != nil {
			return nil, err
		}
	}
	if err := held.captureRoleProjectionChildren(ctx); err != nil {
		return nil, err
	}
	for _, id := range []domain.RoleID{domain.OwnerRoleID, domain.ClusterAdminRoleID} {
		for _, key := range registrationRoleSourceKeys(id, true) {
			if _, err := source.read(ctx, tx, key); err != nil {
				return nil, err
			}
		}
		role, err := selectorMoveGrantRole(source, id)
		if err != nil {
			return nil, err
		}
		wildcard, ok := granteffect.PlatformRoleWildcard(role)
		want := domain.Rule{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}}
		if !ok || wildcard.Fingerprint() != want.Fingerprint() || role.Lifecycle.State != domain.RoleLifecycleDeclared ||
			len(role.Permissions) != 1 || string(role.Permissions[0]) != "*.*.*.*" {
			return nil, kaname.ErrSourceUnconfirmed
		}
	}
	g.effects, err = held.compileHeldObjectGrants(ctx, g.work, g.direct, func(b granteffect.Binding) granteffect.MetadataDelta { return g.image.Binding(b, g.work) }, in.Fresh)
	if err != nil {
		return nil, fmt.Errorf("compile held Grant effects: %w", err)
	}
	if err = source.seal(); err != nil {
		return nil, err
	}
	return g, nil
}

func personalBootstrapPreviousAccount(ctx context.Context, p *resourceParentCapture, ancestor initialRegistrationAncestorSources) (domain.Account, *granteffect.Direct, error) {
	rows, err := p.source.read(ctx, p.tx, resourceSourceKey{kind: resourceSourceIAMObject, typ: "iam.account", id: ancestor.coordinate.ID})
	if err != nil {
		return domain.Account{}, nil, err
	}
	accounts, err := resourceDecodeRows[struct {
		ID           domain.AccountID `json:"id"`
		Owner        domain.UserID    `json:"owner_user_id"`
		Labels       domain.Labels    `json:"labels"`
		AccessLabels domain.Labels    `json:"access_labels"`
	}](rows)
	if err != nil || len(accounts) != 1 || string(accounts[0].ID) != ancestor.coordinate.ID || !nativeQuestionToken(string(accounts[0].Owner)) {
		return domain.Account{}, nil, kaname.ErrSourceUnconfirmed
	}
	r := accounts[0]
	a := domain.Account{ID: r.ID, OwnerUserID: r.Owner, Labels: r.Labels, AccessLabels: r.AccessLabels}
	ok, err := ancestor.hasUnconditionalFact("owner", "user:"+string(r.Owner))
	if err != nil || !ok {
		// Without a folded canonical owner this account supplies no standing
		// credit. The entire actual fact/ledger population is still checked.
		return a, nil, err
	}
	owner, err := captureInitialRegistrationAccountOwner(ctx, p, ancestor)
	return a, &owner, err
}

func (g *personalBootstrapGrant) checkPendingObject(ctx context.Context) error {
	id := string(g.in.UserID)
	for _, spec := range []struct {
		typ   string
		kinds []resourceSourceKind
	}{
		{"iam.user", []resourceSourceKind{resourceSourceMirror, resourceSourceObjectMembers, resourceSourceObjectLedger}},
		{"iam_user", []resourceSourceKind{resourceSourceFactLedgerHolders, resourceSourceDescendantEdges, resourceSourceRegistrationScopes, resourceSourceRegistrationPointers, resourceSourceProjectBinding, resourceSourceObjectPublication, resourceSourceObjectReceipts, resourceSourceObjectRetirement}},
	} {
		for _, kind := range spec.kinds {
			rows, err := g.parents.source.read(ctx, g.tx, resourceSourceKey{kind: kind, typ: spec.typ, id: id})
			if err != nil {
				return err
			}
			if len(rows) > 0 {
				return kaname.ErrSourceUnconfirmed
			}
		}
	}
	rows, err := g.parents.source.read(ctx, g.tx, resourceSourceKey{kind: resourceSourcePointerFacts, typ: "iam_user", id: id})
	if err != nil {
		return err
	}
	facts, err := resourceDecodeRows[initialRegistrationFact](rows)
	if err != nil {
		return err
	}
	for _, f := range facts {
		if f.ObjectType != "iam_user" || f.ObjectID != id || f.Condition == nil || *f.Condition != "" || f.Params == nil || len(f.Params) > 0 {
			return kaname.ErrSourceUnconfirmed
		}
		switch {
		case f.Relation == "subject" && f.Subject == "user:"+id:
		case f.Relation == "account" && f.Subject == "account:"+string(g.in.PreviousAccount):
			g.oldAccountPointer = true
		default:
			return kaname.ErrSourceUnconfirmed
		}
	}
	return nil
}

func (g *personalBootstrapGrant) direct(src granteffect.Direct) granteffect.MetadataDelta {
	return g.image.Direct(src, g.work)
}

func (g *personalBootstrapGrant) Recheck(ctx context.Context, tx pgx.Tx) error {
	if g == nil || tx == nil || tx != g.tx || g.held == nil || g.rechecked || g.consumed {
		return kaname.ErrSourceUnconfirmed
	}
	source := g.held.source
	if err := personalBootstrapLocks(ctx, tx, source.budget); err != nil {
		return err
	}
	for key, old := range source.entries {
		rows, err := readResourceSourceRows(ctx, tx, key, source.budget, source.remainingBytes)
		if err != nil {
			return err
		}
		if !slices.EqualFunc(old, rows, func(a, b resourceSourceRow) bool { return a.state == b.state && bytes.Equal(a.value, b.value) }) {
			return kaname.ErrAuthorityClassificationChanged
		}
	}
	if _, err := personalBootstrapResidue(ctx, tx, g.in, source.budget, g.catalogViewer); err != nil {
		return err
	}
	roleIDs := append(g.held.projectionRoleIDs(), domain.OwnerRoleID, domain.ClusterAdminRoleID)
	slices.Sort(roleIDs)
	for _, id := range slices.Compact(roleIDs) {
		role, err := selectorMoveGrantRole(source, id)
		if err != nil {
			return err
		}
		want, err := g.bundle.Projection(role)
		if err != nil {
			return kaname.ErrSourceUnconfirmed
		}
		got, cost, err := readRoleProjectionCheckpoint(ctx, tx, g.bundle, id, source.budget, nil)
		if e := chargeNativePolicyBudget(source.budget, cost.Rows, cost.Reads); e != nil {
			return e
		}
		if err != nil {
			return err
		}
		if err := personalBootstrapProtectedProjection(ctx, tx, id, source.budget); err != nil {
			return err
		}
		if want.Checkpoint != got {
			return kaname.ErrSourceUnconfirmed
		}
	}
	g.rechecked = true
	return ctx.Err()
}

func (g *personalBootstrapGrant) Authorize(ctx context.Context, tx pgx.Tx, at time.Time) error {
	if g == nil || tx == nil || tx != g.tx || at.IsZero() || !g.rechecked || g.consumed {
		return kaname.ErrSourceUnconfirmed
	}
	g.consumed = true
	account := domain.ScopeAnchor{Type: "account", ID: string(g.in.AccountID)}
	if err := checkHeldObjectAncestorFacts(ctx, g.held, &g.effects, at, g.work, g.scopes, account, g.pointers, g.in, g.direct, g.owners); err != nil {
		return fmt.Errorf("confirm held ancestor facts: %w", err)
	}
	for _, owner := range g.nativeOwners {
		// The old account's native owner already addresses this exact user
		// through its existing membership. Require identical old coverage
		// even when an asynchronous owner tuple has not folded yet. Only
		// owners with an actual matching tuple can explain a physical fact.
		if owner.Recipient == g.held.actor {
			return kaname.ErrSourceUnconfirmed
		}
		delta := g.direct(owner)
		if err := g.covers(delta.Before, delta.After); err != nil {
			return fmt.Errorf("compare previous native account owner effects: %w", err)
		}
	}
	standing := map[domain.MembershipTuple]initialRegistrationClusterAdmin{}
	for _, admin := range g.effects.clusterAdmins {
		if admin.expiresAt != nil && !admin.expiresAt.After(at) {
			continue
		}
		if !admin.folded || admin.source.Recipient == g.held.actor {
			return kaname.ErrSourceUnconfirmed
		}
		if err := g.covers(g.bundle.CompileDirect(admin.source), admin.effects); err != nil {
			return fmt.Errorf("compare standing cluster administrator effects: %w", err)
		}
		standing[initialRelationTuple(admin.source)] = admin
	}
	catalogViewer := false
	for _, relation := range g.effects.scopeRelations {
		if relation.binding.ID == personalBootstrapCatalogViewerID && g.catalogViewer {
			if catalogViewer || !relation.emitted || !relation.folded || !registrationActiveBinding(relation.binding, at) ||
				relation.source != personalBootstrapCatalogViewerSource() {
				return kaname.ErrSourceUnconfirmed
			}
			standalone := g.bundle.CompileDirect(relation.source)
			_, _, steps := standalone.Cost()
			if !g.work.Charge(1 + steps) {
				return kaname.ErrSourceReadLimit
			}
			for _, set := range []granteffect.Set{standalone, relation.effects} {
				if !set.Complete() || set.Identity() != g.bundle.Identity() {
					return kaname.ErrSourceUnconfirmed
				}
				if !isPersonalBootstrapCatalogViewerEffect(set) {
					return fmt.Errorf("confirm catalog viewer effects: %w", personalBootstrapDenied())
				}
			}
			catalogViewer = true
			continue
		}
		if relation.binding.Status == domain.AccessBindingStatusRevoked || relation.binding.ExpiresAt != nil && !relation.binding.ExpiresAt.After(at) {
			continue
		}
		n, _, _ := relation.effects.Cost()
		if n == 0 {
			continue
		}
		admin, ok := standing[initialRelationTuple(relation.source)]
		if !ok || admin.expiresAt != nil && (relation.binding.ExpiresAt == nil || relation.binding.ExpiresAt.After(*admin.expiresAt)) {
			return fmt.Errorf("confirm standing scope relation effects: %w", personalBootstrapDenied())
		}
		if err := g.covers(admin.effects, relation.effects); err != nil {
			return err
		}
	}
	if g.catalogViewer != catalogViewer {
		return kaname.ErrSourceUnconfirmed
	}
	oldOwners, err := g.oldAccountOwnerBindings(at)
	if err != nil {
		return err
	}
	for _, grant := range g.effects.bindings {
		if err := ctx.Err(); err != nil {
			return err
		}
		if grant.expiresAt != nil && !grant.expiresAt.After(at) {
			continue
		}
		key := registrationCarrierKey{id: domain.AccessBindingID(grant.binding.SourceID), recipient: grant.binding.Recipient}
		for _, delta := range []granteffect.MetadataDelta{
			{Before: grant.authoredBefore, After: grant.authored},
			{Before: grant.materializedBefore, After: grant.materialized},
		} {
			n, _, _ := delta.After.Cost()
			if !delta.After.Complete() {
				return kaname.ErrSourceUnconfirmed
			}
			if n == 0 {
				continue
			}
			if !oldOwners[key] || grant.pending || grant.projectionPending {
				return fmt.Errorf("confirm standing role binding effects: %w", personalBootstrapDenied())
			}
			if err := g.covers(delta.Before, delta.After); err != nil {
				return fmt.Errorf("compare previous account owner binding effects: %w", err)
			}
		}
	}
	return ctx.Err()
}

// The folded OLD pointer and the held native owner fact establish standing
// access to this exact pending user. Only the same permanent owner binding and
// typed recipient from the ledger may use that binding's OLD role effects.
func (g *personalBootstrapGrant) oldAccountOwnerBindings(at time.Time) (map[registrationCarrierKey]bool, error) {
	if g.in.Fresh || !g.oldAccountPointer || len(g.owners) != 1 {
		return nil, nil
	}
	if !g.work.Charge(len(g.held.ledgerHolders)) {
		return nil, kaname.ErrSourceReadLimit
	}
	owner := g.owners[0]
	tuple := initialRelationTuple(owner)
	scope := domain.ScopeAnchor{Type: "account", ID: string(g.in.PreviousAccount)}
	old := make(map[registrationCarrierKey]bool)
	for _, holder := range g.held.ledgerHolders {
		b := holder.binding
		if holder.tuple == tuple && holder.member == (domain.ResourceRef{}) && holder.recipient == owner.Recipient &&
			b.RoleID == domain.OwnerRoleID && b.Scope == domain.ScopeAccount && scopeAnchorFor(b) == scope &&
			b.SubjectType == owner.Recipient.Type && b.SubjectID == owner.Recipient.ID &&
			len(b.Subjects) == 1 && b.Subjects[0] == owner.Recipient &&
			b.Target.AllInScope && len(b.Target.Resources) == 0 && b.DeletionProtection && b.DelegationID == "" &&
			b.ExpiresAt == nil && registrationActiveBinding(b, at) {
			old[registrationCarrierKey{id: b.ID, recipient: owner.Recipient}] = true
		}
	}
	return old, nil
}

func personalBootstrapDenied() error {
	return iamerr.Wrapf(iamerr.ErrPermissionDenied, "Grant authority denied")
}

func (g *personalBootstrapGrant) covers(old, next granteffect.Set) error {
	if !old.Complete() || !next.Complete() {
		return kaname.ErrSourceUnconfirmed
	}
	n, _, _ := next.Cost()
	if n == 0 {
		return nil
	}
	result := g.work.Prove(old, next)
	if result.Status == grantcoverage.Proved {
		return nil
	}
	if result.Reason == grantcoverage.ReasonWorkLimit || result.Reason == grantcoverage.ReasonLimit {
		return kaname.ErrSourceReadLimit
	}
	return fmt.Errorf("coverage %s: %w", result.Reason, personalBootstrapDenied())
}
