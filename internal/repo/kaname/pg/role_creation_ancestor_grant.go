// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"fmt"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type roleCreationAncestorGrant struct {
	held             *initialRegistrationCapture
	account          domain.Account
	image            *granteffect.AccountChildCreationEffects
	effects          initialRegistrationGrantEffects
	scopes           []domain.ScopeAnchor
	work             *granteffect.ProofBudget
	projections      map[domain.RoleID]bool
	currentProducers *producerPopulationCapture
}

// A plain captured producer token proves positive sources only. Account
// Role.Create also exhausts the current RC issuer population, including its
// empty tail. Other uses of this prepared writer retain the lower-bound rule.
func (w *preparedRoleWriteTx) CurrentProducerPopulation(ctx context.Context, token kaname.CapturedProducerPopulation, actor domain.Subject, at time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if w == nil || w.stage == nil || w.stage.grant == nil || w.stage.grant.ancestors == nil {
		return false, nil
	}
	g := w.stage.grant.ancestors
	record, ok := token.(*boundProducerPopulation)
	if !ok || record == nil || g.currentProducers == nil || record.capture != g.currentProducers ||
		w.stage.plan == nil || w.stage.plan.producers != g.currentProducers || w.stage.plan.request.actor != actor ||
		!w.stage.request.Create || w.roleWriteStarted || w.fence.mode != kaname.AuthorityFenceGlobal ||
		!g.held.source.lifetime.valid(w.authorityWriteTx, w.bundle) || w.nativeRead == nil || w.nativeRead.boundary != w.stage.plan.native {
		return false, kaname.ErrSourceUnconfirmed
	}
	if err := record.Validate(w, actor, at); err != nil {
		return false, err
	}
	return true, nil
}

func captureRoleCreationAbsence(ctx context.Context, parents *resourceParentCapture, role domain.RoleID) error {
	// A missing role row alone does not prove OLD-empty. An orphan tuple or
	// a registered incarnation of that object still has physical effects.
	for _, coordinate := range []struct {
		typ   string
		kinds []resourceSourceKind
	}{
		{"iam.role", []resourceSourceKind{resourceSourceMirror, resourceSourceObjectMembers, resourceSourceObjectLedger}},
		{"iam_role", []resourceSourceKind{resourceSourceParentEdges, resourceSourceDescendantEdges, resourceSourceRegistrationScopes, resourceSourceProjectBinding,
			resourceSourceRegistrationPointers, resourceSourcePointerFacts, resourceSourceFactLedgerHolders, resourceSourceObjectReceipts, resourceSourceObjectPublication, resourceSourceObjectRetirement}},
	} {
		for _, kind := range coordinate.kinds {
			rows, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: kind, typ: coordinate.typ, id: string(role)})
			if err != nil {
				return err
			}
			if len(rows) != 0 {
				return kaname.ErrSourceUnconfirmed
			}
		}
	}
	return ctx.Err()
}

func captureRoleCreationAncestors(ctx context.Context, parents *resourceParentCapture, role domain.Role, actor domain.Subject) (*roleCreationAncestorGrant, error) {
	ref := domain.ResourceRef{Type: "iam.role", ID: string(role.ID)}
	account, held, err := captureNativeInitialAccountSources(ctx, parents, ref, role.AccountID, actor)
	if err != nil {
		return nil, err
	}
	image, err := parents.source.lifetime.bundle.PrepareAccountRoleCreation(role, account, domain.ClusterSingletonID)
	if err != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	g := &roleCreationAncestorGrant{account: account, held: held, image: image, work: granteffect.NewProofBudget(), scopes: []domain.ScopeAnchor{
		{Type: "account", ID: string(account.ID)}, {Type: "cluster", ID: domain.ClusterSingletonID},
	}}
	g.effects, err = held.compileInitialObjectGrants(ctx, g.work, image.Direct, image.Binding)
	if err != nil {
		return nil, err
	}
	return g, ctx.Err()
}

func (g *roleCreationAncestorGrant) authorize(ctx context.Context, w *preparedRoleWriteTx, role domain.Role, actor domain.Subject) error {
	life := g.held.source.lifetime
	if !life.valid(w.authorityWriteTx, w.bundle) || actor != g.held.actor || g.account.ID != role.AccountID ||
		!w.stage.request.Create || w.fence.mode != kaname.AuthorityFenceGlobal || g.projections == nil ||
		w.stage.plan.producers == nil || w.nativeRead == nil || w.nativeRead.boundary != w.stage.plan.native ||
		g.held.source.budget != w.producerBudget {
		return fmt.Errorf("Role.Create ancestor decision lifetime: %w", kaname.ErrSourceUnconfirmed)
	}
	account := g.scopes[0]
	pointers := map[domain.MembershipTuple]bool{{Object: "account:" + account.ID, Relation: "cluster", User: "cluster:" + domain.ClusterSingletonID}: true}
	image, err := g.image.AncestorProofImage()
	if err != nil {
		return fmt.Errorf("Role.Create ancestor hierarchy: %w", kaname.ErrSourceUnconfirmed)
	}
	if err := checkInitialObjectAncestorFacts(ctx, g.held, &g.effects, life.at, g.work, g.scopes, account, pointers, image, g.image.Direct); err != nil {
		return fmt.Errorf("Role.Create ancestor fact provenance: %w", err)
	}
	sources, err := g.held.nativeCreationSources(&g.effects, life.at, g.projections)
	if err != nil {
		return fmt.Errorf("Role.Create ancestor projection witnesses: %w", err)
	}
	if err := grantpolicy.RequireAccountRoleCreationGrant(ctx, w, actor, role, g.account, domain.ClusterSingletonID, sources, g.work); err != nil {
		return fmt.Errorf("Role.Create inherited grant: %w", err)
	}
	return nil
}
