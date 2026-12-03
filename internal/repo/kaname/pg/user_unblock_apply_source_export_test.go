// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

// ProbeUserUnblockApplySourcesForTest exercises real source proofs before
// any status effect, including the shared-class and implicit checks.
func ProbeUserUnblockApplySourcesForTest(ctx context.Context, repo *Repository, bundle *granteffect.Bundle,
	actor domain.Subject, target domain.UserID, request string, wanted domain.AccessBindingID, full bool, revision int64, digest string,
) error {
	return runUserUnblockOwnerProbe(ctx, repo, bundle, actor, target, request, wanted, full, revision, digest, false, false)
}

func ProbeUserUnblockOwnerEffectForTest(ctx context.Context, repo *Repository, bundle *granteffect.Bundle,
	actor domain.Subject, target domain.UserID, request string, wanted domain.AccessBindingID, full bool, revision int64, digest string, commit bool,
) error {
	return runUserUnblockOwnerProbe(ctx, repo, bundle, actor, target, request, wanted, full, revision, digest, true, commit)
}

func runUserUnblockOwnerProbe(ctx context.Context, repo *Repository, bundle *granteffect.Bundle,
	actor domain.Subject, target domain.UserID, request string, wanted domain.AccessBindingID, full bool, revision int64, digest string,
	effect, commit bool,
) error {
	conn, err := repo.master.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	snapshot, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	policy := &GrantPolicyWriters{repo: repo, bundle: bundle}
	plan, err := probeUserUnblockApplyPlan(ctx, snapshot, policy, actor, target, wanted)
	cleanup := policyRollback(ctx, snapshot)
	if err != nil {
		return preparedEntryFailure(err, cleanup)
	}
	if cleanup != nil {
		return cleanup
	}

	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = policyRollback(ctx, tx) }()
	population, err := plan.population.json()
	if err != nil {
		return err
	}
	entry := `SELECT kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],'[]'::jsonb,
        'identity',$1,$2,$3,'participant',$4::jsonb)`
	if full {
		entry = `SELECT kaname.authority_protocol_enter_full_v3('global',ARRAY[]::text[],'[]'::jsonb,
        'identity',$1,$2,$3,'decision',$4::jsonb)`
	}
	id := bundle.Identity()
	var entryAt time.Time
	if err = tx.QueryRow(ctx, entry, id.ModelID, id.CatalogID, id.ProjectorVersion, population).Scan(&entryAt); err != nil {
		return err
	}
	var nonce string
	if err = tx.QueryRow(ctx, `SELECT kaname.authority_protocol_attestation()->>'nonce'`).Scan(&nonce); err != nil {
		return err
	}
	const prepare = `SELECT kaname._authority_user_unblock_prepare_v1($1,$2,$3,$4,$5::uuid,$6,$7)`
	if _, err = tx.Exec(ctx, prepare, request, actor.Type, actor.ID, target, nonce, revision, digest); err != nil {
		return err
	}
	held, err := captureUserUnblockEffectSources(ctx, tx, bundle, target, nonce, plan.nativeBudget)
	if err != nil {
		return err
	}
	var reserved *userUnblockOwnerEffect
	if effect {
		reserved, err = held.reserveOwnerEffect(ctx)
		if err != nil {
			return err
		}
	}
	w := &authorityWriteTx{
		writeTx: &writeTx{readTx: readTx{tx: tx}}, population: plan.population,
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: entryAt.UTC()},
	}
	if err = policy.protectPolicyPlan(ctx, w, plan); err != nil {
		return err
	}
	planned := &plannedSemanticWriteTx{semanticAuthorityWriteTx: newSemanticAuthorityWriter(w, bundle), actor: actor, nativeDeclared: true}
	// A sibling denial has to come from Grant, so first assert the method.
	ok, err := planned.SemanticRelationChecker().Check(ctx, subjectPolicyKey(actor), "identity_suspender", "iam_user:"+string(target))
	if err != nil {
		return err
	}
	if !ok {
		return kaname.ErrSourceUnconfirmed
	}
	if !effect {
		return held.evaluate(ctx, planned, plan, granteffect.NewProofBudget())
	}
	if _, err = reserved.execute(ctx, planned, plan, granteffect.NewProofBudget()); err != nil {
		return err
	}
	if !commit {
		// The full body ran. The deferred rollback exercises atomic failure
		// after state, audit, journal and terminal writes, before commit.
		return nil
	}
	return tx.Commit(ctx)
}

func probeUserUnblockApplyPlan(ctx context.Context, tx pgx.Tx, policy *GrantPolicyWriters, actor domain.Subject,
	target domain.UserID, wanted domain.AccessBindingID,
) (*policyPlan, error) {
	rd := &readTx{tx: tx}
	binding, err := rd.AccessBindings().Get(ctx, wanted)
	if err != nil {
		return nil, err
	}
	role, err := rd.Roles().Get(ctx, binding.RoleID)
	if err != nil {
		return nil, err
	}
	questions := newNativePolicyQuestions()
	if err = questions.add(actor, "identity_suspender", "iam_user", string(target)); err != nil {
		return nil, err
	}
	scope := domain.ScopeAnchor{Type: string(binding.ResourceType), ID: binding.ResourceID}
	if err = questions.bindingRole(actor, scope, role); err != nil {
		return nil, err
	}
	holder := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(target)}
	return policy.discoverPolicyPlanWithRows(ctx, tx, policyWriteRequest{
		actor: actor, kind: kaname.AuthorityIdentity, global: true, nativeQuestions: questions,
		mutationSubjects: []domain.Subject{holder}, readRoles: []domain.RoleID{role.ID}, consumedReads: 2,
	}, 2, &relverdict.AdministrativeReadBudget{})
}
