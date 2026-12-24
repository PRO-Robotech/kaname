// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Only the request's digest and verified login references enter the signed
// command. Public metadata is reconstructed from the protected account ID.
func (cmd *membershipCommand) arguments(w membershipAccessWitness, step string) ([]byte, error) {
	scope := "account"
	if cmd.login.scope.Global {
		scope = "global"
	}
	return json.Marshal(map[string]any{
		"actor": cmd.login.actor, "account": w.pair.AccountID, "membership": w.pair.MembershipID,
		"person": w.pair.UserID, "generation": w.pair.Incarnation, "revision": w.pair.Revision,
		"account_revision": w.accountRevision, "suspended": w.suspended, "pause": cmd.change.Reason == domain.SuspendForAbuse,
		"expected": cmd.change.ExpectedRevision, "scope_mode": scope, "operation": cmd.operation.ID, "step": step,
	})
}

type membershipDecision struct {
	*authorityWriteTx
	plan *membershipAccessPolicyPlan
}

func (p *membershipAccessProfile) execute(ctx context.Context, cmd *membershipCommand, audit *string) (*operations.Operation, error) {
	pin, pinned := authzsnapshot.FromContext(ctx)
	if (p.revision > 0) != pinned || (pinned && (pin == nil || pin.Revision != p.revision ||
		pin.Digest != p.digest || pin.CatalogID != p.policy.bundle.Identity().CatalogID)) {
		return nil, errors.Join(iamerr.ErrUnavailable, authzsnapshot.ErrUnconfirmed)
	}
	conn, err := p.policy.repo.master.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()
	work := granteffect.NewProofBudget()
	var receipt *operations.Operation
	err = executePreparedAttempts(ctx, func(attempt context.Context) (*membershipDecision, error) {
		return p.openMembership(attempt, conn, cmd, audit != nil)
	}, func(attempt context.Context, d *membershipDecision) error {
		at, err := d.plan.require(attempt, d.authorityWriteTx, work, audit != nil)
		if err != nil {
			return err
		}
		receipt, err = d.finish(attempt, cmd, at, audit)
		if err == nil && audit != nil {
			// Retain the protected subject for a possible lost commit
			// acknowledgement. Only a confirmed terminal success can use it.
			cmd.appliedSubject = d.plan.target.pair.UserID
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if receipt == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return receipt, nil
}

func (p *membershipAccessProfile) openMembership(ctx context.Context, conn *pgxpool.Conn, cmd *membershipCommand, apply bool) (_ *membershipDecision, err error) {
	if preparedPolicyPopulationRetry(ctx) {
		if err = awaitSnapshotWriters(ctx, conn); err != nil {
			return nil, err
		}
	}
	var plan *membershipAccessPolicyPlan
	step := "admit"
	if apply {
		step = "apply"
	}
	err = pgx.BeginTxFunc(ctx, conn, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(snapshot pgx.Tx) error {
		if e := chargeNativePolicyBudget(preparedAdministrativeReadBudget(ctx), 5, 2); e != nil {
			return e
		}
		witness, e := readMembershipAccessWitness(ctx, snapshot, cmd.change.Membership, cmd.change.Account, true)
		if errors.Is(e, kaname.ErrAuthorityClassificationChanged) {
			// A missing, foreign, inactive or owner membership has no public target.
			return iamerr.ErrPermissionDenied
		}
		if e != nil {
			return e
		}
		if !apply {
			var known bool
			if e = snapshot.QueryRow(ctx, `SELECT kaname.membership_access_known($1,$2)`, cmd.login.actor, cmd.key[:]).Scan(&known); e != nil {
				return e
			}
			if known {
				step = "replay"
			}
		}
		plan, e = p.policy.discoverMembershipAccessPolicy(ctx, snapshot, cmd.login, cmd.change, witness, step == "replay")
		return e
	})
	if err != nil {
		return nil, err
	}
	args, err := cmd.arguments(plan.target, step)
	if err != nil {
		return nil, err
	}
	population, err := plan.policy.population.json()
	if err != nil {
		return nil, err
	}
	if err = chargeNativePolicyBudget(plan.policy.nativeBudget, 10, 5); err != nil {
		return nil, err
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = preparedEntryFailure(err, policyRollback(ctx, tx))
		}
	}()
	id := p.policy.bundle.Identity()
	var started time.Time
	err = tx.QueryRow(ctx, `SELECT kaname.membership_access_prepare(
        $1::oid,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10,$11,$12)`,
		p.runtimeOID, p.runtimeName, id.ModelID, id.CatalogID, id.ProjectorVersion, p.revision, p.digest,
		population, args, cmd.key[:], cmd.login.session, cmd.login.issuance).Scan(&started)
	if err != nil {
		return nil, err
	}
	w := &authorityWriteTx{writeTx: &writeTx{readTx: readTx{tx: tx}}, population: plan.policy.population,
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: started.UTC()}}
	return &membershipDecision{authorityWriteTx: w, plan: plan}, nil
}

func (d *membershipDecision) finish(ctx context.Context, cmd *membershipCommand, at time.Time, audit *string) (*operations.Operation, error) {
	if d.closed || d.fence.decisionAt.IsZero() || !at.Equal(d.fence.decisionAt) || (d.plan.replay && audit != nil) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	var authorityUntil *time.Time
	if audit != nil {
		window := d.commandWindow
		actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(cmd.login.actor)}
		if !window.belongsTo(d.authorityWriteTx) || window.actor != actor || !window.at.Equal(at) {
			return nil, kaname.ErrSourceUnconfirmed
		}
		authorityUntil = window.until
	}
	var outcome string
	var id *string
	var done bool
	var failure *int32
	err := d.tx.QueryRow(ctx, `SELECT outcome,receipt,finished,failure FROM kaname.membership_access_finish($1,$2,$3)`, at, audit, authorityUntil).
		Scan(&outcome, &id, &done, &failure)
	if err != nil {
		return nil, err
	}
	if d.plan.replay && id == nil && !done && failure == nil {
		switch outcome {
		case "conflict":
			return nil, iamerr.ErrAlreadyExists
		case "expired":
			return nil, errMembershipReceiptExpired
		}
	}
	if !d.plan.replay && audit != nil && outcome == "stale" && id == nil && !done && failure == nil {
		return nil, iamerr.ErrFailedPrecondition
	}
	if id == nil || *id == "" || (failure != nil && !done) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if d.plan.replay {
		if outcome != "existing" || *id == cmd.operation.ID {
			return nil, kaname.ErrSourceUnconfirmed
		}
	} else if *id != cmd.operation.ID || failure != nil || done != (audit != nil) ||
		(audit == nil && outcome != "accepted") || (audit != nil && outcome != "applied") {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return minimalOperationReceipt(*id, done, failure, false), ctx.Err()
}
