// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type stagedAccountCreation struct{ crud *CRUDWriters }

type accountCreationAttempt struct {
	*policyLeaseTx
	life  *resourceAttemptLifetime
	stage *crudStage
}

func (a *accountCreationAttempt) Commit(ctx context.Context) error {
	defer a.life.close()
	return a.policyLeaseTx.Commit(ctx)
}
func (a *accountCreationAttempt) Rollback(ctx context.Context) error {
	defer a.life.close()
	return a.policyLeaseTx.Rollback(ctx)
}

func (s *stagedAccountCreation) CreateAccount(ctx context.Context, request kaname.AccountCreateAuthority, actor domain.Subject) (domain.Account, error) {
	if s == nil || s.crud == nil || s.crud.accountLogin == nil {
		return domain.Account{}, iamerr.ErrUnavailable
	}
	if actor != grantpolicy.Actor(ctx) || actor.Type != domain.SubjectTypeUser || actor.Validate() != nil || actor.ID != domain.SubjectID(request.Account.OwnerUserID) {
		return domain.Account{}, iamerr.ErrUnauthenticated
	}
	if !request.HasIssuedIDOrigin() {
		return domain.Account{}, iamerr.ErrPermissionDenied
	}
	request.Account.Labels = maps.Clone(request.Account.Labels)
	request.Account.AccessLabels = maps.Clone(request.Account.AccessLabels)
	input, err := json.Marshal(request)
	if err != nil {
		return domain.Account{}, err
	}
	intent := crudIntent{Kind: "crud", Command: "account.create", Actor: subjectPolicyKey(actor), Input: input}
	var created domain.Account
	err = executePreparedAttempts(ctx, func(ctx context.Context) (*accountCreationAttempt, error) {
		conn, err := s.crud.runner.repo.master.Acquire(ctx)
		if err != nil {
			return nil, err
		}
		life, err := newResourceAttemptLifetime(conn.Conn(), s.crud.runner.bundle)
		if err != nil {
			conn.Release()
			return nil, err
		}
		var stage *crudStage
		err = pgx.BeginTxFunc(ctx, conn, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(rr pgx.Tx) error {
			var err error
			stage, err = s.crud.stageCRUD(ctx, rr, intent, preparedAdministrativeReadBudget(ctx), life)
			return err
		})
		if err != nil {
			life.close()
			conn.Release()
			return nil, err
		}
		tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			life.close()
			conn.Release()
			return nil, err
		}
		return &accountCreationAttempt{policyLeaseTx: &policyLeaseTx{Tx: tx, conn: conn}, stage: stage, life: life}, nil
	}, func(ctx context.Context, a *accountCreationAttempt) error {
		var err error
		created, err = s.execute(ctx, a, actor, request)
		if err != nil {
			return err
		}
		return shared.RecordOperationEffect(ctx, a.Tx)
	})
	if err != nil {
		return domain.Account{}, accountCreationWriteError(err, request.Account)
	}
	return created, nil
}

func (s *stagedAccountCreation) execute(ctx context.Context, a *accountCreationAttempt, actor domain.Subject, request kaname.AccountCreateAuthority) (domain.Account, error) {
	empty := domain.Account{}
	stage := a.stage
	if stage.account == nil || stage.capture.Plan.Mode != kaname.AuthorityFenceGlobal || len(stage.capture.Plan.Accounts) != 0 {
		return empty, kaname.ErrSourceUnconfirmed
	}
	budget := preparedAdministrativeReadBudget(ctx)
	owners, err := json.Marshal(stage.capture.Owners)
	if err != nil {
		return empty, err
	}
	id := a.life.bundle.Identity()
	var at, transactionAt time.Time
	login := s.crud.accountLogin
	if err = chargeNativePolicyBudget(budget, 1, 1); err != nil {
		return empty, err
	}
	err = a.QueryRow(ctx, `SELECT kaname.authority_account_create_enter_v1($1::jsonb,$2::jsonb,$3,$4,$5,$6::oid,$7), transaction_timestamp()`, stage.encodedIntent, owners, id.ModelID, id.CatalogID, id.ProjectorVersion, login.runtimeOID, login.runtimeName).Scan(&at, &transactionAt)
	if err != nil {
		return empty, err
	}
	w := &authorityWriteTx{writeTx: &writeTx{readTx: readTx{tx: a.Tx}}, fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: at.UTC()}}
	if err = a.life.prepare(w); err != nil {
		return empty, err
	}
	if err = stage.account.hold(ctx, w); err != nil {
		return empty, err
	}
	envelope, err := stage.envelope()
	if err != nil {
		return empty, err
	}
	var rows, reads int
	if err = chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return empty, err
	}
	if err = a.QueryRow(ctx, `SELECT logical_rows,logical_reads FROM kaname.authority_account_create_prewait_v1($1::jsonb,$2,$3)`, envelope, budget.RemainingRows(), budget.RemainingReads()).Scan(&rows, &reads); err != nil {
		return empty, err
	}
	if err = chargeNativePolicyBudget(budget, rows, reads); err != nil {
		return empty, err
	}
	if err = stage.account.recheck(ctx, w); err != nil {
		return empty, err
	}
	if err = chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return empty, err
	}
	if err = a.QueryRow(ctx, `SELECT decision_at,logical_rows,logical_reads FROM kaname.authority_account_create_clock_v1($1::jsonb,$2,$3)`, stage.encodedIntent, budget.RemainingRows(), budget.RemainingReads()).Scan(&at, &rows, &reads); err != nil {
		return empty, err
	}
	if err = chargeNativePolicyBudget(budget, rows, reads); err != nil {
		return empty, err
	}
	w.fence.decisionAt = at.UTC()
	if err = a.life.bind(w); err != nil {
		return empty, err
	}
	if _, err = stage.authorize(ctx, w, a.life.bundle, actor, budget); err != nil {
		return empty, err
	}
	var out struct {
		Account struct {
			ID          domain.AccountID   `json:"id"`
			Owner       domain.UserID      `json:"owner_user_id"`
			Name        domain.AccountName `json:"name"`
			Description domain.Description `json:"description"`
			Labels      domain.Labels      `json:"labels"`
			Access      domain.Labels      `json:"access_labels"`
			Created     time.Time          `json:"created_at"`
		} `json:"account"`
		Binding    domain.AccessBindingID `json:"binding_id"`
		DecisionAt time.Time              `json:"decision_at"`
		Rows       int                    `json:"rows"`
		Reads      int                    `json:"reads"`
	}
	if err = chargeNativePolicyBudget(budget, 1, 1); err != nil {
		return empty, err
	}
	if err = prepareOperationCreation(ctx, a.Tx, budget); err != nil {
		return empty, err
	}
	if len(request.Account.AccessLabels) == 0 {
		err = a.QueryRow(ctx, `SELECT kaname.authority_account_create_apply_v1($1)`, at).Scan(&out)
	} else {
		err = a.QueryRow(ctx, `SELECT kaname.authority_account_create_apply_protected_v1($1,$2,$3)`,
			at, budget.RemainingRows(), budget.RemainingReads()).Scan(&out)
		if err == nil {
			if out.Rows < 1 || out.Reads < 1 || !out.DecisionAt.Equal(at) {
				return empty, kaname.ErrSourceUnconfirmed
			}
			err = chargeNativePolicyBudget(budget, out.Rows, out.Reads)
		}
	}
	if err != nil {
		return empty, err
	}
	got := out.Account
	if out.Binding != request.OwnerBindingID || got.ID != request.Account.ID || got.Owner != request.Account.OwnerUserID || got.Name != request.Account.Name || got.Description != request.Account.Description || got.Labels == nil || !maps.Equal(got.Labels, request.Account.Labels) || got.Access == nil || !maps.Equal(got.Access, request.Account.AccessLabels) || !got.Created.Equal(transactionAt) {
		return empty, kaname.ErrSourceUnconfirmed
	}
	return domain.Account{ID: got.ID, OwnerUserID: got.Owner, Name: got.Name, Description: got.Description, Labels: got.Labels, AccessLabels: got.Access, CreatedAt: got.Created}, ctx.Err()
}
func accountCreationWriteError(err error, account domain.Account) error {
	if errors.Is(err, iamerr.ErrAborted) {
		return err
	}
	if preparedCleanupFailed(err) || errors.Is(err, kaname.ErrAuthorityClassificationChanged) ||
		errors.Is(err, kaname.ErrSourceUnconfirmed) || errors.Is(err, kaname.ErrSourceReadLimit) ||
		errors.Is(err, kaname.ErrSemanticIdentityUnavailable) {
		return errors.Join(iamerr.ErrUnavailable, err)
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return mapErr(err, "", string(account.OwnerUserID))
		case "23505":
			return mapErr(err, "", accountInsertHint(account.ID, account.Name))
		case "42501":
			if pgErr.ConstraintName == "account_create_apply" {
				return iamerr.Wrapf(iamerr.ErrPermissionDenied, "Apply access label authority denied")
			}
			return errors.Join(iamerr.ErrUnavailable, err)
		case "42883", "54000", "55P03", "P1034", "P1036":
			return errors.Join(iamerr.ErrUnavailable, err)
		default:
			return mapErr(err, "Account.Create", string(account.ID))
		}
	}
	return err
}
