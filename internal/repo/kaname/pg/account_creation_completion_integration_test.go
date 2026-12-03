// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/operationresolver"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// Check recovery using the persisted identity and metadata returned by a real signed operation.
func requireSignedAccountCreationRecovery(t *testing.T, ctx context.Context, repo *kanamepg.Repository, op *operations.Operation) {
	t.Helper()
	recovered, err := operationresolver.New(repo, nil, nil).Resolve(ctx, *op)
	require.NoError(t, err)
	require.Equal(t, operations.OutcomeDone, recovered.Outcome)
	require.NotNil(t, recovered.Response)
	account := new(iamv1.Account)
	require.NoError(t, recovered.Response.UnmarshalTo(account))
	require.Equal(t, accountCreateGrantMetadata(t, op).GetAccountId(), account.GetId())
	require.Equal(t, op.Principal.ID, account.GetOwnerUserId())
}

func TestAccountCreationCompletionRequiresExactPrimaryPair(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, _ := writerProtocolRigBeforePreparation(t)
	ownerID := mustSeedUser(t, r.ctx, r.admin, "recovery-owner")
	accountID := domain.AccountID(ids.NewID(domain.PrefixAccount))
	preexistingID := domain.AccountID(ids.NewID(domain.PrefixAccount))
	defaultID := domain.ProjectID(ids.NewID(domain.PrefixProject))
	laterID := domain.ProjectID(ids.NewID(domain.PrefixProject))
	// Give both accounts the same owner and stamp so the wrong-parent case
	// depends on the project FK. Only the actual default project shares the stamp.
	tx := mustBeginTx(t, r.ctx, r.admin)
	_, err := tx.Exec(r.ctx, `INSERT INTO kaname.accounts (id, name, owner_user_id)
		VALUES ($1, 'recovered-account', $3), ($2, 'preexisting-account', $3)`, string(accountID), string(preexistingID), string(ownerID))
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, `INSERT INTO kaname.projects (id, account_id, name, created_at)
		VALUES ($1, $3, 'default', now()), ($2, $3, 'later-project', now() + interval '1 second')`, string(defaultID), string(laterID), string(accountID))
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))

	replicaConfig := r.runtime.Config()
	replicaConfig.BeforeConnect = func(context.Context, *pgx.ConnConfig) error {
		return errors.New("account creation proof must use primary")
	}
	replica, err := pgxpool.NewWithConfig(r.ctx, replicaConfig)
	require.NoError(t, err)
	t.Cleanup(replica.Close)
	repo := kanamepg.New(r.runtime, replica)

	a, err := repo.AccountCreationCompletion(r.ctx, accountID, defaultID, ownerID)
	require.NoError(t, err)
	require.Equal(t, accountID, a.ID)
	require.Equal(t, domain.AccountName("recovered-account"), a.Name)
	require.Equal(t, ownerID, a.OwnerUserID)

	for _, tc := range []struct {
		name      string
		accountID domain.AccountID
		projectID domain.ProjectID
		ownerID   domain.UserID
	}{
		{"preexisting account only", preexistingID, domain.ProjectID(ids.NewID(domain.PrefixProject)), ownerID},
		{"project under different account", preexistingID, defaultID, ownerID},
		{"different creation stamp", accountID, laterID, ownerID},
		{"different owner", accountID, defaultID, domain.UserID(ids.NewID(domain.PrefixUser))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := repo.AccountCreationCompletion(r.ctx, tc.accountID, tc.projectID, tc.ownerID)
			require.ErrorIs(t, err, iamerr.ErrNotFound)
		})
	}
}
