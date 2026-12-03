// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package operationresolver

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
)

type accountCreationProofRepo struct {
	primaryRouteProbe
	account    domain.Account
	proofErr   error
	proofCalls int
	accountID  domain.AccountID
	projectID  domain.ProjectID
	ownerID    domain.UserID
}

func (r *accountCreationProofRepo) AccountCreationCompletion(_ context.Context, accountID domain.AccountID, projectID domain.ProjectID, ownerID domain.UserID) (domain.Account, error) {
	r.proofCalls++
	r.accountID, r.projectID, r.ownerID = accountID, projectID, ownerID
	return r.account, r.proofErr
}

func TestResolveAccountCreationUsesPrimaryProof(t *testing.T) {
	account := domain.Account{
		ID: domain.AccountID(ids.NewID(domain.PrefixAccount)), Name: "created-account",
		OwnerUserID: domain.UserID(ids.NewID(domain.PrefixUser)),
	}
	projectID := ids.NewID(domain.PrefixProject)
	principal := operations.Principal{Type: "user", ID: string(account.OwnerUserID)}
	ctx := operations.WithPrincipal(t.Context(), principal)
	op, err := operations.NewFromContext(ctx, domain.PrefixOperationIAM, "Create account", &iamv1.CreateAccountMetadata{
		AccountId: string(account.ID), DefaultProjectId: projectID,
	})
	require.NoError(t, err)

	for _, tc := range []struct {
		name     string
		proofErr error
		wantErr  error
		want     operations.TerminalOutcome
	}{
		{name: "committed pair", want: operations.OutcomeDone},
		{name: "missing pair", proofErr: iamerr.ErrNotFound, want: operations.OutcomeInterrupted},
		{name: "primary failure retries", proofErr: context.DeadlineExceeded, wantErr: context.DeadlineExceeded, want: operations.OutcomeSkip},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &accountCreationProofRepo{account: account, proofErr: tc.proofErr}
			res, err := New(repo, nil, nil).Resolve(t.Context(), op)
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.want, res.Outcome)
			require.Equal(t, 1, repo.proofCalls)
			require.Equal(t, account.ID, repo.accountID)
			require.Equal(t, domain.ProjectID(projectID), repo.projectID)
			require.Equal(t, account.OwnerUserID, repo.ownerID)
			require.Zero(t, repo.primary)
			require.Zero(t, repo.ordinary)
			if tc.want != operations.OutcomeDone {
				require.Nil(t, res.Response)
				return
			}
			require.NotNil(t, res.Response)
			var reply iamv1.Account
			require.NoError(t, res.Response.UnmarshalTo(&reply))
			require.Equal(t, string(account.ID), reply.GetId())
			require.Equal(t, string(account.Name), reply.GetName())
			require.Equal(t, principal.ID, reply.GetOwnerUserId())
		})
	}

	t.Run("missing primary capability cannot fall back", func(t *testing.T) {
		repo := &primaryRouteProbe{}
		res, err := New(repo, nil, nil).Resolve(t.Context(), op)
		require.ErrorContains(t, err, "account creation primary proof reader")
		require.Equal(t, operations.OutcomeSkip, res.Outcome)
		require.Nil(t, res.Response)
		require.Zero(t, repo.primary)
		require.Zero(t, repo.ordinary)
	})
}

func TestResolveAccountCreationRequiresOperationPairAndOwner(t *testing.T) {
	accountID := ids.NewID(domain.PrefixAccount)
	projectID := ids.NewID(domain.PrefixProject)
	ownerID := ids.NewID(domain.PrefixUser)
	user := operations.Principal{Type: "user", ID: ownerID}
	for _, tc := range []struct {
		name      string
		accountID string
		projectID string
		principal operations.Principal
		createdBy string
	}{
		{name: "missing default project", accountID: accountID, principal: user, createdBy: ownerID},
		{name: "invalid default project", accountID: accountID, projectID: accountID, principal: user, createdBy: ownerID},
		{name: "invalid account", accountID: projectID, projectID: projectID, principal: user, createdBy: ownerID},
		{name: "non-user principal", accountID: accountID, projectID: projectID, principal: operations.SystemPrincipal(), createdBy: operations.SystemPrincipal().ID},
		{name: "inconsistent operation owner", accountID: accountID, projectID: projectID, principal: user, createdBy: ids.NewID(domain.PrefixUser)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metadata, err := anypb.New(&iamv1.CreateAccountMetadata{AccountId: tc.accountID, DefaultProjectId: tc.projectID})
			require.NoError(t, err)
			repo := &accountCreationProofRepo{}
			res, err := New(repo, nil, nil).Resolve(t.Context(), operations.Operation{
				Metadata: metadata, Principal: tc.principal, CreatedBy: tc.createdBy,
			})
			require.NoError(t, err)
			require.Equal(t, operations.OutcomeInterrupted, res.Outcome)
			require.Nil(t, res.Response)
			require.Zero(t, repo.proofCalls)
			require.Zero(t, repo.primary)
			require.Zero(t, repo.ordinary)
		})
	}
}
