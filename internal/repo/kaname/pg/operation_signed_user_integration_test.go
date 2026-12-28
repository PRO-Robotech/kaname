// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
)

func signedUserTestLogin(t *testing.T, r protocolRig, p operations.Principal) context.Context {
	t.Helper()
	f := newFamilyRig(t, r.admin)
	key := domain.ClaimUserOAuthClientID
	if p.Type == "service_account" {
		key = domain.ClaimSAKeyID
	}
	at, err := f.signer.Sign(t.Context(), tokensigner.Request{Subject: p.ID, Audience: []string{presentedAudience},
		TokenType: tokenpolicy.TokenTypeAccess, TTL: assertionTokenTTL, Claims: map[string]any{
			domain.ClaimPrincipalType: p.Type, domain.ClaimPrincipalID: p.ID, key: "soc00000000000000011", "acr": "2"}})
	require.NoError(t, err)
	reader, err := presentedcred.New(presentedcred.Config{
		Issuer: assertionIssuer, Audience: presentedAudience, AllowedAlgorithms: []string{tokenpolicy.AlgES256},
		Keys: f.keys, Revocations: pg.NewMintedTokenRevocationRepo(r.admin), RevocationCacheTTL: time.Minute,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	require.NoError(t, err)
	return (operationLogins{reader: reader}).presented(t, codeScene{at: at})
}

func checkSignedLabelAdmission(t *testing.T, r protocolRig, actor, target string, create func(context.Context, operations.Operation) error) {
	t.Helper()
	raw, session := forwardedOperationLoginACR(t, r.ctx, r.admin, actor, "sw41", "1")
	ctx := edgecredential.From(raw)
	_, valid := domain.ParseHumanSessionID(string(session.ID))
	require.True(t, valid)
	op, err := operations.NewFromContext(ctx, domain.PrefixOperationIAM, "Update user "+target,
		&iamv1.UpdateUserMetadata{UserId: target, AccountId: r.a})
	require.NoError(t, err)
	op.ResourceID = target
	checkSignedUserAdmission(t, r, ctx, op, create)

	// Withdraw the session after reserving but before the separate seat writes.
	repo, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	another, err := operations.NewFromContext(ctx, domain.PrefixOperationIAM, "Update user "+target,
		&iamv1.UpdateUserMetadata{UserId: target, AccountId: r.a})
	require.NoError(t, err)
	another.ResourceID = target
	var called bool
	err = repo.AdmitSignedUserOperation(ctx, another, func(c context.Context, o operations.Operation) error {
		called = true
		tag, e := r.admin.Exec(c, "UPDATE kaname.human_sessions SET operation_scope=NULL WHERE id=$1", session.ID)
		require.NoError(t, e)
		require.EqualValues(t, 1, tag.RowsAffected())
		return create(c, o)
	})
	require.True(t, called)
	require.Error(t, err)
	requireSignedUserAbsent(t, r, another.ID)
	owned := repo.PublicReads().(operations.OwnedOperationRepo)
	_, err = owned.GetOwned(ctx, op.ID, operations.OwnerFromPrincipal(op.Principal))
	require.ErrorIs(t, err, operations.ErrNotFound)
}

func requireSignedUserAbsent(t *testing.T, r protocolRig, id string) {
	t.Helper()
	var absent bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT NOT EXISTS(SELECT FROM kaname.operation_user_reservations WHERE operation_id=$1)
 AND NOT EXISTS(SELECT FROM kaname.operations WHERE id=$1)
 AND NOT EXISTS(SELECT FROM kaname.operation_admissions WHERE operation_id=$1)`, id).Scan(&absent))
	require.True(t, absent)
}

func signedUserAdmissionCounts(t *testing.T, r protocolRig, target string) [3]int {
	t.Helper()
	var counts [3]int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		(SELECT count(*) FROM ONLY kaname.operations WHERE resource_id=$1),
		(SELECT count(*) FROM ONLY kaname.operation_admissions WHERE target_type='iam.user' AND target_id=$1),
		(SELECT count(*) FROM ONLY kaname.operation_user_reservations WHERE user_id=$1)`, target).
		Scan(&counts[0], &counts[1], &counts[2]))
	return counts
}

// The runtime has no access to the signed seat. Check both logins together,
// including rollback if the target changes between reservation and insertion.
func checkSignedUserAdmission(t *testing.T, r protocolRig, ctx context.Context, op operations.Operation, create func(context.Context, operations.Operation) error) {
	t.Helper()
	repo, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	var called bool
	err = repo.AdmitSignedUserOperation(ctx, op, func(c context.Context, o operations.Operation) error {
		called = true
		tag, e := r.admin.Exec(c, "UPDATE kaname.operation_user_reservations SET generation=gen_random_uuid() WHERE operation_id=$1", o.ID)
		require.NoError(t, e)
		require.EqualValues(t, 1, tag.RowsAffected())
		return create(c, o)
	})
	require.True(t, called)
	require.Error(t, err)
	requireSignedUserAbsent(t, r, op.ID)
	require.NoError(t, repo.AdmitSignedUserOperation(ctx, op, create))
	var ok bool
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT a.xmin=o.xmin AND a.target_type='iam.user' AND a.target_id=$2
  AND a.account_id IS NULL AND a.project_id IS NULL AND a.target_generation=t.generation
  AND NOT EXISTS(SELECT FROM kaname.operation_user_reservations WHERE operation_id=$1)
  FROM ONLY kaname.operations o JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
  CROSS JOIN kaname.operation_live_target('iam.user',$2) t WHERE o.id=$1`, op.ID, op.ResourceID).Scan(&ok))
	require.True(t, ok)
	owned := repo.PublicReads().(operations.OwnedOperationRepo)
	receipt, err := owned.GetOwned(ctx, op.ID, operations.OwnerFromPrincipal(op.Principal))
	require.NoError(t, err)
	require.Equal(t, &operations.Operation{ID: op.ID}, receipt)
	other := operations.Principal{Type: "user"}
	require.NoError(t, r.admin.QueryRow(ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", r.b).Scan(&other.ID))
	require.NotEqual(t, op.Principal.ID, other.ID)
	_, err = owned.GetOwned(signedUserTestLogin(t, r, other), op.ID, operations.OwnerFromPrincipal(other))
	require.ErrorIs(t, err, operations.ErrNotFound)
}
