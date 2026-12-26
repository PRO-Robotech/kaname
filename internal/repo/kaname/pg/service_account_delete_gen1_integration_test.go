// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestGen1ServiceAccountDeletePublic(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	account, _ := sevenCRUDSeedAccount(t, r, "gen1-delete-account")
	foreign, _ := sevenCRUDSeedAccount(t, r, "gen1-delete-foreign")
	seedMembership(t, r.ctx, r.admin, account.OwnerUserID, account.ID, "ACTIVE")
	seedMembership(t, r.ctx, r.admin, foreign.OwnerUserID, foreign.ID, "ACTIVE")
	seed, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = seed.Rollback(r.ctx) })
	sa, err := seed.ServiceAccountsW().Insert(r.ctx, domain.ServiceAccount{
		ID: domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount)), AccountID: account.ID, Name: "gen1-delete-target",
	})
	require.NoError(t, err)
	require.NoError(t, seed.EmitFGARelationWrite(r.ctx, []service.RelationTuple{
		shared.MembershipPointer(account.OwnerUserID, account.ID),
		shared.MembershipPointer(foreign.OwnerUserID, foreign.ID),
		{User: "account:" + string(account.ID), Relation: "account", Object: "iam_service_account:" + string(sa.ID)},
	}))
	require.NoError(t, seed.Commit(r.ctx))
	require.NoError(t, owner.StageAuthorityBundle(r.ctx, r.bundle))
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))

	var writerContract int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT required_contract FROM ONLY kaname.authority_writer_contract WHERE singleton`).Scan(&writerContract))
	require.Equal(t, 1, writerContract)
	writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	world := sevenCRUDPublicWorld{r: r, ctx: r.ctx, actor: string(account.OwnerUserID), ops: operations.NewRepo(r.runtime, "kaname")}
	deleteSA := saapp.NewDeleteServiceAccountUseCase(r.repo, world.ops).WithServiceAccountDeleteWriter(writers)

	op, err := deleteSA.Execute(declarerCtx(r.ctx, string(foreign.OwnerUserID)), sa.ID)
	require.NoError(t, err)
	require.NotNil(t, op)
	denied := awaitOperation(t, r.ctx, world.ops, op.ID)
	require.NotNil(t, denied.Error)
	require.Equal(t, codes.PermissionDenied, status.FromProto(denied.Error).Code())
	require.Equal(t, 1, sevenCRUDCount(t, world, `SELECT count(*) FROM kaname.service_accounts WHERE id=$1`, string(sa.ID)))
	require.Zero(t, sevenCRUDCount(t, world, `SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.service_account.deleted' AND event_payload->>'resource_id'=$1`, string(sa.ID)))

	op, err = deleteSA.Execute(declarerCtx(r.ctx, world.actor), sa.ID)
	require.NoError(t, err)
	require.NotNil(t, op)
	deleted := awaitOperation(t, r.ctx, world.ops, op.ID)
	require.Nil(t, deleted.Error, "%v", deleted.Error)
	require.NotNil(t, deleted.Response)
	require.Zero(t, sevenCRUDCount(t, world, `SELECT count(*) FROM kaname.service_accounts WHERE id=$1`, string(sa.ID)))
	sevenCRUDCommitted(t, world, "iam.service_account.deleted", "iam_service_account", "iam.serviceAccount", string(sa.ID))
}
