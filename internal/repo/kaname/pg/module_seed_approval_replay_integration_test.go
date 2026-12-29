// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/manifest"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/servicemanifest"
	"github.com/stretchr/testify/require"
)

func TestModuleSeedApprovalReplaysUnpublishedFullUnderSharedAuthority(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	r := writerProtocolRig(t)
	ctx := r.ctx
	owner := lifecycleOwner(r)
	own, err := servicemanifest.Load()
	require.NoError(t, err)
	doc := manifest.DeliveredDocument{Manifest: own, Bytes: servicemanifest.Raw()}
	gen1 := kanamepg.ModuleSeedApprovalTarget{Identity: r.bundle.Identity(), WriterContract: 1}
	gen1ID, err := owner.StageModuleSeedApproval(ctx, doc, kanamepg.ModuleSeedImageOwn, gen1)
	require.NoError(t, err)
	require.NotEmpty(t, gen1ID)

	fullRepo, contract := fullContractActivate(t, r)
	full := kanamepg.ModuleSeedApprovalTarget{Identity: r.bundle.Identity(), WriterContract: 2}
	fullID, err := owner.StageModuleSeedApproval(ctx, doc, kanamepg.ModuleSeedImageOwn, full)
	require.NoError(t, err)
	require.NotEmpty(t, fullID)
	require.NotEqual(t, gen1ID, fullID)

	holder, err := fullRepo.ParticipantAuthorityWriter(contract.Context(ctx), r.intent(r.a))
	require.NoError(t, err)
	lifecycleWriterCleanup(t, holder)
	var held bool
	require.NoError(t, r.admin.QueryRow(ctx, `
SELECT EXISTS (SELECT FROM pg_catalog.pg_locks l
 JOIN pg_catalog.pg_stat_activity a ON (a.pid,a.datid)=(l.pid,l.database)
 WHERE a.usename=$1 AND l.locktype='advisory'
 AND l.classid=1262569283::oid AND l.objid=0::oid AND l.objsubid=2
 AND l.mode='ShareLock' AND l.granted)`, r.role).Scan(&held))
	require.True(t, held, "the FULL participant must hold the lock that prevents an exclusive drain")

	replay, err := owner.StageModuleSeedApproval(ctx, doc, kanamepg.ModuleSeedImageOwn, full)
	require.NoError(t, err, "the exact FULL receipt must be available while the participant holds AUTH")
	require.Equal(t, fullID, replay)
	require.NoError(t, holder.Rollback(ctx))

	stale, err := owner.StageModuleSeedApproval(ctx, doc, kanamepg.ModuleSeedImageOwn, gen1)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.Empty(t, stale)

	var approvals int
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(*) FROM ONLY kaname.authority_module_seed_approval`).Scan(&approvals))
	require.Equal(t, 2, approvals)
}
