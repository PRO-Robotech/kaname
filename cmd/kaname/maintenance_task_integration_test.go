// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

func TestPublishedOrphanScopeSweepRefreshesWriterGeneration(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	t.Setenv(catalogSnapshotRefreshKnob, "15000")
	base, ownerPool, _, logger := bootRolesOnLiveBase(t)
	ctx, cancel := context.WithTimeout(base, 120*time.Second)
	defer cancel()
	operator, reader := seedPublicationReplicaUsers(t, ctx, ownerPool)
	_, bundle := fullStartupTestBundle(t, ctx, ownerPool)
	owner := kanamepg.New(ownerPool, nil)
	baseline, err := owner.BootstrapCatalogPublication(ctx, bundle, nil)
	require.NoError(t, err)
	replica := startPublicationReplica(t, ctx, ownerPool, logger, operator, reader)
	_, initial, err := replica.profile.writers.resolve(ctx)
	require.NoError(t, err)
	require.Equal(t, baseline.Revision, initial.snapshot.Revision)

	store := kanamepg.NewOrphanScopeAdapter(replica.profile.writers.pool).ForRelease("orphan-scope-publication")
	sweeper := newOrphanScopeSweeper(initial.repo, store, seed.OrphanScopeConfig{Logger: logger}, replica.profile)
	plan := func(expected bool) {
		t.Helper()
		planned, count, err := sweeper.Plan(ctx)
		require.NoError(t, err)
		require.Equal(t, expected, planned)
		require.Zero(t, count)
	}
	plan(true)
	plan(false)

	// Use a queued project that has no remaining grants. The worker must enter
	// a real signed transaction and acknowledge it under the current contract.
	queue := func(id string) {
		t.Helper()
		_, err := ownerPool.Exec(ctx, `INSERT INTO kaname.orphan_scope_work(resource_type,resource_id) VALUES ('project',$1)`, id)
		require.NoError(t, err)
	}
	queue("publication-initial-scope")
	result, err := sweeper.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, result.ScopesSkipped)

	next := publishReplicaDocument(t, publicationReplicaContext(ctx, operator), replica, replicaPublicationDocument)
	require.Equal(t, baseline.Revision+1, next.GetModelRevision())
	activateReplicaPublication(t, ctx, owner, next.GetModelRevision())
	awaitPublicationReplicas(t, publicationReplicaContext(ctx, reader), []*publicationReplica{replica}, next.GetModelRevision(), next.GetModelDigest(), []string{"get", "sign"})
	stale, err := initial.repo.InstallationAuthorityWriter(ctx, kaname.AuthorityBinding)
	if stale != nil {
		require.NoError(t, stale.Rollback(ctx))
	}
	require.Error(t, err, "the startup writer cannot enter a transaction after publication advances")

	plan(false)
	queue("publication-next-scope")
	pendingCtx, stopPending := context.WithCancel(ctx)
	defer stopPending()
	pendingDone := make(chan struct{})
	go func() {
		defer close(pendingDone)
		sweeper.RunPending(pendingCtx)
	}()
	require.Eventually(t, func() bool {
		var completed bool
		err := ownerPool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM kaname.orphan_scope_work)`).Scan(&completed)
		return err == nil && completed
	}, 12*time.Second, 50*time.Millisecond, "the existing worker must acknowledge the new work under the active publication")
	stopPending()
	select {
	case <-pendingDone:
	case <-ctx.Done():
		t.Fatal("pending worker did not stop")
	}

	// Expire the marker using the database clock. Changing the publication did
	// not require another scan. The first poll after expiry requires one.
	const scopeCensusKey = 0x4F_53_53_57
	tag, err := ownerPool.Exec(ctx, `UPDATE kaname.startup_sweep_schedule
		SET finished_at=clock_timestamp()-interval '5 minutes 1 second' WHERE kind=$1`, scopeCensusKey)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	plan(true)
	plan(false)
}
