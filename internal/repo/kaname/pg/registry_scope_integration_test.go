// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/authorityprotocol"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/resource_mirror"
)

func TestRegistryCheckRequiresLiveParentOnDecisionSnapshot(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	pa := string(seedProject(t, r.ctx, owner, domain.AccountID(r.a), "registry-one").ID)
	pb := string(seedProject(t, r.ctx, owner, domain.AccountID(r.b), "registry-two").ID)
	fixture, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer lifecycleRollback(t, fixture)
	register := func(kind, id string, chain ...string) {
		t.Helper()
		project, account := pa, r.a
		if id == "reg_b" || (len(chain) > 0 && chain[0] == "registry_registry:reg_b") {
			project, account = pb, r.b
		}
		if id == "edge_scope" {
			project = ""
			account = ""
		}
		if id == "conflicting_account" {
			account = r.b
		}
		if id == "missing_scope" {
			project, account = "", ""
		}
		out, err := resource_mirror.UpsertTx(r.ctx, fixture, resource_mirror.Row{ObjectType: kind, ObjectID: id, SourceVersion: time.Now().UTC(), ParentChain: chain, ParentProjectID: project, ParentAccountID: account})
		require.NoError(t, err)
		require.True(t, out.Applied)
	}
	register("registry.registries", "reg_a")
	register("registry.registries", "missing_scope")
	register("registry.registries", "edge_scope", "project:"+pa)
	register("registry.registries", "conflicting_account")
	register("registry.repositories", "child_conflict", "registry_registry:reg_a", "project:"+pb)
	register("registry.registries", "reg_b")
	register("registry.repositories", "rep_opaque", "registry_registry:reg_a")
	register("registry.repositories", "reg_a/other", "registry_registry:reg_b")
	register("registry.repositories", "rep_transitive", "registry_registry:reg_b", "registry_registry:reg_a")
	register("registry.repositories", "rep_missing", "registry_registry:reg_a")
	register("registry.repositories", "rep_orphan")
	require.NoError(t, fixture.Commit(r.ctx))
	// Model a retained direct edge after loss of the live mirror.
	_, err = r.admin.Exec(r.ctx, `
 DELETE FROM kaname.resource_mirror WHERE object_type='registry.repositories' AND object_id='rep_missing';
 INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 VALUES ('registry_repository','rep_opaque','parent','registry_registry:reg_a')`)
	require.NoError(t, err)
	fullContractActivate(t, r)
	first, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
	require.NoError(t, err)
	active, err := kanamepg.NewCatalogRepo(r.runtime).LoadActivePublication(r.ctx)
	require.NoError(t, err)
	ctx, err := authzsnapshot.WithContext(r.ctx, &active)
	require.NoError(t, err)
	calls := 0
	check := func(tx pgx.Tx, at time.Time) error {
		calls++
		var readonly, level string
		var now time.Time
		require.NoError(t, tx.QueryRow(ctx, `SELECT current_setting('transaction_read_only'),current_setting('transaction_isolation'),transaction_timestamp()`).Scan(&readonly, &level, &now))
		require.Equal(t, "on", readonly)
		require.Equal(t, "repeatable read", level)
		require.True(t, now.Equal(at))
		return nil
	}
	for _, p := range [][2]string{{"reg_a", ""}, {"reg_b", ""}, {"reg_a", "rep_opaque"}, {"reg_b", "reg_a/other"}} {
		require.NoError(t, r.repo.WithRegistryScope(ctx, p[0], p[1], check), p)
	}
	for _, p := range [][2]string{{"", ""}, {"reg_missing", ""}, {"reg_a", "reg_a/other"}, {"reg_b", "rep_opaque"}, {"reg_a", "rep_orphan"}, {"reg_a", "rep_transitive"}, {"reg_a", "rep_missing"}} {
		require.ErrorIs(t, r.repo.WithRegistryScope(ctx, p[0], p[1], check), iamerr.ErrPermissionDenied, p)
	}
	require.ErrorIs(t, r.repo.WithRegistryScope(r.ctx, "reg_a", "", check), iamerr.ErrUnavailable)
	stale := active
	stale.Revision++
	wrong, err := authzsnapshot.WithContext(r.ctx, &stale)
	require.NoError(t, err)
	require.ErrorIs(t, r.repo.WithRegistryScope(wrong, "reg_a", "", check), iamerr.ErrUnavailable)
	require.Equal(t, 4, calls)
	blockedCalls := 0
	isolated := func(_ pgx.Tx, _ time.Time) error { blockedCalls++; return nil }
	require.ErrorIs(t, r.repo.WithRegistryScope(ctx, "missing_scope", "", isolated), iamerr.ErrPermissionDenied)
	require.ErrorIs(t, r.repo.WithRegistryScope(ctx, "conflicting_account", "", isolated), iamerr.ErrPermissionDenied)
	require.ErrorIs(t, r.repo.WithRegistryScope(ctx, "reg_a", "child_conflict", isolated), iamerr.ErrPermissionDenied)
	require.NoError(t, r.repo.WithRegistryScope(ctx, "edge_scope", "", func(pgx.Tx, time.Time) error { return nil }))
	setSuspensionFixture(t, r, r.a, true, 0)
	require.ErrorIs(t, r.repo.WithRegistryScope(ctx, "edge_scope", "", isolated), iamerr.ErrPermissionDenied)
	require.ErrorIs(t, r.repo.WithRegistryScope(ctx, "reg_a", "", isolated), iamerr.ErrPermissionDenied)
	require.ErrorIs(t, r.repo.WithRegistryScope(ctx, "reg_a", "rep_opaque", isolated), iamerr.ErrPermissionDenied)
	require.Zero(t, blockedCalls)
	require.NoError(t, r.repo.WithRegistryScope(ctx, "reg_b", "reg_a/other", isolated))
	require.Equal(t, 1, blockedCalls)
	setSuspensionFixture(t, r, r.a, false, 1)
	require.NoError(t, r.repo.WithRegistryScope(ctx, "reg_a", "rep_opaque", isolated))
	require.Equal(t, 2, blockedCalls)
	require.NoError(t, r.repo.WithRegistryScope(ctx, "reg_a", "rep_opaque", func(tx pgx.Tx, at time.Time) error {
		contract, err := kanamepg.NewPublishedFullWriterContract(ctx, r.repo, first)
		require.NoError(t, err)
		next, err := authorityprotocol.OpenParticipant(contract.Context(ctx), r.runtime, kaname.AuthorityCatalog)
		require.NoError(t, err)
		lifecycleRollback(t, next)
		_, err = next.Exec(ctx, `INSERT INTO kaname.publication_model_revision(revision,model_text,digest,catalog_id)
     VALUES ($1,$2,$3,$4)`, first.Revision+1, []byte(r.bundle.ModelSource()), first.Digest, first.CatalogID)
		require.NoError(t, err)
		require.NoError(t, next.Commit(ctx))
		var head int64
		err = tx.QueryRow(ctx, `SELECT max(revision) FROM kaname.publication_model_revision`).Scan(&head)
		require.NoError(t, err)
		require.Equal(t, first.Revision, head)
		asker := relverdict.NewTransactionAsker(tx, active.Plans, at)
		direct, err := asker.DirectRelations(ctx, "registry_registry:reg_a", "registry_repository", "rep_opaque", 16)
		require.NoError(t, err)
		require.Equal(t, []string{"parent"}, direct)
		return nil
	}))
	require.ErrorIs(t, r.repo.WithRegistryScope(ctx, "reg_a", "rep_opaque", check), iamerr.ErrUnavailable)
	require.Equal(t, 4, calls)
}
