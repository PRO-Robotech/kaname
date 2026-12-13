// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/operations"
	accessbindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

// IAM-CCR-09. Держатель задерживает применение на сохраняемом действии.
// Правка той же роли ждёт допуска применителя до взятия строчных замков.
func TestCatalogWithdrawalAndSameRoleEditorBothCommit(t *testing.T) {
	ctx, pool := catalogPool(t)
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()

	widgets := probeResource("widgets", "get")
	gadgets := probeResource("gadgets", "get", "list")
	spare := probeResource("spare", "get")
	applier := applierOver(t, pool)
	_, err := applier.Apply(ctx, probeManifest(widgets, gadgets, spare))
	require.NoError(t, err)

	catRepo := kanamepg.NewCatalogRepo(pool)
	halves, err := catRepo.ReadCatalogHalves(ctx)
	require.NoError(t, err)
	snapshot, err := catalog.NewSnapshot(halves, catRepo, nil, nil)
	require.NoError(t, err)
	repo := kanamepg.New(pool, nil)
	tenant := seedVerdictTenant(t, ctx, pool)
	id, grants := declareRole(t, ctx, pool, repo, snapshot, tenant.accountID, tenant.userID,
		applierProbeModule, widgets.Name)
	require.Equal(t, []string{"get"}, verbsOf(grants))
	roleID := domain.RoleID(id)
	readRole := func() (domain.Role, string) {
		t.Helper()
		rd, err := repo.Reader(ctx)
		require.NoError(t, err)
		defer func() { _ = rd.Rollback(ctx) }()
		r, version, err := rd.Roles().GetWithVersion(ctx, roleID)
		require.NoError(t, err)
		return r, version
	}
	_, version := readRole()
	require.NotEmpty(t, version)
	require.Empty(t, readCatalogConsequenceRoleEvents(t, ctx, pool, id, "UPDATED"))

	holder, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = holder.Rollback(context.Background()) }()
	var held int
	require.NoError(t, holder.QueryRow(ctx, `SELECT 1 FROM kaname.catalog_verb
		WHERE module = $1 AND resource = $2 AND verb = 'get' AND live FOR UPDATE`,
		applierProbeModule, gadgets.Name).Scan(&held))
	require.Equal(t, 1, held)

	type applyResult struct {
		report modulecatalog.Report
		err    error
	}
	applied := make(chan applyResult, 1)
	go func() {
		report, err := applier.Apply(ctx, probeManifest(gadgets, spare))
		applied <- applyResult{report: report, err: err}
	}()

	applierPID := receiptWaitForBlocker(t, ctx, pool, int(holder.Conn().PgConn().PID()))
	var verbWait bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT query LIKE '%INSERT INTO kaname.catalog_verb%'
		FROM pg_stat_activity WHERE pid = $1`, applierPID).Scan(&verbWait))
	require.True(t, verbWait, "применитель ждёт upsert сохраняемого действия")

	ops := operations.NewRepo(pool, "kaname")
	update := roleapp.NewUpdateRoleUseCase(repo, ops, snapshot).
		WithGrantAuthority(accessbindingapp.NewScopeGrantAuthority(repo, nil))
	newRules := domain.Rules{{Module: applierProbeModule, Resources: []string{gadgets.Name}, Verbs: []string{"get", "list"}}}
	op, err := update.Execute(declarerCtx(ctx, tenant.userID), roleapp.UpdateRoleInput{
		ID: roleID, Rules: newRules, UpdateMask: []string{"rules"}, ResourceVersion: version,
	})
	require.NoError(t, err)
	require.NotNil(t, op)
	rolePID := receiptWaitForBlocker(t, ctx, pool, applierPID)
	var editorWait bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks
		WHERE pid = $1 AND locktype = 'advisory' AND classid = 1262569292::oid
		AND objid = 0::oid AND objsubid = 2 AND mode = 'ExclusiveLock' AND NOT granted)`, rolePID).Scan(&editorWait))
	require.True(t, editorWait, "правка ждёт допуска того же применителя")
	require.NoError(t, holder.Rollback(ctx))

	select {
	case result := <-applied:
		require.NoError(t, result.err)
		require.Equal(t, 1, result.report.RetiredResources)
		require.Equal(t, modulecatalog.Resettled{RuleRefs: 1, RoleVerbs: 1}, result.report.Resettled)
		require.Equal(t, 1, result.report.PrunedSelectorTypes)
	case <-ctx.Done():
		t.Fatal("применение не закончилось после освобождения строки действия", ctx.Err())
	}
	require.Nil(t, awaitOperation(t, ctx, ops, op.ID).Error)
	edited, editedVersion := readRole()
	require.Equal(t, newRules, edited.Rules)
	require.NotEqual(t, version, editedVersion)
	var events, transactions int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*), count(DISTINCT xmin::text)
		FROM kaname.resource_journal WHERE resource_kind = 'iam_role' AND resource_id = $1 AND event_type = 'UPDATED'`, id).
		Scan(&events, &transactions))
	require.Equal(t, 2, events)
	require.Equal(t, 2, transactions, "применение каталога и правка правил записали по одному событию")
}
