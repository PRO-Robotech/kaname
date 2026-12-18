// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

// kaname#922. Exercise opposite catalog orders in the two projection writers.
// The current compatibility path serializes at GLOBAL, before the applier
// can take any catalog row locks. A waiter count alone cannot show where:
// identify the writer and its waiter on the same PostgreSQL key.

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

// projectionLockRepeats — повторов подряд (предикат kaname#922).
const projectionLockRepeats = 20

// projectionLockBudget — предел ожидания любого шага хода.
const projectionLockBudget = 30 * time.Second

// projectionWriter — писатель проекции под гонкой (I1/I2).
type projectionWriter struct {
	name string
	// tag — метка писателя в имени роли пробы (строчная: грамматика имени роли).
	tag   string
	write func(ctx context.Context, w kanamerepo.Writer, role domain.RoleID) error
}

var (
	ruleRefsWriter = projectionWriter{
		name: "ReplaceRuleRefs", tag: "refs",
		write: func(ctx context.Context, w kanamerepo.Writer, role domain.RoleID) error {
			return w.RolesW().ReplaceRuleRefs(ctx, role, []domain.RoleRuleRef{
				{Module: applierProbeModule, Resource: crossLateName, Verb: "get"},
				{Module: applierProbeModule, Resource: crossEarlyName, Verb: "get"},
			})
		},
	}
	roleVerbsWriter = projectionWriter{
		name: "ReplaceRoleVerbs", tag: "verbs",
		write: func(ctx context.Context, w kanamerepo.Writer, role domain.RoleID) error {
			return w.RolesW().ReplaceRoleVerbs(ctx, role, []domain.RoleVerb{
				{ObjectType: crossLockLate, Verb: "get"},
				{ObjectType: crossLockEarly, Verb: "get"},
			})
		},
	}
)

// inWriteTx — одна писательская транзакция репозитория: fn и фиксация.
func inWriteTx(ctx context.Context, repo *kanamepg.Repository, fn func(kanamerepo.Writer) error) error {
	w, err := repo.Writer(ctx)
	if err != nil {
		return err
	}
	if err := fn(w); err != nil {
		_ = w.Rollback(ctx)
		return err
	}
	return w.Commit(ctx)
}

func TestCatalogProjectionWriterRuleRefsBlocksApplierAtGlobalAdmission(t *testing.T) {
	raceProjectionWriter(t, ruleRefsWriter)
}

func TestCatalogProjectionWriterRoleVerbsBlocksApplierAtGlobalAdmission(t *testing.T) {
	raceProjectionWriter(t, roleVerbsWriter)
}

// raceProjectionWriter — двадцать ходов «писатель проекции против применителя».
func raceProjectionWriter(t *testing.T, pw projectionWriter) {
	t.Helper()
	if testing.Short() {
		t.Skip("integration: требует Postgres")
	}
	ctx, pool := catalogPool(t)
	applier := applierOver(t, pool)
	repo := kanamepg.New(pool, nil)
	install := probeManifest(probeResource(crossEarlyName, "get"), probeResource(crossLateName, "get"))
	_, err := applier.Apply(ctx, install)
	require.NoError(t, err, "Дано: модуль %s с живыми ресурсами %s и %s", applierProbeModule, crossEarlyName, crossLateName)

	before := deadlocksOf(t, ctx, pool)
	for i := 0; i < projectionLockRepeats; i++ {
		role := platformProbeRole(t, ctx, repo, fmt.Sprintf("p922%s%02d", pw.tag, i))
		raceProjectionOnce(t, ctx, pool, repo, pw, role, i, func() error {
			_, e := applier.Apply(ctx, install)
			return e
		})
	}
	flushStats(pool)
	require.Equal(t, before, deadlocksOf(t, ctx, pool), "взаимная блокировка при %s", pw.name)
}

// Держатель — сама пишущая транзакция. Вставка отдельным держателем
// тоже занимает GLOBAL и оставила бы обе стороны ждать третью транзакцию.
func raceProjectionOnce(t *testing.T, parent context.Context, pool *pgxpool.Pool, repo *kanamepg.Repository,
	pw projectionWriter, role domain.RoleID, n int, apply func() error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, projectionLockBudget)
	defer cancel()
	w, err := repo.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(parent) }()
	var pid int
	require.NoError(t, pool.QueryRow(ctx, `SELECT pid FROM pg_locks
		WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database())
		AND locktype='advisory' AND classid=1262569292 AND objid=0 AND objsubid=2
		AND granted AND mode='ExclusiveLock'`).Scan(&pid))

	ares := make(chan error, 1)
	go func() { ares <- apply() }()
	for !lockWaiters(ctx, pool, 1, 100*time.Millisecond) {
		select {
		case err := <-ares:
			t.Fatalf("ход %d: применитель завершился до записи %s (%v)", n, pw.name, err)
		default:
			require.NoError(t, ctx.Err(), "ход %d: применитель не встал за писателем", n)
		}
	}
	var fenced bool
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT EXISTS (
		 SELECT 1 FROM pg_locks writer JOIN pg_locks applier
		  USING (locktype, database, classid, objid, objsubid)
		  WHERE writer.locktype='advisory' AND writer.classid=1262569292
		    AND writer.objid=0 AND writer.objsubid=2
		    AND writer.granted AND writer.mode='ExclusiveLock' AND NOT applier.granted
		    AND writer.pid=ANY(pg_blocking_pids(applier.pid))
		    AND writer.pid=$1::int
		    AND NOT EXISTS (
		      SELECT 1 FROM pg_locks r WHERE r.pid=applier.pid AND r.granted
		        AND r.relation='kaname.catalog_resource'::regclass
		        AND r.mode IN ('RowShareLock','RowExclusiveLock'))
		)`, pid).Scan(&fenced))
	require.Truef(t, fenced, "%s: ход %d не показал сериализацию до замков ресурсов", pw.name, n)
	require.NoErrorf(t, pw.write(ctx, w, role), "ход %d: %s", n, pw.name)
	require.NoError(t, w.Commit(ctx))
	select {
	case err := <-ares:
		require.NoErrorf(t, err, "ход %d: применитель", n)
	case <-ctx.Done():
		t.Fatalf("ход %d: применитель не завершился (%v)", n, ctx.Err())
	}
}

// awaitBoth — исходы обеих сторон в пределах бюджета.
func awaitBoth(t *testing.T, a, b <-chan error, n int) (aerr, berr error) {
	t.Helper()
	for k := 0; k < 2; k++ {
		select {
		case aerr = <-a:
		case berr = <-b:
		case <-time.After(projectionLockBudget):
			t.Fatalf("повтор %d: сторона не завершилась за %s", n, projectionLockBudget)
		}
	}
	return aerr, berr
}

// platformProbeRole — живая системная роль платформенного яруса: владелец
// проекций, которые досев пишет на старте.
func platformProbeRole(t *testing.T, ctx context.Context, repo *kanamepg.Repository, tag string) domain.RoleID {
	t.Helper()
	rules := domain.Rules{{Module: applierProbeModule, Resources: []string{crossLateName, crossEarlyName}, Verbs: []string{"get"}}}
	compiled, err := domain.CompileRules(rules)
	require.NoError(t, err)
	w, err := repo.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	out, _, err := w.RolesW().UpsertSystemRole(ctx, domain.Role{
		ID: domain.RoleID(ids.NewID(domain.PrefixRole)), ClusterID: domain.ClusterSingletonID,
		Name: domain.RoleName("sys-" + tag), Description: domain.Description("роль пробы kaname#922"),
		Rules: rules, Permissions: compiled,
	})
	require.NoError(t, err, "ПРЕДПОСЫЛКА: системная роль пробы")
	require.NoError(t, w.Commit(ctx))
	return out.ID
}
