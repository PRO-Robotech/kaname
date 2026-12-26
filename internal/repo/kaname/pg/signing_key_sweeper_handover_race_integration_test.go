// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/corelib/tokenpolicy"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/signingkeys"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/keywrap"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

// promoteHoldKey — ключ замка-советника, на котором триггер пробы задерживает
// повышение ключа. Замки-советники делятся по базе, а база у пробы своя.
const promoteHoldKey = 314

// sceneWaitLimit — сколько проба ждёт, пока движок покажет построенную сцену.
// Кончился — сцена не построена, и это не вердикт о предмете.
const sceneWaitLimit = 10 * time.Second

// TestSigningKey_SweepersRacingAHandOverToTheSameKeyRetireOnlyWhatStaysPublished
// удерживает незавершённую передачу на заведомо доступном для сметателя ключе.
// Соседние реплики выведут свободные ключи до разрешения передачи. После
// фиксации её ключ подпишет, а после отката станет работой следующего прохода.
func TestSigningKey_SweepersRacingAHandOverToTheSameKeyRetireOnlyWhatStaysPublished(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	for _, tc := range []struct {
		name  string
		lands bool
	}{
		{"передача фиксируется", true},
		{"передача обрывается", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dsn := setupTestDB(t)
			ctx, cancel := context.WithTimeout(context.Background(), 3*sceneWaitLimit)
			defer cancel()
			pool := replicaPool(t, ctx, dsn)
			repo := kanamepg.NewSigningKeyRepo(pool)
			ks := signingMaintenanceKeystore(t, repo)
			require.NoError(t, ks.EnsureSigningKey(ctx))
			first, err := repo.Active(ctx)
			require.NoError(t, err)
			contested, err := ks.Generate(ctx)
			require.NoError(t, err)
			for range 2 {
				_, err := ks.Generate(ctx)
				require.NoError(t, err)
			}
			_, err = pool.Exec(ctx, `UPDATE kaname.token_signing_keys
				SET created_at = clock_timestamp() - interval '10 minutes' WHERE state = 'PUBLISHED'`)
			require.NoError(t, err)

			handOverRepo := kanamepg.NewSigningKeyRepo(replicaPool(t, ctx, dsn))
			sweepers := []*signingkeys.Keystore{
				signingMaintenanceKeystore(t, kanamepg.NewSigningKeyRepo(replicaPool(t, ctx, dsn))),
				signingMaintenanceKeystore(t, kanamepg.NewSigningKeyRepo(replicaPool(t, ctx, dsn))),
			}
			installPromoteHold(t, ctx, pool)
			holder, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = holder.Rollback(context.Background()) }()
			_, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, promoteHoldKey)
			require.NoError(t, err)

			handOverCtx, endHandOver := context.WithCancel(ctx)
			defer endHandOver()
			handOverDone := make(chan error, 1)
			go func() {
				_, err := handOverRepo.ReplaceActive(handOverCtx, contested.KID, first.KID, 0)
				handOverDone <- err
			}()
			awaitSigningKeyAdvisoryWait(t, ctx, pool)

			sweepCtx, endSweep := context.WithTimeout(ctx, sceneWaitLimit)
			defer endSweep()
			sweeps := make(chan error, len(sweepers))
			for _, sweeper := range sweepers {
				go func() {
					_, err := sweeper.SweepRemovable(sweepCtx)
					sweeps <- err
				}()
			}
			for range sweepers {
				require.NoError(t, <-sweeps, "проход завершился до разрешения передачи")
			}
			require.EqualValues(t, 2, sweepers[0].Stats().Retired+sweepers[1].Stats().Retired)
			require.Equal(t, 1, signingKeyStates(t, pool)[domain.SigningKeyPublished], "занятый ключ пропущен")

			if tc.lands {
				require.NoError(t, holder.Commit(ctx))
				require.NoError(t, <-handOverDone)
			} else {
				endHandOver()
				require.Error(t, <-handOverDone)
				require.NoError(t, holder.Rollback(ctx))
				original := mustSigningKey(t, ctx, repo, first.KID)
				require.Equal(t, domain.SigningKeyActive, original.State)
				require.Nil(t, original.RetiredAt)
				candidate := mustSigningKey(t, ctx, repo, contested.KID)
				require.Equal(t, domain.SigningKeyPublished, candidate.State)
				require.Nil(t, candidate.ActivatedAt)
				require.Nil(t, candidate.RetirementSeenAt)
			}
			_, err = sweepers[1].SweepRemovable(ctx)
			require.NoError(t, err)
			active, err := repo.Active(ctx)
			require.NoError(t, err)
			if tc.lands {
				require.Equal(t, contested.KID, active.KID, "зафиксированная передача пережила повтор сметателя")
				require.EqualValues(t, 2, sweepers[0].Stats().Retired+sweepers[1].Stats().Retired)
			} else {
				require.Equal(t, first.KID, active.KID, "откат сохранил прежнего подписывающего")
				require.EqualValues(t, 3, sweepers[0].Stats().Retired+sweepers[1].Stats().Retired)
			}
			states := signingKeyStates(t, pool)
			require.Zero(t, states[domain.SigningKeyPublished])
			require.Equal(t, 3, states[domain.SigningKeyRetired])
			require.Equal(t, 1, states[domain.SigningKeyActive])
		})
	}
}

func signingMaintenanceKeystore(t *testing.T, repo *kanamepg.SigningKeyRepo) *signingkeys.Keystore {
	t.Helper()
	wrapper, err := keywrap.New(make([]byte, keywrap.KeySize))
	require.NoError(t, err)
	ks, err := signingkeys.New(signingkeys.Config{
		Algorithm: domain.SigningAlgES256, KeyLifetime: 48 * time.Hour,
		RemovalGrace: tokenpolicy.KeyRemovalGrace, RotationLead: time.Hour,
		HandoverLimit: time.Minute, StrandedAfter: 2 * time.Minute,
	}, repo, repo, wrapper)
	require.NoError(t, err)
	return ks
}

// replicaPool — пул одной реплики к базе пробы; закрывается в конце пробы.
func replicaPool(t *testing.T, ctx context.Context, dsn string) *pgxpool.Pool {
	t.Helper()
	pool, err := coredb.NewPool(ctx, dsn)
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, pool)
	return pool
}

// installPromoteHold ставит триггер пробы: повышение ОПУБЛИКОВАННОГО ключа в
// подписывающие ждёт замка-советника promoteHoldKey в обработчике COMMIT.
func installPromoteHold(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	_, err := pool.Exec(ctx, fmt.Sprintf(`
		CREATE FUNCTION kaname.probe_hold_signing_key_promote() RETURNS trigger
		LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM pg_advisory_xact_lock(%d);
			RETURN NULL;
		END $$`, promoteHoldKey))
	require.NoError(t, err, "функция задержки повышения")
	_, err = pool.Exec(ctx, `
		CREATE CONSTRAINT TRIGGER probe_hold_signing_key_promote
		AFTER UPDATE ON kaname.token_signing_keys DEFERRABLE INITIALLY DEFERRED
		FOR EACH ROW WHEN (OLD.state = 'PUBLISHED' AND NEW.state = 'ACTIVE')
		EXECUTE FUNCTION kaname.probe_hold_signing_key_promote()`)
	require.NoError(t, err, "триггер задержки повышения")
}

// awaitSigningKeyAdvisoryWait возвращает PID транзакции, которую удерживает проба.
func awaitSigningKeyAdvisoryWait(t *testing.T, ctx context.Context, pool *pgxpool.Pool) int {
	t.Helper()
	deadline := time.Now().Add(sceneWaitLimit)
	for {
		var pids []int
		rows, err := pool.Query(ctx, `
			SELECT pid FROM pg_stat_activity
			 WHERE datname = current_database()
			   AND wait_event_type = 'Lock' AND wait_event = 'advisory'`)
		require.NoError(t, err)
		for rows.Next() {
			var pid int
			require.NoError(t, rows.Scan(&pid))
			pids = append(pids, pid)
		}
		require.NoError(t, rows.Err())
		if len(pids) == 1 {
			return pids[0]
		}
		require.Empty(t, pids, "сцена: советника ждёт одна транзакция, а ждут %v", pids)
		if time.Now().After(deadline) {
			t.Fatalf("за %s транзакция не дошла до блокировки — сцена не построена", sceneWaitLimit)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
