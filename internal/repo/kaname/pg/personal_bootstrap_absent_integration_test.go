// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

type personalBootstrapCountedTx struct {
	pgx.Tx
	queries int
}

func (tx *personalBootstrapCountedTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	tx.queries++
	return tx.Tx.Query(ctx, sql, args...)
}

func (tx *personalBootstrapCountedTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	tx.queries++
	return tx.Tx.QueryRow(ctx, sql, args...)
}

func TestParallelHumanRegistrationAbsentSources(t *testing.T) {
	pool := cvPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	bundle := nativeBoundaryBundle(t)
	ref := domain.ResourceRef{Type: "iam.project", ID: "personal-absence-project"}
	const model = "project"
	const probes = 14

	// Pin the catalog and model coordinates independently of the grouped query.
	keys := []resourceSourceKey{
		{kind: resourceSourceIAMObject, typ: ref.Type, id: ref.ID},
		{kind: resourceSourceMirror, typ: ref.Type, id: ref.ID},
		{kind: resourceSourceObjectMembers, typ: ref.Type, id: ref.ID},
		{kind: resourceSourceObjectLedger, typ: ref.Type, id: ref.ID},
		{kind: resourceSourcePointerFacts, typ: model, id: ref.ID},
		{kind: resourceSourceFactLedgerHolders, typ: model, id: ref.ID},
		{kind: resourceSourceParentEdges, typ: model, id: ref.ID},
		{kind: resourceSourceDescendantEdges, typ: model, id: ref.ID},
		{kind: resourceSourceRegistrationScopes, typ: model, id: ref.ID},
		{kind: resourceSourceProjectBinding, typ: model, id: ref.ID},
		{kind: resourceSourceRegistrationPointers, typ: model, id: ref.ID},
		{kind: resourceSourceObjectReceipts, typ: model, id: ref.ID},
		{kind: resourceSourceObjectPublication, typ: model, id: ref.ID},
		{kind: resourceSourceObjectRetirement, typ: model, id: ref.ID},
	}
	requireAbsent := func(t *testing.T, capture *resourceParentCapture) {
		t.Helper()
		require.Len(t, capture.source.entries, probes)
		for _, key := range keys {
			rows, found := capture.source.entries[key]
			require.True(t, found, "%+v", key)
			require.Empty(t, rows, "%+v", key)
		}
	}
	start := func(t *testing.T, rows, reads, bytes int) (*resourceParentCapture, *personalBootstrapCountedTx) {
		t.Helper()
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
		require.NoError(t, err)
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			require.NoError(t, tx.Rollback(cleanup))
		})
		counted := &personalBootstrapCountedTx{Tx: tx}
		life, err := newResourceAttemptLifetime(counted.Conn(), bundle)
		require.NoError(t, err)
		budget := &relverdict.AdministrativeReadBudget{}
		require.NoError(t, budget.Charge(budget.RemainingRows()-rows, budget.RemainingReads()-reads))
		source, err := newResourceSourceCapture(counted, budget, life)
		require.NoError(t, err)
		source.remainingBytes = &bytes
		parents, err := newResourceParentCapture(counted, source)
		require.NoError(t, err)
		return parents, counted
	}

	t.Run("empty_capture_and_recheck", func(t *testing.T) {
		p, tx := start(t, 1, 2*probes, 0)
		require.NoError(t, personalBootstrapAbsent(ctx, p, ref, model))
		requireAbsent(t, p)
		require.Equal(t, 1, tx.queries)
		require.Equal(t, probes, p.source.budget.RemainingReads())

		require.NoError(t, personalBootstrapAbsent(ctx, p, ref, model))
		require.Equal(t, 1, tx.queries)
		require.Equal(t, probes, p.source.budget.RemainingReads())

		require.NoError(t, p.source.seal())
		require.ErrorIs(t, personalBootstrapAbsent(ctx, p, ref, model), kaname.ErrSourceUnconfirmed)
		require.NoError(t, personalBootstrapCheckAbsent(ctx, p, personalBootstrapAbsentKeys(ref, model), true))
		require.Equal(t, 2, tx.queries)
		require.Zero(t, p.source.budget.RemainingReads())
		require.Equal(t, 1, p.source.budget.RemainingRows())
		require.Zero(t, *p.source.remainingBytes)
		requireAbsent(t, p)
	})

	for _, limit := range []struct {
		name        string
		rows, reads int
	}{
		{name: "13_reads", rows: 1, reads: probes - 1},
		{name: "zero_rows", rows: 0, reads: probes},
	} {
		t.Run(limit.name, func(t *testing.T) {
			p, tx := start(t, limit.rows, limit.reads, 0)
			require.ErrorIs(t, personalBootstrapAbsent(ctx, p, ref, model), kaname.ErrSourceReadLimit)
			require.Empty(t, p.source.entries)
			require.Zero(t, tx.queries)

			p, tx = start(t, 1, probes+limit.reads, 0)
			require.NoError(t, personalBootstrapAbsent(ctx, p, ref, model))
			require.NoError(t, p.source.budget.Charge(1-limit.rows, 0))
			require.NoError(t, p.source.seal())
			require.ErrorIs(t, personalBootstrapCheckAbsent(ctx, p, personalBootstrapAbsentKeys(ref, model), true), kaname.ErrSourceReadLimit)
			require.Equal(t, 1, tx.queries)
			requireAbsent(t, p)
		})
	}

	t.Run("partial_cache", func(t *testing.T) {
		p, tx := start(t, 1, probes, 0)
		rows, err := p.source.read(ctx, p.tx, keys[0])
		require.NoError(t, err)
		require.Empty(t, rows)
		require.Equal(t, probes-1, p.source.budget.RemainingReads())
		require.NoError(t, personalBootstrapAbsent(ctx, p, ref, model))
		requireAbsent(t, p)
		require.Equal(t, 2, tx.queries)
		require.Zero(t, p.source.budget.RemainingReads())
	})

	t.Run("incomplete_witness", func(t *testing.T) {
		p, tx := start(t, 1, 2*probes, 0)
		_, err := p.source.read(ctx, p.tx, keys[0])
		require.NoError(t, err)
		require.NoError(t, p.source.seal())
		require.ErrorIs(t, personalBootstrapCheckAbsent(ctx, p, personalBootstrapAbsentKeys(ref, model), true), kaname.ErrSourceUnconfirmed)
		require.Equal(t, 1, tx.queries)
		require.Len(t, p.source.entries, 1)
	})

	t.Run("lifetime_and_transaction", func(t *testing.T) {
		p, tx := start(t, 1, 2*probes, 0)
		require.NoError(t, personalBootstrapAbsent(ctx, p, ref, model))
		require.ErrorIs(t, personalBootstrapCheckAbsent(ctx, p, personalBootstrapAbsentKeys(ref, model), true), kaname.ErrSourceUnconfirmed)
		require.NoError(t, p.source.seal())
		// A savepoint shares the connection but is a different pgx transaction.
		nested, err := tx.Begin(ctx)
		require.NoError(t, err)
		wrong := *p
		wrong.tx = nested
		require.ErrorIs(t, personalBootstrapCheckAbsent(ctx, &wrong, personalBootstrapAbsentKeys(ref, model), true), kaname.ErrSourceUnconfirmed)
		require.NoError(t, nested.Rollback(ctx))

		p.source.lifetime.close()
		require.ErrorIs(t, personalBootstrapCheckAbsent(ctx, p, personalBootstrapAbsentKeys(ref, model), true), kaname.ErrSourceUnconfirmed)
		require.Equal(t, 1, tx.queries)
		require.Equal(t, probes, p.source.budget.RemainingReads())
		requireAbsent(t, p)
	})

	t.Run("cancelled", func(t *testing.T) {
		p, tx := start(t, 1, 2*probes, 0)
		cancelled, stop := context.WithCancel(ctx)
		stop()
		require.ErrorIs(t, personalBootstrapAbsent(cancelled, p, ref, model), context.Canceled)
		require.Empty(t, p.source.entries)
		require.Zero(t, tx.queries)
		require.NoError(t, personalBootstrapAbsent(ctx, p, ref, model))
		require.ErrorIs(t, personalBootstrapAbsent(cancelled, p, ref, model), context.Canceled)
		require.NoError(t, p.source.seal())
		require.ErrorIs(t, personalBootstrapCheckAbsent(cancelled, p, personalBootstrapAbsentKeys(ref, model), true), context.Canceled)
		require.Equal(t, 1, tx.queries)
		require.Equal(t, probes, p.source.budget.RemainingReads())
		requireAbsent(t, p)
	})

	t.Run("catalog_and_model_sources", func(t *testing.T) {
		target := domain.ResourceRef{Type: ref.Type, ID: "personal-absence-mixed"}
		p, tx := start(t, 1, 2*probes, 4096)
		require.NoError(t, personalBootstrapAbsent(ctx, p, target, model))
		require.NoError(t, p.source.seal())
		_, err := pool.Exec(ctx, `INSERT INTO kaname.resource_mirror (object_type,object_id) VALUES ($1,$2)`, target.Type, target.ID)
		require.NoError(t, err)
		require.ErrorIs(t, personalBootstrapCheckAbsent(ctx, p, personalBootstrapAbsentKeys(target, model), true), kaname.ErrAuthorityClassificationChanged)
		require.Equal(t, 2, tx.queries)
		require.Zero(t, p.source.budget.RemainingRows())
		// One row from a dotted catalog type and one from a model type.
		// The sentinel applies to their union, even across two predicates.
		_, err = pool.Exec(ctx, `INSERT INTO kaname.resource_registration_retirement
			(object_type,object_id,relation,subject,delete_through) VALUES
			($1,$2,'parent','project:personal-absence-parent','2026-01-02 03:04:05+00')`, model, target.ID)
		require.NoError(t, err)
		for _, tc := range []struct {
			rows int
			want error
		}{{1, kaname.ErrSourceReadLimit}, {2, kaname.ErrSourceUnconfirmed}} {
			fresh, reader := start(t, tc.rows, probes, 4096)
			require.ErrorIs(t, personalBootstrapAbsent(ctx, fresh, target, model), tc.want)
			require.Equal(t, 1, reader.queries)
			require.Empty(t, fresh.source.entries)
			require.Zero(t, fresh.source.budget.RemainingRows())
		}
	})
	t.Run("late_source_and_budgets", func(t *testing.T) {
		p, tx := start(t, 2, 2*probes, 4096)
		require.NoError(t, personalBootstrapAbsent(ctx, p, ref, model))
		require.NoError(t, p.source.seal())
		// Commit fixture rows on a separate connection while the reader is open.
		// Both rows occupy the last source in the group.
		_, err := pool.Exec(ctx, `INSERT INTO kaname.resource_registration_retirement
			(object_type,object_id,relation,subject,delete_through) VALUES
			($1,$2,'parent','project:personal-absence-parent','2026-01-02 03:04:05+00'),
			($1,$2,'owner','user:personal-absence-user','2026-01-02 03:04:05+00')`, model, ref.ID)
		require.NoError(t, err)
		ordinary, err := readResourceSourceRows(ctx, tx.Tx, keys[len(keys)-1], &relverdict.AdministrativeReadBudget{}, nil)
		require.NoError(t, err)
		require.Len(t, ordinary, 2)
		size := 0
		for _, row := range ordinary {
			size += len(row.state) + len(row.value)
		}
		require.ErrorIs(t, personalBootstrapCheckAbsent(ctx, p, personalBootstrapAbsentKeys(ref, model), true), kaname.ErrAuthorityClassificationChanged)
		require.Equal(t, 2, tx.queries)
		require.Zero(t, p.source.budget.RemainingRows())
		require.Zero(t, p.source.budget.RemainingReads())
		require.Equal(t, 4096-size, *p.source.remainingBytes)
		requireAbsent(t, p)

		for _, limit := range []struct {
			name        string
			rows, bytes int
			want        error
		}{
			{name: "exact", rows: 2, bytes: size, want: kaname.ErrSourceUnconfirmed},
			{name: "one_row_short", rows: 1, bytes: size, want: kaname.ErrSourceReadLimit},
			{name: "one_byte_short", rows: 2, bytes: size - 1, want: kaname.ErrSourceReadLimit},
		} {
			t.Run(limit.name, func(t *testing.T) {
				fresh, reader := start(t, limit.rows, probes, limit.bytes)
				require.ErrorIs(t, personalBootstrapAbsent(ctx, fresh, ref, model), limit.want)
				require.Equal(t, 1, reader.queries)
				require.Empty(t, fresh.source.entries)
				if limit.want == kaname.ErrSourceUnconfirmed {
					require.Zero(t, fresh.source.budget.RemainingRows())
					require.Zero(t, fresh.source.budget.RemainingReads())
					require.Zero(t, *fresh.source.remainingBytes)
				}
			})
		}
	})
}
