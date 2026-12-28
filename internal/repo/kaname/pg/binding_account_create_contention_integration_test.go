// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"sync"
	"testing"

	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestBindingAccountCreateJournalContention(t *testing.T) {
	fixture := func(t *testing.T) (sevenCRUDPublicWorld, string, string) {
		t.Helper()
		var creator, independent string
		w := sevenCRUDPublicFixture(t, "account.create", "", func(w *sevenCRUDPublicWorld) {
			creator, _ = kac127SeedUserAndAccount(t, w.r.ctx, w.r.admin, "birth-lock")
			independent, _ = kac127SeedUserAndAccount(t, w.r.ctx, w.r.admin, "birth-next")
		})
		var postgresMajor int
		require.NoError(t, w.r.admin.QueryRow(w.ctx, "SELECT current_setting('server_version_num')::int / 10000").Scan(&postgresMajor))
		require.Equal(t, 16, postgresMajor)
		return w, creator, independent
	}
	newHandler := func(w sevenCRUDPublicWorld, full *kanamepg.Repository, factory *kanamepg.CRUDWriters) *accountapp.Handler {
		create := accountapp.NewCreateAccountUseCase(full, w.ops).RequireAccountCreationAuthority().
			WithRelationStore(w.door, nil).WithAccountCreateWriter(factory)
		return accountapp.NewHandler(create, nil, nil, nil, nil)
	}
	t.Run("table-share", func(t *testing.T) {
		w, creator, independent := fixture(t)
		base := context.WithoutCancel(w.ctx)
		r := bindingFunctionalRequestRig(t, w.r, base)
		w.ctx = r.ctx
		handler := newHandler(w, w.full, w.factory)

		blocker, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		lifecycleRollback(t, blocker)
		// SHARE permits the committed-evidence reads below and conflicts with INSERT.
		_, err = blocker.Exec(r.ctx, "LOCK TABLE ONLY kaname_reconcile.binding_account_create_delta IN SHARE MODE")
		require.NoError(t, err)
		before := readProjectAccountCreateEpochs(t, r)
		op, err := handler.Create(declarerCtx(r.ctx, creator), &iamv1.CreateAccountRequest{Name: "journal-table-share-skipped"})
		require.NoError(t, err)
		require.NotNil(t, op)
		meta := checkBindingAccountCreateJournalResult(t, r, w, creator, op.GetId(), 1, 0, before)
		require.NoError(t, blocker.Rollback(r.ctx))

		r = bindingFunctionalRequestRig(t, w.r, base)
		w.ctx = r.ctx
		before = readProjectAccountCreateEpochs(t, r)
		op, err = handler.Create(declarerCtx(r.ctx, independent), &iamv1.CreateAccountRequest{Name: "journal-table-share-recovered"})
		require.NoError(t, err)
		require.NotNil(t, op)
		next := checkBindingAccountCreateJournalResult(t, r, w, independent, op.GetId(), 2, 1, before)
		checkVerificationAccess(t, r, creator, "v_delete", "account:"+meta.GetAccountId(), "account:"+next.GetAccountId())
		checkVerificationAccess(t, r, independent, "v_delete", "account:"+next.GetAccountId(), "account:"+meta.GetAccountId())
	})
	t.Run("advisory-slot", func(t *testing.T) {
		type input struct {
			inventory string
			epochs    projectAccountCreateEpochs
		}
		var inputs []input
		for _, tc := range []struct {
			name       string
			occupied   bool
			wantBirths int
		}{
			{name: "occupied", occupied: true, wantBirths: 0},
			{name: "free", occupied: false, wantBirths: 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// Both runs start in a newly seeded database and use the same creator and request.
				w, creator, _ := fixture(t)
				r := bindingFunctionalRequestRig(t, w.r, context.WithoutCancel(w.ctx))
				trace := &bindingAccountCreateSlotTrace{
					reached: make(chan bindingAccountCreateSlot, 1),
					resume:  make(chan struct{}),
				}
				resume := sync.OnceFunc(func() { close(trace.resume) })
				defer resume()
				cfg := r.runtime.Config()
				cfg.ConnConfig.Tracer = trace
				pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
				require.NoError(t, err)
				t.Cleanup(pool.Close)
				writer := r
				writer.runtime, writer.repo = pool, kanamepg.New(pool, nil)
				full, contract := fullContractRepository(t, writer)
				r.ctx = contract.Context(r.ctx)
				w.ctx = r.ctx
				factory, err := kanamepg.NewCRUDWriters(r.ctx, full, r.bundle)
				require.NoError(t, err)
				handler := newHandler(w, full, factory)

				var inventory string
				var existingBirths int
				// Compare stable keys and revisions across the two databases.
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(
					(SELECT jsonb_build_array(id,account_id,email,invite_status,email_verified_at IS NOT NULL)
					 FROM ONLY kaname.users WHERE id=$1),
					ARRAY(SELECT jsonb_build_array(coalesce(a.name,e.scope),e.revision)
					 FROM ONLY kaname.authority_binding_epoch e LEFT JOIN ONLY kaname.accounts a ON a.id=e.scope
					 ORDER BY coalesce(a.name,e.scope)),
					ARRAY(SELECT jsonb_build_array(a.name,p.name) FROM ONLY kaname.projects p
					 JOIN ONLY kaname.accounts a ON a.id=p.account_id ORDER BY a.name,p.name)
				)::text,(SELECT count(*) FROM ONLY kaname_reconcile.binding_account_create_delta)`, creator).Scan(&inventory, &existingBirths))
				require.Zero(t, existingBirths)
				before := readProjectAccountCreateEpochs(t, r)
				stableEpochs := before
				stableEpochs.generation = "" // the generation identifies this database's root epoch
				inputs = append(inputs, input{inventory, stableEpochs})

				blocker, err := r.admin.Begin(r.ctx)
				require.NoError(t, err)
				lifecycleRollback(t, blocker)
				op, err := handler.Create(declarerCtx(r.ctx, creator), &iamv1.CreateAccountRequest{Name: "journal-advisory-slot"})
				require.NoError(t, err)
				require.NotNil(t, op)

				var slot bindingAccountCreateSlot
				select {
				case slot = <-trace.reached:
					require.NoError(t, slot.err)
				case <-r.ctx.Done():
					t.Fatalf("account creation did not reach its final owner audit: %v", r.ctx.Err())
				}
				if tc.occupied {
					var locked bool
					require.NoError(t, blocker.QueryRow(r.ctx, "SELECT pg_try_advisory_xact_lock(1262569346, $1::integer)", slot.position).Scan(&locked))
					require.True(t, locked, "must hold the creating transaction's exact journal slot")
				}
				resume()

				meta := checkBindingAccountCreateJournalResult(t, r, w, creator, op.GetId(), 1, tc.wantBirths, before)
				var generation string
				require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT generation FROM ONLY kaname.authority_binding_epoch WHERE scope=$1",
					meta.GetAccountId()).Scan(&generation))
				require.Equal(t, slot.xid, generation, "the committed create must be the transaction observed at the barrier")
				require.NoError(t, blocker.Rollback(r.ctx))
			})
		}
		if len(inputs) == 2 {
			require.Equal(t, inputs[0], inputs[1], "both runs must start from the same creator, projects and revisions")
		}
	})
}

func checkBindingAccountCreateJournalResult(t *testing.T, r protocolRig, w sevenCRUDPublicWorld, actor, opID string, attempt, wantBirths int, before projectAccountCreateEpochs) *iamv1.CreateAccountMetadata {
	t.Helper()
	done := sevenCRUDOwnOperation(t, w, opID)
	require.Nil(t, done.Error)
	require.NotNil(t, done.Response)
	meta := accountCreateGrantMetadata(t, done)
	checkProjectAccountCreateCommit(t, r, actor, meta, attempt, before, readProjectAccountCreateEpochs(t, r))

	var births, committed int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*),
		count(*) FILTER (WHERE d.keys[1]=$1 AND d.keys[3]=$3 AND d.xmin=a.xmin AND d.xmin=e.xmin
			AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid
			AND e.generation=d.event_xid::text AND e.revision=d.account_revision
			AND d.slot=mod(d.event_xid::text::numeric,4096)::integer)
		FROM ONLY kaname_reconcile.binding_account_create_delta d
		JOIN ONLY kaname.accounts a ON a.id=d.keys[2]
		JOIN ONLY kaname.authority_binding_epoch e ON e.scope=a.id
		WHERE d.keys[2]=$2`, actor, meta.GetAccountId(), meta.GetDefaultProjectId()).Scan(&births, &committed))
	require.Equal(t, wantBirths, births)
	require.Equal(t, wantBirths, committed)
	checkVerificationAccess(t, r, actor, "v_delete", "account:"+meta.GetAccountId(), "account:"+r.b)
	return meta
}

type bindingAccountCreateSlot struct {
	xid      string
	position int
	err      error
}

type bindingAccountCreateSlotTrace struct {
	once    sync.Once
	reached chan bindingAccountCreateSlot
	resume  chan struct{}
}

func (tr *bindingAccountCreateSlotTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(q.SQL, "INSERT INTO kaname.audit_outbox(") && len(q.Args) == 6 && q.Args[1] == personalGrantAuditType {
		tr.once.Do(func() {
			var slot bindingAccountCreateSlot
			slot.err = conn.QueryRow(ctx, `SELECT xid, mod(xid::numeric,4096)::integer
				FROM (SELECT pg_current_xact_id_if_assigned()::text AS xid) tx`).Scan(&slot.xid, &slot.position)
			tr.reached <- slot
			select {
			case <-tr.resume:
			case <-ctx.Done():
			}
		})
	}
	return ctx
}

func (*bindingAccountCreateSlotTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}
