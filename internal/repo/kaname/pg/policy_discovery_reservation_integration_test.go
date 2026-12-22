// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFullPolicyDiscoveryReservationOrdersWaitingWriter(t *testing.T) {
	stage, previous := historicalMigrationStage(t, "_authority_resource_policy_discovery_reservation.sql")
	_, withoutReservation := historicalMigrationStage(t, "_authority_policy_discovery_reservation.sql")
	r := writerProtocolRig(t, stage)
	full, _ := fullContractActivate(t, r)
	seat, name, _ := roleActorFiniteLogin(t, r)
	enrolled := r
	enrolled.runtime, enrolled.repo = seat, kanamepg.New(seat, nil)
	seatFull, _ := fullContractRepository(t, enrolled)
	roles, err := kanamepg.NewRolePolicyWriters(r.ctx, full, seatFull, r.bundle)
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, `SELECT kaname.authority_metadata_user_install_v1($1::regrole,$2::regrole,true)`, r.role, name)
	require.NoError(t, err)
	err = pgx.BeginTxFunc(r.ctx, r.admin, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
			return err
		}
		_, err := tx.Exec(r.ctx, `SELECT kaname.authority_sa_create_install_v1($1::regrole,$2::regrole)`, r.role, name)
		return err
	})
	require.NoError(t, err)
	// The role-ID cutover requires a fresh installation. Current writer
	// readiness is covered by TestServiceAccountCreationRetriesWithReservedFullPolicyCensus.
	assertWritersReady := func() {
		t.Helper()
		kanamepg.RequireReservationUserReady(t, r.ctx, roles)
		writer, err := roles.InstalledUserAccessLabels(r.ctx)
		require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
		require.Nil(t, writer)
		kanamepg.RequireReservationCreationReady(t, r.ctx, roles)
		creation, err := roles.InstalledServiceAccountCreation(r.ctx)
		require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
		require.Nil(t, creation)
		var installer bool
		require.NoError(t, seat.QueryRow(r.ctx, `SELECT has_function_privilege(current_user,
			'kaname.authority_metadata_user_install_v1(regrole,regrole,boolean)','EXECUTE')`).Scan(&installer))
		require.False(t, installer)
	}
	assertWritersReady()
	type reservationPort struct {
		oid uint32
		acl []string
	}
	ports := func() []reservationPort {
		t.Helper()
		signatures := []string{
			"kaname.authority_policy_reserved_enter_v1(jsonb,text,text,text,text,jsonb)",
			"kaname.authority_protocol_enter_full_v3(text,text[],jsonb,text,text,text,text,text,jsonb)",
		}
		current := make([]reservationPort, len(signatures))
		for i, signature := range signatures {
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT oid,proacl::text[] FROM pg_catalog.pg_proc
				WHERE oid=pg_catalog.to_regprocedure($1)`, signature).Scan(&current[i].oid, &current[i].acl))
		}
		return current
	}
	fresh := ports()
	provider := historicalMigrationProvider(t, r, stage)
	_, err = provider.DownTo(r.ctx, previous)
	require.NoError(t, err)
	require.NoError(t, full.ValidateFullAuthorityBundle(r.ctx, r.bundle))
	assertWritersReady()
	require.Equal(t, fresh, ports())
	_, err = provider.DownTo(r.ctx, withoutReservation)
	require.NoError(t, err)
	require.NoError(t, full.ValidateFullAuthorityBundle(r.ctx, r.bundle))
	assertWritersReady()
	_, err = provider.UpTo(r.ctx, previous)
	require.NoError(t, err)
	require.NoError(t, full.ValidateFullAuthorityBundle(r.ctx, r.bundle))
	assertWritersReady()
	upgraded := ports()
	_, err = provider.UpTo(r.ctx, stage.version)
	require.NoError(t, err)
	require.NoError(t, full.ValidateFullAuthorityBundle(r.ctx, r.bundle))
	assertWritersReady()
	require.Equal(t, upgraded, ports())

	for _, route := range []struct {
		name, kind, account string
	}{
		{name: "binding", kind: "binding"},
		{name: "identity", kind: "identity"},
		{name: "delegation", kind: "delegation"},
		{name: "resource-user", kind: "resource"},
		{name: "resource-service-account", kind: "resource", account: r.a},
	} {
		t.Run(route.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
			defer cancel()
			pool := r.runtime
			if route.kind == "resource" {
				pool = seat
			}
			conn, err := pool.Acquire(ctx)
			require.NoError(t, err)
			reserved := true
			defer func() {
				if reserved {
					cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
					defer done()
					_ = conn.Hijack().Close(cleanup)
					return
				}
				conn.Release()
			}()
			_, err = conn.Exec(ctx, `SELECT pg_catalog.pg_advisory_lock(1262569283,0)`)
			require.NoError(t, err)
			holder := conn.Conn().PgConn().PID()

			group := domain.Group{ID: domain.GroupID(ids.NewID(domain.PrefixGroup)), AccountID: domain.AccountID(r.b), Name: domain.GroupName("queued-" + route.name)}
			written := make(chan error, 1)
			go func() {
				writer, err := full.ParticipantAuthorityWriter(ctx, r.intent(r.b))
				if err != nil {
					written <- err
					return
				}
				defer func() { _ = writer.Rollback(context.WithoutCancel(ctx)) }()
				if _, err = writer.GroupsW().Insert(ctx, group); err != nil {
					written <- err
					return
				}
				written <- writer.Commit(ctx)
			}()
			const blockedSQL = `SELECT EXISTS(SELECT FROM pg_catalog.pg_locks l
				WHERE l.locktype='advisory' AND l.classid=1262569283::oid AND l.objid=0::oid
				AND l.objsubid=2 AND NOT l.granted AND $1::integer=ANY(pg_catalog.pg_blocking_pids(l.pid)))`
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				var blocked bool
				assert.NoError(c, r.admin.QueryRow(ctx, blockedSQL, holder).Scan(&blocked))
				assert.True(c, blocked)
			}, 2*time.Second, 5*time.Millisecond)

			snapshot, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
			require.NoError(t, err)
			lifecycleRollback(t, snapshot)
			var epochs, population json.RawMessage
			require.NoError(t, snapshot.QueryRow(ctx, `SELECT kaname.authority_policy_epoch_read(ARRAY['*']),
				jsonb_build_object('generation',p.generation,'count',p.row_count,'revision',p.revision_sum)
				FROM kaname.authority_policy_population_read(100000) p`).Scan(&epochs, &population))
			require.NoError(t, snapshot.Commit(ctx))

			writer, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			require.NoError(t, err)
			lifecycleRollback(t, writer)
			identity := r.bundle.Identity()
			var enteredAt time.Time
			if route.kind == "resource" {
				refs := []kaname.AuthorityOwnerRef{}
				if route.account != "" {
					refs = append(refs, kaname.AuthorityOwnerRef{Kind: "account", ID: route.account})
				}
				owners, err := json.Marshal(refs)
				require.NoError(t, err)
				require.NoError(t, writer.QueryRow(ctx, `SELECT kaname.authority_protocol_enter_full_v3(
					'global',ARRAY[]::text[],$1::jsonb,'resource',$2,$3,$4,'decision',$5::jsonb)`,
					owners, identity.ModelID, identity.CatalogID, identity.ProjectorVersion, population).Scan(&enteredAt))
				var matches bool
				require.NoError(t, writer.QueryRow(ctx, `WITH proof AS MATERIALIZED
					(SELECT kaname.authority_protocol_attestation() AS j)
					SELECT j @> '{"kind":"resource","purpose":"decision","mode":"global","writer_contract":2,
						"consumer_profile":"full","consumer_abi":2}'::jsonb FROM proof`).Scan(&matches))
				require.True(t, matches)
			} else {
				require.NoError(t, writer.QueryRow(ctx, `SELECT kaname.authority_policy_reserved_enter_v1(
					'[]'::jsonb,$1::text,$2::text,$3::text,$4::text,$5::jsonb)`, route.kind,
					identity.ModelID, identity.CatalogID, identity.ProjectorVersion, population).Scan(&enteredAt))
			}
			var released bool
			require.NoError(t, writer.QueryRow(ctx, `SELECT pg_catalog.pg_advisory_unlock(1262569283,0)`).Scan(&released))
			require.True(t, released)
			reserved = false
			var blocked bool
			require.NoError(t, r.admin.QueryRow(ctx, blockedSQL, holder).Scan(&blocked))
			require.True(t, blocked, "the signed transaction still holds the global key")
			var finalAt time.Time
			require.NoError(t, writer.QueryRow(ctx, `SELECT decision_at FROM kaname.authority_policy_epoch_lock_full_v2(
				$1::jsonb,ARRAY[]::text[],$2::jsonb,100000)`, epochs, population).Scan(&finalAt))
			require.True(t, finalAt.After(enteredAt))
			require.NoError(t, writer.Rollback(ctx))
			select {
			case err := <-written:
				require.NoError(t, err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			var groupExists bool
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT EXISTS(SELECT FROM kaname.groups WHERE id=$1)`, group.ID).Scan(&groupExists))
			require.True(t, groupExists)
		})
	}
}
