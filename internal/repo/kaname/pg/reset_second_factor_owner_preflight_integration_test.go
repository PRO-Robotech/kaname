// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

const resetSecondFactorPreflightSQL = `SELECT kaname._authority_reset_second_factor_preflight_v1($1::text::uuid,$2,$3,$4,$5,$6,$7,$8)`

func TestResetSecondFactorOwnerPreflight(t *testing.T) {
	for _, phase := range []string{"prepared", "active", "static-full", "published-full"} {
		t.Run(phase, func(t *testing.T) {
			f := newClusterParticipantFixture(t, false)
			r := f.r
			sa := seedNativeSA(t, r.ctx, r.admin, domain.AccountID(r.a), "reset-factor-machine")
			_, err := f.grant.Execute(f.ctx(), iamv1.ClusterGrantSubjectType_SERVICE_ACCOUNT, sa)
			require.NoError(t, err)
			methods := kanamepg.NewLoginMethodRepo(r.admin)
			for _, kind := range []domain.LoginMethodKind{domain.LoginMethodTOTP, domain.LoginMethodLookupSecret} {
				_, err = methods.Create(r.ctx, domain.LoginMethod{
					UserID: domain.UserID(f.target), Kind: kind, State: domain.LoginMethodStateActive,
					Verifier: lmVerifier(t, "test-reset-preflight"),
				})
				require.NoError(t, err)
			}

			full := phase == "static-full" || phase == "published-full"
			owner := lifecycleOwner(r)
			switch phase {
			case "active":
				require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
			case "static-full", "published-full":
				fullContractActivate(t, r)
			}
			var pin kanamepg.PublicationAuthorityBundle
			if phase == "published-full" {
				boot, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
				require.NoError(t, err)
				pin, err = owner.LoadPublicationAuthorityBundle(r.ctx)
				require.NoError(t, err)
				require.Equal(t, int64(1), boot.Revision)
				require.Equal(t, boot.Revision, pin.Revision)
				require.Equal(t, boot.Digest, pin.Digest)
				require.Equal(t, boot.CatalogID, pin.CatalogID)
				require.Equal(t, r.bundle.Identity(), pin.Bundle.Identity())
				lifecycleState(t, r, "active", "strict")
				require.Equal(t, pin.Revision, publicationActivationRevision(t, r))
			}
			userOp := resetSecondFactorPending(t, r, f.target, operations.Principal{Type: "user", ID: f.actor})
			machineOp := resetSecondFactorPending(t, r, f.target, operations.Principal{Type: "service_account", ID: sa})

			t.Run("held-user-final-clock", func(t *testing.T) {
				blocker, err := r.admin.Begin(r.ctx)
				require.NoError(t, err)
				lifecycleRollback(t, blocker)
				_, err = blocker.Exec(r.ctx, `SELECT id FROM kaname.operations WHERE id=$1 FOR UPDATE`, userOp.ID)
				require.NoError(t, err)
				tx, nonce, entered := resetSecondFactorEnter(t, r, full, kaname.AuthorityIdentity)
				pid := int32(tx.Conn().PgConn().PID())
				blockerPID := int32(blocker.Conn().PgConn().PID())
				var at time.Time
				done := lifecycleAsync(t, r.ctx, func(ctx context.Context) error {
					return tx.QueryRow(ctx, resetSecondFactorPreflightSQL, nonce, "user", f.actor,
						f.target, userOp.ID, userOp.Metadata.Value, pin.Revision, pin.Digest).Scan(&at)
				})
				require.Eventually(t, func() bool {
					var waiting bool
					err := r.admin.QueryRow(r.ctx, `SELECT $2::integer=ANY(pg_blocking_pids($1::integer))`,
						pid, blockerPID).Scan(&waiting)
					return err == nil && waiting
				}, 5*time.Second, 10*time.Millisecond)
				var release time.Time
				require.NoError(t, blocker.QueryRow(r.ctx, `SELECT clock_timestamp()`).Scan(&release))
				require.True(t, release.After(entered))
				require.NoError(t, blocker.Commit(r.ctx))
				require.NoError(t, lifecycleResult(t, r.ctx, done))
				require.False(t, at.Before(release), "decision clock must follow the pending-row wait")
				require.NoError(t, tx.Commit(r.ctx))
			})

			t.Run("held-service-account", func(t *testing.T) {
				tx, nonce, entered := resetSecondFactorEnter(t, r, full, kaname.AuthorityIdentity)
				var at time.Time
				require.NoError(t, tx.QueryRow(r.ctx, resetSecondFactorPreflightSQL, nonce, "service_account", sa,
					f.target, machineOp.ID, machineOp.Metadata.Value, pin.Revision, pin.Digest).Scan(&at))
				require.False(t, at.Before(entered))
				require.NoError(t, tx.Commit(r.ctx))
			})

			t.Run("refusals", func(t *testing.T) {
				t.Run("runtime", func(t *testing.T) {
					var execute bool
					require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT has_function_privilege(
                        current_user,'kaname._authority_reset_second_factor_preflight_v1(uuid,text,text,text,text,bytea,bigint,text)','EXECUTE')`).Scan(&execute))
					require.False(t, execute)
					_, err := r.runtime.Exec(r.ctx, resetSecondFactorPreflightSQL, "00000000-0000-0000-0000-000000000000", "user", f.actor,
						f.target, userOp.ID, userOp.Metadata.Value, pin.Revision, pin.Digest)
					resetSecondFactorPreflightError(t, err, "")
				})
				t.Run("wrong-identity-kind", func(t *testing.T) {
					tx, nonce, _ := resetSecondFactorEnter(t, r, full, kaname.AuthorityCluster)
					_, err := tx.Exec(r.ctx, resetSecondFactorPreflightSQL, nonce, "user", f.actor,
						f.target, userOp.ID, userOp.Metadata.Value, pin.Revision, pin.Digest)
					resetSecondFactorPreflightError(t, err, "reset_second_factor_preflight")
				})
				t.Run("wrong-nonce", func(t *testing.T) {
					tx, _, _ := resetSecondFactorEnter(t, r, full, kaname.AuthorityIdentity)
					_, err := tx.Exec(r.ctx, resetSecondFactorPreflightSQL, "00000000-0000-0000-0000-000000000000", "user", f.actor,
						f.target, userOp.ID, userOp.Metadata.Value, pin.Revision, pin.Digest)
					resetSecondFactorPreflightError(t, err, "reset_second_factor_preflight")
				})
				t.Run("mismatched-operation-actor", func(t *testing.T) {
					tx, nonce, _ := resetSecondFactorEnter(t, r, full, kaname.AuthorityIdentity)
					_, err := tx.Exec(r.ctx, resetSecondFactorPreflightSQL, nonce, "service_account", sa,
						f.target, userOp.ID, userOp.Metadata.Value, pin.Revision, pin.Digest)
					resetSecondFactorPreflightError(t, err, "reset_second_factor_operation")
				})
				t.Run("mismatched-operation-metadata", func(t *testing.T) {
					tx, nonce, _ := resetSecondFactorEnter(t, r, full, kaname.AuthorityIdentity)
					_, err := tx.Exec(r.ctx, resetSecondFactorPreflightSQL, nonce, "user", f.actor,
						f.target, userOp.ID, []byte("different-request"), pin.Revision, pin.Digest)
					resetSecondFactorPreflightError(t, err, "reset_second_factor_operation")
				})
				t.Run("non-platform-holder", func(t *testing.T) {
					tx, nonce, _ := resetSecondFactorEnter(t, r, full, kaname.AuthorityIdentity)
					_, err := tx.Exec(r.ctx, resetSecondFactorPreflightSQL, nonce, "user", f.target,
						f.target, userOp.ID, userOp.Metadata.Value, pin.Revision, pin.Digest)
					resetSecondFactorPreflightError(t, err, "reset_second_factor_actor")
				})
			})

			if phase == "published-full" {
				t.Run("publication-rotation", func(t *testing.T) {
					contract, err := kanamepg.NewPublishedFullWriterContract(r.ctx, r.repo, pin)
					require.NoError(t, err)
					// The same hashes in revision two isolate the publication pin
					// from both the semantic bundle and the transaction nonce.
					next := appendActivationPublication(t, r, contract, pin.Revision+1)
					require.Equal(t, pin.Digest, next.Digest)
					require.Equal(t, pin.Bundle.Identity(), next.Bundle.Identity())
					advanced, err := owner.AdvanceNextCatalogPublication(r.ctx, next)
					require.NoError(t, err)
					require.True(t, advanced)
					lifecycleState(t, r, "active", "strict")
					require.Equal(t, next.Revision, publicationActivationRevision(t, r))
					t.Run("stale-revision", func(t *testing.T) {
						tx, nonce, _ := resetSecondFactorEnter(t, r, true, kaname.AuthorityIdentity)
						_, err := tx.Exec(r.ctx, resetSecondFactorPreflightSQL, nonce, "user", f.actor,
							f.target, userOp.ID, userOp.Metadata.Value, pin.Revision, pin.Digest)
						resetSecondFactorPreflightError(t, err, "reset_second_factor_publication")
					})
					t.Run("current-revision", func(t *testing.T) {
						tx, nonce, entered := resetSecondFactorEnter(t, r, true, kaname.AuthorityIdentity)
						var at time.Time
						require.NoError(t, tx.QueryRow(r.ctx, resetSecondFactorPreflightSQL, nonce, "user", f.actor,
							f.target, userOp.ID, userOp.Metadata.Value, next.Revision, next.Digest).Scan(&at))
						require.False(t, at.Before(entered))
						require.NoError(t, tx.Commit(r.ctx))
					})
				})
			}

			for _, kind := range []domain.LoginMethodKind{domain.LoginMethodTOTP, domain.LoginMethodLookupSecret} {
				row, err := methods.Get(r.ctx, domain.UserID(f.target), kind)
				require.NoError(t, err)
				require.Equal(t, domain.LoginMethodStateActive, row.State)
			}
			var unchanged bool
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
                (SELECT count(*)=2 AND bool_and(NOT done) FROM kaname.operations WHERE id=ANY($2::text[]))
                AND NOT EXISTS (SELECT FROM kaname.user_token_revocations WHERE user_id=$1)
                AND NOT EXISTS (SELECT FROM kaname.minted_token_revocations WHERE subject=$1)
                AND NOT EXISTS (SELECT FROM kaname.audit_outbox WHERE event_type='iam.user.second_factor_reset' AND event_payload->>'user_id'=$1)`,
				f.target, []string{userOp.ID, machineOp.ID}).Scan(&unchanged))
			require.True(t, unchanged)
		})
	}
}

func resetSecondFactorPending(t *testing.T, r protocolRig, target string, actor operations.Principal) operations.Operation {
	t.Helper()
	ctx := operations.WithPrincipal(r.ctx, actor)
	op, err := operations.NewFromContext(ctx, domain.PrefixOperationIAM, "Reset second factor of user "+target,
		&iamv1.ResetSecondFactorMetadata{UserId: target, AccountId: r.b})
	require.NoError(t, err)
	require.NoError(t, operations.NewRepo(r.admin, "kaname").Create(ctx, op))
	return op
}

func resetSecondFactorEnter(t *testing.T, r protocolRig, full bool, kind kaname.AuthorityOperation) (pgx.Tx, string, time.Time) {
	t.Helper()
	tx, err := r.admin.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	var at time.Time
	if full {
		id := r.bundle.Identity()
		require.NoError(t, tx.QueryRow(r.ctx, `SELECT kaname.authority_protocol_enter_typed_v3('global',ARRAY[]::text[],'[]'::jsonb,$1,$2,$3,$4,'participant')`,
			string(kind), id.ModelID, id.CatalogID, id.ProjectorVersion).Scan(&at))
	} else {
		at = r.enter(t, tx, kaname.AuthorityWriteIntent{
			Plan: kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal}, Kind: kind, Bundle: r.bundle,
		}, "participant")
	}
	var nonce string
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT kaname.authority_protocol_attestation()->>'nonce'`).Scan(&nonce))
	return tx, nonce, at
}

func resetSecondFactorPreflightError(t *testing.T, err error, constraint string) {
	t.Helper()
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "42501", pgErr.Code)
	require.Equal(t, constraint, pgErr.ConstraintName)
}
