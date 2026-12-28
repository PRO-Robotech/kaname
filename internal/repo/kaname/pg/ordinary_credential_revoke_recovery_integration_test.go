// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_keys"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/sa_keys"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user_tokens"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/webauthnverify"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type ordinaryCredentialRevokeCase struct {
	table, id, resource, auditEvent, auditField string
	execute                                     func(*testing.T, *pgxpool.Pool, operations.Repo) func(context.Context) (*operations.Operation, error)
	receipt                                     func(time.Time) proto.Message
}

// CVR-01, CVR-05 and F7-25 have typed successful responses. Stop the
// effect writer at the COMMIT reply and read the exact terminal from another
// runtime pool while that writer cannot yet finish its callback.
func TestOrdinaryCredentialRevokeRetainsReceiptAfterCommitReplyLoss(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	r := writerProtocolRig(t)
	setOperationRecoveryGate(t, r.ctx, r.admin, false)
	var version int
	require.NoError(t, r.runtime.QueryRow(r.ctx, "SELECT current_setting('server_version_num')::int").Scan(&version))
	require.Equal(t, 16, version/10000)

	user, sva, _ := credQuotaFixture(t, r.ctx, r.admin, "ordinary-revoke")
	_, err := r.admin.Exec(r.ctx, "UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1", user)
	require.NoError(t, err)
	forwarded, session := forwardedOperationLoginACR(t, r.ctx, r.admin, user, "cr08", "2")
	caller := edgecredential.From(forwarded)

	token := ids.NewID(domain.PrefixUserOAuthClient)
	require.NoError(t, insertUserCredentialOn(r.ctx, r.admin, user, "KEYPAIR", false, token))
	require.NoError(t, insertSACredential(r.ctx, r.admin, sva, user, "KEYPAIR"))
	var saKey string
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT id FROM kaname.service_account_oauth_clients WHERE sva_id=$1", sva).Scan(&saKey))

	akCeiling(t, r.admin, 2)
	akRepo := pg.NewAccessKeyRepo(r.admin)
	accessKey := akInsert(t, akRepo, akKey(domain.UserID(user), "ordinary-revoke-target"))
	keptAccessKey := akInsert(t, akRepo, akKey(domain.UserID(user), "ordinary-revoke-kept"))

	// This pool reads the committed operation independently of both the
	// callback's connection and the repository that dispatched it.
	observerPool := openSecretSweepReplica(t, r.runtime.Config())
	observer := operationRecoveryRepo(t, observerPool)
	dispatcher := operationRecoveryRepo(t, r.runtime)

	t.Run("user_token", func(t *testing.T) {
		testOrdinaryCredentialRevokeReceipt(t, caller, r, observer, dispatcher, ordinaryCredentialRevokeCase{
			table: "user_oauth_clients", id: token, resource: "UserToken", auditEvent: "iam.user_token.revoked", auditField: "token_id",
			execute: func(_ *testing.T, pool *pgxpool.Pool, ops operations.Repo) func(context.Context) (*operations.Operation, error) {
				uc := user_tokens.NewRevokeUserTokenUseCase(pg.NewUserOAuthClientRepo(pool), pg.NewPoolTxBeginner(pool), ops).
					WithAuditEmitter(pg.NewAuditOutboxEmitter(pool))
				return func(ctx context.Context) (*operations.Operation, error) {
					return uc.Execute(ctx, user_tokens.RevokeInput{UserID: domain.UserID(user), TokenID: domain.UserOAuthClientID(token)})
				}
			},
			receipt: func(at time.Time) proto.Message {
				return &iamv1.RevokeUserTokenResponse{TokenId: token, RevokedAt: timestamppb.New(at)}
			},
		})
	})
	t.Run("sa_key", func(t *testing.T) {
		testOrdinaryCredentialRevokeReceipt(t, caller, r, observer, dispatcher, ordinaryCredentialRevokeCase{
			table: "service_account_oauth_clients", id: saKey, resource: "SAKey", auditEvent: "iam.sa_key.revoked", auditField: "key_id",
			execute: func(_ *testing.T, pool *pgxpool.Pool, ops operations.Repo) func(context.Context) (*operations.Operation, error) {
				uc := sa_keys.NewRevokeSAKeyUseCase(pg.NewSAOAuthClientRepo(pool), pg.NewPoolTxBeginner(pool), ops).
					WithAuditEmitter(pg.NewAuditOutboxEmitter(pool))
				return func(ctx context.Context) (*operations.Operation, error) {
					return uc.Execute(ctx, sa_keys.RevokeInput{ServiceAccountID: domain.ServiceAccountID(sva), KeyID: domain.SAOAuthClientID(saKey)})
				}
			},
			receipt: func(at time.Time) proto.Message {
				return &iamv1.RevokeSAKeyResponse{KeyId: saKey, RevokedAt: timestamppb.New(at)}
			},
		})
	})
	t.Run("access_key", func(t *testing.T) {
		testOrdinaryCredentialRevokeReceipt(t, caller, r, observer, dispatcher, ordinaryCredentialRevokeCase{
			table: "user_access_keys", id: string(accessKey.ID), resource: "AccessKey", auditEvent: access_keys.AuditAccessKeyRevoked, auditField: "access_key_id",
			execute: func(t *testing.T, pool *pgxpool.Pool, ops operations.Repo) func(context.Context) (*operations.Operation, error) {
				uc, err := access_keys.NewRevokeUseCase(access_keys.Deps{
					Store: pg.NewAccessKeyRepo(pool), Freshness: pg.NewHumanSessionFreshness(pool),
					Methods: pg.NewLoginMethodRepo(pool), FreshnessWindow: 15 * time.Minute,
					Binding: webauthnverify.Binding{
						RPID: accessKeyFixtureRP, Origins: []string{accessKeyFixtureOrigin}, Algorithms: []webauthnverify.Algorithm{webauthnverify.AlgES256},
					},
				}, ops)
				require.NoError(t, err)
				return func(ctx context.Context) (*operations.Operation, error) {
					return uc.Execute(ctx, access_keys.RevokeInput{
						UserID: domain.UserID(user), Actor: domain.UserID(user), AccessKeyID: string(accessKey.ID), ActingSession: session.ID,
					})
				}
			},
			receipt: func(time.Time) proto.Message {
				return &iamv1.RevokeAccessKeyResponse{AccessKeyId: string(accessKey.ID)}
			},
		})
		_, found, err := pg.NewAccessKeyRepo(observerPool).KeyOwnedByID(r.ctx, domain.UserID(user), keptAccessKey.ID)
		require.NoError(t, err)
		require.True(t, found)
	})
}

func testOrdinaryCredentialRevokeReceipt(t *testing.T, caller context.Context, r protocolRig, observer, dispatcher *pg.OperationRepo, test ordinaryCredentialRevokeCase) {
	t.Helper()
	ctx, cancel := context.WithTimeout(caller, 12*time.Second)
	defer cancel()
	table := pgx.Identifier{"kaname", test.table}.Sanitize()
	credentialExists := func() bool {
		var exists bool
		require.NoError(t, r.admin.QueryRow(ctx, "SELECT EXISTS (SELECT FROM ONLY "+table+" WHERE id=$1)", test.id).Scan(&exists))
		return exists
	}
	require.True(t, credentialExists())

	writerPool, fault := newCredentialReceiptPool(t, ctx, r.runtime)
	defer fault.proceed()
	defer fault.release()
	revoke := test.execute(t, writerPool, dispatcher)
	op, err := revoke(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, op.ID)
	fault.beforeCommit(t, op.ID)
	require.True(t, credentialExists(), "the deletion cannot be visible before COMMIT")
	fault.withholdReply(t)
	require.Eventually(t, func() bool {
		current, err := observer.Get(ctx, op.ID)
		return err == nil && current.Done
	}, 4*time.Second, 10*time.Millisecond, "the other replica must see the terminal before the writer receives a COMMIT reply")

	var auditAt time.Time
	var auditCount int
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(*) FROM ONLY kaname.audit_outbox
		WHERE event_type=$1 AND event_payload->>$2=$3`, test.auditEvent, test.auditField, test.id).Scan(&auditCount))
	require.Equal(t, 1, auditCount)
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT a.created_at
		FROM ONLY kaname.audit_outbox a JOIN ONLY kaname.operations o ON o.id=$1 AND o.xmin=a.xmin
		WHERE a.event_type=$2 AND a.event_payload->>$3=$4 AND o.execution_effect='applied'`,
		op.ID, test.auditEvent, test.auditField, test.id).Scan(&auditAt))
	require.False(t, credentialExists())
	expected := secretSweepMessage(t, test.receipt(auditAt.UTC().Truncate(time.Second)))
	requireReceipt := func() {
		stored, err := observer.Get(ctx, op.ID)
		require.NoError(t, err)
		require.True(t, stored.Done)
		require.Nil(t, stored.Error)
		require.True(t, proto.Equal(op.Metadata, stored.Metadata))
		require.Equal(t, expected.TypeUrl, stored.Response.GetTypeUrl())
		require.Equal(t, expected.Value, stored.Response.GetValue())
	}
	requireReceipt()

	fault.loseReply(t)
	repeat, err := test.execute(t, r.runtime, dispatcher)(ctx)
	require.Nil(t, repeat)
	require.Equal(t, status.New(codes.NotFound, test.resource+" "+test.id+" not found").Proto(), status.Convert(err).Proto())
	requireReceipt()
	require.False(t, credentialExists())

	var admissions int
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM ONLY kaname.operations WHERE metadata_type=$1 AND metadata_data=$2),
		(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type=$3 AND event_payload->>$4=$5)`,
		op.Metadata.TypeUrl, op.Metadata.Value, test.auditEvent, test.auditField, test.id).Scan(&admissions, &auditCount))
	require.Equal(t, [2]int{1, 1}, [2]int{admissions, auditCount})
}
