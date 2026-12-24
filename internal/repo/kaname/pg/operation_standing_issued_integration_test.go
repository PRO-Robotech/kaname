// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	usertokens "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user_tokens"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
)

func TestOperationTarget_StandingUserTokenProjectCreate(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	userID, accountID := kac127SeedUserAndAccount(t, ctx, pool, "standpr")
	f := assertionFixture{pool: pool, user: userID, account: accountID}
	storage := pg.New(pool, nil)
	setup, err := storage.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = setup.Rollback(ctx) }()
	require.NoError(t, setup.EmitFGARelationWrite(ctx, []service.RelationTuple{{
		User: "user:" + userID, Relation: "owner", Object: "account:" + accountID,
	}}))
	require.NoError(t, setup.Commit(ctx))
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	gate, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{
		SelfCheck:       authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(pool, plans), personmarks.New(pool)),
		ObjectDecisions: pg.NewPrimaryAccountDecisions(pool, plans),
	})
	require.NoError(t, err)
	authorize := gate.Unary()

	inner := operations.NewRepo(pool, "kaname")
	ops, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(inner))
	require.NoError(t, err)
	users := pg.NewUserOAuthClientRepo(pool)
	owner := domain.UserID(userID)
	sessions := pg.NewHumanSessionRepo(pool)
	revocations := pg.NewSessionRevocationsAdapter(pool)
	for _, tc := range []struct {
		name   string
		revoke func(*testing.T, presentedcred.Standing)
	}{
		{
			name: "revoked-issuance",
			revoke: func(t *testing.T, login presentedcred.Standing) {
				_, err := pg.NewSessionRevocationRepo(pool).RevokeWithAdmin(ctx, domain.SessionRevocation{
					UserID: owner, TokenJTI: login.Issuance, TTLExpiresAt: time.Unix(login.ExpiresAt, 0), Reason: "logout",
				}, owner)
				require.NoError(t, err)
				exists, err := users.ExistsOwnedByID(ctx, owner, domain.UserOAuthClientID(login.ClientID))
				require.NoError(t, err)
				require.True(t, exists, "revoking an issuance must leave its key registered")
			},
		},
		{
			name: "revoked-client",
			revoke: func(t *testing.T, login presentedcred.Standing) {
				revoke := usertokens.NewRevokeUserTokenUseCase(users, pg.NewPoolTxBeginner(pool), inner)
				op, err := revoke.Execute(operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: userID}),
					usertokens.RevokeInput{UserID: owner, TokenID: domain.UserOAuthClientID(login.ClientID)})
				require.NoError(t, err)
				// Project.Create deliberately holds the shared worker queue.
				// Observe this revocation alone, then drain both after release.
				require.Nil(t, awaitDelegatedOperation(t, ctx, inner, op.ID).Error)
			},
		},
		{name: "independent-live-issuance"},
		{
			name: "actor-cutoff",
			revoke: func(t *testing.T, login presentedcred.Standing) {
				at, err := pg.NewSharedClock(pool).Now(ctx)
				require.NoError(t, err)
				require.GreaterOrEqual(t, at.Unix(), login.IssuedAt)
				require.NoError(t, revocations.RevokeAllUserTokensTx(ctx, owner, at, "logout", owner))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := ctNewKey(t)
			clientID := domain.NewKac127ID(domain.PrefixUserOAuthClient)
			f.seedUserClient(t, clientID, key.publicPEM, tokenpolicy.AlgES256, nil)
			bearer, reader, _ := personalTokenReadBearer(t, f, users, key, clientID)
			authn := reader.UnaryOver(grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders()))
			barrier := &pausedProjectWriter{Repository: storage, entered: make(chan struct{}), resume: make(chan struct{})}
			release := sync.OnceFunc(func() { close(barrier.resume) })
			defer release()
			handler := projectapp.NewHandler(projectapp.NewCreateProjectUseCase(barrier, ops), nil, nil, nil, nil)
			request := &iamv1.CreateProjectRequest{AccountId: accountID, Name: "standing-" + tc.name}
			info := &grpc.UnaryServerInfo{FullMethod: iamv1.ProjectService_Create_FullMethodName}
			direct := metadata.NewIncomingContext(ctx, metadata.Pairs(presentedcred.MetadataKey, "Bearer "+bearer))
			var operationID string
			var login presentedcred.Standing
			_, err := authn(direct, request, info, func(ctx context.Context, req any) (any, error) {
				principal, ok := authzguard.VerifiedPublicPrincipal(ctx)
				require.True(t, ok)
				require.Equal(t, "user", principal.Type)
				require.Equal(t, userID, principal.ID)
				_, sid := callerorigin.SessionIDFrom(ctx)
				require.False(t, sid)
				login, ok = presentedcred.VerifiedStanding(ctx, principal)
				require.True(t, ok)
				require.Equal(t, clientID, login.ClientID)
				require.NotEmpty(t, login.Issuance)
				return authorize(ctx, req, info, func(ctx context.Context, _ any) (any, error) {
					op, err := handler.Create(ctx, request)
					operationID = op.GetId()
					return op, err
				})
			})
			require.NoError(t, err)
			require.NotEmpty(t, operationID)
			select {
			case <-barrier.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("Project.Create worker did not reach its writer")
			}
			pending, err := ops.Get(ctx, operationID)
			require.NoError(t, err)
			require.False(t, pending.Done)
			var command iamv1.CreateProjectMetadata
			require.NoError(t, pending.Metadata.UnmarshalTo(&command))
			require.Equal(t, accountID, command.GetAccountId())
			require.NotEmpty(t, command.GetProjectId())
			var standing, session, bound, unconsumed bool
			require.NoError(t, pool.QueryRow(ctx, `SELECT execution_standing IS NOT NULL, execution_login IS NOT NULL,
 target_generation IS NOT NULL, write_proof IS NOT NULL
 FROM ONLY kaname.operation_admissions WHERE operation_id=$1 AND account_id=$2 AND target_id=$3`,
				operationID, accountID, command.GetProjectId()).Scan(&standing, &session, &bound, &unconsumed))
			require.True(t, standing)
			require.False(t, session)
			require.False(t, bound)
			require.True(t, unconsumed)
			valid, known, err := sessions.PersonalTokenLogin(ctx, owner, login.Issuance)
			require.NoError(t, err)
			require.True(t, known && valid)

			// A fresh issuance can be used until, but not at, its signed
			// deadline. Check both instants with the same primary source.
			var beforeExpiry, atExpiry bool
			require.NoError(t, pool.QueryRow(ctx, `WITH credential AS (
 SELECT jsonb_build_object('client',$1::text,'issuance',$2::text,'issued',$3::bigint,
    'expires',$4::bigint,'basic',false,'nonce','boundary') AS proof, to_timestamp($4::bigint) AS deadline
 ), checks AS (
 SELECT t.instant, kaname.operation_standing_stamp(a.operation_id,a.principal_type,a.principal_id,
   a.account_id,a.target_type,a.target_id,a.metadata_type,o.metadata_data,c.proof,t.instant) IS NOT NULL AS live
 FROM ONLY kaname.operation_admissions a JOIN ONLY kaname.operations o ON o.id=a.operation_id
 CROSS JOIN credential c CROSS JOIN LATERAL (VALUES(c.deadline-interval '1 microsecond'),(c.deadline)) t(instant)
 WHERE a.operation_id=$5)
 SELECT (array_agg(live ORDER BY instant))[1],(array_agg(live ORDER BY instant))[2] FROM checks`,
				login.ClientID, login.Issuance, login.IssuedAt, login.ExpiresAt, operationID).Scan(&beforeExpiry, &atExpiry))
			require.True(t, beforeExpiry)
			require.False(t, atExpiry)

			if tc.revoke != nil {
				tc.revoke(t, login)
				valid, _, err := sessions.PersonalTokenLogin(ctx, owner, login.Issuance)
				require.NoError(t, err)
				require.False(t, valid)
			}
			release()
			done := awaitOperation(t, ctx, ops, operationID)
			require.True(t, done.Done)
			projectID := command.GetProjectId()
			var created bool
			require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.projects WHERE id=$2 AND account_id=$3),
 target_generation IS NOT NULL, write_proof IS NOT NULL
 FROM ONLY kaname.operation_admissions WHERE operation_id=$1`, operationID, projectID, accountID).
				Scan(&created, &bound, &unconsumed))
			if tc.revoke == nil {
				require.Nil(t, done.Error)
				require.NotNil(t, done.Response)
				var result iamv1.Project
				require.NoError(t, done.Response.UnmarshalTo(&result))
				require.Equal(t, projectID, result.GetId())
				require.Equal(t, accountID, result.GetAccountId())
				require.True(t, created && bound)
				require.False(t, unconsumed)
				return
			}
			require.EqualValues(t, codes.PermissionDenied, done.Error.GetCode())
			require.Nil(t, done.Response)
			require.False(t, created || bound)
			require.True(t, unconsumed)
			var effects int
			require.NoError(t, pool.QueryRow(ctx, `SELECT
   (SELECT count(*) FROM ONLY kaname.projects WHERE id=$1)
 + (SELECT count(*) FROM ONLY kaname.operation_live_instances WHERE object_type='iam.project' AND object_id=$1)
 + (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_payload->>'resource_id'=$1)
 + (SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_id=$1)
 + (SELECT count(*) FROM ONLY kaname.fga_outbox WHERE payload->>'object'='project:'||$1)
 + (SELECT count(*) FROM ONLY kaname.relation_fact WHERE object_type='project' AND object_id=$1)
 + (SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='project' AND resource_id=$1)`,
				projectID).Scan(&effects))
			require.Zero(t, effects, "a refused Create must leave no project, generation, facts or queued effects")
		})
	}
}
