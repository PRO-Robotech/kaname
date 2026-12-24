// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	sakeys "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/sa_keys"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/clienttokenwire"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/failurewindow"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestOperationTarget_StandingServiceJWTProjectRevocation(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, _ := writerProtocolRigBeforePreparation(t)
	ctx := r.ctx
	seedBasicOwners(t, r.admin)
	const account = "acc0000000000000bat1"
	const owner = "usr0000000000000bat1"
	const machine = "sva0000000000000bat1"
	seedMembership(t, ctx, r.admin, owner, account, "ACTIVE")
	_, err := r.admin.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
		VALUES ('account',$1,'editor','service_account:'||$2),
		       ('iam_service_account',$2,'v_update','user:'||$3) ON CONFLICT DO NOTHING`, account, machine, owner)
	require.NoError(t, err)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	saClients := pg.NewSAOAuthClientRepo(r.runtime)
	revocations := pg.NewMintedTokenRevocationRepo(r.runtime)
	reader, issue := newStandingServiceTestIssuer(t, r, owner, machine, logger)
	bearer, clientID := issue(t)
	siblingBearer, siblingID := issue(t)
	require.NotEqual(t, clientID, siblingID)

	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	gates := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{
		SelfCheck: gates, ObjectDecisions: pg.NewPrimaryAccountDecisions(r.runtime, plans), Logger: logger,
	})
	require.NoError(t, err)
	present, authorize := reader.UnaryOver(nil), door.Unary()
	ops, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	create := func(credential, id string, repo project.Repo, name string) (string, presentedcred.Standing, error) {
		t.Helper()
		handler := project.NewHandler(project.NewCreateProjectUseCase(repo, ops), nil, nil, nil, nil)
		request := &iamv1.CreateProjectRequest{AccountId: account, Name: name}
		info := &grpc.UnaryServerInfo{FullMethod: iamv1.ProjectService_Create_FullMethodName}
		incoming := metadata.NewIncomingContext(ctx, metadata.Pairs(presentedcred.MetadataKey, "Bearer "+credential))
		var admitted presentedcred.Standing
		reply, err := present(incoming, request, info, func(c context.Context, req any) (any, error) {
			p, err := authzguard.RequirePublicPrincipalACR(c, "1")
			require.NoError(t, err)
			require.Equal(t, "service_account", p.Type)
			require.Equal(t, machine, p.ID)
			var ok bool
			admitted, ok = presentedcred.VerifiedStanding(c, p)
			require.True(t, ok)
			require.False(t, admitted.Basic)
			require.Equal(t, id, admitted.ClientID)
			require.NotEmpty(t, admitted.Issuance)
			require.Positive(t, admitted.IssuedAt)
			require.Greater(t, admitted.ExpiresAt, admitted.IssuedAt)
			return authorize(c, req, info, func(c context.Context, _ any) (any, error) {
				return handler.Create(c, request)
			})
		})
		if err != nil {
			return "", admitted, err
		}
		return reply.(*operationpb.Operation).GetId(), admitted, nil
	}
	success := func(id, name string) string {
		t.Helper()
		done := awaitDelegatedOperation(t, ctx, ops, id)
		require.Nil(t, done.Error)
		require.NotNil(t, done.Response)
		var project iamv1.Project
		require.NoError(t, done.Response.UnmarshalTo(&project))
		require.NotEmpty(t, project.GetId())
		require.Equal(t, account, project.GetAccountId())
		require.Equal(t, name, project.GetName())
		var exists bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT EXISTS (SELECT FROM ONLY kaname.projects
			WHERE id=$1 AND account_id=$2 AND name=$3)`, project.GetId(), account, name).Scan(&exists))
		require.True(t, exists)
		return project.GetId()
	}

	first, firstLogin, err := create(bearer, clientID, r.repo, "jwt-before-revocation")
	require.NoError(t, err)
	require.NotEmpty(t, first)
	success(first, "jwt-before-revocation")
	barrier := &pausedProjectWriter{Repository: r.repo, entered: make(chan struct{}), resume: make(chan struct{})}
	release := sync.OnceFunc(func() { close(barrier.resume) })
	defer release()
	pending, pendingLogin, err := create(bearer, clientID, barrier, "jwt-deferred")
	require.NoError(t, err)
	require.NotEmpty(t, pending)
	require.Equal(t, firstLogin, pendingLogin)
	select {
	case <-barrier.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("Project.Create worker never reached the writer")
	}
	var projectID string
	var confirmed, session, bound, unconsumed bool
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT a.target_id, a.execution_standing IS NOT NULL,
		a.execution_login IS NOT NULL, a.target_generation IS NOT NULL, a.write_proof IS NOT NULL
		FROM ONLY kaname.operation_admissions a
		JOIN ONLY kaname.operations o ON o.id=a.operation_id AND NOT o.done
		WHERE a.operation_id=$1 AND a.account_id=$2 AND a.principal_type='service_account' AND a.principal_id=$3
		AND a.target_type='iam.project'`, pending, account, machine).Scan(&projectID, &confirmed, &session, &bound, &unconsumed))
	require.NotEmpty(t, projectID)
	require.True(t, confirmed)
	require.False(t, session || bound)
	require.True(t, unconsumed)
	before := standingProjectEffects(t, r, projectID)

	lmTOTP(t, pg.NewLoginMethodRepo(r.admin), owner, "synthetic-standing-revoke-factor", domain.LoginMethodStateActive)
	revokeSession := hsSession(owner, ceremonyPad("sajwt"), time.Now().UTC().Add(-time.Minute))
	revokeSession.OperationScope = domain.OperationScope{AccountID: account}
	revokeSession.AssuranceLevel = "2"
	revokeSession.PresentedMethods = []string{"password", "totp"}
	revokeCtx := edgecredential.From(forwardCreationSession(t, ctx, r.admin, revokeSession, "2"))
	operator, err := authzguard.RequirePublicPrincipalACR(revokeCtx, "2")
	require.NoError(t, err)
	require.Equal(t, owner, operator.ID)
	revoke := sakeys.NewRevokeSAKeyUseCase(saClients, pg.NewPoolTxBeginner(r.runtime), ops).
		WithLogger(logger).WithAuditEmitter(pg.NewAuditOutboxEmitter(r.runtime))
	revokeHandler := sakeys.NewHandler(nil, revoke, nil)
	revokeRequest := &iamv1.RevokeSAKeyRequest{ServiceAccountId: machine, KeyId: clientID}
	revokeReply, err := authorize(revokeCtx, revokeRequest, &grpc.UnaryServerInfo{FullMethod: iamv1.SAKeyService_Revoke_FullMethodName},
		func(c context.Context, _ any) (any, error) { return revokeHandler.Revoke(c, revokeRequest) })
	require.NoError(t, err)
	revokeOp := revokeReply.(*operationpb.Operation).GetId()
	require.NotEmpty(t, revokeOp)
	// The Create worker is still waiting. Poll only the revocation operation.
	revoked := awaitDelegatedOperation(t, ctx, ops, revokeOp)
	require.Nil(t, revoked.Error)
	require.NotNil(t, revoked.Response)
	var removal iamv1.RevokeSAKeyResponse
	require.NoError(t, revoked.Response.UnmarshalTo(&removal))
	require.Equal(t, clientID, removal.GetKeyId())
	cutoff, found, err := revocations.RevokedBefore(ctx, clientID)
	require.NoError(t, err)
	require.True(t, found)
	require.GreaterOrEqual(t, cutoff.Unix(), pendingLogin.IssuedAt)
	stillPending, err := ops.Get(ctx, pending)
	require.NoError(t, err)
	require.False(t, stillPending.Done)
	release()

	denied := awaitDelegatedOperation(t, ctx, ops, pending)
	require.NotNil(t, denied.Error)
	require.Equal(t, codes.PermissionDenied, status.FromProto(denied.Error).Code())
	require.Nil(t, denied.Response)
	require.Equal(t, before, standingProjectEffects(t, r, projectID))
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT target_generation IS NOT NULL, write_proof IS NOT NULL
		FROM ONLY kaname.operation_admissions WHERE operation_id=$1`, pending).Scan(&bound, &unconsumed))
	require.False(t, bound)
	require.True(t, unconsumed)
	_, _, err = create(bearer, clientID, r.repo, "jwt-deferred")
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	allowed, independent, err := create(siblingBearer, siblingID, r.repo, "jwt-deferred")
	require.NoError(t, err)
	require.NotEmpty(t, allowed)
	require.NotEqual(t, pendingLogin.Issuance, independent.Issuance)
	require.NotEqual(t, projectID, success(allowed, "jwt-deferred"))
}

func newStandingServiceTestIssuer(t *testing.T, r protocolRig, owner, machine string, logger *slog.Logger) (*presentedcred.Reader, func(*testing.T) (string, string)) {
	t.Helper()
	issuerKeys := newIssuanceRig(t, r.runtime).keys
	signer, err := tokensigner.New(tokensigner.Config{
		Issuer: ctIssuer, Clock: pg.NewSharedClock(r.runtime), MaxTokenTTL: tokenpolicy.MaxTokenTTL,
	}, issuerKeys)
	require.NoError(t, err)
	saClients := pg.NewSAOAuthClientRepo(r.runtime)
	claims := service.NewTokenEnrichmentService(service.TokenEnrichmentConfig{Domain: "kacho.local"}).
		WithSAPort(&ctSAAdapter{saClients: saClients}).
		WithOwnClientPort(&ctOwnAdapter{saClients: saClients})
	endpoint, err := clienttokenwire.FromPool(r.runtime, clienttokenwire.BuildConfig{
		Logger: logger, ExpectedAudience: ctIssuer,
		AssertionLifetimeCeiling: tokenpolicy.MaxAssertionLifetime,
		FederatedLifetimeCeiling: tokenpolicy.MaxFederatedAssertionLifetime,
		Clock:                    time.Now,
		ClockSkew:                tokenpolicy.ClockSkew,
		AllowedAudiences:         []string{presentedAudience},
		DefaultAudience:          presentedAudience,
		TokenTTL:                 assertionTokenTTL,
		BodyCeiling:              64 << 10,
		PeerTimeout:              3 * time.Second,
		ExchangesPerClientPerSec: 8,
		InFlightCeiling:          8,
		FailedProofsPerSource:    failurewindow.MaxStoredFailures,
		FailedProofWindow:        time.Minute,
		Source:                   func(*http.Request) string { return "standing-service-jwt-test" },
	}, signer, claims)
	require.NoError(t, err)
	fixture := assertionFixture{pool: r.admin, user: owner, sva: machine}
	issue := func(t *testing.T) (string, string) {
		t.Helper()
		id := ids.NewID(domain.PrefixSAOAuthClient)
		key := ctNewKey(t)
		fixture.seedSAClient(t, id, key.publicPEM, tokenpolicy.AlgES256)
		code, body := ctPost(t, endpoint, ctAssertion(t, key, id, "proof-"+id, time.Now().UTC()))
		require.Equal(t, http.StatusOK, code)
		bearer, _ := body["access_token"].(string)
		require.True(t, bearer != "", "the SA assertion must produce a bearer")
		return bearer, id
	}
	revocations := pg.NewMintedTokenRevocationRepo(r.runtime)
	reader, err := presentedcred.New(presentedcred.Config{
		Issuer: ctIssuer, Audience: presentedAudience, AllowedAlgorithms: []string{tokenpolicy.AlgES256},
		Keys: issuerKeys, Revocations: revocations, RevocationCacheTTL: time.Minute, Logger: logger,
	})
	require.NoError(t, err)
	return reader, issue
}
