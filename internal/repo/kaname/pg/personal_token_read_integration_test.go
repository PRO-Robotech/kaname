// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	usertokens "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user_tokens"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/clienttokenwire"
	"github.com/PRO-Robotech/kaname/internal/domain"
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
	"google.golang.org/protobuf/proto"
)

func TestPersonalTokenProjectReadAcrossPublicOrigins(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := t.Context()
	f := newAssertionFixture(t)
	const tokenID = "uocctnr0000000000003"
	key := ctNewKey(t)
	f.seedUserClient(t, tokenID, key.publicPEM, tokenpolicy.AlgES256, nil)
	users := pg.NewUserOAuthClientRepo(f.pool)
	bearer, reader, expireVerdict := personalTokenReadBearer(t, f, users, key, tokenID)

	repo := pg.New(f.pool, nil)
	// Exercise relation-based access independently from the account owner's
	// structural visibility of all projects in their own account.
	owner := lmPeople(t, f.pool, "pstr", 1)[0]
	var account domain.AccountID
	require.NoError(t, f.pool.QueryRow(ctx, "SELECT id FROM kaname.accounts WHERE owner_user_id=$1", string(owner)).Scan(&account))
	require.NotEqual(t, f.account, string(account))
	first := seedProject(t, ctx, repo, account, "personal-token-first")
	hidden := seedProject(t, ctx, repo, account, "personal-token-hidden")
	second := seedProject(t, ctx, repo, account, "personal-token-second")
	for _, target := range []domain.ProjectID{first.ID, second.ID} {
		insertAB(t, ctx, repo, domain.AccessBinding{SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(f.user),
			RoleID: domain.SystemViewerRoleID, ResourceType: "project", ResourceID: string(target)})
		_, err := f.pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 VALUES ('project',$1,'v_get',$2)`, string(target), "user:"+f.user)
		require.NoError(t, err)
	}
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	decisions := pg.NewPrimaryAccountDecisions(f.pool, plans)
	views := decisions.PublicViews(repo)
	handler := projectapp.NewHandler(nil, nil, nil,
		projectapp.NewGetProjectUseCase(views).WithRelationStore(unusedPageRelations{t}),
		projectapp.NewListProjectsUseCase(views).WithRelationStore(unusedPageRelations{t}))
	checker := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(f.pool, plans), personmarks.New(f.pool))
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: checker, ObjectDecisions: decisions})
	require.NoError(t, err)
	gate := door.Unary()
	get := func(ctx context.Context, req any) (any, error) {
		return handler.Get(ctx, req.(*iamv1.GetProjectRequest))
	}
	list := func(ctx context.Context, req any) (any, error) {
		return handler.List(ctx, req.(*iamv1.ListProjectsRequest))
	}
	direct := metadata.NewIncomingContext(ctx, metadata.Pairs(presentedcred.MetadataKey, "Bearer "+bearer))
	identity := reader.UnaryOver(grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders()))
	callDirect := func(method string, req any, serve grpc.UnaryHandler) (any, error) {
		info := &grpc.UnaryServerInfo{FullMethod: method}
		return identity(direct, req, info, func(ctx context.Context, req any) (any, error) {
			return gate(ctx, req, info, serve)
		})
	}
	const getMethod = iamv1.ProjectService_Get_FullMethodName
	const listMethod = iamv1.ProjectService_List_FullMethodName
	getFirst := &iamv1.GetProjectRequest{ProjectId: string(first.ID)}
	got, err := callDirect(getMethod, getFirst, get)
	require.NoError(t, err)
	require.Equal(t, string(first.ID), got.(*iamv1.Project).GetId())
	_, err = callDirect(getMethod, &iamv1.GetProjectRequest{ProjectId: string(hidden.ID)}, get)
	require.Equal(t, codes.NotFound, status.Code(err))

	// Obtain the wire issuance from the verified credential on the direct path.
	var jti string
	var verified context.Context
	pageRequest := &iamv1.ListProjectsRequest{AccountId: string(account), PageSize: 1}
	result, err := callDirect(listMethod, pageRequest, func(ctx context.Context, req any) (any, error) {
		verified = ctx
		var present bool
		jti, present = callerorigin.CredentialIDFrom(ctx)
		require.True(t, present)
		_, hasSession := callerorigin.SessionIDFrom(ctx)
		require.False(t, hasSession)
		return list(ctx, req)
	})
	require.NoError(t, err)
	firstPage := result.(*iamv1.ListProjectsResponse)
	require.Len(t, firstPage.GetProjects(), 1)
	require.True(t, proto.Equal(got.(*iamv1.Project), firstPage.GetProjects()[0]))
	require.NotEmpty(t, firstPage.GetNextPageToken())
	require.NotEmpty(t, jti)

	forwarded := metadata.NewIncomingContext(ctx, metadata.Pairs(
		principalwire.MetaPrincipalType, "user",
		principalwire.MetaPrincipalID, f.user,
		principalwire.MetaTokenJti, jti,
	))
	callForwarded := func(method string, req any, serve grpc.UnaryHandler) any {
		info := &grpc.UnaryServerInfo{FullMethod: method}
		return callForwardedProjectRead(t, forwarded, method, req, func(ctx context.Context, req any) (any, error) {
			return gate(ctx, req, info, serve)
		})
	}
	forwardedFirst := callForwarded(getMethod, getFirst, get).(*iamv1.Project)
	require.True(t, proto.Equal(got.(*iamv1.Project), forwardedFirst))
	continuation := &iamv1.ListProjectsRequest{AccountId: string(account), PageSize: 1, PageToken: firstPage.GetNextPageToken()}
	secondPage := callForwarded(listMethod, continuation, list).(*iamv1.ListProjectsResponse)
	require.Len(t, secondPage.GetProjects(), 1)
	require.Equal(t, string(second.ID), secondPage.GetProjects()[0].GetId())
	require.Empty(t, secondPage.GetNextPageToken())

	ops := operations.NewRepo(f.pool, "kaname")
	revoke := usertokens.NewRevokeUserTokenUseCase(users, pg.NewPoolTxBeginner(f.pool), ops)
	revocation, err := revoke.Execute(operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: f.user}),
		usertokens.RevokeInput{UserID: domain.UserID(f.user), TokenID: domain.UserOAuthClientID(tokenID)})
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, ctx, ops, revocation.ID).Error)
	revokedPage := callForwarded(listMethod, continuation, list).(*iamv1.ListProjectsResponse)
	require.Empty(t, revokedPage.GetProjects())
	require.Empty(t, revokedPage.GetNextPageToken())
	// The verification completed before revoke, but authorization must
	// still use the current primary snapshot, including on the direct path.
	stale, err := handler.List(verified, continuation)
	require.NoError(t, err)
	require.Empty(t, stale.GetProjects())
	require.Empty(t, stale.GetNextPageToken())
	expireVerdict()
	result, err = callDirect(getMethod, getFirst, get)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	require.Nil(t, result)
}

func personalTokenReadBearer(t *testing.T, f assertionFixture, users *pg.UserOAuthClientRepo, key ctClientKey, tokenID string) (string, *presentedcred.Reader, func()) {
	t.Helper()
	keys := ctBuildWithClock(t, f, time.Now).keys
	signer, err := tokensigner.New(tokensigner.Config{
		Issuer: ctIssuer, Clock: pg.NewSharedClock(f.pool), MaxTokenTTL: tokenpolicy.MaxTokenTTL,
	}, keys)
	require.NoError(t, err)
	claims := service.NewTokenEnrichmentService(service.TokenEnrichmentConfig{Domain: "kacho.local"}).
		WithUserTokenPort(&ctUserAdapter{users: pg.NewUserPoolRepo(f.pool)}).
		WithOwnClientPort(&ctOwnAdapter{userClients: users})
	endpoint, err := clienttokenwire.FromPool(f.pool, clienttokenwire.BuildConfig{
		ExpectedAudience:         ctIssuer,
		AssertionLifetimeCeiling: tokenpolicy.MaxAssertionLifetime,
		FederatedLifetimeCeiling: tokenpolicy.MaxFederatedAssertionLifetime,
		ClockSkew:                tokenpolicy.ClockSkew,
		Clock:                    time.Now,
		AllowedAudiences:         []string{ctAudience},
		DefaultAudience:          ctAudience,
		PersonalTokenAudience:    ctAudience,
		TokenTTL:                 15 * time.Minute,
		BodyCeiling:              64 << 10,
		PeerTimeout:              3 * time.Second,
		ExchangesPerClientPerSec: 1 << 20,
		InFlightCeiling:          64,
		FailedProofsPerSource:    failurewindow.MaxStoredFailures,
		FailedProofWindow:        time.Minute,
		Source:                   func(*http.Request) string { return "personal-token-read" },
	}, signer, claims)
	require.NoError(t, err)
	code, body := ctPost(t, endpoint, ctAssertion(t, key, tokenID, "read-"+tokenID, time.Now().UTC()))
	require.Equal(t, http.StatusOK, code)
	bearer, _ := body["access_token"].(string)
	require.NotEmpty(t, bearer)
	const cacheTTL = time.Second
	readAt := time.Now()
	reader, err := presentedcred.New(presentedcred.Config{
		Issuer: ctIssuer, Audience: ctAudience, AllowedAlgorithms: []string{tokenpolicy.AlgES256},
		Keys: keys, Revocations: pg.NewMintedTokenRevocationRepo(f.pool), RevocationCacheTTL: cacheTTL,
		Clock: func() time.Time { return readAt },
	})
	require.NoError(t, err)
	return bearer, reader, func() { readAt = time.Now().Add(2 * cacheTTL) }
}
