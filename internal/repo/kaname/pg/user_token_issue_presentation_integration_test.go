// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type userTokenIssuePresentation struct {
	contour ctContour
	reader  *presentedcred.Reader
	checker authzguard.RelationChecker
}

func newUserTokenIssuePresentation(t *testing.T, r protocolRig, holder, unrelated string) *userTokenIssuePresentation {
	t.Helper()
	// Use the real issuer with the same database as the signed writer. The
	// ordinary reader and native verdict access the data through the runtime.
	contour := ctBuildWithClock(t, assertionFixture{pool: r.admin}, time.Now)
	basic, err := kanamepg.NewBasicCredentialRepo(r.runtime, 3*time.Second)
	require.NoError(t, err)
	reader, err := presentedcred.New(presentedcred.Config{
		BasicCredentials:   basic,
		Issuer:             ctIssuer,
		Audience:           ctAudience,
		AllowedAlgorithms:  []string{tokenpolicy.AlgES256},
		Keys:               contour.keys,
		Revocations:        kanamepg.NewMintedTokenRevocationRepo(r.runtime),
		RevocationCacheTTL: time.Second,
	})
	require.NoError(t, err)
	model, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	checker := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, model), personmarks.New(r.runtime))
	// The extra account grant belongs to the credential's user. Prove the
	// fixture independently of presenting anything to avoid a vacuous probe.
	allowed, err := checker.Check(r.ctx, "user:"+holder, "viewer", "account:"+r.b)
	require.NoError(t, err)
	require.True(t, allowed)
	allowed, err = checker.Check(r.ctx, "user:"+unrelated, "viewer", "account:"+r.b)
	require.NoError(t, err)
	require.False(t, allowed)
	return &userTokenIssuePresentation{contour: contour, reader: reader, checker: checker}
}

// requirePortableHolder starts at the material returned by Issue. Both
// credential kinds must authenticate as the target and reach its foreign
// account grant. A mapping row or a claimed subject alone cannot prove this.
func (p *userTokenIssuePresentation) requirePortableHolder(t *testing.T, r protocolRig, response *iamv1.IssueUserTokenResponse, holder string) {
	t.Helper()
	token := response.GetToken()
	require.NotEmpty(t, token.GetId())
	require.Equal(t, holder, token.GetUserId())
	bearer := response.GetSecret()
	if token.GetCredentialKind() == iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR {
		key, err := jwt.ParseECPrivateKeyFromPEM([]byte(response.GetPrivateKeyPem()))
		require.NoError(t, err)
		now := time.Now().UTC()
		code, body := ctPost(t, p.contour.endpoint, ctAssertion(t, ctClientKey{private: key}, token.GetId(), "issue-"+token.GetId(), now))
		require.Equal(t, http.StatusOK, code)
		bearer, _ = body["access_token"].(string)
		claims := jwt.MapClaims{}
		_, _, err = jwt.NewParser().ParseUnverified(bearer, claims)
		require.NoError(t, err)
		expiry, err := claims.GetExpirationTime()
		require.NoError(t, err)
		require.NotNil(t, expiry)
		require.NotNil(t, token.GetExpiresAt())
		require.False(t, expiry.After(token.GetExpiresAt().AsTime()), "access token outlives the credential")
	} else {
		require.Equal(t, iamv1.CredentialKind_CREDENTIAL_KIND_SECRET, token.GetCredentialKind())
	}
	require.NotEmpty(t, bearer)
	call := metadata.NewIncomingContext(r.ctx, metadata.Pairs(presentedcred.MetadataKey, "Bearer "+bearer))
	_, err := p.reader.UnaryOver(nil)(call, nil, &grpc.UnaryServerInfo{FullMethod: iamv1.AuthorizeService_WhoAmI_FullMethodName},
		func(ctx context.Context, _ any) (any, error) {
			got := operations.PrincipalFromContext(ctx)
			require.Equal(t, "user", got.Type)
			require.Equal(t, holder, got.ID)
			subject, ok := authzguard.PrincipalSubject(ctx)
			require.True(t, ok)
			require.Equal(t, "user:"+holder, subject)
			allowed, checkErr := p.checker.Check(ctx, subject, "viewer", "account:"+r.b)
			require.NoError(t, checkErr)
			require.True(t, allowed, "the credential must reach the target's foreign account")
			_, acrErr := authzguard.RequirePublicPrincipalACR(ctx, "2")
			require.Equal(t, codes.PermissionDenied, status.Code(acrErr), "an issued personal credential has no interactive assurance")
			return nil, nil
		})
	require.NoError(t, err)
}
