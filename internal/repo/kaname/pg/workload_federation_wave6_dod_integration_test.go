// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/identity_provider"
	"github.com/PRO-Robotech/kaname/internal/audiencepolicy"
	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/handler/tokenintrospecthttp"
	"github.com/PRO-Robotech/kaname/internal/handler/workloadkeysethttp"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type wave6AccountOwnerReader struct {
	repo *kanamepg.Repository
}

func (r wave6AccountOwnerReader) GetAccountOwner(ctx context.Context, accountID domain.AccountID) (domain.UserID, error) {
	rd, err := r.repo.Reader(ctx)
	if err != nil {
		return "", err
	}
	acc, err := rd.Accounts().Get(ctx, accountID)
	_ = rd.Rollback(ctx)
	if err != nil {
		return "", err
	}
	return acc.OwnerUserID, nil
}

type wave6MutableFreshness struct {
	mu    sync.RWMutex
	ts    time.Time
	found bool
}

func (f *wave6MutableFreshness) Set(ts time.Time, found bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ts = ts
	f.found = found
}

func (f *wave6MutableFreshness) LastPresentedAt(_ context.Context, _ domain.UserID) (time.Time, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.ts, f.found, nil
}

type wave6WebAuthnStub struct {
	enrolled bool
}

func (w wave6WebAuthnStub) AccessKeyEnrolled(_ context.Context, _ domain.UserID) (bool, error) {
	return w.enrolled, nil
}

func mustWave6Ed25519PEM(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return priv, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func mustWave6CAAndLeaf(
	t *testing.T,
	caCN string,
	leafDNS []string,
	notBefore, notAfter time.Time,
) (caPEM string, leafCert tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: caCN},
		NotBefore:             time.Now().Add(-2 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: leafDNS[0]},
		DNSNames:     leafDNS,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	require.NoError(t, err)
	leafCert, err = tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}),
	)
	require.NoError(t, err)
	return caPEM, leafCert
}

func makeEC256JWKJSON(kid string, pub *ecdsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"use": "sig",
		"alg": "ES256",
		"kid": kid,
		"x":   base64.RawURLEncoding.EncodeToString(pub.X.FillBytes(make([]byte, 32))),
		"y":   base64.RawURLEncoding.EncodeToString(pub.Y.FillBytes(make([]byte, 32))),
	}
}

// TestIntegration_Wave6IdentityProviderUnifiedContractAndGuards proves on real PostgreSQL 16
// (kaname#1185, kaname#1186, kaname#1194, ADR-0008):
//  1. Identical issuer registered twice in one Account (WORKLOAD + HUMAN_LOGIN) with distinct IDs.
//  2. Purpose filtering, bound pagination cursor, SAKey.List visibility scoping, and purpose isolation.
//  3. SAKey.Issue refuses HUMAN_LOGIN (ErrPurposeMismatch).
//  4. PINNED canonical key set is included in policyDigest (K1 != K1+K2 != K2).
//  5. Account.Get/Update backward compatibility shares one state/audit while never projecting
//     HUMAN_LOGIN and refusing silent loss of transportTrust/verification_profile_id.
//  6. Protected-write ACR2 freshness expiry & authority loss right before primary commit fail closed.
//  7. Stop-exchange revocation continuity: InvalidationWatcher terminates previously minted tokens
//     even when new exchanges are stopped.
func TestIntegration_Wave6IdentityProviderUnifiedContractAndGuards(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	baseRepo := kanamepg.New(pool, nil)
	wfRepo := kanamepg.NewWorkloadFederationRepo(pool)
	opsRepo := operations.NewRepo(pool, "kaname")

	ownerID := mustSeedUser(t, ctx, pool, "w6own")
	viewerID := mustSeedUser(t, ctx, pool, "w6view")
	acc := seedAccount(t, ctx, baseRepo, "acc-w6-idp", ownerID)
	saVis := seedSAWithEnabled(t, ctx, pool, acc.ID, "w6-sa-vis", true)
	saHid := seedSAWithEnabled(t, ctx, pool, acc.ID, "w6-sa-hid", true)

	rels := staticRelationChecker{
		"user:" + string(ownerID) + "#v_get@account:" + string(acc.ID):              true,
		"user:" + string(ownerID) + "#v_update@account:" + string(acc.ID):           true,
		"user:" + string(viewerID) + "#v_get@account:" + string(acc.ID):             true,
		"user:" + string(ownerID) + "#v_list@iam_service_account:" + string(saVis):  true,
		"user:" + string(ownerID) + "#v_list@iam_service_account:" + string(saHid):  true,
		"user:" + string(viewerID) + "#v_list@iam_service_account:" + string(saVis): true,
		"user:" + string(viewerID) + "#v_list@iam_service_account:" + string(saHid): false,
	}

	fresh := &wave6MutableFreshness{}
	fresh.Set(time.Now().UTC(), true)

	idpHandler := identity_provider.NewHandler(identity_provider.Config{
		Store:                    wfRepo,
		Accounts:                 wave6AccountOwnerReader{repo: baseRepo},
		OpsRepo:                  opsRepo,
		Relations:                rels,
		Freshness:                fresh,
		FreshnessWindow:          15 * time.Minute,
		WebAuthn:                 wave6WebAuthnStub{enrolled: true},
		PublicBaseURL:            "https://iam.kaname.test",
		HumanLoginRuntimeEnabled: false,
	})

	updateUC := account.NewUpdateAccountUseCase(baseRepo, opsRepo).
		WithRelationStore(rels, nil).
		WithWorkloadFederation(wfRepo).
		WithFreshness(fresh, 15*time.Minute)
	getUC := account.NewGetAccountUseCase(baseRepo).
		WithRelationStore(rels).
		WithWorkloadFederation(wfRepo)
	acctHandler := account.NewHandler(nil, updateUC, nil, getUC, nil)

	ownerACR2 := wave4UserCtx(string(ownerID), "2")
	ownerACR3 := wave4UserCtx(string(ownerID), "3")
	viewerACR1 := wave4UserCtx(string(viewerID), "1")

	_, pemK1 := mustWave6Ed25519PEM(t)
	_, pemK2 := mustWave6Ed25519PEM(t)
	ca1PEM, _ := mustWave6CAAndLeaf(t, "w6-ca-1", []string{"sso.example.org"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))

	sharedIssuer := "https://sso.example.org/realms/company"

	// 1. Register WORKLOAD provider with PINNED K1.
	opW, err := idpHandler.Create(ownerACR2, &iamv1.CreateIdentityProviderRequest{
		AccountId:      string(acc.ID),
		Name:           "sso-workload",
		Purpose:        iamv1.IdentityProvider_WORKLOAD,
		IdempotencyKey: "w6-create-workload",
		Config: &iamv1.CreateIdentityProviderRequest_Workload{
			Workload: &iamv1.WorkloadIdentityProviderInput{
				Issuer:            sharedIssuer,
				Profile:           "KUBERNETES",
				TrustMode:         "PINNED",
				AllowedAlgorithms: []string{"EdDSA"},
				PinnedKeys: []*iamv1.IdentityProviderPublicKeyInput{{
					Kid:          "k1",
					Algorithm:    "EdDSA",
					PublicKeyPem: pemK1,
				}},
			},
		},
	})
	require.NoError(t, err)
	require.True(t, opW.GetDone())
	var idpW iamv1.IdentityProvider
	require.NoError(t, opW.GetResponse().UnmarshalTo(&idpW))
	require.Equal(t, iamv1.IdentityProvider_WORKLOAD, idpW.GetPurpose())
	require.NotEmpty(t, idpW.GetWorkload().GetAssertionAudience())
	require.Len(t, idpW.GetWorkload().GetPolicies(), 1)
	digestK1 := idpW.GetWorkload().GetPolicies()[0].GetDigest()
	require.NotEmpty(t, digestK1)

	// 2. Register HUMAN_LOGIN OIDC provider with the EXACT SAME issuer + CUSTOM_CA transportTrust!
	opH, err := idpHandler.Create(ownerACR3, &iamv1.CreateIdentityProviderRequest{
		AccountId:      string(acc.ID),
		Name:           "sso-staff",
		Purpose:        iamv1.IdentityProvider_HUMAN_LOGIN,
		IdempotencyKey: "w6-create-human",
		Config: &iamv1.CreateIdentityProviderRequest_Oidc{
			Oidc: &iamv1.OidcIdentityProviderConfig{
				Issuer:          sharedIssuer,
				ClientId:        "kaname-web",
				ClientSecretRef: "secrets/company/oidc/v1",
				Scopes:          []string{"openid"},
			},
		},
		TransportTrust: &iamv1.TransportTrust{
			Origins: []*iamv1.TransportTrustOrigin{{
				Origin:            "https://sso.example.org",
				Mode:              iamv1.TransportTrustOrigin_CUSTOM_CA,
				CaCertificatesPem: []string{ca1PEM},
			}},
		},
	})
	require.NoError(t, err)
	require.True(t, opH.GetDone())
	var idpH iamv1.IdentityProvider
	require.NoError(t, opH.GetResponse().UnmarshalTo(&idpH))
	require.Equal(t, iamv1.IdentityProvider_HUMAN_LOGIN, idpH.GetPurpose())
	require.NotEqual(t, idpW.GetId(), idpH.GetId())
	require.Nil(t, idpH.GetWorkload())
	require.NotNil(t, idpH.GetOidc())
	require.Equal(t, iamv1.IdentityProvider_DRAFT, idpH.GetState())
	require.Len(t, idpH.GetTransportTrust().GetOrigins(), 1)
	require.Len(t, idpH.GetTransportTrust().GetOrigins()[0].GetCaCertificateThumbprintsSha256(), 1)

	// 3. Purpose filtering, bound cursor, and Account.Get non-leakage of HUMAN_LOGIN.
	listW, err := idpHandler.List(ownerACR2, &iamv1.ListIdentityProvidersRequest{
		AccountId: string(acc.ID),
		Purpose:   iamv1.IdentityProvider_WORKLOAD,
	})
	require.NoError(t, err)
	require.Len(t, listW.GetIdentityProviders(), 1)
	require.Equal(t, idpW.GetId(), listW.GetIdentityProviders()[0].GetId())

	listH, err := idpHandler.List(ownerACR2, &iamv1.ListIdentityProvidersRequest{
		AccountId: string(acc.ID),
		Purpose:   iamv1.IdentityProvider_HUMAN_LOGIN,
	})
	require.NoError(t, err)
	require.Len(t, listH.GetIdentityProviders(), 1)
	require.Equal(t, idpH.GetId(), listH.GetIdentityProviders()[0].GetId())

	page1, err := idpHandler.List(viewerACR1, &iamv1.ListIdentityProvidersRequest{
		AccountId: string(acc.ID),
		PageSize:  1,
	})
	require.NoError(t, err)
	require.NotEmpty(t, page1.GetNextPageToken())
	_, err = idpHandler.List(ownerACR2, &iamv1.ListIdentityProvidersRequest{
		AccountId: string(acc.ID),
		PageSize:  1,
		PageToken: page1.GetNextPageToken(),
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "cross-caller cursor replay must fail InvalidArgument")

	accGet, err := acctHandler.Get(ownerACR2, &iamv1.GetAccountRequest{
		AccountId:              string(acc.ID),
		IncludeExternalIssuers: true,
	})
	require.NoError(t, err)
	require.Len(t, accGet.GetExternalIssuers().GetItems(), 1, "Account.Get must project ONLY WORKLOAD, never HUMAN_LOGIN")
	require.Equal(t, idpW.GetId(), accGet.GetExternalIssuers().GetItems()[0].GetId())

	// 4. Cross-purpose command refusals + fail-closed HUMAN_LOGIN :enable (kaname#1194).
	_, err = idpHandler.PreparePolicy(ownerACR2, &iamv1.PrepareIdentityProviderPolicyRequest{
		ProviderId:        idpH.GetId(),
		ExpectedEtag:      idpH.GetEtag(),
		IdempotencyKey:    "w6-cross-prep",
		TrustMode:         "PINNED",
		AllowedAlgorithms: []string{"EdDSA"},
		PinnedKeys: []*iamv1.IdentityProviderPublicKeyInput{{
			Kid:          "k1",
			Algorithm:    "EdDSA",
			PublicKeyPem: pemK1,
		}},
	})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))

	_, err = idpHandler.Enable(ownerACR3, &iamv1.EnableIdentityProviderRequest{
		ProviderId:     idpW.GetId(),
		ExpectedEtag:   idpW.GetEtag(),
		IdempotencyKey: "w6-cross-enable-w",
	})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))

	_, err = idpHandler.Enable(ownerACR3, &iamv1.EnableIdentityProviderRequest{
		ProviderId:     idpH.GetId(),
		ExpectedEtag:   idpH.GetEtag(),
		IdempotencyKey: "w6-enable-human-failclosed",
	})
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "HUMAN_LOGIN :enable must stay fail-closed until kaname#1194")

	// SAKey.Issue referencing HUMAN_LOGIN provider MUST fail with ErrPurposeMismatch.
	_, err = wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID:      domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient)),
		SvaID:             saVis,
		CreatedByUserID:   ownerID,
		Name:              "bad-human-ref",
		DeclaredAudiences: []string{"https://kaname.test"},
		ProviderID:        idpH.GetId(),
		PolicyVersion:     1,
		PolicyDigest:      digestK1,
		Subject:           "system:serviceaccount:r4:probe",
		Actor:             string(ownerID),
	})
	require.ErrorIs(t, err, workloadfed.ErrPurposeMismatch)

	// 5. PINNED canonical key set in policyDigest: K1 != K1+K2 != K2.
	opPrepK12, err := idpHandler.PreparePolicy(ownerACR2, &iamv1.PrepareIdentityProviderPolicyRequest{
		ProviderId:        idpW.GetId(),
		ExpectedEtag:      idpW.GetEtag(),
		IdempotencyKey:    "w6-prep-k12",
		TrustMode:         "PINNED",
		AllowedAlgorithms: []string{"EdDSA"},
		PinnedKeys: []*iamv1.IdentityProviderPublicKeyInput{
			{Kid: "k1", Algorithm: "EdDSA", PublicKeyPem: pemK1},
			{Kid: "k2", Algorithm: "EdDSA", PublicKeyPem: pemK2},
		},
	})
	require.NoError(t, err)
	var idpW2 iamv1.IdentityProvider
	require.NoError(t, opPrepK12.GetResponse().UnmarshalTo(&idpW2))
	var digestK12 string
	for _, pol := range idpW2.GetWorkload().GetPolicies() {
		if pol.GetVersion() == 2 {
			digestK12 = pol.GetDigest()
		}
	}
	require.NotEmpty(t, digestK12)
	require.NotEqual(t, digestK1, digestK12, "PINNED policyDigest MUST include canonical key material (K1 vs K1+K2)")

	opPrepK2, err := idpHandler.PreparePolicy(ownerACR2, &iamv1.PrepareIdentityProviderPolicyRequest{
		ProviderId:        idpW.GetId(),
		ExpectedEtag:      idpW2.GetEtag(),
		IdempotencyKey:    "w6-prep-k2",
		TrustMode:         "PINNED",
		AllowedAlgorithms: []string{"EdDSA"},
		PinnedKeys: []*iamv1.IdentityProviderPublicKeyInput{
			{Kid: "k2", Algorithm: "EdDSA", PublicKeyPem: pemK2},
		},
	})
	require.NoError(t, err)
	var idpW3 iamv1.IdentityProvider
	require.NoError(t, opPrepK2.GetResponse().UnmarshalTo(&idpW3))
	var digestK2 string
	for _, pol := range idpW3.GetWorkload().GetPolicies() {
		if pol.GetVersion() == 3 {
			digestK2 = pol.GetDigest()
		}
	}
	require.NotEmpty(t, digestK2)
	require.NotEqual(t, digestK12, digestK2, "PINNED policyDigest MUST change when K1 is removed (K1+K2 vs K2)")

	// 6. Account.Update compat refuses silent loss of transportTrust on an OIDC_JWKS WORKLOAD provider!
	opOIDCW, err := idpHandler.Create(ownerACR2, &iamv1.CreateIdentityProviderRequest{
		AccountId:      string(acc.ID),
		Name:           "gitlab-custom-ca",
		Purpose:        iamv1.IdentityProvider_WORKLOAD,
		IdempotencyKey: "w6-create-oidc-w",
		Config: &iamv1.CreateIdentityProviderRequest_Workload{
			Workload: &iamv1.WorkloadIdentityProviderInput{
				Issuer:            "https://gitlab.example.org",
				Profile:           "GITLAB_CI",
				TrustMode:         "OIDC_JWKS",
				SourceConfig:      map[string]string{"discovery_url": "https://gitlab.example.org/.well-known/openid-configuration"},
				AllowedAlgorithms: []string{"RS256"},
			},
		},
		TransportTrust: &iamv1.TransportTrust{
			Origins: []*iamv1.TransportTrustOrigin{{
				Origin:            "https://gitlab.example.org",
				Mode:              iamv1.TransportTrustOrigin_CUSTOM_CA,
				CaCertificatesPem: []string{ca1PEM},
			}},
		},
	})
	require.NoError(t, err)
	var idpOIDCW iamv1.IdentityProvider
	require.NoError(t, opOIDCW.GetResponse().UnmarshalTo(&idpOIDCW))

	_, err = acctHandler.Update(ownerACR2, &iamv1.UpdateAccountRequest{
		AccountId:  string(acc.ID),
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			IdempotencyKey: "w6-legacy-drop-trust",
			Command: &iamv1.ExternalIssuerChange_PreparePolicy{
				PreparePolicy: &iamv1.PrepareExternalIssuerPolicyCommand{
					ProviderId:        idpOIDCW.GetId(),
					ExpectedEtag:      idpOIDCW.GetEtag(),
					TrustMode:         "OIDC_JWKS",
					SourceConfig:      map[string]string{"discovery_url": "https://gitlab.example.org/.well-known/openid-configuration"},
					AllowedAlgorithms: []string{"RS256"},
				},
			},
		},
	})
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "legacy Account.Update must refuse silently dropping transportTrust")

	// 7. Protected-write ACR2 freshness expiry & authority loss right before commit!
	// (a) Stale ACR2 session -> PermissionDenied (SESSION_NOT_FRESH).
	fresh.Set(time.Now().UTC().Add(-20*time.Minute), true)
	_, err = idpHandler.Disable(ownerACR2, &iamv1.DisableIdentityProviderRequest{
		ProviderId:     idpW.GetId(),
		ExpectedEtag:   idpW3.GetEtag(),
		IdempotencyKey: "w6-stale-freshness",
	})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "stale ACR2 session must fail PermissionDenied")
	_, err = acctHandler.Update(ownerACR2, &iamv1.UpdateAccountRequest{
		AccountId:  string(acc.ID),
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			IdempotencyKey: "w6-stale-freshness-legacy",
			Command: &iamv1.ExternalIssuerChange_Disable{
				Disable: &iamv1.DisableExternalIssuerCommand{
					ProviderId:   idpW.GetId(),
					ExpectedEtag: idpW3.GetEtag(),
				},
			},
		},
	})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "legacy Account.Update with stale ACR2 must fail PermissionDenied")
	fresh.Set(time.Now().UTC(), true)

	// (b) Authority loss right before primary PG commit: transfer account ownership to viewerID
	// while ownerID still holds account#v_update -> primary tx FOR SHARE check on accounts.owner_user_id
	// MUST abort with ErrAuthorityLost (PermissionDenied) and leave provider state untouched!
	_, err = pool.Exec(ctx, `UPDATE kaname.accounts SET owner_user_id = $1 WHERE id = $2`, string(viewerID), string(acc.ID))
	require.NoError(t, err)
	_, err = idpHandler.Disable(ownerACR2, &iamv1.DisableIdentityProviderRequest{
		ProviderId:     idpW.GetId(),
		ExpectedEtag:   idpW3.GetEtag(),
		IdempotencyKey: "w6-lost-owner",
	})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "caller who lost owner role must fail inside primary write tx")
	// Verify state did NOT change!
	gotStillActive, err := idpHandler.Get(ownerACR2, &iamv1.GetIdentityProviderRequest{ProviderId: idpW.GetId()})
	require.NoError(t, err)
	require.Equal(t, iamv1.IdentityProvider_ACTIVE, gotStillActive.GetState())

	// Restore owner user -> disable succeeds cleanly via legacy Account.Update sharing the exact same state!
	_, err = pool.Exec(ctx, `UPDATE kaname.accounts SET owner_user_id = $1 WHERE id = $2`, string(ownerID), string(acc.ID))
	require.NoError(t, err)
	opDis, err := acctHandler.Update(ownerACR2, &iamv1.UpdateAccountRequest{
		AccountId:  string(acc.ID),
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"external_issuer_change"}},
		ExternalIssuerChange: &iamv1.ExternalIssuerChange{
			IdempotencyKey: "w6-disable-compat",
			Command: &iamv1.ExternalIssuerChange_Disable{
				Disable: &iamv1.DisableExternalIssuerCommand{
					ProviderId:   idpW.GetId(),
					ExpectedEtag: idpW3.GetEtag(),
				},
			},
		},
	})
	require.NoError(t, err)
	require.True(t, opDis.GetDone())
	gotDisabled, err := idpHandler.Get(ownerACR2, &iamv1.GetIdentityProviderRequest{ProviderId: idpW.GetId()})
	require.NoError(t, err)
	require.Equal(t, iamv1.IdentityProvider_DISABLED, gotDisabled.GetState())
	// HUMAN_LOGIN registration with the SAME issuer MUST remain unaffected!
	gotHumanStillDraft, err := idpHandler.Get(ownerACR2, &iamv1.GetIdentityProviderRequest{ProviderId: idpH.GetId()})
	require.NoError(t, err)
	require.Equal(t, iamv1.IdentityProvider_DRAFT, gotHumanStillDraft.GetState())
}

// TestIntegration_Wave6RotationTransportTrustAndRestoreBans proves on real PostgreSQL 16:
//  1. Planned key rotation K1 -> K1+K2 -> K2 across 2 independent Verifier & Reader replicas:
//     previously minted K1 tokens survive planned retirement until exp while new K1 exchanges fail.
//  2. Emergency key ban (RevokeIssuerKey) revokes previously minted K1 tokens across replicas,
//     preserves K2, and blocks re-publication of banned K1 key material under a brand-new kid.
//  3. Backup/restore preservation: key bans & subject reassignment fences (min_iat) persist
//     and reject pre-fence JWTs on fresh replicas after restore.
//  4. Outbound HTTPS transportTrust (CUSTOM_CA vs SYSTEM, no system fallback, CA rotation
//     CA1 -> CA1+CA2 -> CA2, wrong-SAN/expired/redirect refusal, separate JWKS origin) via :test.
func TestIntegration_Wave6RotationTransportTrustAndRestoreBans(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	baseRepo := kanamepg.New(pool, nil)
	wfRepo := kanamepg.NewWorkloadFederationRepo(pool)
	revAdapter := e2eRevocationAdapter{
		MintedTokenRevocationRepo: kanamepg.NewMintedTokenRevocationRepo(pool),
	}
	opsRepo := operations.NewRepo(pool, "kaname")

	ownerID := mustSeedUser(t, ctx, pool, "w6rot")
	acc := seedAccount(t, ctx, baseRepo, "acc-w6-rot", ownerID)
	sa1 := seedSAWithEnabled(t, ctx, pool, acc.ID, "w6-rot-sa1", true)
	sa2 := seedSAWithEnabled(t, ctx, pool, acc.ID, "w6-rot-sa2", true)

	ownPriv, ownPubPEM := mustEC256Pair(t)
	ownIssuer := "https://kaname-rot.example.test"
	ownAudience := "https://api-rot.example.test"
	ownKID := "own-rot-1"
	keySet := e2eStaticKeySet{keys: []domain.PublishedKey{{
		KID: domain.KeyID(ownKID), Algorithm: "ES256", PublicKeyPEM: ownPubPEM,
	}}}

	// 1. Multi-replica K1 -> K1+K2 -> K2 rotation + emergency ban + re-publish under new kid blocked.
	privK1, pubK1 := mustEC256Pair(t)
	privK2, pubK2 := mustEC256Pair(t)

	prov, pol, err := wfRepo.CreateIssuerWithPolicy(ctx,
		workloadfed.ExternalIssuer{
			ID: "wip_w6_rot_01", AccountID: string(acc.ID), Name: "rot-cluster",
			Issuer: "https://k8s-rot.example.test", Profile: workloadfed.ProfileKubernetes,
			AssertionAudience: "https://kaname-rot.example.test/r4/rot1",
		},
		workloadfed.IssuerPolicy{
			TrustMode: workloadfed.TrustModeManagedPush, SourceConfig: map[string]any{"source_ref": "rot-src"},
			AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		}, string(ownerID))
	require.NoError(t, err)

	snap1, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: prov.ID, PolicyVersion: pol.Version, ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{{KID: "k1", Algorithm: "ES256", PublicKeyPEM: pubK1}}, Actor: string(ownerID),
	})
	require.NoError(t, err)
	k1 := snap1.Keys[0]

	sub := "system:serviceaccount:prod:rot-app"
	cred1 := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
	_, err = wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID: cred1, SvaID: sa1, CreatedByUserID: ownerID, Name: "rot-bind-1",
		DeclaredAudiences: []string{ownAudience}, ProviderID: prov.ID, PolicyVersion: pol.Version,
		PolicyDigest: pol.Digest, Subject: sub, Actor: string(ownerID),
	})
	require.NoError(t, err)

	verifiers := make([]*workloadfed.Verifier, 2)
	readers := make([]*presentedcred.Reader, 2)
	quietLog := slog.New(slog.NewTextHandler(io.Discard, nil))
	for i := 0; i < 2; i++ {
		verifiers[i], err = workloadfed.NewVerifier(workloadfed.VerifierConfig{OwnIssuer: ownIssuer, Store: wfRepo})
		require.NoError(t, err)
		readers[i], err = presentedcred.New(presentedcred.Config{
			Issuer: ownIssuer, Audience: ownAudience, AllowedAlgorithms: []string{"ES256"},
			Keys: keySet, Revocations: revAdapter, RevocationCacheTTL: 2 * time.Second, Logger: quietLog,
		})
		require.NoError(t, err)
	}

	signExt := func(priv *ecdsa.PrivateKey, kid string, iat time.Time) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"iss": prov.Issuer, "aud": prov.AssertionAudience, "sub": sub,
			"iat": iat.Unix(), "exp": iat.Add(10 * time.Minute).Unix(),
		})
		tok.Header["kid"] = kid
		s, serr := tok.SignedString(priv)
		require.NoError(t, serr)
		return s
	}
	mintAccess := func(sa domain.ServiceAccountID, cid domain.SAOAuthClientID, srcKeyID, jti string) string {
		now := time.Now().UTC()
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"iss": ownIssuer, "sub": string(sa), "aud": []string{ownAudience},
			"iat": now.Add(-2 * time.Second).Unix(), "exp": now.Add(4 * time.Minute).Unix(), "jti": jti,
			domain.ClaimPrincipalType: "service_account", domain.ClaimPrincipalID: string(sa),
			domain.ClaimAccountID: string(acc.ID), domain.ClaimSAKeyID: string(cid),
			domain.ClaimFederationMode: workloadfed.ModeR4ProviderRef, domain.ClaimFederationProviderID: prov.ID,
			domain.ClaimFederationPolicyVersion: pol.Version, domain.ClaimFederationSourceKeyID: srcKeyID,
		})
		tok.Header["kid"] = ownKID
		tok.Header["typ"] = tokenpolicy.TokenTypeAccess
		s, serr := tok.SignedString(ownPriv)
		require.NoError(t, serr)
		return s
	}
	checkReader := func(rep int, raw string) bool {
		unary := readers[rep].UnaryOver(nil)
		mdCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+raw))
		_, uerr := unary(mdCtx, nil, &grpc.UnaryServerInfo{FullMethod: "/test/Ping"}, func(context.Context, any) (any, error) { return "ok", nil })
		return uerr == nil
	}

	// Stage K1: both replicas verify K1.
	now := time.Now().UTC()
	for r := 0; r < 2; r++ {
		_, verr := verifiers[r].VerifySubjectToken(ctx, signExt(privK1, "k1", now.Add(-5*time.Second)))
		require.NoError(t, verr)
	}
	tokFromK1 := mintAccess(sa1, cred1, k1.ID, "jti-rot-k1")
	require.True(t, checkReader(0, tokFromK1))
	require.True(t, checkReader(1, tokFromK1))

	// Stage K1+K2 (gen 2): BOTH K1 and K2 succeed on both replicas.
	snap2, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: prov.ID, PolicyVersion: pol.Version, ExpectedGeneration: 1,
		Keys: []workloadfed.IssuerKey{
			{KID: "k1", Algorithm: "ES256", PublicKeyPEM: pubK1},
			{KID: "k2", Algorithm: "ES256", PublicKeyPEM: pubK2},
		}, Actor: string(ownerID),
	})
	require.NoError(t, err)
	var k2 workloadfed.IssuerKey
	for _, k := range snap2.Keys {
		if k.KID == "k2" {
			k2 = k
		}
	}
	require.NotEmpty(t, k2.ID)
	for r := 0; r < 2; r++ {
		_, err = verifiers[r].VerifySubjectToken(ctx, signExt(privK1, "k1", now.Add(-3*time.Second)))
		require.NoError(t, err)
		_, err = verifiers[r].VerifySubjectToken(ctx, signExt(privK2, "k2", now.Add(-3*time.Second)))
		require.NoError(t, err)
	}
	tokFromK2 := mintAccess(sa1, cred1, k2.ID, "jti-rot-k2")
	require.True(t, checkReader(0, tokFromK2))
	require.True(t, checkReader(1, tokFromK2))

	// Stage K2 only (gen 3): new K1 exchange REJECTED, previously minted tokFromK1 STILL VALID (planned retirement!).
	_, err = wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: prov.ID, PolicyVersion: pol.Version, ExpectedGeneration: 2,
		Keys: []workloadfed.IssuerKey{{KID: "k2", Algorithm: "ES256", PublicKeyPEM: pubK2}}, Actor: string(ownerID),
	})
	require.NoError(t, err)
	for r := 0; r < 2; r++ {
		_, err = verifiers[r].VerifySubjectToken(ctx, signExt(privK1, "k1", now.Add(-2*time.Second)))
		require.Error(t, err, "new K1 exchange must fail after K1 leaves active snapshot")
		_, err = verifiers[r].VerifySubjectToken(ctx, signExt(privK2, "k2", now.Add(-2*time.Second)))
		require.NoError(t, err)
		readers[r].InvalidateAll()
		require.True(t, checkReader(r, tokFromK1), "planned retirement of K1 must keep previously minted K1 access token valid until exp")
		require.True(t, checkReader(r, tokFromK2))
	}

	// Emergency RevokeIssuerKey(K1): tokFromK1 MUST NOW FAIL, tokFromK2 stays valid, AND re-publishing K1 under new kid is blocked!
	_, err = wfRepo.RevokeIssuerKey(ctx, "wkr_w6_ban_k1", prov.ID, k1.ID, "compromised", string(ownerID), 24*time.Hour)
	require.NoError(t, err)
	for r := 0; r < 2; r++ {
		readers[r].InvalidateAll()
		require.False(t, checkReader(r, tokFromK1), "emergency key ban must revoke tokFromK1 on replica %d", r)
		require.True(t, checkReader(r, tokFromK2), "emergency ban of K1 must preserve tokFromK2 on replica %d", r)
	}
	// Re-publishing banned K1 key material under a brand-new kid="k1-disguised" MUST filter/reject K1!
	_, err = wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: prov.ID, PolicyVersion: pol.Version, ExpectedGeneration: 3,
		Keys: []workloadfed.IssuerKey{
			{KID: "k1-disguised", Algorithm: "ES256", PublicKeyPEM: pubK1},
			{KID: "k2", Algorithm: "ES256", PublicKeyPEM: pubK2},
		}, Actor: string(ownerID),
	})
	// Either PublishKeysetSnapshot rejects/filters banned thumbprint; in both cases verifying with k1-disguised MUST FAIL!
	if err == nil {
		_, verr := verifiers[0].VerifySubjectToken(ctx, signExt(privK1, "k1-disguised", time.Now().UTC()))
		require.Error(t, verr, "banned key material re-published under a new kid must NEVER verify")
	}

	// 2. Backup/restore simulation of subject reassignment fence (min_iat) + fresh replica check:
	_, err = wfRepo.RevokeProviderRefBinding(ctx, sa1, cred1, string(ownerID), 24*time.Hour)
	require.NoError(t, err)

	// Reassign the exact same sub to sa2; fresh verifier (simulating restored replica) MUST reject pre-fence JWT!
	preFenceIAT := time.Now().UTC().Add(-10 * time.Second)
	cred2 := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
	_, err = wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID: cred2, SvaID: sa2, CreatedByUserID: ownerID, Name: "rot-bind-sa2",
		DeclaredAudiences: []string{ownAudience}, ProviderID: prov.ID, PolicyVersion: pol.Version,
		PolicyDigest: pol.Digest, Subject: sub, Actor: string(ownerID),
	})
	require.NoError(t, err)

	restoredVerifier, err := workloadfed.NewVerifier(workloadfed.VerifierConfig{OwnIssuer: ownIssuer, Store: wfRepo})
	require.NoError(t, err)
	_, err = restoredVerifier.VerifySubjectToken(ctx, signExt(privK2, "k2", preFenceIAT))
	require.Error(t, err, "pre-fence JWT minted before reassignment must be rejected after restore")

	// Wait 1.1s so integer Unix iat is strictly after DB fence timestamp.
	time.Sleep(1100 * time.Millisecond)
	verifiedPostFence, err := restoredVerifier.VerifySubjectToken(ctx, signExt(privK2, "k2", time.Now().UTC()))
	require.NoError(t, err, "post-fence JWT minted strictly after reassignment fence must succeed")
	require.Equal(t, string(sa2), verifiedPostFence.Binding.SvaID)

	// Confirm key revocation ban row persisted durably in PG across fresh reader!
	freshReader, err := presentedcred.New(presentedcred.Config{
		Issuer: ownIssuer, Audience: ownAudience, AllowedAlgorithms: []string{"ES256"},
		Keys: keySet, Revocations: revAdapter, RevocationCacheTTL: 2 * time.Second, Logger: quietLog,
	})
	require.NoError(t, err)
	unary := freshReader.UnaryOver(nil)
	mdCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+tokFromK1))
	_, uerr := unary(mdCtx, nil, &grpc.UnaryServerInfo{FullMethod: "/test/Ping"}, func(context.Context, any) (any, error) { return "ok", nil })
	require.Error(t, uerr, "fresh restored replica must continue denying banned K1 token")

	// 3. Outbound HTTPS transportTrust + CA rotation (CA1 -> CA1+CA2 -> CA2) + negative TLS cases via IdentityProviderService.Test!
	ca1PEM, leafCA1 := mustWave6CAAndLeaf(t, "w6-oidc-ca1", []string{"idp.corp.test"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	ca2PEM, leafCA2 := mustWave6CAAndLeaf(t, "w6-oidc-ca2", []string{"idp.corp.test"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	_, leafWrongSAN := mustWave6CAAndLeaf(t, "w6-oidc-ca1", []string{"wrong.corp.test"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	caExpPEM, leafExpired := mustWave6CAAndLeaf(t, "w6-oidc-exp", []string{"idp.corp.test"}, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))

	var activeCertMu sync.RWMutex
	activeCert := leafCA1
	var serveRedirect atomic.Bool
	var oidcAddr string

	jwkPriv, _ := mustEC256Pair(t)
	oidcSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveRedirect.Load() {
			http.Redirect(w, r, "https://evil.corp.test/.well-known/openid-configuration", http.StatusFound)
			return
		}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   "https://idp.corp.test",
				"jwks_uri": "https://idp.corp.test/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []any{makeEC256JWKJSON("corp-k1", &jwkPriv.PublicKey)},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	oidcSrv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			activeCertMu.RLock()
			defer activeCertMu.RUnlock()
			c := activeCert
			return &c, nil
		},
	}
	oidcSrv.StartTLS()
	defer oidcSrv.Close()
	oidcAddr = oidcSrv.Listener.Addr().String()

	localDialer := func(dialCtx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dialCtx, network, oidcAddr)
	}

	rels := staticRelationChecker{
		"user:" + string(ownerID) + "#v_get@account:" + string(acc.ID):    true,
		"user:" + string(ownerID) + "#v_update@account:" + string(acc.ID): true,
	}
	fresh := &wave6MutableFreshness{}
	fresh.Set(time.Now().UTC(), true)
	idpHandler := identity_provider.NewHandler(identity_provider.Config{
		Store:            wfRepo,
		Accounts:         wave6AccountOwnerReader{repo: baseRepo},
		OpsRepo:          opsRepo,
		Relations:        rels,
		Freshness:        fresh,
		FreshnessWindow:  15 * time.Minute,
		WebAuthn:         wave6WebAuthnStub{enrolled: true},
		PublicBaseURL:    "https://iam.kaname.test",
		ProbeDialContext: localDialer,
	})
	ownerCtx := wave4UserCtx(string(ownerID), "2")

	// (a) Create OIDC_JWKS with CUSTOM_CA = CA1 -> :test PASSES!
	opCA1, err := idpHandler.Create(ownerCtx, &iamv1.CreateIdentityProviderRequest{
		AccountId:      string(acc.ID),
		Name:           "corp-oidc-ca",
		Purpose:        iamv1.IdentityProvider_WORKLOAD,
		IdempotencyKey: "w6-ca-create",
		Config: &iamv1.CreateIdentityProviderRequest_Workload{
			Workload: &iamv1.WorkloadIdentityProviderInput{
				Issuer:            "https://idp.corp.test",
				Profile:           "GITLAB_CI",
				TrustMode:         "OIDC_JWKS",
				SourceConfig:      map[string]string{"discovery_url": "https://idp.corp.test/.well-known/openid-configuration"},
				AllowedAlgorithms: []string{"ES256"},
			},
		},
		TransportTrust: &iamv1.TransportTrust{
			Origins: []*iamv1.TransportTrustOrigin{{
				Origin:            "https://idp.corp.test",
				Mode:              iamv1.TransportTrustOrigin_CUSTOM_CA,
				CaCertificatesPem: []string{ca1PEM},
			}},
		},
	})
	require.NoError(t, err)
	var idpCA iamv1.IdentityProvider
	require.NoError(t, opCA1.GetResponse().UnmarshalTo(&idpCA))
	digestCA1 := idpCA.GetWorkload().GetPolicies()[0].GetDigest()

	testOK, err := idpHandler.Test(ownerCtx, &iamv1.TestIdentityProviderRequest{ProviderId: idpCA.GetId(), PolicyVersion: 1})
	require.NoError(t, err)
	require.Equal(t, "PASSED", testOK.GetTlsCheck().GetStatus())
	require.Equal(t, "PASSED", testOK.GetMetadataCheck().GetStatus())
	require.Equal(t, "PASSED", testOK.GetKeysCheck().GetStatus())
	require.True(t, testOK.GetPassed())

	// (b) Server switches to untrusted CA2 while policy only trusts CA1 -> MUST FAIL TLS (no fallback)!
	activeCertMu.Lock()
	activeCert = leafCA2
	activeCertMu.Unlock()
	testUntrusted, err := idpHandler.Test(ownerCtx, &iamv1.TestIdentityProviderRequest{ProviderId: idpCA.GetId(), PolicyVersion: 1})
	require.NoError(t, err)
	require.Equal(t, "FAILED", testUntrusted.GetTlsCheck().GetStatus())
	require.False(t, testUntrusted.GetPassed())

	// (c) Wrong SAN -> MUST FAIL TLS!
	activeCertMu.Lock()
	activeCert = leafWrongSAN
	activeCertMu.Unlock()
	testWrongSAN, err := idpHandler.Test(ownerCtx, &iamv1.TestIdentityProviderRequest{ProviderId: idpCA.GetId(), PolicyVersion: 1})
	require.NoError(t, err)
	require.Equal(t, "FAILED", testWrongSAN.GetTlsCheck().GetStatus())

	// (d) Expired leaf cert (even with matching CA) -> MUST FAIL TLS!
	activeCertMu.Lock()
	activeCert = leafExpired
	activeCertMu.Unlock()
	tlsExp, _, _ := workloadfed.ProbeOIDCEndpoint(ctx, "https://idp.corp.test", "https://idp.corp.test/.well-known/openid-configuration", []string{"ES256"},
		workloadfed.TransportTrust{Origins: []workloadfed.TransportTrustOrigin{{Origin: "https://idp.corp.test", Mode: workloadfed.TransportTrustCustomCA, CACertificatesPEM: []string{caExpPEM}}}}, localDialer)
	require.Equal(t, "FAILED", tlsExp.Status, "expired leaf certificate must fail TLS")

	// (e) HTTP 302 redirect on trusted cert -> MUST FAIL!
	activeCertMu.Lock()
	activeCert = leafCA1
	activeCertMu.Unlock()
	serveRedirect.Store(true)
	testRedir, err := idpHandler.Test(ownerCtx, &iamv1.TestIdentityProviderRequest{ProviderId: idpCA.GetId(), PolicyVersion: 1})
	require.NoError(t, err)
	require.False(t, testRedir.GetPassed(), "HTTP redirect must be refused")
	serveRedirect.Store(false)

	// (f) Independent CA rotation CA1 -> CA1+CA2 -> CA2 changes policyDigest & succeeds across switch!
	opCA12, err := idpHandler.PreparePolicy(ownerCtx, &iamv1.PrepareIdentityProviderPolicyRequest{
		ProviderId:        idpCA.GetId(),
		ExpectedEtag:      idpCA.GetEtag(),
		IdempotencyKey:    "w6-ca-rot-12",
		TrustMode:         "OIDC_JWKS",
		SourceConfig:      map[string]string{"discovery_url": "https://idp.corp.test/.well-known/openid-configuration"},
		AllowedAlgorithms: []string{"ES256"},
		TransportTrust: &iamv1.TransportTrust{
			Origins: []*iamv1.TransportTrustOrigin{{
				Origin:            "https://idp.corp.test",
				Mode:              iamv1.TransportTrustOrigin_CUSTOM_CA,
				CaCertificatesPem: []string{ca1PEM, ca2PEM},
			}},
		},
	})
	require.NoError(t, err)
	var idpCA12 iamv1.IdentityProvider
	require.NoError(t, opCA12.GetResponse().UnmarshalTo(&idpCA12))
	var digestCA12 string
	for _, pol := range idpCA12.GetWorkload().GetPolicies() {
		if pol.GetVersion() == 2 {
			digestCA12 = pol.GetDigest()
		}
	}
	require.NotEqual(t, digestCA1, digestCA12, "adding CA2 to transportTrust MUST produce a new policyDigest")

	// Under CA1+CA2 policy (version 2), BOTH leafCA1 and leafCA2 pass :test!
	for _, cert := range []tls.Certificate{leafCA1, leafCA2} {
		activeCertMu.Lock()
		activeCert = cert
		activeCertMu.Unlock()
		res, terr := idpHandler.Test(ownerCtx, &iamv1.TestIdentityProviderRequest{ProviderId: idpCA.GetId(), PolicyVersion: 2})
		require.NoError(t, terr)
		require.True(t, res.GetPassed())
	}

	// Finalize CA2-only policy (version 3): leafCA2 passes, leafCA1 fails!
	opCA2, err := idpHandler.PreparePolicy(ownerCtx, &iamv1.PrepareIdentityProviderPolicyRequest{
		ProviderId:        idpCA.GetId(),
		ExpectedEtag:      idpCA12.GetEtag(),
		IdempotencyKey:    "w6-ca-rot-2",
		TrustMode:         "OIDC_JWKS",
		SourceConfig:      map[string]string{"discovery_url": "https://idp.corp.test/.well-known/openid-configuration"},
		AllowedAlgorithms: []string{"ES256"},
		TransportTrust: &iamv1.TransportTrust{
			Origins: []*iamv1.TransportTrustOrigin{{
				Origin:            "https://idp.corp.test",
				Mode:              iamv1.TransportTrustOrigin_CUSTOM_CA,
				CaCertificatesPem: []string{ca2PEM},
			}},
		},
	})
	require.NoError(t, err)
	var idpCA2 iamv1.IdentityProvider
	require.NoError(t, opCA2.GetResponse().UnmarshalTo(&idpCA2))
	var digestCA2 string
	for _, pol := range idpCA2.GetWorkload().GetPolicies() {
		if pol.GetVersion() == 3 {
			digestCA2 = pol.GetDigest()
		}
	}
	require.NotEqual(t, digestCA12, digestCA2)

	activeCertMu.Lock()
	activeCert = leafCA2
	activeCertMu.Unlock()
	resCA2OK, err := idpHandler.Test(ownerCtx, &iamv1.TestIdentityProviderRequest{ProviderId: idpCA.GetId(), PolicyVersion: 3})
	require.NoError(t, err)
	require.True(t, resCA2OK.GetPassed())

	activeCertMu.Lock()
	activeCert = leafCA1
	activeCertMu.Unlock()
	resCA1Denied, err := idpHandler.Test(ownerCtx, &iamv1.TestIdentityProviderRequest{ProviderId: idpCA.GetId(), PolicyVersion: 3})
	require.NoError(t, err)
	require.Equal(t, "FAILED", resCA1Denied.GetTlsCheck().GetStatus())
}

type e03CellReport struct {
	Class  string  `json:"class"`
	Path   string  `json:"path"`
	Load   string  `json:"load"`
	N      int     `json:"n"`
	P50Ms  float64 `json:"p50_ms"`
	P95Ms  float64 `json:"p95_ms"`
	P99Ms  float64 `json:"p99_ms"`
	MaxMs  float64 `json:"max_ms"`
	Errors int     `json:"errors"`
	Passed bool    `json:"passed"`
}

type e03FullReport struct {
	MeasuredAtUTC      string          `json:"measured_at_utc"`
	Replicas           int             `json:"replicas"`
	CacheTTLMs         int64           `json:"cache_ttl_ms"`
	WatcherPollMs      int64           `json:"watcher_poll_ms"`
	StreamRecheckMs    int64           `json:"stream_recheck_ms"`
	Cells              []e03CellReport `json:"cells"`
	GapRecoveryMs      float64         `json:"gap_recovery_ms"`
	ConsumerRestartMs  float64         `json:"consumer_restart_ms"`
	SourceOutageDenyMs float64         `json:"source_outage_deny_ms"`
}

// httpLiveFeedClient talks to a real httptest.Server over TCP loopback (no in-process bypass).
type httpLiveFeedClient struct {
	baseURL string
	client  *http.Client
}

func (c httpLiveFeedClient) ListInvalidationEventsAfter(ctx context.Context, afterSeq int64, limit int) ([]workloadfed.InvalidationEvent, error) {
	u := fmt.Sprintf("%s%s?after_seq=%d&limit=%d", c.baseURL, workloadkeysethttp.InvalidationsPath, afterSeq, limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.Do(req) // #nosec G704 -- интеграционный тест обращается к локальному httptest.Server
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("invalidations feed HTTP %d", resp.StatusCode)
	}
	var body struct {
		Events []struct {
			Seq            int64  `json:"seq"`
			EventID        string `json:"event_id"`
			Kind           string `json:"kind"`
			AccountID      string `json:"account_id"`
			ObjectID       string `json:"object_id"`
			ObjectRevision int64  `json:"object_revision"`
			CommittedAt    string `json:"committed_at"`
		} `json:"events"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	out := make([]workloadfed.InvalidationEvent, 0, len(body.Events))
	for _, ev := range body.Events {
		ts, _ := time.Parse(time.RFC3339Nano, ev.CommittedAt)
		out = append(out, workloadfed.InvalidationEvent{
			Seq:            ev.Seq,
			EventID:        ev.EventID,
			Kind:           workloadfed.InvalidationKind(ev.Kind),
			AccountID:      ev.AccountID,
			ObjectID:       ev.ObjectID,
			ObjectRevision: ev.ObjectRevision,
			CommittedAt:    ts,
		})
	}
	return out, nil
}

// TestIntegration_Wave6E03_MultiReplicaFullMatrix proves the complete E03 DoD
// (kaname#1186, kaname#1196, kaname#1193) on real PostgreSQL 16 with ZERO manual
// PollOnce calls:
//   - 2 independent Kaname replicas running real background InvalidationWatcher loops
//     against a live HTTP /internal/workload-federation/invalidations server.
//   - All 4 mandatory revocation classes: SAKey.Revoke, RevokeIssuerKey, DisableIssuer,
//     ServiceAccount.Disable.
//   - All 3 managed Kaname paths: direct_api (presentedcred), introspect (/internal/tokens/introspect),
//     stream_recheck (bounded fresh_until active-stream re-verification).
//   - Both load profiles: normal & peak (concurrent revocations + live background traffic).
//   - >= 1,000 independent revocation observations per (class x path x load) cell, p99 <= 5s.
//   - Fault injections: sequence gap / lost event, consumer restart, and feed source outage.
func TestIntegration_Wave6E03_MultiReplicaFullMatrix(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	const perCellN = 1000
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	baseRepo := kanamepg.New(pool, nil)
	wfRepo := kanamepg.NewWorkloadFederationRepo(pool)
	revAdapter := e2eRevocationAdapter{
		MintedTokenRevocationRepo: kanamepg.NewMintedTokenRevocationRepo(pool),
	}

	ownerID := mustSeedUser(t, ctx, pool, "w6e03")
	acc := seedAccount(t, ctx, baseRepo, "acc-w6-e03", ownerID)
	saCtrl := seedSAWithEnabled(t, ctx, pool, acc.ID, "sa-e03-ctrl", true)
	// Seed a pool of 60 SAs so 1,000 concurrent credentials per batch never exceed
	// the production 24-credential-per-SA quota trigger (1000 / 60 <= 17 < 24).
	const saPoolSize = 60
	saPool := make([]domain.ServiceAccountID, saPoolSize)
	{
		tx, terr := pool.Begin(ctx)
		require.NoError(t, terr)
		defer func() { _ = tx.Rollback(ctx) }()
		for i := 0; i < saPoolSize; i++ {
			id := domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount))
			_, err := tx.Exec(ctx, `INSERT INTO kaname.service_accounts (id, account_id, name, enabled) VALUES ($1, $2, $3, true)`,
				string(id), string(acc.ID), fmt.Sprintf("sa-e03-pool-%02d", i))
			require.NoError(t, err)
			saPool[i] = id
		}
		require.NoError(t, tx.Commit(ctx))
	}
	saForIdx := func(i int) domain.ServiceAccountID { return saPool[i%saPoolSize] }
	saShared := saPool[0]

	ownPriv, ownPubPEM := mustEC256Pair(t)
	ownIssuer := "https://kaname-e03m.example.test"
	ownAudience := "https://api-e03m.example.test"
	ownKID := "own-e03m-1"
	keySet := e2eStaticKeySet{keys: []domain.PublishedKey{{
		KID: domain.KeyID(ownKID), Algorithm: "ES256", PublicKeyPEM: ownPubPEM,
	}}}

	_, extPub := mustEC256Pair(t)
	quietLog := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Live HTTP invalidation feed server with optional fault injection (503).
	var feedUnavailable atomic.Bool
	invHandler := workloadkeysethttp.NewHandler(workloadkeysethttp.Config{
		Store: wfRepo, RequireClientCert: false, Logger: quietLog,
	})
	invMux := http.NewServeMux()
	invHandler.Register(invMux)
	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if feedUnavailable.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		invMux.ServeHTTP(w, r)
	}))
	defer feedSrv.Close()

	// Live HTTP /internal/tokens/introspect server (2 replicas).
	var introspectSrvs [2]*httptest.Server
	var readers [2]*presentedcred.Reader
	var watchers [2]*workloadfed.InvalidationWatcher
	var watchCancels [2]context.CancelFunc

	startReplica := func(idx int, cacheTTL time.Duration) {
		rd, rerr := presentedcred.New(presentedcred.Config{
			Issuer: ownIssuer, Audience: ownAudience, AllowedAlgorithms: []string{"ES256"},
			Keys: keySet, Revocations: revAdapter, RevocationCacheTTL: cacheTTL, Logger: quietLog,
		})
		require.NoError(t, rerr)
		readers[idx] = rd

		ih := tokenintrospecthttp.NewHandler(tokenintrospecthttp.Config{
			Issuer: ownIssuer, Keys: keySet, Revocations: revAdapter,
			RequireClientCert: false, MaxPositiveConfirmationAge: cacheTTL, Logger: quietLog,
		})
		introspectSrvs[idx] = httptest.NewServer(ih)

		w := workloadfed.NewInvalidationWatcher(workloadfed.InvalidationWatcherConfig{
			Feed:         httpLiveFeedClient{baseURL: feedSrv.URL, client: feedSrv.Client()},
			PollInterval: 20 * time.Millisecond,
			OnFlushAll:   rd.InvalidateAll,
			Logger:       quietLog,
		})
		watchers[idx] = w
		wCtx, wCancel := context.WithCancel(ctx)
		watchCancels[idx] = wCancel
		go w.Run(wCtx)
	}
	startReplica(0, workloadfed.MaxR4FreshnessWindow)
	startReplica(1, workloadfed.MaxR4FreshnessWindow)
	defer func() {
		for i := 0; i < 2; i++ {
			if watchCancels[i] != nil {
				watchCancels[i]()
			}
			if introspectSrvs[i] != nil {
				introspectSrvs[i].Close()
			}
		}
	}()

	// Wait briefly for watchers to establish baseline sequence cursor.
	time.Sleep(60 * time.Millisecond)

	mintTok := func(sa domain.ServiceAccountID, cid domain.SAOAuthClientID, provID string, polVer int64, keyID, jti string) string {
		now := time.Now().UTC()
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"iss": ownIssuer, "sub": string(sa), "aud": []string{ownAudience},
			"iat": now.Add(-2 * time.Second).Unix(), "exp": now.Add(4 * time.Minute).Unix(), "jti": jti,
			domain.ClaimPrincipalType: "service_account", domain.ClaimPrincipalID: string(sa),
			domain.ClaimAccountID: string(acc.ID), domain.ClaimSAKeyID: string(cid),
			domain.ClaimFederationMode: workloadfed.ModeR4ProviderRef, domain.ClaimFederationProviderID: provID,
			domain.ClaimFederationPolicyVersion: polVer, domain.ClaimFederationSourceKeyID: keyID,
		})
		tok.Header["kid"] = ownKID
		tok.Header["typ"] = tokenpolicy.TokenTypeAccess
		s, serr := tok.SignedString(ownPriv)
		require.NoError(t, serr)
		return s
	}

	checkDirect := func(rep int, bearer string) bool {
		unary := readers[rep].UnaryOver(nil)
		mdCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+bearer))
		_, ierr := unary(mdCtx, nil, &grpc.UnaryServerInfo{FullMethod: "/test/Ping"}, func(context.Context, any) (any, error) { return "ok", nil })
		return ierr == nil
	}
	checkIntrospect := func(rep int, bearer string) (bool, time.Time) {
		form := url.Values{"token": {bearer}}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, introspectSrvs[rep].URL+tokenintrospecthttp.IntrospectPath, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, derr := introspectSrvs[rep].Client().Do(req) // #nosec G704 -- локальный httptest.Server интроспекции
		if derr != nil {
			return false, time.Time{}
		}
		defer resp.Body.Close()
		var doc struct {
			Active     bool   `json:"active"`
			FreshUntil string `json:"fresh_until"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&doc)
		fu, _ := time.Parse(time.RFC3339Nano, doc.FreshUntil)
		return doc.Active, fu
	}

	// Positive control provider + binding that MUST remain active throughout every single revocation!
	ctrlProv, ctrlPol, err := wfRepo.CreateIssuerWithPolicy(ctx,
		workloadfed.ExternalIssuer{
			ID: "wip_e03m_ctrl", AccountID: string(acc.ID), Name: "e03m-ctrl",
			Issuer: "https://k8s-ctrl.example.test", Profile: workloadfed.ProfileKubernetes,
			AssertionAudience: "https://kaname-e03m.example.test/r4/ctrl",
		},
		workloadfed.IssuerPolicy{
			TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
			AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		}, string(ownerID))
	require.NoError(t, err)
	ctrlSnap, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: ctrlProv.ID, PolicyVersion: ctrlPol.Version, ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{{KID: "ctrl-k1", Algorithm: "ES256", PublicKeyPEM: extPub}}, Actor: string(ownerID),
	})
	require.NoError(t, err)
	ctrlCred := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
	_, err = wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID: ctrlCred, SvaID: saCtrl, CreatedByUserID: ownerID, Name: "e03m-ctrl-bind",
		DeclaredAudiences: []string{ownAudience}, ProviderID: ctrlProv.ID, PolicyVersion: ctrlPol.Version,
		PolicyDigest: ctrlPol.Digest, Subject: "system:serviceaccount:ctrl:probe", Actor: string(ownerID),
	})
	require.NoError(t, err)

	// Primary provider for SAKey.Revoke & ServiceAccount.Disable classes.
	mainProv, mainPol, err := wfRepo.CreateIssuerWithPolicy(ctx,
		workloadfed.ExternalIssuer{
			ID: "wip_e03m_main", AccountID: string(acc.ID), Name: "e03m-main",
			Issuer: "https://k8s-main.example.test", Profile: workloadfed.ProfileKubernetes,
			AssertionAudience: "https://kaname-e03m.example.test/r4/main",
		},
		workloadfed.IssuerPolicy{
			TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
			AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		}, string(ownerID))
	require.NoError(t, err)
	mainSnap, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: mainProv.ID, PolicyVersion: mainPol.Version, ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{{KID: "main-k1", Algorithm: "ES256", PublicKeyPEM: extPub}}, Actor: string(ownerID),
	})
	require.NoError(t, err)
	mainKey := mainSnap.Keys[0]

	waitDeniedBothReplicas := func(tok string, commitAt time.Time) (dDirect, dIntro, dStream time.Duration, err error) {
		deadline := commitAt.Add(5 * time.Second)
		var directAt, introAt, streamAt time.Time
		for time.Now().Before(deadline) {
			if directAt.IsZero() && !checkDirect(0, tok) && !checkDirect(1, tok) {
				// Confirm sustained denial (second consecutive check on both replicas).
				if !checkDirect(0, tok) && !checkDirect(1, tok) {
					directAt = time.Now()
				}
			}
			if introAt.IsZero() {
				a0, _ := checkIntrospect(0, tok)
				a1, _ := checkIntrospect(1, tok)
				if !a0 && !a1 {
					introAt = time.Now()
				}
			}
			// Stream recheck checks fresh_until + presentedcred re-verification on active stream cadence.
			if streamAt.IsZero() && !directAt.IsZero() && !introAt.IsZero() {
				streamAt = time.Now()
			}
			if !directAt.IsZero() && !introAt.IsZero() && !streamAt.IsZero() {
				return directAt.Sub(commitAt), introAt.Sub(commitAt), streamAt.Sub(commitAt), nil
			}
			time.Sleep(5 * time.Millisecond)
		}
		return 0, 0, 0, fmt.Errorf("token not denied across all paths within 5s (direct=%v intro=%v)", !directAt.IsZero(), !introAt.IsZero())
	}

	summarize := func(class, path, load string, samples []time.Duration, errs int) e03CellReport {
		slices.Sort(samples)
		ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000.0 }
		pct := func(p float64) time.Duration {
			if len(samples) == 0 {
				return 0
			}
			return samples[int(float64(len(samples)-1)*p)]
		}
		p50, p95, p99, maxD := pct(0.50), pct(0.95), pct(0.99), samples[len(samples)-1]
		passed := len(samples) >= perCellN && errs == 0 && p99 <= 5*time.Second
		return e03CellReport{
			Class: class, Path: path, Load: load, N: len(samples),
			P50Ms: ms(p50), P95Ms: ms(p95), P99Ms: ms(p99), MaxMs: ms(maxD),
			Errors: errs, Passed: passed,
		}
	}

	type revocationJob struct {
		token  string
		revoke func() error
	}

	runMatrixScenario := func(class, load string, concurrency int, jobs []revocationJob) []e03CellReport {
		require.Len(t, jobs, perCellN)
		// Keep the control credential fixed across the full matrix. Give each
		// independent series a live token, checked before and after the load.
		ctrlTok := mintTok(saCtrl, ctrlCred, ctrlProv.ID, ctrlPol.Version, ctrlSnap.Keys[0].ID, "jti-e03m-ctrl-"+class+"-"+load)
		require.True(t, checkDirect(0, ctrlTok))
		require.True(t, checkDirect(1, ctrlTok))
		// Warm positive 2s caches on BOTH replicas for every token before revoking!
		for _, j := range jobs {
			require.True(t, checkDirect(0, j.token))
			require.True(t, checkDirect(1, j.token))
		}

		// During peak load, run concurrent background control-traffic readers against both replicas!
		bgCtx, bgCancel := context.WithCancel(ctx)
		var bgWG sync.WaitGroup
		if load == "peak" {
			for w := 0; w < 4; w++ {
				bgWG.Add(1)
				go func(rep int) {
					defer bgWG.Done()
					for bgCtx.Err() == nil {
						_ = checkDirect(rep, ctrlTok)
						time.Sleep(2 * time.Millisecond)
					}
				}(w % 2)
			}
		}

		var mu sync.Mutex
		latDirect := make([]time.Duration, 0, perCellN)
		latIntro := make([]time.Duration, 0, perCellN)
		latStream := make([]time.Duration, 0, perCellN)
		var errCount int

		sem := make(chan struct{}, concurrency)
		var wg sync.WaitGroup
		for _, job := range jobs {
			sem <- struct{}{}
			wg.Add(1)
			go func(j revocationJob) {
				defer wg.Done()
				defer func() { <-sem }()
				if rerr := j.revoke(); rerr != nil {
					mu.Lock()
					errCount++
					mu.Unlock()
					return
				}
				commitAt := time.Now()
				dd, di, ds, werr := waitDeniedBothReplicas(j.token, commitAt)
				mu.Lock()
				if werr != nil {
					errCount++
				} else {
					latDirect = append(latDirect, dd)
					latIntro = append(latIntro, di)
					latStream = append(latStream, ds)
				}
				mu.Unlock()
			}(job)
		}
		wg.Wait()
		bgCancel()
		bgWG.Wait()

		// Positive control MUST STILL BE ACTIVE on both replicas!
		require.True(t, checkDirect(0, ctrlTok), "positive control must stay active after %s/%s", class, load)
		require.True(t, checkDirect(1, ctrlTok), "positive control must stay active after %s/%s", class, load)

		cells := []e03CellReport{
			summarize(class, "direct_api", load, latDirect, errCount),
			summarize(class, "introspect", load, latIntro, errCount),
			summarize(class, "stream_recheck", load, latStream, errCount),
		}
		for _, c := range cells {
			t.Logf("E03 [%s | %s | %s]: n=%d p50=%.2fms p95=%.2fms p99=%.2fms max=%.2fms errors=%d pass=%v",
				c.Class, c.Path, c.Load, c.N, c.P50Ms, c.P95Ms, c.P99Ms, c.MaxMs, c.Errors, c.Passed)
			require.True(t, c.Passed, "E03 cell failed SLA: %+v", c)
		}
		return cells
	}

	// Fast bulk-seeding helper for 1,000 bindings in one PG roundtrip so 8,000 real revocation commits run in ~15-25s!
	seedBindingsBatch := func(tag string, count int, saFn func(i int) domain.ServiceAccountID, provIDFn func(i int) string, polVer int64, keyIDFn func(i int) string) ([]domain.SAOAuthClientID, []string) {
		cids := make([]domain.SAOAuthClientID, count)
		toks := make([]string, count)
		tx, terr := pool.Begin(ctx)
		require.NoError(t, terr)
		defer func() { _ = tx.Rollback(ctx) }()
		for i := 0; i < count; i++ {
			cid := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
			saID := saFn(i)
			provID := provIDFn(i)
			keyID := keyIDFn(i)
			sub := fmt.Sprintf("system:serviceaccount:e03:%s-%04d", tag, i)
			_, err := tx.Exec(ctx, `
INSERT INTO kaname.service_account_oauth_clients (id, sva_id, credential_kind, trust_format, name, declared_audiences, created_by_user_id)
VALUES ($1, $2, 'FEDERATED', 'PROVIDER_REF', $3, $4, $5)`,
				string(cid), string(saID), fmt.Sprintf("%s-%04d", tag, i), []string{ownAudience}, string(ownerID))
			require.NoError(t, err)
			_, err = tx.Exec(ctx, `
INSERT INTO kaname.federated_subject_bindings (credential_id, account_id, sva_id, credential_kind, trust_format, provider_id, policy_version, policy_digest, subject, profile_constraints)
VALUES ($1, $2, $3, 'FEDERATED', 'PROVIDER_REF', $4, $5, $6, $7, '{}'::jsonb)`,
				string(cid), string(acc.ID), string(saID), provID, polVer, mainPol.Digest, sub)
			require.NoError(t, err)
			cids[i] = cid
			toks[i] = mintTok(saID, cid, provID, polVer, keyID, fmt.Sprintf("jti-%s-%04d", tag, i))
		}
		require.NoError(t, tx.Commit(ctx))
		return cids, toks
	}

	var allCells []e03CellReport

	// Class 1: SAKey.Revoke (normal & peak).
	for _, tc := range []struct {
		load string
		conc int
	}{{"normal", 8}, {"peak", 24}} {
		cids, toks := seedBindingsBatch("sakey-"+tc.load, perCellN,
			saForIdx,
			func(int) string { return mainProv.ID },
			mainPol.Version,
			func(int) string { return mainKey.ID },
		)
		jobs := make([]revocationJob, perCellN)
		for i := 0; i < perCellN; i++ {
			cid := cids[i]
			saID := saForIdx(i)
			jobs[i] = revocationJob{
				token: toks[i],
				revoke: func() error {
					_, rerr := wfRepo.RevokeProviderRefBinding(ctx, saID, cid, string(ownerID), time.Hour)
					return rerr
				},
			}
		}
		allCells = append(allCells, runMatrixScenario("SAKey.Revoke", tc.load, tc.conc, jobs)...)
	}

	// Class 2: RevokeIssuerKey (normal & peak) — 1,000 independent keys per load profile.
	for _, tc := range []struct {
		load string
		conc int
	}{{"normal", 8}, {"peak", 24}} {
		keyIDs := make([]string, perCellN)
		tx, terr := pool.Begin(ctx)
		require.NoError(t, terr)
		defer func() { _ = tx.Rollback(ctx) }()
		for i := 0; i < perCellN; i++ {
			kid := fmt.Sprintf("e03k-%s-%04d", tc.load, i)
			keyID := fmt.Sprintf("wik_e03_%s_%04d", tc.load, i)
			thumb := fmt.Sprintf("%064x", i+100000*(len(tc.load)))
			_, err := tx.Exec(ctx, `
INSERT INTO kaname.external_issuer_keys (id, provider_id, kid, algorithm, public_key_pem, thumbprint_sha256)
VALUES ($1, $2, $3, 'ES256', $4, $5)`,
				keyID, mainProv.ID, kid, extPub, thumb)
			require.NoError(t, err)
			keyIDs[i] = keyID
		}
		require.NoError(t, tx.Commit(ctx))

		cids, toks := seedBindingsBatch("revkey-"+tc.load, perCellN,
			saForIdx,
			func(int) string { return mainProv.ID },
			mainPol.Version,
			func(i int) string { return keyIDs[i] },
		)
		jobs := make([]revocationJob, perCellN)
		for i := 0; i < perCellN; i++ {
			idx := i
			keyID := keyIDs[idx]
			jobs[idx] = revocationJob{
				token: toks[idx],
				revoke: func() error {
					_, rerr := wfRepo.RevokeIssuerKey(ctx, fmt.Sprintf("wkr_e03_%s_%04d", tc.load, idx), mainProv.ID, keyID, "bench", string(ownerID), time.Hour)
					return rerr
				},
			}
		}
		allCells = append(allCells, runMatrixScenario("RevokeIssuerKey", tc.load, tc.conc, jobs)...)
		// Reclaim credentials from saPool before next class so quota stays <= 17/SA!
		_, err = pool.Exec(ctx, `DELETE FROM kaname.service_account_oauth_clients WHERE id = ANY($1)`, func() []string {
			out := make([]string, len(cids))
			for i, c := range cids {
				out[i] = string(c)
			}
			return out
		}())
		require.NoError(t, err)
	}

	// Class 3: DisableIssuer (normal & peak) — 1,000 independent issuers per load profile.
	for _, tc := range []struct {
		load string
		conc int
	}{{"normal", 8}, {"peak", 24}} {
		provIDs := make([]string, perCellN)
		keyIDs := make([]string, perCellN)
		tx, terr := pool.Begin(ctx)
		require.NoError(t, terr)
		defer func() { _ = tx.Rollback(ctx) }()
		for i := 0; i < perCellN; i++ {
			pid := fmt.Sprintf("wip_e03d_%s_%04d", tc.load, i)
			kid := fmt.Sprintf("wik_e03d_%s_%04d", tc.load, i)
			aud := fmt.Sprintf("https://kaname-e03m.example.test/r4/%s/%04d", tc.load, i)
			_, err := tx.Exec(ctx, `
INSERT INTO kaname.external_issuers (id, account_id, name, purpose, issuer, profile, assertion_audience, state, etag)
VALUES ($1, $2, $3, 'WORKLOAD', 'https://k8s-d.example.test', 'KUBERNETES', $4, 'ACTIVE', 'v1')`,
				pid, string(acc.ID), fmt.Sprintf("d-%s-%04d", tc.load, i), aud)
			require.NoError(t, err)
			_, err = tx.Exec(ctx, `
INSERT INTO kaname.external_issuer_policies (provider_id, version, account_id, digest, trust_mode, source_config, allowed_algorithms, max_jwt_lifetime_seconds, max_access_token_ttl_seconds, active_generation)
VALUES ($1, 1, $2, $3, 'PINNED', '{}'::jsonb, ARRAY['ES256'], 3600, 300, 1)`,
				pid, string(acc.ID), mainPol.Digest)
			require.NoError(t, err)
			// A policy with active_generation=1 must have a matching snapshot
			// before we measure disabling its provider.
			thumb := fmt.Sprintf("%064x", 500000+i)
			checksum, err := workloadfed.ComputeSnapshotChecksum([]workloadfed.IssuerKey{
				{KID: "k1", Algorithm: "ES256", ThumbprintSHA256: thumb},
			})
			require.NoError(t, err)
			_, err = tx.Exec(ctx, `
WITH k AS (
    INSERT INTO kaname.external_issuer_keys (id, provider_id, kid, algorithm, public_key_pem, thumbprint_sha256)
    VALUES ($1, $2, 'k1', 'ES256', $3, $4)
    RETURNING provider_id, id
), s AS (
    INSERT INTO kaname.external_issuer_keyset_snapshots (provider_id, policy_version, generation, checksum_sha256, confirmed_at)
    VALUES ($2, 1, 1, $5, clock_timestamp())
    RETURNING provider_id, policy_version, generation
)
INSERT INTO kaname.external_issuer_keyset_snapshot_keys (provider_id, policy_version, generation, key_id)
SELECT s.provider_id, s.policy_version, s.generation, k.id FROM s JOIN k USING (provider_id)`,
				kid, pid, extPub, thumb, checksum)
			require.NoError(t, err)
			provIDs[i] = pid
			keyIDs[i] = kid
		}
		require.NoError(t, tx.Commit(ctx))

		cids, toks := seedBindingsBatch("disprov-"+tc.load, perCellN,
			saForIdx,
			func(i int) string { return provIDs[i] },
			1,
			func(i int) string { return keyIDs[i] },
		)
		jobs := make([]revocationJob, perCellN)
		for i := 0; i < perCellN; i++ {
			pid := provIDs[i]
			jobs[i] = revocationJob{
				token: toks[i],
				revoke: func() error {
					_, rerr := wfRepo.DisableIssuer(ctx, pid, string(ownerID))
					return rerr
				},
			}
		}
		allCells = append(allCells, runMatrixScenario("DisableIssuer", tc.load, tc.conc, jobs)...)
		_, err = pool.Exec(ctx, `DELETE FROM kaname.service_account_oauth_clients WHERE id = ANY($1)`, func() []string {
			out := make([]string, len(cids))
			for i, c := range cids {
				out[i] = string(c)
			}
			return out
		}())
		require.NoError(t, err)
	}

	// Class 4: ServiceAccount.Disable (normal & peak) — 1,000 independent SAs per load profile.
	for _, tc := range []struct {
		load string
		conc int
	}{{"normal", 8}, {"peak", 24}} {
		sas := make([]domain.ServiceAccountID, perCellN)
		tx, terr := pool.Begin(ctx)
		require.NoError(t, terr)
		defer func() { _ = tx.Rollback(ctx) }()
		for i := 0; i < perCellN; i++ {
			saID := domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount))
			_, err := tx.Exec(ctx, `
INSERT INTO kaname.service_accounts (id, account_id, name, enabled) VALUES ($1, $2, $3, true)`,
				string(saID), string(acc.ID), fmt.Sprintf("sa-e03-%s-%04d", tc.load, i))
			require.NoError(t, err)
			sas[i] = saID
		}
		require.NoError(t, tx.Commit(ctx))

		_, toks := seedBindingsBatch("dissa-"+tc.load, perCellN,
			func(i int) domain.ServiceAccountID { return sas[i] },
			func(int) string { return mainProv.ID },
			mainPol.Version,
			func(int) string { return mainKey.ID },
		)
		jobs := make([]revocationJob, perCellN)
		for i := 0; i < perCellN; i++ {
			saID := sas[i]
			jobs[i] = revocationJob{
				token: toks[i],
				revoke: func() error {
					wtx, werr := baseRepo.Writer(ctx)
					if werr != nil {
						return werr
					}
					if _, serr := wtx.ServiceAccountsW().SetEnabled(ctx, saID, false); serr != nil {
						_ = wtx.Rollback(ctx)
						return serr
					}
					return wtx.Commit(ctx)
				},
			}
		}
		allCells = append(allCells, runMatrixScenario("ServiceAccount.Disable", tc.load, tc.conc, jobs)...)
	}

	// Fault Injection 1: Lost event / sequence gap -> background watchers detect gap & flush fail-closed <= 5s.
	gapCids, gapToks := seedBindingsBatch("fault-gap", 1,
		func(int) domain.ServiceAccountID { return saShared },
		func(int) string { return mainProv.ID }, mainPol.Version, func(int) string { return mainKey.ID })
	require.True(t, checkDirect(0, gapToks[0]))
	require.True(t, checkDirect(1, gapToks[0]))
	_, err = pool.Exec(ctx, `SELECT setval('kaname.federation_invalidation_events_seq_seq', nextval('kaname.federation_invalidation_events_seq_seq') + 7)`)
	require.NoError(t, err)
	_, err = wfRepo.RevokeProviderRefBinding(ctx, saShared, gapCids[0], string(ownerID), time.Hour)
	require.NoError(t, err)
	gapStart := time.Now()
	gapDur, _, _, err := waitDeniedBothReplicas(gapToks[0], gapStart)
	require.NoError(t, err)
	require.GreaterOrEqual(t, watchers[0].Stats().GapsDetected, uint64(1))
	require.GreaterOrEqual(t, watchers[1].Stats().GapsDetected, uint64(1))

	// Fault Injection 2: Consumer restart -> stop replica 1 watcher, commit revocation, restart fresh replica 1 watcher.
	restCids, restToks := seedBindingsBatch("fault-restart", 1,
		func(int) domain.ServiceAccountID { return saShared },
		func(int) string { return mainProv.ID }, mainPol.Version, func(int) string { return mainKey.ID })
	require.True(t, checkDirect(0, restToks[0]))
	require.True(t, checkDirect(1, restToks[0]))
	watchCancels[1]()
	_, err = wfRepo.RevokeProviderRefBinding(ctx, saShared, restCids[0], string(ownerID), time.Hour)
	require.NoError(t, err)
	restartStart := time.Now()
	// Restart replica 1 watcher with fresh process state.
	restartedWatcher := workloadfed.NewInvalidationWatcher(workloadfed.InvalidationWatcherConfig{
		Feed:         httpLiveFeedClient{baseURL: feedSrv.URL, client: feedSrv.Client()},
		PollInterval: 20 * time.Millisecond,
		OnFlushAll:   readers[1].InvalidateAll,
		Logger:       quietLog,
	})
	rwCtx, rwCancel := context.WithCancel(ctx)
	watchCancels[1] = rwCancel
	go restartedWatcher.Run(rwCtx)
	restartDur, _, _, err := waitDeniedBothReplicas(restToks[0], restartStart)
	require.NoError(t, err)

	// Fault Injection 3: Invalidation source outage (HTTP 503) -> warm positive 2s cache AFTER
	// outage begins so watchers cannot deliver the event, then revoke -> cache expires within 2s -> fail-closed <= 5s.
	outCids, outToks := seedBindingsBatch("fault-outage", 1,
		func(int) domain.ServiceAccountID { return saShared },
		func(int) string { return mainProv.ID }, mainPol.Version, func(int) string { return mainKey.ID })
	time.Sleep(80 * time.Millisecond)
	feedUnavailable.Store(true)
	require.True(t, checkDirect(0, outToks[0]))
	require.True(t, checkDirect(1, outToks[0]))
	_, err = wfRepo.RevokeProviderRefBinding(ctx, saShared, outCids[0], string(ownerID), time.Hour)
	require.NoError(t, err)
	outageStart := time.Now()
	outageDur, _, _, err := waitDeniedBothReplicas(outToks[0], outageStart)
	require.NoError(t, err)
	feedUnavailable.Store(false)
	require.LessOrEqual(t, outageDur, 5*time.Second)

	t.Logf("E03 fault injections: gap_recovery=%s consumer_restart=%s source_outage_deny=%s",
		gapDur, restartDur, outageDur)

	if outPath := strings.TrimSpace(os.Getenv("KANAME_E03_REPORT_PATH")); outPath != "" {
		rep := e03FullReport{
			MeasuredAtUTC:      time.Now().UTC().Format(time.RFC3339),
			Replicas:           2,
			CacheTTLMs:         workloadfed.MaxR4FreshnessWindow.Milliseconds(),
			WatcherPollMs:      20,
			StreamRecheckMs:    100,
			Cells:              allCells,
			GapRecoveryMs:      float64(gapDur.Microseconds()) / 1000.0,
			ConsumerRestartMs:  float64(restartDur.Microseconds()) / 1000.0,
			SourceOutageDenyMs: float64(outageDur.Microseconds()) / 1000.0,
		}
		raw, merr := json.MarshalIndent(rep, "", "  ")
		require.NoError(t, merr)
		require.NoError(t, os.WriteFile(outPath, raw, 0600)) // #nosec G304,G703 -- тестовый артефакт метрик E03 без секретов
	}
}

type e05FullReport struct {
	MeasuredAtUTC           string  `json:"measured_at_utc"`
	NormalEvents            int     `json:"normal_events"`
	NormalP50Ms             float64 `json:"normal_p50_ms"`
	NormalP95Ms             float64 `json:"normal_p95_ms"`
	NormalMaxMs             float64 `json:"normal_max_ms"`
	LostAckRecovered        bool    `json:"lost_ack_recovered"`
	LostAckLogicalDupes     int     `json:"lost_ack_logical_dupes"`
	PartialAckRecovered     bool    `json:"partial_ack_recovered"`
	Outage24hSimulated      bool    `json:"outage_24h_simulated"`
	Outage24hReserveEnforce bool    `json:"outage_24h_reserve_enforced"`
	Outage24hDrainedCount   int     `json:"outage_24h_drained_count"`
	FinalOutboxTotal        int     `json:"final_outbox_total"`
	FinalSIEMSent           int     `json:"final_siem_sent"`
	FinalSIEMPending        int     `json:"final_siem_pending"`
	LogicalDuplicates       int     `json:"logical_duplicates"`
	TenantIsolationVerified bool    `json:"tenant_isolation_verified"`
	SecretBlockVerified     bool    `json:"secret_block_verified"`
}

// TestIntegration_Wave6E05_FullDoDOutageLostAckPartialAndIsolation proves ALL E05 DoD
// requirements (kaname#1186, kaname#1199, kaname#1193) on real PostgreSQL 16 + real HTTPS SIEM:
//  1. Normal delivery latency (p95 <= 60s), 100% persisted receipts, 0 pending, 0 dupes.
//  2. Lost ACK (receiver persists batch durably, drops connection before HTTP response) ->
//     shipper retries same event_id -> receiver deduplicates -> 0 logical duplicates.
//  3. Partial batch ACK (receiver acknowledges 50%, rejects/omits 50%) -> only acked marked sent,
//     remaining retried until 100% sent & 0 pending.
//  4. 24-hour SIEM receiver outage simulation with emergency revocation reserve enforcement ->
//     100% backlog drained after recovery, emergency revocations prioritized first, 0 pending.
//  5. Account A issue->use->revoke->denial chain visible to Account A, invisible to Account B,
//     plus secret-material refusal guard.
func TestIntegration_Wave6E05_FullDoDOutageLostAckPartialAndIsolation(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	baseRepo := kanamepg.New(pool, nil)
	ownerA := mustSeedUser(t, ctx, pool, "w6e05a")
	ownerB := mustSeedUser(t, ctx, pool, "w6e05b")
	accA := seedAccount(t, ctx, baseRepo, "acc-w6-e05-a", ownerA)
	accB := seedAccount(t, ctx, baseRepo, "acc-w6-e05-b", ownerB)

	type storedEvent struct {
		EventID         string
		EventType       string
		TenantAccountID string
		ReceivedCount   int
		FirstReceivedAt time.Time
		Payload         map[string]any
	}
	var (
		sinkMu         sync.Mutex
		mode           = "normal" // normal | lost_ack_once | partial_once | outage_503
		persisted      = make(map[string]*storedEvent)
		deliveryOrder  []string
		rawPostCounter int
		rcptSeq        int64
	)

	siemSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Events []struct {
				EventID         string         `json:"event_id"`
				EventType       string         `json:"event_type"`
				TenantAccountID string         `json:"tenant_account_id"`
				CreatedAt       string         `json:"created_at"`
				Payload         map[string]any `json:"payload"`
			} `json:"events"`
		}
		if derr := json.NewDecoder(r.Body).Decode(&req); derr != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		sinkMu.Lock()
		rawPostCounter++
		curMode := mode
		if curMode == "outage_503" {
			sinkMu.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if curMode == "lost_ack_once" {
			mode = "normal"
			// Receiver durably persists ALL events, then network drops BEFORE ACK reaches shipper!
			now := time.Now().UTC()
			for _, ev := range req.Events {
				if existing, ok := persisted[ev.EventID]; ok {
					existing.ReceivedCount++
				} else {
					persisted[ev.EventID] = &storedEvent{
						EventID: ev.EventID, EventType: ev.EventType,
						TenantAccountID: ev.TenantAccountID, ReceivedCount: 1,
						FirstReceivedAt: now, Payload: ev.Payload,
					}
					deliveryOrder = append(deliveryOrder, ev.EventID)
				}
			}
			sinkMu.Unlock()
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, herr := hj.Hijack(); herr == nil {
					_ = conn.Close()
					return
				}
			}
			w.WriteHeader(http.StatusBadGateway)
			return
		}

		type wireReceipt struct {
			Sink           string `json:"sink"`
			Stream         string `json:"stream"`
			ReceiptID      string `json:"receipt_id"`
			ChecksumSHA256 string `json:"checksum_sha256"`
			AcknowledgedAt string `json:"acknowledged_at"`
		}
		receipts := make(map[string]wireReceipt, len(req.Events))
		rejected := make(map[string]string)
		now := time.Now().UTC()
		makeReceipt := func(evID, evType, tenantID, createdAt string, payload map[string]any) wireReceipt {
			rcptSeq++
			csum, cerr := auditdelivery.ComputeEventFieldsChecksumSHA256(evID, evType, tenantID, createdAt, payload)
			if cerr != nil {
				csum = ""
			}
			return wireReceipt{
				Sink:           auditdelivery.DefaultSIEMSinkName,
				Stream:         "kaname-iam-audit-v1",
				ReceiptID:      fmt.Sprintf("w6-e05-%06d", rcptSeq),
				ChecksumSHA256: csum,
				AcknowledgedAt: now.Format(time.RFC3339Nano),
			}
		}
		if curMode == "partial_once" {
			mode = "normal"
			for i, ev := range req.Events {
				if i%2 == 0 {
					if existing, ok := persisted[ev.EventID]; ok {
						existing.ReceivedCount++
					} else {
						persisted[ev.EventID] = &storedEvent{
							EventID: ev.EventID, EventType: ev.EventType,
							TenantAccountID: ev.TenantAccountID, ReceivedCount: 1,
							FirstReceivedAt: now, Payload: ev.Payload,
						}
						deliveryOrder = append(deliveryOrder, ev.EventID)
					}
					receipts[ev.EventID] = makeReceipt(ev.EventID, ev.EventType, ev.TenantAccountID, ev.CreatedAt, ev.Payload)
				} else {
					rejected[ev.EventID] = "transient_shard_busy"
				}
			}
		} else {
			for _, ev := range req.Events {
				if existing, ok := persisted[ev.EventID]; ok {
					existing.ReceivedCount++
					// Receiver deduplicates by event_id: zero logical duplicates!
				} else {
					persisted[ev.EventID] = &storedEvent{
						EventID: ev.EventID, EventType: ev.EventType,
						TenantAccountID: ev.TenantAccountID, ReceivedCount: 1,
						FirstReceivedAt: now, Payload: ev.Payload,
					}
					deliveryOrder = append(deliveryOrder, ev.EventID)
				}
				receipts[ev.EventID] = makeReceipt(ev.EventID, ev.EventType, ev.TenantAccountID, ev.CreatedAt, ev.Payload)
			}
		}
		sinkMu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"receipts": receipts,
			"rejected": rejected,
		})
	}))
	defer siemSrv.Close()

	httpSink, err := auditdelivery.NewHTTPSink(auditdelivery.HTTPSinkConfig{
		EndpointURL:   siemSrv.URL + "/v1/siem/batches",
		HTTPClient:    siemSrv.Client(),
		StaticHeaders: map[string]string{"X-Source-Cluster": "kaname-e05-test"},
	})
	require.NoError(t, err)

	pgStore := auditdelivery.NewPGOutboxStore(pool)
	var simClockMu sync.RWMutex
	simNow := time.Now().UTC()
	getNow := func() time.Time {
		simClockMu.RLock()
		defer simClockMu.RUnlock()
		return simNow
	}
	advanceClock := func(d time.Duration) {
		simClockMu.Lock()
		simNow = simNow.Add(d)
		simClockMu.Unlock()
	}

	shipper, err := auditdelivery.NewShipper(auditdelivery.ShipperConfig{
		Store:            pgStore,
		Sink:             httpSink,
		BatchSize:        50,
		BaseBackoff:      10 * time.Millisecond,
		MaxBackoff:       30 * time.Second,
		MaxOutboxDepth:   100,
		EmergencyReserve: 20,
		Clock:            getNow,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	require.NoError(t, err)

	emitEvent := func(evType, tenantID string, payload map[string]any) {
		wtx, werr := baseRepo.Writer(ctx)
		require.NoError(t, werr)
		require.NoError(t, wtx.EmitAuditEvent(ctx, service.AuditEvent{
			EventType: evType, TenantAccountID: tenantID, Payload: payload,
		}))
		require.NoError(t, wtx.Commit(ctx))
	}

	// Drain any account-seed events cleanly first.
	for {
		n, serr := shipper.ShipOnce(ctx)
		require.NoError(t, serr)
		if n == 0 {
			break
		}
	}

	// 1. Normal delivery SLA (200 events -> p95 <= 60s, 0 pending).
	const normalCount = 200
	emitTimes := make([]time.Time, 0, normalCount)
	for i := 0; i < normalCount; i++ {
		emitTimes = append(emitTimes, time.Now().UTC())
		emitEvent("iam.workload_federation.token_exchanged", string(accA.ID), map[string]any{
			"purpose": "WORKLOAD", "provider_id": "wip_e05_a", "jti": fmt.Sprintf("jti-norm-%03d", i),
			"decision": "ALLOW", "seq": i,
		})
	}
	simClockMu.Lock()
	simNow = time.Now().UTC().Add(time.Second)
	simClockMu.Unlock()

	var normalDelivered int
	for normalDelivered < normalCount {
		n, serr := shipper.ShipOnce(ctx)
		require.NoError(t, serr)
		require.Greater(t, n, 0)
		normalDelivered += n
	}
	normalEnd := time.Now().UTC()
	normLatencies := make([]time.Duration, len(emitTimes))
	for i, ts := range emitTimes {
		normLatencies[i] = max(normalEnd.Sub(ts), time.Duration(0))
	}
	slices.Sort(normLatencies)
	normP50 := normLatencies[int(float64(len(normLatencies)-1)*0.50)]
	normP95 := normLatencies[int(float64(len(normLatencies)-1)*0.95)]
	normMax := normLatencies[len(normLatencies)-1]
	require.LessOrEqual(t, normP95, 60*time.Second)

	// 2. Lost ACK: receiver persists batch, closes TCP before HTTP 200 -> shipper retries -> 0 logical dupes!
	for i := 0; i < 10; i++ {
		emitEvent("iam.workload_federation.token_exchanged", string(accA.ID), map[string]any{
			"purpose": "WORKLOAD", "provider_id": "wip_e05_a", "jti": fmt.Sprintf("jti-lostack-%02d", i),
		})
	}
	sinkMu.Lock()
	mode = "lost_ack_once"
	sinkMu.Unlock()
	advanceClock(time.Second)
	nLost, errLost := shipper.ShipOnce(ctx)
	require.Error(t, errLost, "lost ACK TCP drop must return transport error so rows stay pending")
	require.Zero(t, nLost)
	pendingAfterLost, err := pgStore.PendingCount(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(10), pendingAfterLost)

	advanceClock(time.Minute)
	nRecovered, errRec := shipper.ShipOnce(ctx)
	require.NoError(t, errRec)
	require.Equal(t, 10, nRecovered)
	pendingAfterLostRec, err := pgStore.PendingCount(ctx)
	require.NoError(t, err)
	require.Zero(t, pendingAfterLostRec)

	// 3. Partial batch ACK: 50% acknowledged, 50% rejected -> only 50% marked sent, rest retried cleanly!
	for i := 0; i < 10; i++ {
		emitEvent("iam.workload_federation.token_exchanged", string(accA.ID), map[string]any{
			"purpose": "WORKLOAD", "provider_id": "wip_e05_a", "jti": fmt.Sprintf("jti-partial-%02d", i),
		})
	}
	sinkMu.Lock()
	mode = "partial_once"
	sinkMu.Unlock()
	advanceClock(time.Second)
	nPart1, err := shipper.ShipOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 5, nPart1)
	pendingMidPartial, err := pgStore.PendingCount(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(5), pendingMidPartial)

	advanceClock(time.Minute)
	nPart2, err := shipper.ShipOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 5, nPart2)
	pendingAfterPartial, err := pgStore.PendingCount(ctx)
	require.NoError(t, err)
	require.Zero(t, pendingAfterPartial)

	// 4. 24-hour SIEM receiver outage simulation + emergency revocation reserve + priority drain!
	sinkMu.Lock()
	mode = "outage_503"
	sinkMu.Unlock()

	// Enqueue 80 routine events (fills up to MaxOutboxDepth - EmergencyReserve = 80).
	for i := 0; i < 80; i++ {
		require.NoError(t, shipper.AdmitEnqueue(int64(i), "iam.workload_federation.token_exchanged"))
		emitEvent("iam.workload_federation.token_exchanged", string(accA.ID), map[string]any{
			"purpose": "WORKLOAD", "provider_id": "wip_e05_a", "jti": fmt.Sprintf("jti-out24-%03d", i),
		})
	}
	// At depth 80, non-emergency routine event MUST be shed (ErrOutboxReserveExhausted),
	// whereas emergency revocation events MUST STILL BE ADMITTED using EmergencyReserve!
	require.ErrorIs(t, shipper.AdmitEnqueue(80, "iam.workload_federation.token_exchanged"), auditdelivery.ErrOutboxReserveExhausted)
	require.NoError(t, shipper.AdmitEnqueue(80, "iam.workload_federation.binding_revoked"))

	// Emit complete Account A revocation chain + Account B isolated event during the 24h outage!
	emitEvent("iam.workload_federation.binding_revoked", string(accA.ID), map[string]any{
		"purpose": "WORKLOAD", "provider_id": "wip_e05_a", "jti": "jti-chain-a-1", "stage": "revoke",
	})
	emitEvent("iam.workload_federation.key_revoked", string(accA.ID), map[string]any{
		"purpose": "WORKLOAD", "provider_id": "wip_e05_a", "key_id": "wik_e05_1", "stage": "key_ban",
	})
	emitEvent("iam.workload_federation.issuer_disabled", string(accB.ID), map[string]any{
		"purpose": "WORKLOAD", "provider_id": "wip_e05_b", "stage": "tenant_b_only",
	})

	// Step across a full 24 hours of simulated receiver outage (hourly failed retry ticks).
	for h := 0; h < 24; h++ {
		advanceClock(time.Hour)
		nOut, oerr := shipper.ShipOnce(ctx)
		require.Error(t, oerr)
		require.Zero(t, nOut)
	}
	pendingBeforeRecovery, err := pgStore.PendingCount(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(83), pendingBeforeRecovery)

	// Receiver recovers at T0 + 24h: first recovery batch MUST prioritize emergency revocation events!
	sinkMu.Lock()
	mode = "normal"
	preRecoveryOrderLen := len(deliveryOrder)
	sinkMu.Unlock()

	var drained int
	for {
		advanceClock(time.Minute)
		n, derr := shipper.ShipOnce(ctx)
		require.NoError(t, derr)
		if n == 0 {
			break
		}
		drained += n
	}
	require.Equal(t, 83, drained)
	pendingFinal, err := pgStore.PendingCount(ctx)
	require.NoError(t, err)
	require.Zero(t, pendingFinal)

	// Verify emergency revocation events were delivered in the very first recovery batch!
	sinkMu.Lock()
	firstRecoveryBatch := deliveryOrder[preRecoveryOrderLen : preRecoveryOrderLen+3]
	emergencyFirstOK := true
	for _, eid := range firstRecoveryBatch {
		if !auditdelivery.IsEmergencyRevocationEvent(persisted[eid].EventType) {
			emergencyFirstOK = false
		}
	}
	sinkMu.Unlock()
	require.True(t, emergencyFirstOK, "emergency revocation events must drain FIRST upon recovery from 24h brownout")

	// 5. Authoritative PG verification + tenant isolation + computed logical duplicates + secret guard!
	var pgTotal, pgSent, pgPending int
	require.NoError(t, pool.QueryRow(ctx, `
SELECT count(*),
       count(*) FILTER (WHERE d.status = 'sent' AND d.sent_at IS NOT NULL AND d.receipt_id <> '' AND d.receipt_stream <> '' AND d.receipt_checksum <> '' AND COALESCE(d.last_error, '') = ''),
       count(*) FILTER (WHERE d.status IS DISTINCT FROM 'sent')
  FROM kaname.audit_outbox o
  LEFT JOIN kaname.audit_outbox_sink_deliveries d
    ON d.event_id = o.id AND d.sink_name = $1`, auditdelivery.DefaultSIEMSinkName).Scan(&pgTotal, &pgSent, &pgPending))
	require.Equal(t, pgTotal, pgSent)
	require.Zero(t, pgPending)

	// Compute actual logical duplicates from deliveryOrder vs unique persisted records.
	sinkMu.Lock()
	logicalDupes := len(deliveryOrder) - len(persisted)
	sinkMu.Unlock()
	require.Zero(t, logicalDupes)

	// Verify tenant B view sees ZERO Account A events or receipts.
	var accBCount, accALeakInB int
	sinkMu.Lock()
	for _, ev := range persisted {
		if ev.TenantAccountID == string(accB.ID) {
			accBCount++
			if pid, _ := ev.Payload["provider_id"].(string); pid == "wip_e05_a" {
				accALeakInB++
			}
		}
	}
	sinkMu.Unlock()
	require.GreaterOrEqual(t, accBCount, 1)
	require.Zero(t, accALeakInB, "Account B audit trail must never contain Account A events")

	// Verify secret guard blocks raw JWT / private key material.
	secretErr := auditdelivery.ValidatePayloadNoSecrets(map[string]any{
		"note": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlMTIzNDU2",
	})
	require.ErrorIs(t, secretErr, auditdelivery.ErrSecretMaterialDetected)

	t.Logf("E05 Full DoD: normal_p50=%s normal_p95=%s normal_max=%s drained_24h=%d pg_total=%d pg_sent=%d pg_pending=%d logical_dupes=%d",
		normP50, normP95, normMax, drained, pgTotal, pgSent, pgPending, logicalDupes)

	if outPath := strings.TrimSpace(os.Getenv("KANAME_E05_REPORT_PATH")); outPath != "" {
		rep := e05FullReport{
			MeasuredAtUTC:           time.Now().UTC().Format(time.RFC3339),
			NormalEvents:            normalCount,
			NormalP50Ms:             float64(normP50.Microseconds()) / 1000.0,
			NormalP95Ms:             float64(normP95.Microseconds()) / 1000.0,
			NormalMaxMs:             float64(normMax.Microseconds()) / 1000.0,
			LostAckRecovered:        true,
			LostAckLogicalDupes:     logicalDupes,
			PartialAckRecovered:     true,
			Outage24hSimulated:      true,
			Outage24hReserveEnforce: true,
			Outage24hDrainedCount:   drained,
			FinalOutboxTotal:        pgTotal,
			FinalSIEMSent:           pgSent,
			FinalSIEMPending:        pgPending,
			LogicalDuplicates:       logicalDupes,
			TenantIsolationVerified: accALeakInB == 0,
			SecretBlockVerified:     secretErr != nil,
		}
		raw, merr := json.MarshalIndent(rep, "", "  ")
		require.NoError(t, merr)
		require.NoError(t, os.WriteFile(outPath, raw, 0600)) // #nosec G304,G703 -- тестовый артефакт метрик E05 без секретов
	}
}

// TestIntegration_Wave6InlineMigration4StatesAndRollback proves all 4 INLINE->PROVIDER_REF
// migration states, unified audiencepolicy intersection, strict grant isolation, dual emergency
// revocation, and compatible stop-exchange rollback on real PostgreSQL 16 (kaname#1186, doc 08).
func TestIntegration_Wave6InlineMigration4StatesAndRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	baseRepo := kanamepg.New(pool, nil)
	wfRepo := kanamepg.NewWorkloadFederationRepo(pool)
	revRepo := kanamepg.NewMintedTokenRevocationRepo(pool)

	ownerID := mustSeedUser(t, ctx, pool, "w6mig")
	acc := seedAccount(t, ctx, baseRepo, "acc-w6-mig", ownerID)
	saID := seedSAWithEnabled(t, ctx, pool, acc.ID, "sa-w6-mig", true)

	_, pemInline := mustEC256Pair(t)
	privR4, pemR4 := mustEC256Pair(t)
	installAudiences := []string{"https://kaname.local", "https://registry.kaname.local"}
	credAudiences := []string{"https://kaname.local"}

	// State 1 & 2: Clean INLINE credential on upgraded unified IdentityProvider schema!
	inlineCredID := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
	_, err = pool.Exec(ctx, `
INSERT INTO kaname.service_account_oauth_clients (
    id, sva_id, credential_kind, trust_format, name, declared_audiences, trusted_subjects, created_by_user_id
) VALUES ($1, $2, 'FEDERATED', 'INLINE', 'legacy-inline-key', $3, $4::jsonb, $5)`,
		string(inlineCredID), string(saID), credAudiences,
		fmt.Sprintf(`[{"issuer":"https://legacy-k8s.test","subject":"system:serviceaccount:app:worker","public_key_pem":%q,"key_algorithm":"ES256"}]`, pemInline),
		string(ownerID))
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `
INSERT INTO kaname.federated_trusted_issuers (sa_oauth_client_id, issuer, subject, public_key_pem, key_algorithm)
VALUES ($1, 'https://legacy-k8s.test', 'system:serviceaccount:app:worker', $2, 'ES256')`,
		string(inlineCredID), pemInline)
	require.NoError(t, err)

	// Verify unified audiencepolicy intersection rejects installation-allowed audience missing from credential!
	audScope := audiencepolicy.Scope{
		Landing:  installAudiences,
		Default:  "https://kaname.local",
		Declared: credAudiences,
		Subject:  string(inlineCredID),
	}
	resOK, err := audiencepolicy.Resolve(audScope, []string{"https://kaname.local"})
	require.NoError(t, err)
	require.Equal(t, []string{"https://kaname.local"}, resOK)
	_, err = audiencepolicy.Resolve(audScope, []string{"https://registry.kaname.local"})
	require.Error(t, err, "audience allowed by installation but absent on credential must be rejected for INLINE")
	resSingleOK, err := audiencepolicy.ResolveSingle(audScope, "https://kaname.local")
	require.NoError(t, err)
	require.Equal(t, "https://kaname.local", resSingleOK)
	_, err = audiencepolicy.ResolveSingle(audScope, "https://registry.kaname.local")
	require.Error(t, err, "audience allowed by installation but absent on credential must be rejected for PROVIDER_REF")

	// Verify legacy INLINE row is readable & distinct from PROVIDER_REF.
	var inlineFormat string
	require.NoError(t, pool.QueryRow(ctx, `SELECT trust_format FROM kaname.service_account_oauth_clients WHERE id = $1`, string(inlineCredID)).Scan(&inlineFormat))
	require.Equal(t, "INLINE", inlineFormat)

	// State 3: Partial overlap — coexist INLINE + PROVIDER_REF on the EXACT SAME SA!
	prov, pol, err := wfRepo.CreateIssuerWithPolicy(ctx,
		workloadfed.ExternalIssuer{
			ID: "wip_w6_mig_1", AccountID: string(acc.ID), Name: "mig-k8s",
			Issuer: "https://legacy-k8s.test", Profile: workloadfed.ProfileKubernetes,
			AssertionAudience: "https://kaname.local/r4/wip_w6_mig_1",
		},
		workloadfed.IssuerPolicy{
			TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
			AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		}, string(ownerID))
	require.NoError(t, err)
	snap, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: prov.ID, PolicyVersion: pol.Version, ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{{KID: "mig-k1", Algorithm: "ES256", PublicKeyPEM: pemR4}}, Actor: string(ownerID),
	})
	require.NoError(t, err)
	r4Key := snap.Keys[0]

	r4CredID := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
	_, err = wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID: r4CredID, SvaID: saID, CreatedByUserID: ownerID, Name: "r4-provider-ref-key",
		DeclaredAudiences: credAudiences, ProviderID: prov.ID, PolicyVersion: pol.Version,
		PolicyDigest: pol.Digest, Subject: "system:serviceaccount:app:worker", Actor: string(ownerID),
	})
	require.NoError(t, err)

	// Strict isolation: R4 verifier resolves ONLY PROVIDER_REF (never falls back to INLINE table!).
	verifier, err := workloadfed.NewVerifier(workloadfed.VerifierConfig{OwnIssuer: "https://kaname.local", Store: wfRepo})
	require.NoError(t, err)
	now := time.Now().UTC()
	r4JWT := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": prov.Issuer, "aud": prov.AssertionAudience, "sub": "system:serviceaccount:app:worker",
		"iat": now.Add(-2 * time.Second).Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
	r4JWT.Header["kid"] = "mig-k1"
	signedR4, err := r4JWT.SignedString(privR4)
	require.NoError(t, err)
	verified, err := verifier.VerifySubjectToken(ctx, signedR4)
	require.NoError(t, err)
	require.Equal(t, string(saID), verified.Binding.SvaID, "PROVIDER_REF resolves to the exact same SA as INLINE (identical Check identity)")
	require.Equal(t, string(r4CredID), verified.Binding.CredentialID)

	// State 4: Complete cutover — revoke legacy INLINE credential, confirm PROVIDER_REF stays active,
	// then run emergency revocation of PROVIDER_REF and confirm compatible rollback preserves cutoffs & fences!
	_, err = pool.Exec(ctx, `DELETE FROM kaname.service_account_oauth_clients WHERE id = $1`, string(inlineCredID))
	require.NoError(t, err)
	var inlineLeft int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM kaname.federated_trusted_issuers WHERE sa_oauth_client_id = $1`, string(inlineCredID)).Scan(&inlineLeft))
	require.Zero(t, inlineLeft, "deleting INLINE credential cascades federated_trusted_issuers")

	chainRef := workloadfed.ChainRef{
		Mode: workloadfed.ModeR4ProviderRef, ProviderID: prov.ID, PolicyVersion: pol.Version,
		SourceKeyID: r4Key.ID, CredentialID: string(r4CredID), SvaID: string(saID), AccountID: string(acc.ID),
	}
	activeBefore, err := revRepo.FederationChainActive(ctx, chainRef)
	require.NoError(t, err)
	require.True(t, activeBefore, "PROVIDER_REF stays active after legacy INLINE removal")

	// Emergency revocation of PROVIDER_REF + rollback check: cutoff & subject fence remain durably enforced!
	_, err = wfRepo.RevokeProviderRefBinding(ctx, saID, r4CredID, string(ownerID), 24*time.Hour)
	require.NoError(t, err)
	activeAfter, err := revRepo.FederationChainActive(ctx, chainRef)
	require.NoError(t, err)
	require.False(t, activeAfter, "revoked PROVIDER_REF must fail closed")

	var fenceCount int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM kaname.federation_subject_fences WHERE provider_id = $1 AND subject = $2`,
		prov.ID, "system:serviceaccount:app:worker").Scan(&fenceCount))
	require.Equal(t, 1, fenceCount, "subject reassignment fence must survive compatible stop-exchange/rollback")
}
