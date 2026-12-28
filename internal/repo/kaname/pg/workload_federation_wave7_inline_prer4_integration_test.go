// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/corelib/tokenpolicy"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/signingkeys"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/clientassertion"
	"github.com/PRO-Robotech/kaname/internal/clienttokenwire"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/failurewindow"
	"github.com/PRO-Robotech/kaname/internal/handler/clienttokenhttp"
	"github.com/PRO-Robotech/kaname/internal/keywrap"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/tokenrevocation"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

// TestIntegration_Wave7_InlinePreR4MigrationAll4StatesAndRollback proves the
// real pre-R4 -> R4 -> coexistence -> cutover -> compatible rollback migration
// matrix starting from a POPULATED pre-R4 PostgreSQL 16 database (stopped at
// 20261223173000 BEFORE any R4 migration runs), exercising live jwt-bearer
// exchange, live RFC 8693 token-exchange, and live relational AuthZ Check at
// every stage (kaname#1186, ADR-0009, FR-IAM-38).
func TestIntegration_Wave7_InlinePreR4MigrationAll4StatesAndRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()

	// 1. Start from a brand-new EMPTY PostgreSQL 16 database and apply migrations
	//    STRICTLY UP TO 20261223173000 (immediately before 20261224140000_workload_federation_r4_p0.sql).
	dsn := pgtest.NewEmptyDB(t)
	sqlDB, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })

	goose.SetBaseFS(migrations.FS)
	require.NoError(t, goose.SetDialect("postgres"))
	const preR4Version int64 = 20261223173000
	require.NoError(t, goose.UpTo(sqlDB, ".", preR4Version), "pre-R4 migrations up to 20261223173000 must succeed")

	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	// Confirm R4 schema objects do NOT exist yet in State 1.
	var hasTrustFormatCol, hasExternalIssuersTbl bool
	require.NoError(t, pool.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'kaname'
       AND table_name = 'service_account_oauth_clients'
       AND column_name = 'trust_format'
),
EXISTS (
    SELECT 1 FROM information_schema.tables
     WHERE table_schema = 'kaname'
       AND table_name = 'external_issuers'
)`).Scan(&hasTrustFormatCol, &hasExternalIssuersTbl))
	require.False(t, hasTrustFormatCol, "pre-R4 DB must not have trust_format column yet")
	require.False(t, hasExternalIssuersTbl, "pre-R4 DB must not have external_issuers table yet")

	// 2. Populate the pre-R4 database with Account, Project, ServiceAccount,
	//    RBAC relation_fact (v_get allowed, v_update denied), and a real pre-R4
	//    INLINE FEDERATED SAKey (service_account_oauth_clients + federated_trusted_issuers).
	baseRepo := kanamepg.New(pool, nil)
	ownerID := mustSeedUser(t, ctx, pool, "w7prer4")
	acc := seedAccount(t, ctx, baseRepo, "acc-w7-prer4", ownerID)
	prj := seedProject(t, ctx, baseRepo, acc.ID, "prj-w7-prer4")
	saID := seedSAWithEnabled(t, ctx, pool, acc.ID, "sa-w7-prer4", true)
	saSubject := "service_account:" + string(saID)
	controlOwner := mustSeedUser(t, ctx, pool, "w7prer4control")
	controlAccount := seedAccount(t, ctx, baseRepo, "acc-w7-prer4-control", controlOwner)
	controlSA := seedSAWithEnabled(t, ctx, pool, controlAccount.ID, "sa-w7-prer4-control", true)

	_, err = pool.Exec(ctx, `
INSERT INTO kaname.relation_fact (object_type, object_id, relation, subject)
VALUES ('project', $1, 'v_get', $2)`, string(prj.ID), saSubject)
	require.NoError(t, err)

	privInline, pemInline := mustEC256Pair(t)
	privR4, pemR4 := mustEC256Pair(t)
	const (
		ownIssuer       = "https://kaname.local"
		audPrimary      = "https://kaname.local"
		audRegistry     = "https://registry.kaname.local"
		legacyExtIssuer = "https://legacy-k8s.prer4.test"
		workloadSubject = "system:serviceaccount:prod:worker"
		controlSubject  = "system:serviceaccount:prod:worker-control"
	)

	insertPreR4Inline := func(keyName, subject, publicPEM string, sa domain.ServiceAccountID, owner domain.UserID) domain.SAOAuthClientID {
		cid := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
		_, ierr := pool.Exec(ctx, `
INSERT INTO kaname.service_account_oauth_clients (
    id, sva_id, credential_kind, name, declared_audiences, trusted_subjects, created_by_user_id
) VALUES ($1, $2, 'FEDERATED', $3, $4, $5::jsonb, $6)`,
			string(cid), string(sa), keyName, []string{audPrimary},
			fmt.Sprintf(`[{"issuer":%q,"subject_pattern":%q}]`, legacyExtIssuer, subject),
			string(owner))
		require.NoError(t, ierr)
		_, ierr = pool.Exec(ctx, `
INSERT INTO kaname.federated_trusted_issuers (
    sa_oauth_client_id, issuer, subject, public_key_pem, key_algorithm
) VALUES ($1, $2, $3, $4, 'ES256')`,
			string(cid), legacyExtIssuer, subject, publicPEM)
		require.NoError(t, ierr)
		return cid
	}
	inlineCredID := insertPreR4Inline("prer4-inline-key", workloadSubject, pemInline, saID, ownerID)
	insertPreR4Inline("prer4-inline-control", controlSubject, pemInline, controlSA, controlOwner)

	buildEndpoint := func(workloadExchangeEnabled bool, inlineStoppedAccounts ...string) *clienttokenhttp.Handler {
		wrapper, werr := keywrap.New(make([]byte, keywrap.KeySize))
		require.NoError(t, werr)
		skRepo := kanamepg.NewSigningKeyRepo(pool)
		ks, kerr := signingkeys.New(signingkeys.Config{
			Algorithm:     domain.SigningAlgES256,
			KeyLifetime:   90 * 24 * time.Hour,
			RemovalGrace:  tokenpolicy.KeyRemovalGrace,
			RotationLead:  time.Minute,
			HandoverLimit: time.Minute,
			StrandedAfter: 2 * time.Minute,
			Clock:         time.Now,
		}, skRepo, skRepo, wrapper)
		require.NoError(t, kerr)
		require.NoError(t, ks.EnsureSigningKey(ctx))
		signer, serr := tokensigner.New(tokensigner.Config{
			Issuer:      ownIssuer,
			Clock:       kanamepg.NewSharedClock(pool),
			MaxTokenTTL: tokenpolicy.MaxTokenTTL,
		}, ks)
		require.NoError(t, serr)

		users := kanamepg.NewUserPoolRepo(pool)
		saClients := kanamepg.NewSAOAuthClientRepo(pool)
		userClients := kanamepg.NewUserOAuthClientRepo(pool)
		claims := service.NewTokenEnrichmentService(
			service.TokenEnrichmentConfig{Domain: "kaname.local"},
		).
			WithSAPort(&ctSAAdapter{saClients: saClients}).
			WithUserTokenPort(&ctUserAdapter{users: users}).
			WithOwnClientPort(&ctOwnAdapter{userClients: userClients, saClients: saClients})

		h, herr := clienttokenwire.FromPool(pool, clienttokenwire.BuildConfig{
			ExpectedAudience:               ownIssuer,
			AssertionLifetimeCeiling:       tokenpolicy.MaxAssertionLifetime,
			FederatedLifetimeCeiling:       tokenpolicy.MaxFederatedAssertionLifetime,
			ClockSkew:                      tokenpolicy.ClockSkew,
			Clock:                          time.Now,
			AllowedAudiences:               []string{audPrimary, audRegistry},
			DefaultAudience:                audPrimary,
			TokenTTL:                       10 * time.Minute,
			BodyCeiling:                    64 << 10,
			PeerTimeout:                    5 * time.Second,
			ExchangesPerClientPerSec:       1 << 20,
			InFlightCeiling:                64,
			FailedProofsPerSource:          failurewindow.MaxStoredFailures,
			FailedProofWindow:              time.Minute,
			Source:                         func(*http.Request) string { return "w7-prer4-source" },
			WorkloadExchangeEnabled:        workloadExchangeEnabled,
			InlineIssuanceDisabledAccounts: inlineStoppedAccounts,
		}, signer, claims)
		require.NoError(t, herr)
		return h
	}

	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	checkProjectAccess := func(subject string) (canGet bool, canUpdate bool) {
		primary := kanamepg.NewPrimaryAccountDecisions(pool, plans)
		authSvc := service.NewAuthorizeService(service.AuthorizeServiceConfig{AccountDecisions: primary})
		resGet, gerr := authSvc.Check(ctx, service.CheckRequest{
			Subject: subject, Resource: service.ResourceRef{Type: "project", ID: string(prj.ID)},
			Action: "iam.projects.get", RequiredRelation: "v_get",
		})
		require.NoError(t, gerr)
		resUpd, uerr := authSvc.Check(ctx, service.CheckRequest{
			Subject: subject, Resource: service.ResourceRef{Type: "project", ID: string(prj.ID)},
			Action: "iam.projects.update", RequiredRelation: "v_update",
		})
		require.NoError(t, uerr)
		return resGet.Allowed, resUpd.Allowed
	}

	signJWT := func(priv *ecdsa.PrivateKey, kid, iss, sub, aud, jti string) string {
		now := time.Now().UTC()
		claims := jwt.MapClaims{
			"iss": iss,
			"sub": sub,
			"aud": aud,
			"iat": now.Add(-2 * time.Second).Unix(),
			"exp": now.Add(5 * time.Minute).Unix(),
		}
		if jti != "" {
			claims["jti"] = jti
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
		if kid != "" {
			tok.Header["kid"] = kid
		}
		raw, serr := tok.SignedString(priv)
		require.NoError(t, serr)
		return raw
	}

	postForm := func(h *clienttokenhttp.Handler, form url.Values) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodPost, clienttokenhttp.TokenPath, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), "raw body: %s", rec.Body.String())
		return rec.Code, out
	}

	extractClaims := func(accessToken string) jwt.MapClaims {
		tok, _, perr := jwt.NewParser().ParseUnverified(accessToken, jwt.MapClaims{})
		require.NoError(t, perr)
		claims, ok := tok.Claims.(jwt.MapClaims)
		require.True(t, ok)
		return claims
	}
	extractSub := func(accessToken string) string {
		sub, _ := extractClaims(accessToken)["sub"].(string)
		return sub
	}

	// ── STATE 1: Pre-R4 live jwt-bearer exchange + live AuthZ Check BEFORE applying R4 migrations!
	epPreR4 := buildEndpoint(false)
	preR4Assertion := signJWT(privInline, "", legacyExtIssuer, workloadSubject, ownIssuer, "jti-prer4-state1")
	code1, body1 := postForm(epPreR4, url.Values{
		"grant_type": {tokenpolicy.GrantTypeJWTBearer},
		"assertion":  {preR4Assertion},
	})
	require.Equal(t, http.StatusOK, code1, "State 1 pre-R4 live jwt-bearer must succeed: %v", body1)
	tok1, _ := body1["access_token"].(string)
	require.NotEmpty(t, tok1)
	sub1 := extractSub(tok1)
	require.Equal(t, string(saID), sub1, "pre-R4 jwt-bearer sub must be the SA ID")
	canGet1, canUpd1 := checkProjectAccess("service_account:" + sub1)
	require.True(t, canGet1, "State 1 Check(v_get) must allow pre-R4 SA")
	require.False(t, canUpd1, "State 1 Check(v_update) must deny pre-R4 SA")

	// ── APPLY ALL R4 MIGRATIONS ON TOP OF THE POPULATED DATABASE! ──
	require.NoError(t, goose.Up(sqlDB, "."), "applying all R4 migrations on top of populated pre-R4 DB must succeed")

	var migratedTrustFormat string
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT trust_format FROM kaname.service_account_oauth_clients WHERE id = $1`, string(inlineCredID)).Scan(&migratedTrustFormat))
	require.Equal(t, "INLINE", migratedTrustFormat, "existing pre-R4 FEDERATED row must be backfilled to trust_format=INLINE")

	// ── STATE 2: Upgraded R4 schema, INLINE-only live jwt-bearer + Check + audience intersection!
	epR4 := buildEndpoint(true)
	state2Assertion := signJWT(privInline, "", legacyExtIssuer, workloadSubject, ownIssuer, "jti-postr4-state2")
	code2, body2 := postForm(epR4, url.Values{
		"grant_type": {tokenpolicy.GrantTypeJWTBearer},
		"assertion":  {state2Assertion},
	})
	require.Equal(t, http.StatusOK, code2, "State 2 upgraded INLINE jwt-bearer must keep working with zero regression: %v", body2)
	sub2 := extractSub(body2["access_token"].(string))
	require.Equal(t, sub1, sub2)
	canGet2, canUpd2 := checkProjectAccess("service_account:" + sub2)
	require.True(t, canGet2)
	require.False(t, canUpd2)

	// Audience allowed by installation (audRegistry) but absent on credential declared_audiences must fail!
	state2BadAud := signJWT(privInline, "", legacyExtIssuer, workloadSubject, ownIssuer, "jti-postr4-state2-badaud")
	code2Aud, _ := postForm(epR4, url.Values{
		"grant_type": {tokenpolicy.GrantTypeJWTBearer},
		"assertion":  {state2BadAud},
		"audience":   {audRegistry},
	})
	require.True(t, code2Aud == http.StatusBadRequest || code2Aud == http.StatusUnauthorized,
		"INLINE jwt-bearer must reject audience outside credential declared_audiences (got HTTP %d)", code2Aud)

	// ── STATE 3: Partial coexistence — INLINE + PROVIDER_REF on the EXACT SAME SA!
	wfRepo := kanamepg.NewWorkloadFederationRepo(pool)
	revRepo := kanamepg.NewMintedTokenRevocationRepo(pool)

	prov, pol, err := wfRepo.CreateIssuerWithPolicy(ctx,
		workloadfed.ExternalIssuer{
			ID: "wip_w7_prer4_coex", AccountID: string(acc.ID), Name: "coex-k8s",
			Issuer: legacyExtIssuer, Profile: workloadfed.ProfileKubernetes,
			AssertionAudience: "https://kaname.local/r4/wip_w7_prer4_coex",
		},
		workloadfed.IssuerPolicy{
			TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
			AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		}, string(ownerID))
	require.NoError(t, err)
	snap, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: prov.ID, PolicyVersion: pol.Version, ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{{KID: "w7-r4-k1", Algorithm: "ES256", PublicKeyPEM: pemR4}}, Actor: string(ownerID),
	})
	require.NoError(t, err)
	r4Key := snap.Keys[0]

	r4CredID := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
	_, err = wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID: r4CredID, SvaID: saID, CreatedByUserID: ownerID, Name: "r4-provider-ref-coex",
		DeclaredAudiences: []string{audPrimary}, ProviderID: prov.ID, PolicyVersion: pol.Version,
		PolicyDigest: pol.Digest, Subject: workloadSubject, Actor: string(ownerID),
	})
	require.NoError(t, err)

	// 3a) PROVIDER_REF RFC 8693 token-exchange succeeds and produces identical Check identity.
	r4SubjJWT := signJWT(privR4, "w7-r4-k1", legacyExtIssuer, workloadSubject, prov.AssertionAudience, "")
	code3R4, body3R4 := postForm(epR4, url.Values{
		"grant_type":         {workloadfed.RFC8693GrantExchange},
		"subject_token":      {r4SubjJWT},
		"subject_token_type": {workloadfed.RFC8693SubjectJWT},
		"audience":           {audPrimary},
	})
	require.Equal(t, http.StatusOK, code3R4, "State 3 PROVIDER_REF token-exchange must succeed: %v", body3R4)
	sub3R4 := extractSub(body3R4["access_token"].(string))
	// Capture the claims of the actual tokens minted on each path. Check those
	// same claims with the production revocation rule throughout cutover.
	inlineClaims := extractClaims(tok1)
	refClaims := extractClaims(body3R4["access_token"].(string))
	checkRevoked := func(claims jwt.MapClaims, want bool) {
		t.Helper()
		revoked, err := tokenrevocation.Revoked(ctx, revRepo, claims)
		require.NoError(t, err)
		require.Equal(t, want, revoked)
	}
	checkRevoked(inlineClaims, false)
	checkRevoked(refClaims, false)
	require.Equal(t, sub1, sub3R4, "PROVIDER_REF and INLINE must yield identical SA identity")
	canGet3R4, canUpd3R4 := checkProjectAccess("service_account:" + sub3R4)
	require.True(t, canGet3R4)
	require.False(t, canUpd3R4)

	// 3b) INLINE jwt-bearer STILL succeeds concurrently on the same SA.
	state3Inline := signJWT(privInline, "", legacyExtIssuer, workloadSubject, ownIssuer, "jti-state3-inline")
	code3In, _ := postForm(epR4, url.Values{
		"grant_type": {tokenpolicy.GrantTypeJWTBearer},
		"assertion":  {state3Inline},
	})
	require.Equal(t, http.StatusOK, code3In, "State 3 INLINE jwt-bearer must coexist cleanly with PROVIDER_REF")

	// Close legacy issuance for this account while its already issued token drains.
	epInlineStopped := buildEndpoint(true, string(acc.ID))
	newInline := signJWT(privInline, "", legacyExtIssuer, workloadSubject, ownIssuer, "jti-state3-stop-inline")
	stoppedCode, stoppedBody := postForm(epInlineStopped, url.Values{
		"grant_type": {tokenpolicy.GrantTypeJWTBearer},
		"assertion":  {newInline},
	})
	require.Equal(t, http.StatusUnauthorized, stoppedCode)
	require.Equal(t, "invalid_client", stoppedBody["error"])
	require.EqualValues(t, 1, epInlineStopped.Outcomes()[clientassertion.OutcomeInlineIssuanceDisabled])
	checkRevoked(inlineClaims, false)
	controlAssertion := signJWT(privInline, "", legacyExtIssuer, controlSubject, ownIssuer, "jti-state3-stop-inline-control")
	controlCode, controlBody := postForm(epInlineStopped, url.Values{
		"grant_type": {tokenpolicy.GrantTypeJWTBearer},
		"assertion":  {controlAssertion},
	})
	require.Equal(t, http.StatusOK, controlCode, "legacy exchange in another account must stay active")
	require.Equal(t, string(controlSA), extractSub(controlBody["access_token"].(string)))
	stoppedR4Code, _ := postForm(epInlineStopped, url.Values{
		"grant_type":         {workloadfed.RFC8693GrantExchange},
		"subject_token":      {r4SubjJWT},
		"subject_token_type": {workloadfed.RFC8693SubjectJWT},
	})
	require.Equal(t, http.StatusOK, stoppedR4Code, "provider-ref exchange must stay active while INLINE is draining")

	// 3c) Strict trust isolation & audience intersection on PROVIDER_REF:
	//   - token-exchange signed by privInline (INLINE key) MUST fail!
	inlineAsR4 := signJWT(privInline, "w7-r4-k1", legacyExtIssuer, workloadSubject, prov.AssertionAudience, "")
	codeCross1, _ := postForm(epR4, url.Values{
		"grant_type":         {workloadfed.RFC8693GrantExchange},
		"subject_token":      {inlineAsR4},
		"subject_token_type": {workloadfed.RFC8693SubjectJWT},
	})
	require.True(t, codeCross1 == http.StatusBadRequest || codeCross1 == http.StatusUnauthorized,
		"token-exchange must never fall back to INLINE key (got HTTP %d)", codeCross1)

	//   - jwt-bearer signed by privR4 (PROVIDER_REF key) MUST fail!
	r4AsInline := signJWT(privR4, "", legacyExtIssuer, workloadSubject, ownIssuer, "jti-cross-r4-as-inline")
	codeCross2, _ := postForm(epR4, url.Values{
		"grant_type": {tokenpolicy.GrantTypeJWTBearer},
		"assertion":  {r4AsInline},
	})
	require.True(t, codeCross2 == http.StatusBadRequest || codeCross2 == http.StatusUnauthorized,
		"jwt-bearer must never accept PROVIDER_REF key (got HTTP %d)", codeCross2)

	//   - token-exchange requesting audRegistry absent from credential declared_audiences MUST fail!
	codeR4BadAud, _ := postForm(epR4, url.Values{
		"grant_type":         {workloadfed.RFC8693GrantExchange},
		"subject_token":      {r4SubjJWT},
		"subject_token_type": {workloadfed.RFC8693SubjectJWT},
		"audience":           {audRegistry},
	})
	require.Equal(t, http.StatusBadRequest, codeR4BadAud, "PROVIDER_REF token-exchange must reject audience outside declared_audiences")

	// ── STATE 4: Cutover (remove INLINE) + emergency revoke + compatible stop-exchange / rollback!
	_, err = pool.Exec(ctx, `DELETE FROM kaname.service_account_oauth_clients WHERE id = $1`, string(inlineCredID))
	require.NoError(t, err)

	checkRevoked(inlineClaims, true)
	checkRevoked(refClaims, false)

	// Legacy INLINE jwt-bearer is now refused, while PROVIDER_REF continues serving identically!
	afterCutoverInline := signJWT(privInline, "", legacyExtIssuer, workloadSubject, ownIssuer, "jti-after-cutover")
	code4In, _ := postForm(epR4, url.Values{
		"grant_type": {tokenpolicy.GrantTypeJWTBearer},
		"assertion":  {afterCutoverInline},
	})
	require.True(t, code4In == http.StatusBadRequest || code4In == http.StatusUnauthorized,
		"deleted INLINE credential must be refused after cutover (got HTTP %d)", code4In)

	code4R4, _ := postForm(epR4, url.Values{
		"grant_type":         {workloadfed.RFC8693GrantExchange},
		"subject_token":      {r4SubjJWT},
		"subject_token_type": {workloadfed.RFC8693SubjectJWT},
	})
	require.Equal(t, http.StatusOK, code4R4, "PROVIDER_REF must stay operational after legacy INLINE cutover")

	// Emergency revoke of PROVIDER_REF -> chain becomes inactive, new exchange fails, fence is written!
	chainRef := workloadfed.ChainRef{
		Mode: workloadfed.ModeR4ProviderRef, ProviderID: prov.ID, PolicyVersion: pol.Version,
		SourceKeyID: r4Key.ID, CredentialID: string(r4CredID), SvaID: string(saID), AccountID: string(acc.ID),
	}
	activeBefore, err := revRepo.FederationChainActive(ctx, chainRef)
	require.NoError(t, err)
	require.True(t, activeBefore)

	// Stop admission before the emergency revocation. Existing unrevoked
	// tokens remain usable, and revocation must still be written and enforced.
	epRollback := buildEndpoint(false)
	codeRollR4, bodyRollR4 := postForm(epRollback, url.Values{
		"grant_type":         {workloadfed.RFC8693GrantExchange},
		"subject_token":      {r4SubjJWT},
		"subject_token_type": {workloadfed.RFC8693SubjectJWT},
	})
	require.Equal(t, http.StatusBadRequest, codeRollR4)
	require.Equal(t, "unsupported_grant_type", bodyRollR4["error"])

	checkRevoked(refClaims, false)
	_, err = wfRepo.RevokeProviderRefBinding(ctx, saID, r4CredID, string(ownerID), 24*time.Hour)
	require.NoError(t, err)
	activeAfter, err := revRepo.FederationChainActive(ctx, chainRef)
	require.NoError(t, err)
	require.False(t, activeAfter, "revoked PROVIDER_REF chain must fail closed")

	code4Revoked, _ := postForm(epR4, url.Values{
		"grant_type":         {workloadfed.RFC8693GrantExchange},
		"subject_token":      {r4SubjJWT},
		"subject_token_type": {workloadfed.RFC8693SubjectJWT},
	})
	require.True(t, code4Revoked == http.StatusBadRequest || code4Revoked == http.StatusUnauthorized)

	checkRevoked(refClaims, true)
	var recorded bool
	require.NoError(t, pool.QueryRow(ctx, `
 SELECT EXISTS (
   SELECT 1 FROM kaname.federation_invalidation_events i
   JOIN kaname.audit_outbox o ON o.tenant_account_id = i.account_id
    AND o.event_payload->>'credential_id' = i.object_id
   WHERE i.kind = $1 AND i.account_id = $2 AND i.object_id = $3
     AND o.event_type = 'iam.workload_federation.binding_revoked'
     AND o.event_payload->>'provider_id' = $4
 )`, string(workloadfed.InvalidationBindingRevoked), string(acc.ID), string(r4CredID), prov.ID).Scan(&recorded))
	require.True(t, recorded, "revocation while exchange is off must be audited and published")

	activeRollback, err := revRepo.FederationChainActive(ctx, chainRef)
	require.NoError(t, err)
	require.False(t, activeRollback, "compatible rollback must preserve revoked PROVIDER_REF cutoffs")

	var fenceCount int
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT count(*) FROM kaname.federation_subject_fences WHERE provider_id = $1 AND subject = $2`,
		prov.ID, workloadSubject).Scan(&fenceCount))
	require.Equal(t, 1, fenceCount, "compatible rollback must preserve federation_subject_fences")

	// Use the original SQL column set, including the legacy writer's omission
	// of trust_format. The migrated schema must default a new row to INLINE.
	rbCredID := insertPreR4Inline("rollback-inline-key", workloadSubject, pemInline, saID, ownerID)
	var restoredFormat string
	require.NoError(t, pool.QueryRow(ctx, `SELECT trust_format FROM kaname.service_account_oauth_clients WHERE id=$1`, string(rbCredID)).Scan(&restoredFormat))
	require.Equal(t, "INLINE", restoredFormat)

	rbAssertion := signJWT(privInline, "", legacyExtIssuer, workloadSubject, ownIssuer, "jti-rollback-inline")
	codeRollIn, bodyRollIn := postForm(epRollback, url.Values{
		"grant_type": {tokenpolicy.GrantTypeJWTBearer},
		"assertion":  {rbAssertion},
	})
	require.Equal(t, http.StatusOK, codeRollIn, "compatible rollback INLINE jwt-bearer must succeed: %v", bodyRollIn)
	canGetRB, canUpdRB := checkProjectAccess("service_account:" + extractSub(bodyRollIn["access_token"].(string)))
	require.True(t, canGetRB)
	require.False(t, canUpdRB)
	checkRevoked(extractClaims(bodyRollIn["access_token"].(string)), false)
	checkRevoked(inlineClaims, true)
	checkRevoked(refClaims, true)

	t.Logf("Pre-R4 -> R4 4-state migration & compatible rollback PASSED (preR4Version=%d, inline=%s, r4=%s, fence=%d)",
		preR4Version, inlineCredID, r4CredID, fenceCount)
}
