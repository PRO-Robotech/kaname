// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package ceremonyhttp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/oauthceremony"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// The engine issues and reads a live code through these ports. The refusal
// occurs on ConsumeAuthorizationCode, which Corelib calls during PKCE.
type pkceRefusalPorts struct {
	oauthceremony.AccessTokenVault
	oauthceremony.RefreshTokenVault
	oauthceremony.AccessTokenIssuer
	oauthceremony.ClientSecretVerifier

	code             oauthceremony.AuthorizationCodeRecord
	codeSignature    string
	consumeErr       error
	consumes, issues int
	revocations      int
}

func (*pkceRefusalPorts) LookupClient(_ context.Context, id string) (oauthceremony.ClientRegistration, error) {
	if id != knownClient {
		return oauthceremony.ClientRegistration{}, oauthceremony.ErrGrantNotFound
	}
	return oauthceremony.ClientRegistration{
		ClientID: knownClient, RedirectURIs: []string{knownTarget}, Public: true,
		GrantKinds: []oauthceremony.GrantKind{oauthceremony.GrantAuthorizationCode}, ResponseKinds: []string{"code"},
	}, nil
}

func (p *pkceRefusalPorts) StoreAuthorizationCode(_ context.Context, signature string, code oauthceremony.AuthorizationCodeRecord) (oauthceremony.StoreOutcome, error) {
	p.codeSignature, p.code = signature, code
	return oauthceremony.RowsTouched(1), nil
}

func (p *pkceRefusalPorts) FetchAuthorizationCode(_ context.Context, signature string) (oauthceremony.AuthorizationCodeRecord, error) {
	if p.codeSignature == "" || signature != p.codeSignature {
		return oauthceremony.AuthorizationCodeRecord{}, oauthceremony.ErrGrantNotFound
	}
	return p.code, nil
}

func (p *pkceRefusalPorts) ConsumeAuthorizationCode(_ context.Context, signature string) (oauthceremony.StoreOutcome, error) {
	if p.codeSignature == "" || signature != p.codeSignature {
		return oauthceremony.StoreOutcome{}, errors.New("unexpected authorization code signature")
	}
	p.consumes++
	return oauthceremony.StoreOutcome{}, p.consumeErr
}

func (p *pkceRefusalPorts) IssueAccessToken(context.Context, oauthceremony.GrantRecord) (oauthceremony.IssuedAccessToken, error) {
	p.issues++
	return oauthceremony.IssuedAccessToken{}, errors.New("issuance reached after refused consumption")
}

func (p *pkceRefusalPorts) RevokeGrantRefreshTokens(context.Context, string, oauthceremony.RevocationReason) (oauthceremony.StoreOutcome, error) {
	p.revocations++
	return oauthceremony.RowsTouched(0), nil
}

func (p *pkceRefusalPorts) RevokeGrantAccessTokens(context.Context, string, oauthceremony.RevocationReason) (oauthceremony.StoreOutcome, error) {
	p.revocations++
	return oauthceremony.RowsTouched(0), nil
}

func newPKCERefusalExchange(t *testing.T, ports *pkceRefusalPorts) (*oauthceremony.Ceremony, url.Values) {
	t.Helper()
	ceremony, err := oauthceremony.New(oauthceremony.Config{
		AuthorizationEndpoint:     "https://iam.example.test/iam/v1/authorize",
		TokenEndpoint:             "https://iam.example.test/iam/v1/token",
		AccessTokenLifespan:       time.Minute,
		RefreshTokenLifespan:      time.Hour,
		AuthorizationCodeLifespan: time.Minute,
		ScopeMatching:             oauthceremony.ScopeMatchingExact,
		RefreshTokenIssuance:      oauthceremony.RefreshTokenIssuanceAlways,
		MinParameterEntropy:       8,
		PortTimeout:               time.Second,
		OperationTimeout:          2 * time.Second,
		NewGrantID:                func(context.Context) (string, error) { return "pkce-test-grant", nil },
	}, oauthceremony.Ports{
		Clients: ports, AuthorizationCodes: ports, AccessTokens: ports, RefreshTokens: ports,
		Grants: ports, AccessTokenIssuer: ports, ClientSecrets: ports,
	})
	if err != nil {
		t.Fatalf("build OAuth ceremony: %v", err)
	}
	verifier := strings.Repeat("v", 43)
	challenge := sha256.Sum256([]byte(verifier))
	ctx := context.Background()
	intent, err := ceremony.Authorize(ctx, oauthceremony.AuthorizationRequest{
		ClientID: knownClient, RedirectURI: knownTarget, State: "pkce-refusal-probe",
		ResponseKinds: []oauthceremony.ResponseKind{oauthceremony.ResponseKindCode},
		Additional: map[string][]string{
			"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
			"code_challenge_method": {"S256"},
		},
	})
	if err != nil {
		t.Fatalf("authorize synthetic client: %v", err)
	}
	result, err := ceremony.CompleteAuthorization(ctx, intent, oauthceremony.AuthorizationGrant{
		Subject: "pkce-test-user", SessionID: "pkce-test-session", ACR: "1", AuthTime: time.Now(),
	})
	if err != nil {
		t.Fatalf("issue synthetic authorization code: %v", err)
	}
	codes := result.Parameters["code"]
	if len(codes) != 1 || codes[0] == "" {
		t.Fatal("authorization did not return one code")
	}
	return ceremony, url.Values{
		"grant_type": {"authorization_code"}, "code": {codes[0]}, "client_id": {knownClient},
		"redirect_uri": {knownTarget}, "code_verifier": {verifier},
	}
}

func TestTokenLane_PKCEConsumptionRefusalsKeepTheirHTTPContract(t *testing.T) {
	for _, tc := range []struct {
		name       string
		consumeErr error
		status     int
		wire       string
		outcome    Outcome
	}{
		{"code-unavailable", fmt.Errorf("%w: %w", oauthceremony.ErrGrantNotFound, domain.ErrCeremonyCodeUnavailable),
			http.StatusBadRequest, "invalid_grant", OutcomeExchangeGrantRefused},
		{"session-cutoff", fmt.Errorf("%w: %w", oauthceremony.ErrGrantNotFound, domain.ErrCeremonySubjectCutOff),
			http.StatusBadRequest, "invalid_grant", OutcomeExchangeGrantRefused},
		{"storage-failed", errors.New("synthetic storage failure"),
			http.StatusInternalServerError, "server_error", OutcomeExchangeUnavailable},
		{"port-deadline", context.DeadlineExceeded,
			http.StatusServiceUnavailable, "temporarily_unavailable", OutcomeExchangeUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ports := &pkceRefusalPorts{consumeErr: tc.consumeErr}
			engine, form := newPKCERefusalExchange(t, ports)
			units := &countingUnits{}
			lane, census, _ := newLane(t, engine, units)
			rec := post(t, lane, form, nil)

			wantBody := fmt.Sprintf("{\"error\":%q}\n", tc.wire)
			if rec.Code != tc.status || rec.Body.String() != wantBody {
				t.Errorf("got HTTP %d, want HTTP %d with exact body %q", rec.Code, tc.status, wantBody)
			}
			if ports.consumes != 1 || ports.issues != 0 || ports.revocations != 0 {
				t.Errorf("consume=%d, issue=%d, revoke=%d; expected one refused consumption",
					ports.consumes, ports.issues, ports.revocations)
			}
			if units.opened != 1 || units.settled != 1 {
				t.Errorf("request units opened=%d, settled=%d; expected one settled request", units.opened, units.settled)
			}
			if got := census.Read()[string(tc.outcome)]; got != 1 {
				t.Errorf("count for %q = %d, want 1", tc.outcome, got)
			}
		})
	}
}
