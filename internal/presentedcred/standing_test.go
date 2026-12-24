// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package presentedcred_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/credsecret"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	standingUserClient = "uoc00000000000000001"
	standingMachineKey = "soc_00000000000000002"
)

func TestVerifiedStandingJWT(t *testing.T) {
	s := newStand(t)
	for _, tc := range []struct {
		name, kind, subject, claim, client string
	}{
		{"personal", "user", testSubject, domain.ClaimUserOAuthClientID, standingUserClient},
		{"machine", "service_account", "sva00000000000000001", domain.ClaimSAKeyID, standingMachineKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := goodMint(s.key, s.now)
			m.subject = tc.subject
			m.claims[domain.ClaimPrincipalType] = tc.kind
			m.claims[domain.ClaimPrincipalID] = tc.subject
			m.claims[tc.claim] = tc.client
			ctx := operationContext(t, s, m.sign(t))
			p := operations.PrincipalFromContext(ctx)
			got, ok := presentedcred.VerifiedStanding(ctx, p)
			require.True(t, ok)
			require.Equal(t, presentedcred.Standing{
				ClientID: tc.client, Issuance: "tok-" + tc.subject,
				IssuedAt: m.issuedAt.Unix(), ExpiresAt: m.expiry.Unix(),
			}, got)
		})
	}
}

func TestVerifiedStandingKeepsReaderVerdict(t *testing.T) {
	s := newStand(t)
	for _, tc := range []struct {
		name       string
		edit       func(jwt.MapClaims)
		readerKind presentedcred.LoginKind
	}{
		{"session JWT", func(c jwt.MapClaims) { delete(c, domain.ClaimUserOAuthClientID) }, presentedcred.SessionLogin},
		{"client and key claims", func(c jwt.MapClaims) { c[domain.ClaimSAKeyID] = standingMachineKey }, presentedcred.UnconfirmedLogin},
		{"client ID from the wrong table", func(c jwt.MapClaims) { c[domain.ClaimUserOAuthClientID] = standingMachineKey }, presentedcred.StandingLogin},
		{"different principal and subject", func(c jwt.MapClaims) { c[domain.ClaimPrincipalID] = "usr-different" }, presentedcred.StandingLogin},
		{"absent issuance", func(c jwt.MapClaims) { delete(c, "jti") }, presentedcred.UnconfirmedLogin},
		{"empty issuance", func(c jwt.MapClaims) { c["jti"] = "" }, presentedcred.UnconfirmedLogin},
		{"future issuance beyond skew", func(c jwt.MapClaims) { c["iat"] = s.now.Add(tokenpolicy.ClockSkew + time.Second).Unix() }, presentedcred.StandingLogin},
		{"expiration before issuance", func(c jwt.MapClaims) {
			c["iat"] = s.now.Add(tokenpolicy.ClockSkew).Unix()
			c["exp"] = s.now.Unix()
		}, presentedcred.StandingLogin},
		{"fractional issuance", func(c jwt.MapClaims) { c["iat"] = float64(s.now.Unix()) + 0.5 }, presentedcred.StandingLogin},
		{"fractional expiration", func(c jwt.MapClaims) { c["exp"] = float64(s.now.Add(time.Minute).Unix()) + 0.5 }, presentedcred.StandingLogin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := goodMint(s.key, s.now)
			m.claims[domain.ClaimUserOAuthClientID] = standingUserClient
			ctx := operationContext(t, s, m.signWithClaims(t, tc.edit))
			p := operations.PrincipalFromContext(ctx)
			require.Equal(t, tc.readerKind, presentedcred.VerifiedLoginKind(ctx, p))
			got, ok := presentedcred.VerifiedStanding(ctx, p)
			require.False(t, ok)
			require.Zero(t, got)
		})
	}

	t.Run("reader refuses unverified times", func(t *testing.T) {
		for _, edit := range []func(jwt.MapClaims){
			func(c jwt.MapClaims) { delete(c, "iat") },
			func(c jwt.MapClaims) { c["iat"] = "yesterday" },
			func(c jwt.MapClaims) { delete(c, "exp") },
			func(c jwt.MapClaims) { c["exp"] = s.now.Add(-tokenpolicy.ClockSkew - time.Second).Unix() },
		} {
			m := goodMint(s.key, s.now)
			m.claims[domain.ClaimUserOAuthClientID] = standingUserClient
			_, seen, err := s.present(t, m.signWithClaims(t, edit))
			require.False(t, seen)
			require.Equal(t, codes.Unauthenticated, status.Code(err))
		}
	})
}

func TestVerifiedStandingUsesTheCurrentDirectEvidence(t *testing.T) {
	s := newStand(t)
	m := goodMint(s.key, s.now)
	m.claims[domain.ClaimUserOAuthClientID] = standingUserClient
	ctx := operationContext(t, s, m.sign(t))
	p := operations.PrincipalFromContext(ctx)
	other := operations.Principal{Type: p.Type, ID: "usr-other"}
	for _, tc := range []struct {
		name string
		ctx  context.Context
		p    operations.Principal
	}{
		{"different actor", ctx, other},
		{"different actor type", ctx, operations.Principal{Type: "service_account", ID: p.ID}},
		{"changed context principal", operations.WithPrincipal(ctx, other), p},
		{"changed credential", callerorigin.WithCredentialID(ctx, "another"), p},
		{"changed origin", callerorigin.With(ctx, ""), p},
		{"contradictory session", callerorigin.WithSessionID(ctx, "hss-another"), p},
		{"forwarded actor", withTrustedForwarded(p)(context.Background()), p},
		{"unconfirmed origin marker", callerorigin.WithCredentialID(callerorigin.With(
			operations.WithPrincipal(context.Background(), p), callerorigin.PresentedCredential), "tok-"+m.subject), p},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := presentedcred.VerifiedStanding(tc.ctx, tc.p)
			require.False(t, ok)
			require.Zero(t, got)
		})
	}
}

func TestVerifiedStandingBasic(t *testing.T) {
	for _, tc := range []struct {
		kind, id, client string
	}{
		{"user", testPrincipalID, standingUserClient},
		{"service_account", "sva00000000000000001", standingMachineKey},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			raw, _, err := credsecret.Mint(tc.client)
			require.NoError(t, err)
			s := newStand(t, func(c *presentedcred.Config, s *stand) {
				c.BasicCredentials = &basicAuthorityProbe{credential: domain.BasicCredential{
					PrincipalType: tc.kind, PrincipalID: tc.id, CredentialID: tc.client, ExpiresAt: s.now.Add(time.Hour),
				}}
			})
			ctx := operationContext(t, s, raw)
			p := operations.PrincipalFromContext(ctx)
			require.Equal(t, tc.kind, p.Type)
			require.Equal(t, tc.id, p.ID)
			got, ok := presentedcred.VerifiedStanding(ctx, p)
			require.True(t, ok)
			require.Equal(t, presentedcred.Standing{ClientID: tc.client, Basic: true}, got)
		})
	}
}
