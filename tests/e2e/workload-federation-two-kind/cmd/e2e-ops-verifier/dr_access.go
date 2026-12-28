// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type drAccessTokens struct {
	K1, RevokedSubject, Independent string
}

type drAccessEvidence struct {
	Credential string    `json:"credential"`
	ExpiresAt  time.Time `json:"expires_at"`
	ObservedAt time.Time `json:"observed_at"`
	HTTPStatus int       `json:"project_get_status"`
	Active     bool      `json:"introspection_active"`
}

// The endpoints verify the actual token. Reading exp here ensures a denial
// cannot be credited after the token would have expired on its own.
func tokenExpiresAt(raw string) (time.Time, error) {
	var claims jwt.RegisteredClaims
	if _, _, err := jwt.NewParser().ParseUnverified(raw, &claims); err != nil {
		return time.Time{}, errors.New("test access token could not be decoded")
	}
	if claims.ExpiresAt == nil {
		return time.Time{}, errors.New("test access token omitted expiry")
	}
	return claims.ExpiresAt.Time.UTC(), nil
}

func captureDRAccess(ctx context.Context, clients *opsClients, source e03Replica, state *drStateFile) error {
	k1, err := parseECPrivPEM(state.K1PrivPEM)
	if err != nil {
		return err
	}
	k2, err := parseECPrivPEM(state.K2PrivPEM)
	if err != nil {
		return err
	}
	mint := func(subject, kid string) (string, error) {
		key := k2
		if kid == "dr-k1" {
			key = k1
		}
		assertion, err := signWorkloadJWTFor(key, kid, state.ProviderAIssuer, subject, state.ProviderAAud, 15*time.Minute)
		if err != nil {
			return "", err
		}
		status, token, reason, err := clients.exchangeToken(ctx, source.issuance, assertion)
		if err != nil || status != http.StatusOK || token == "" {
			return "", fmt.Errorf("pre-revoke DR token exchange for %s HTTP %d (%s): %v", kid, status, reason, err)
		}
		return token, nil
	}
	state.AccessTokens.K1, err = mint(state.SubjectKeep, "dr-k1")
	if err != nil {
		return err
	}
	state.AccessTokens.RevokedSubject, err = mint(state.SubjectRevoke, "dr-k2")
	if err != nil {
		return err
	}
	state.AccessTokens.Independent, err = mint(state.SubjectKeep, "dr-k2")
	if err != nil {
		return err
	}
	state.PreRevokeAccess, err = verifyDRAccess(ctx, clients, source, *state, false)
	return err
}

func verifyDRAccess(ctx context.Context, clients *opsClients, replica e03Replica, state drStateFile, afterRevoke bool) ([]drAccessEvidence, error) {
	if replica.rest == "" || replica.introspection == "" {
		return nil, errors.New("DR access evidence requires direct REST and introspection endpoints")
	}
	var evidence []drAccessEvidence
	for _, tc := range []struct {
		name, token string
		unaffected  bool
	}{
		{"k1", state.AccessTokens.K1, false},
		{"revoked_subject", state.AccessTokens.RevokedSubject, false},
		{"independent_k2", state.AccessTokens.Independent, true},
	} {
		exp, err := tokenExpiresAt(tc.token)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", replica.name, tc.name, err)
		}
		if !time.Now().Before(exp) {
			return nil, fmt.Errorf("%s %s expired at %s before it could be checked", replica.name, tc.name, exp.Format(time.RFC3339))
		}
		wantAllow := !afterRevoke || tc.unaffected
		status, err := clients.projectGet(ctx, replica.rest, tc.token, state.ProjectID)
		wantStatus := status == http.StatusOK
		if !wantAllow {
			wantStatus = status == http.StatusUnauthorized || status == http.StatusForbidden
		}
		if err != nil || !wantStatus {
			return nil, fmt.Errorf("%s %s previously issued token Project.Get, want allow=%v: HTTP %d, %v", replica.name, tc.name, wantAllow, status, err)
		}
		result, err := clients.introspect(ctx, replica.introspection, tc.token)
		if err != nil || result.HTTPStatus != http.StatusOK || result.Active != wantAllow {
			return nil, fmt.Errorf("%s %s previously issued token introspection, want active=%v: %+v, %v", replica.name, tc.name, wantAllow, result, err)
		}
		observed := time.Now().UTC()
		if !observed.Before(exp) {
			return nil, fmt.Errorf("%s %s expired before both protected paths were verified", replica.name, tc.name)
		}
		evidence = append(evidence, drAccessEvidence{Credential: tc.name, ExpiresAt: exp, ObservedAt: observed, HTTPStatus: status, Active: result.Active})
	}
	return evidence, nil
}

func saveDRState(path string, state drStateFile) error {
	raw, err := json.Marshal(state) // #nosec G117 -- temporary fixture state, never included in the report
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600) // #nosec G304,G703 -- CLI fixture state path
}
