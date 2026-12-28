// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package client_token_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/client_token"
	"github.com/PRO-Robotech/kaname/internal/clientassertion"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

type personalIssuance struct {
	jti, userID, clientID string
	issuedAt, expiresAt   time.Time
}

type personalTokenRecorder struct {
	issuances []personalIssuance
	err       error
}

func (r *personalTokenRecorder) RecordPersonalToken(_ context.Context, jti, userID, clientID string, issuedAt, expiresAt time.Time) error {
	r.issuances = append(r.issuances, personalIssuance{jti, userID, clientID, issuedAt, expiresAt})
	return r.err
}

func TestIssueRecordsOnlyPersonalTokensForIAMAudience(t *testing.T) {
	for _, tc := range []struct {
		name     string
		kind     domain.AssertionClientKind
		audience []string
		record   bool
	}{
		{"default IAM audience", domain.AssertionClientUser, nil, true},
		{"IAM as second audience", domain.AssertionClientUser, []string{audRegistry, audResource}, true},
		{"other audience", domain.AssertionClientUser, []string{audRegistry}, false},
		{"service account for IAM", domain.AssertionClientServiceAccount, []string{audResource}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := client(ofKind(tc.kind))
			recorder := &personalTokenRecorder{}
			uc, claims := newUseCase(t, func(c *client_token.Config) {
				c.PersonalTokenAudience = audResource
				c.PersonalTokens = recorder
			})
			claims.set = map[string]any{domain.ClaimPrincipalType: string(row.Kind)}
			if tc.kind == domain.AssertionClientUser {
				claims.set[domain.ClaimUserOAuthClientID] = row.ID
			} else {
				claims.set[domain.ClaimSAKeyID] = row.ID
			}
			out, outcome, err := uc.Issue(t.Context(), client_token.Input{Client: row, RequestedAudience: tc.audience})
			require.NoError(t, err)
			require.Equal(t, clientassertion.OutcomeAccepted, outcome)
			jwtClaims, _ := parse(t, out.AccessToken)
			if !tc.record {
				require.Empty(t, recorder.issuances)
				return
			}
			require.Contains(t, audienceStrings(jwtClaims["aud"]), audResource)
			require.Equal(t, row.OwnerID, jwtClaims["sub"])
			require.Equal(t, row.ID, jwtClaims[domain.ClaimUserOAuthClientID])
			jti, ok := jwtClaims["jti"].(string)
			require.True(t, ok)
			require.NotEmpty(t, jti)
			issued, err := jwtClaims.GetIssuedAt()
			require.NoError(t, err)
			expires, err := jwtClaims.GetExpirationTime()
			require.NoError(t, err)
			require.Equal(t, []personalIssuance{{
				jti: jti, userID: row.OwnerID, clientID: row.ID,
				issuedAt: issued.Time.UTC(), expiresAt: expires.Time.UTC(),
			}}, recorder.issuances)
		})
	}
}

func TestIssueRefusesPersonalTokenWithoutMatchingClaimsOrStoredIssuance(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claim  string
		value  string
		record bool
	}{
		{"wrong owner claim", domain.ClaimPrincipalID, "different-user", false},
		{"wrong client claim", domain.ClaimUserOAuthClientID, "different-client", false},
		{"wrong type claim", domain.ClaimPrincipalType, "service_account", false},
		{"conflicting machine claim", domain.ClaimSAKeyID, "machine-key", false},
		{"store failure", "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := client()
			storeErr := errors.New("test recorder is unavailable")
			recorder := &personalTokenRecorder{err: storeErr}
			uc, claims := newUseCase(t, func(c *client_token.Config) {
				c.PersonalTokenAudience = audResource
				c.PersonalTokens = recorder
			})
			claims.set = map[string]any{
				domain.ClaimPrincipalType:     "user",
				domain.ClaimUserOAuthClientID: row.ID,
			}
			if tc.claim != "" {
				claims.set[tc.claim] = tc.value
			}
			out, outcome, err := uc.Issue(t.Context(), client_token.Input{Client: row})
			require.Error(t, err)
			require.Equal(t, clientassertion.OutcomeIssuanceFailed, outcome)
			require.Empty(t, out)
			if tc.record {
				require.ErrorIs(t, err, storeErr)
				require.Len(t, recorder.issuances, 1)
				require.NotEmpty(t, recorder.issuances[0].jti)
			} else {
				require.Empty(t, recorder.issuances)
			}
		})
	}
}
