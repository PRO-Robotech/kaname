// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package clienttokenhttp_test

import (
	"errors"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/client_token"
	"github.com/PRO-Robotech/kaname/internal/clientassertion"
	"github.com/PRO-Robotech/kaname/internal/handler/clienttokenhttp"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

func TestWorkloadExchangeHTTP_SharedQuotaAccounting(t *testing.T) {
	t.Parallel()

	quotaUnavailable := errors.New("test quota unavailable")
	exchangeRefused := errors.New("test exchange refused")
	const (
		unavailableBody   = "{\"error\":\"temporarily_unavailable\"}\n"
		invalidProofBody  = "{\"error\":\"invalid_request\"}\n"
		invalidTargetBody = "{\"error\":\"invalid_target\"}\n"
	)

	for _, tc := range []struct {
		name         string
		admitErr     error
		recordErr    error
		laneOutcome  clientassertion.Outcome
		wait         time.Duration
		wantStatus   int
		wantBody     string
		wantRetry    string
		wantOutcome  clientassertion.Outcome
		wantExchange int
		wantRecords  int
	}{
		{
			name: "source admission unavailable", admitErr: quotaUnavailable,
			wantStatus: http.StatusServiceUnavailable, wantBody: unavailableBody, wantRetry: "1",
			wantOutcome: clientassertion.OutcomeQuotaUnavailable,
		},
		{
			name: "workload pace unavailable", laneOutcome: clientassertion.OutcomeQuotaUnavailable,
			wantStatus: http.StatusServiceUnavailable, wantBody: unavailableBody, wantRetry: "1",
			wantOutcome: clientassertion.OutcomeQuotaUnavailable, wantExchange: 1,
		},
		{
			name: "workload pace exceeded", laneOutcome: clientassertion.OutcomeClientPaceExceeded,
			wait:       1500 * time.Millisecond,
			wantStatus: http.StatusTooManyRequests, wantBody: unavailableBody, wantRetry: "2",
			wantOutcome: clientassertion.OutcomeClientPaceExceeded, wantExchange: 1,
		},
		{
			name: "proof accounting unavailable", laneOutcome: clientassertion.OutcomeSignatureMismatch,
			recordErr:  quotaUnavailable,
			wantStatus: http.StatusServiceUnavailable, wantBody: unavailableBody, wantRetry: "1",
			wantOutcome: clientassertion.OutcomeQuotaUnavailable, wantExchange: 1, wantRecords: 1,
		},
		{
			name: "proof refusal recorded", laneOutcome: clientassertion.OutcomeSignatureMismatch,
			wantStatus: http.StatusBadRequest, wantBody: invalidProofBody,
			wantOutcome: clientassertion.OutcomeSignatureMismatch, wantExchange: 1, wantRecords: 1,
		},
		{
			name: "trust refusal recorded", laneOutcome: clientassertion.OutcomeIssuerUntrusted,
			wantStatus: http.StatusBadRequest, wantBody: invalidProofBody,
			wantOutcome: clientassertion.OutcomeIssuerUntrusted, wantExchange: 1, wantRecords: 1,
		},
		{
			name: "target refusal", laneOutcome: clientassertion.OutcomeTargetAmbiguous,
			wantStatus: http.StatusBadRequest, wantBody: invalidTargetBody,
			wantOutcome: clientassertion.OutcomeTargetAmbiguous, wantExchange: 1,
		},
		{
			name: "registry unavailable", laneOutcome: clientassertion.OutcomeRegistryUnavailable,
			wantStatus: http.StatusServiceUnavailable, wantBody: unavailableBody,
			wantOutcome: clientassertion.OutcomeRegistryUnavailable, wantExchange: 1,
		},
		{
			name: "exchange accepted", laneOutcome: clientassertion.OutcomeAccepted,
			wantStatus: http.StatusOK, wantOutcome: clientassertion.OutcomeAccepted, wantExchange: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proofs := &quotaProofWindow{admitErr: tc.admitErr, recordErr: tc.recordErr}
			lane := &stubWorkloadLane{outcome: tc.laneOutcome, retryAfter: tc.wait}
			if tc.laneOutcome == clientassertion.OutcomeAccepted {
				lane.out = client_token.WorkloadExchangeOutput{
					AccessToken: "test-access-token", IssuedTokenType: workloadfed.RFC8693IssuedAccess,
					TokenType: "Bearer", ExpiresIn: 60,
				}
			} else {
				lane.err = exchangeRefused
			}
			h, err := clienttokenhttp.NewHandler(clienttokenhttp.Config{
				BodyCeiling:      testBodyCeiling,
				InFlightCeiling:  testInFlightCeiling,
				FailedProofs:     proofs,
				Source:           peerHost,
				Logger:           slog.New(slog.DiscardHandler),
				WorkloadExchange: lane,
			}, &stubVerifier{}, &stubIssuer{})
			require.NoError(t, err)

			rec := postRawForm(h, clienttokenhttp.TokenPath, workloadForm("test.subject.token").Encode())
			require.Equal(t, tc.wantExchange, lane.calls)
			require.Equal(t, tc.wantRecords, proofs.records)
			require.Equal(t, tc.wantStatus, rec.Code)
			require.Equal(t, tc.wantRetry, rec.Header().Get("Retry-After"))
			require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
			require.Equal(t, "no-cache", rec.Header().Get("Pragma"))
			requireOnlyCounter(t, h, tc.wantOutcome, 1)
			if tc.wantStatus == http.StatusOK {
				require.Contains(t, rec.Body.String(), `"access_token":"test-access-token"`)
			} else {
				require.Equal(t, tc.wantBody, rec.Body.String())
			}
		})
	}
}
