// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package installruntime

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/stretchr/testify/require"
)

type standingTestTransport func(*http.Request) (*http.Response, error)

func (roundTrip standingTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return roundTrip(req)
}

func TestStandingServiceAccountCreateRetriesOnlyTerminalAbort(t *testing.T) {
	type reply struct {
		method, path string
		code         int
		body         string
	}
	const createPath = "/iam/v1/serviceAccounts"
	pending := reply{http.MethodPost, createPath, http.StatusOK, `{"id":"op-first"}`}
	for _, test := range []struct {
		name    string
		replies []reply
		wantID  string
		wantErr string
	}{
		{
			name: "aborted operation then a new successful request",
			replies: []reply{pending,
				{http.MethodGet, "/operations/op-first", http.StatusOK, fmt.Sprintf(`{"id":"op-first","done":true,"error":{"code":10,"message":%q,"details":[]}}`, iamerr.SerializationConflictTerminalText)},
				{http.MethodPost, createPath, http.StatusOK, `{"id":"op-second"}`},
				{http.MethodGet, "/operations/op-second", http.StatusOK, `{"id":"op-second","done":true,"response":{}}`}},
			wantID: "op-second",
		},
		{
			name:    "bare code does not confirm rollback",
			replies: []reply{pending, {http.MethodGet, "/operations/op-first", http.StatusOK, `{"id":"op-first","done":true,"error":{"code":10}}`}},
			wantID:  "op-first", wantErr: "normal Operation completed with code 10",
		},
		{
			name: "internal failure is not a recorded rollback",
			replies: []reply{pending,
				{http.MethodGet, "/operations/op-first", http.StatusOK, `{"id":"op-first","done":true,"error":{"code":13}}`}},
			wantID: "op-first", wantErr: "normal Operation completed with code 13",
		},
		{
			name: "unconfirmed operation outcome",
			replies: []reply{pending,
				{http.MethodGet, "/operations/op-first", http.StatusServiceUnavailable, fmt.Sprintf(`{"id":"op-first","done":true,"error":{"code":10,"message":%q,"details":[]}}`, iamerr.SerializationConflictTerminalText)}},
			wantID: "op-first", wantErr: "normal Operation poll rejected or changed identity",
		},
		{
			name:    "creation response alone does not verify the rollback",
			replies: []reply{{http.MethodPost, createPath, http.StatusOK, fmt.Sprintf(`{"id":"op-first","done":true,"error":{"code":10,"message":%q,"details":[]}}`, iamerr.SerializationConflictTerminalText)}},
			wantID:  "op-first", wantErr: "normal Operation completed with code 10",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			count := 0
			client := &http.Client{Transport: standingTestTransport(func(req *http.Request) (*http.Response, error) {
				require.Less(t, count, len(test.replies), "unexpected extra request")
				want := test.replies[count]
				count++
				require.Equal(t, want.method, req.Method)
				require.Equal(t, want.path, req.URL.Path)
				require.Equal(t, "Bearer operator-token", req.Header.Get("Authorization"))
				if want.method == http.MethodPost {
					body, err := io.ReadAll(req.Body)
					require.NoError(t, err)
					require.JSONEq(t, `{"accountId":"accTest","name":"rid-native-standing-creator","description":"Generic installation acceptance creator"}`, string(body))
				}
				return &http.Response{StatusCode: want.code, Body: io.NopCloser(strings.NewReader(want.body))}, nil
			})}
			wire := &Wire{PublicURL: "https://localhost", http: client}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			op, err := wire.createStandingServiceAccount(ctx, &VerifiedOperator{token: "operator-token"}, "accTest")
			require.Equal(t, len(test.replies), count)
			require.Equal(t, test.wantID, op.ID)
			if test.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, test.wantErr)
			}
		})
	}
}
