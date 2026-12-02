// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package installruntime

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/stretchr/testify/require"
)

type granteeTestTransport func(*http.Request) (*http.Response, error)

func (f granteeTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestPrepareLifecycleGranteeReplaysOnlyVerifiedTerminalRollback(t *testing.T) {
	const (
		account  = "acc00000000000000001"
		name     = "grantee"
		first    = "iop00000000000000001"
		second   = "iop00000000000000002"
		firstSA  = "sva00000000000000001"
		secondSA = "sva00000000000000002"
		post     = "POST /iam/v1/serviceAccounts"
		get1     = "GET /operations/" + first
		get2     = "GET /operations/" + second
	)
	metadata := func(id string) string {
		return fmt.Sprintf(`"metadata":{"@type":"type.googleapis.com/kaname.cloud.iam.v1.CreateServiceAccountMetadata","accountId":%q,"serviceAccountId":%q}`, account, id)
	}
	pending := func(id, sa string) string {
		return fmt.Sprintf(`{"id":%q,"done":false,%s}`, id, metadata(sa))
	}
	success := func(id, sa string) string {
		return fmt.Sprintf(`{"id":%q,"done":true,%s,"response":{"@type":"type.googleapis.com/kaname.cloud.iam.v1.ServiceAccount","id":%q,"accountId":%q,"name":%q}}`, id, metadata(sa), sa, account, name)
	}
	failed := func(id, sa string, code int, message, extra string) string {
		return fmt.Sprintf(`{"id":%q,"done":true,%s,"error":{"code":%d,"message":%q}%s}`, id, metadata(sa), code, message, extra)
	}
	canonical := iamerr.SerializationConflictTerminalText
	rollback := failed(first, firstSA, 10, canonical, "")
	post1 := pending(first, firstSA)
	post2 := pending(second, secondSA)
	oneAttempt := []string{post, get1}
	twoAttempts := []string{post, get1, post, get2}
	for _, tc := range []struct {
		name      string
		replies   []string
		firstHTTP int
		wantPaths []string
		wantID    string
		wantError string
	}{
		{name: "first success", replies: []string{post1, success(first, firstSA)}, wantPaths: oneAttempt, wantID: first},
		{name: "canonical rollback then success", replies: []string{post1, rollback, post2, success(second, secondSA)}, wantPaths: twoAttempts, wantID: second},
		{name: "one replay only", replies: []string{post1, rollback, post2, failed(second, secondSA, 10, canonical, "")}, wantPaths: twoAttempts, wantError: "code 10"},
		{name: "different gRPC code", replies: []string{post1, failed(first, firstSA, 7, canonical, "")}, wantPaths: oneAttempt, wantError: "code 7"},
		{name: "different message", replies: []string{post1, failed(first, firstSA, 10, "another conflict", "")}, wantPaths: oneAttempt, wantError: "code 10"},
		{name: "response explicitly null", replies: []string{post1, failed(first, firstSA, 10, canonical, `,"response":null`)}, wantPaths: oneAttempt, wantError: "code 10"},
		{name: "terminal response never polled", replies: []string{rollback}, wantPaths: []string{post}, wantError: "a pending Operation"},
		{name: "preaccept conflict", replies: []string{`{"code":10}`}, firstHTTP: http.StatusConflict, wantPaths: []string{post}, wantError: "HTTP 409"},
		{name: "different polled Operation", replies: []string{post1, failed(second, firstSA, 10, canonical, "")}, wantPaths: oneAttempt, wantError: "changed identity"},
		{name: "different terminal metadata", replies: []string{post1, failed(first, secondSA, 10, canonical, "")}, wantPaths: oneAttempt, wantError: "metadata changed"},
		{name: "reused Operation not polled", replies: []string{post1, rollback, pending(first, secondSA)}, wantPaths: []string{post, get1, post}, wantError: "reused an Operation or recipient ID"},
		{name: "reused recipient not polled", replies: []string{post1, rollback, pending(second, firstSA)}, wantPaths: []string{post, get1, post}, wantError: "reused an Operation or recipient ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var seen []string
			var bodies []string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, "read failed", http.StatusBadRequest)
					return
				}
				mu.Lock()
				defer mu.Unlock()
				i := len(seen)
				seen = append(seen, r.Method+" "+r.URL.Path)
				if r.Method == http.MethodPost {
					bodies = append(bodies, string(body))
				}
				if i >= len(tc.replies) || r.Header.Get("Authorization") != "Bearer "+name {
					http.Error(w, "unexpected request", http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if i == 0 && tc.firstHTTP != 0 {
					w.WriteHeader(tc.firstHTTP)
				}
				_, _ = io.WriteString(w, tc.replies[i])
			}))
			defer server.Close()
			client := server.Client()
			real := client.Transport
			var deadlines []time.Time
			client.Transport = granteeTestTransport(func(req *http.Request) (*http.Response, error) {
				deadline, _ := req.Context().Deadline()
				deadlines = append(deadlines, deadline)
				return real.RoundTrip(req)
			})
			wire := &Wire{PublicURL: server.URL, http: client}
			started := time.Now()
			op, err := wire.PrepareLifecycleGrantee(t.Context(), &VerifiedOperator{token: name}, account, name)
			if tc.wantError == "" {
				require.NoError(t, err)
				require.Equal(t, tc.wantID, op.ID)
			} else {
				require.ErrorContains(t, err, tc.wantError)
			}
			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, tc.wantPaths, seen)
			for _, body := range bodies {
				require.Equal(t, `{"accountId":"acc00000000000000001","name":"grantee"}`, body)
			}
			require.Len(t, deadlines, len(seen))
			require.False(t, deadlines[0].Before(started.Add(30*time.Second)))
			require.False(t, deadlines[0].After(time.Now().Add(30*time.Second)))
			for _, deadline := range deadlines[1:] {
				require.Equal(t, deadlines[0], deadline)
			}
		})
	}
}
