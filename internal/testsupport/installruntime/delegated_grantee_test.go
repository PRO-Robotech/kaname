// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package installruntime

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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
	pending := func(id string) string {
		return fmt.Sprintf(`{"id":%q,"done":false,"metadata":null}`, id)
	}
	success := func(id, sa string) string {
		return fmt.Sprintf(`{"id":%q,"done":true,%s,"response":{"@type":"type.googleapis.com/kaname.cloud.iam.v1.ServiceAccount","id":%q,"accountId":%q,"name":%q}}`, id, metadata(sa), sa, account, name)
	}
	failed := func(id string, code int, message, extra string) string {
		return fmt.Sprintf(`{"id":%q,"done":true,"metadata":null,"error":{"code":%d,"message":%q}%s}`, id, code, message, extra)
	}
	canonical := iamerr.SerializationConflictTerminalText
	rollback := failed(first, 10, canonical, "")
	post1 := pending(first)
	post2 := pending(second)
	minimal := fmt.Sprintf(`{"id":%q,"done":true,"metadata":null,"response":{"@type":"type.googleapis.com/google.protobuf.Empty","value":{}}}`, first)
	candidate := fmt.Sprintf(`{"serviceAccounts":[{"id":%q,"accountId":%q,"name":%q}]}`, firstSA, account, name)
	history := `{"operations":[` + strings.Replace(minimal, `"done":true`, `"description":"Create","done":true`, 1) + `]}`
	withList := []string{post, get1, "GET /iam/v1/serviceAccounts"}
	withHistory := []string{post, get1, "GET /iam/v1/serviceAccounts", "GET /iam/v1/serviceAccounts/" + firstSA + "/operations"}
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
		{name: "one replay only", replies: []string{post1, rollback, post2, failed(second, 10, canonical, "")}, wantPaths: twoAttempts, wantError: "code 10"},
		{name: "different gRPC code", replies: []string{post1, failed(first, 7, canonical, "")}, wantPaths: oneAttempt, wantError: "code 7"},
		{name: "different message", replies: []string{post1, failed(first, 10, "another conflict", "")}, wantPaths: oneAttempt, wantError: "code 10"},
		{name: "response explicitly null", replies: []string{post1, failed(first, 10, canonical, `,"response":null`)}, wantPaths: oneAttempt, wantError: "code 10"},
		{name: "terminal response never polled", replies: []string{rollback}, wantPaths: []string{post}, wantError: "a pending Operation"},
		{name: "preaccept conflict", replies: []string{`{"code":10}`}, firstHTTP: http.StatusConflict, wantPaths: []string{post}, wantError: "HTTP 409"},
		{name: "different polled Operation", replies: []string{post1, failed(second, 10, canonical, "")}, wantPaths: oneAttempt, wantError: "changed identity"},
		{name: "metadata on rollback", replies: []string{post1, strings.Replace(rollback, `"metadata":null`, metadata(firstSA), 1)}, wantPaths: oneAttempt, wantError: "code 10"},
		{name: "details on rollback", replies: []string{post1, strings.Replace(rollback, `"code":10`, `"code":10,"details":[{}]`, 1)}, wantPaths: oneAttempt, wantError: "code 10"},
		{name: "reused Operation not polled", replies: []string{post1, rollback, post1}, wantPaths: []string{post, get1, post}, wantError: "reused an Operation ID"},
		{name: "provisional recipient refused", replies: []string{post1, rollback, strings.Replace(post2, `"metadata":null`, metadata(firstSA), 1)}, wantPaths: []string{post, get1, post}, wantError: "without metadata"},
		{name: "inconsistent authorized result", replies: []string{post1, strings.Replace(success(first, firstSA), metadata(firstSA), metadata(secondSA), 1)}, wantPaths: oneAttempt, wantError: "differs"},
		{name: "receipt and exact creation", replies: []string{post1, minimal, candidate, history}, wantPaths: withHistory, wantID: first},
		{name: "more candidates", replies: []string{post1, minimal, strings.Replace(candidate, "{", `{"nextPageToken":"rest",`, 1)}, wantPaths: withList, wantError: "one candidate"},
		{name: "wrong account", replies: []string{post1, minimal, strings.Replace(candidate, account, "other", 1)}, wantPaths: withList, wantError: "differs"},
		{name: "other operation", replies: []string{post1, minimal, candidate, strings.Replace(history, first, second, 1)}, wantPaths: withHistory, wantError: "missing"},
		{name: "other action", replies: []string{post1, minimal, candidate, strings.Replace(history, "Create", "Update", 1)}, wantPaths: withHistory, wantError: "invalid"},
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
				if op.ID == second {
					require.Equal(t, first, op.PreviousOperationID)
					require.Equal(t, secondSA, op.RecipientID)
				} else {
					require.Empty(t, op.PreviousOperationID)
					require.Equal(t, firstSA, op.RecipientID)
				}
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
