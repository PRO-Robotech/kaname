// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package installruntime

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

func TestOperatorForwardsVerifiedSessionAndIssuance(t *testing.T) {
	operator := &VerifiedOperator{token: "never-forward-this", userID: "person", acr: "2", sessionID: "session", issuance: "issuance"}
	ctx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs(principalwire.MetaTokenJti, "unrelated", principalwire.MetaTokenSessionID, "unrelated"))
	md, ok := metadata.FromOutgoingContext(operator.GatewayContext(ctx))
	require.True(t, ok)
	require.Equal(t, metadata.Pairs(principalwire.MetaPrincipalID, "person", principalwire.MetaPrincipalType, "user", principalwire.MetaTokenACR, "2", principalwire.MetaTokenJti, "issuance", principalwire.MetaTokenSessionID, "session"), md)
}

func TestOperatorRequiresSeparatePublicReceipt(t *testing.T) {
	const good = `{"id":"iop1","done":true,"description":"","createdAt":null,"createdBy":"","modifiedAt":null,"metadata":null,"principalType":"","principalId":"","principalDisplayName":"","response":{"@type":"type.googleapis.com/google.protobuf.Empty","value":{}}}`
	for _, tc := range []struct {
		name, raw string
		code      int
	}{
		{"complete", good, 200},
		{"different operation", strings.Replace(good, "iop1", "iop2", 1), 200},
		{"pending", strings.Replace(good, "true", "false", 1), 200},
		{"unknown outcome", good, 503},
		{"extra", strings.Replace(good, `"value":{}`, `"value":{"keyId":"private"}`, 1), 200},
		{"private actor", strings.Replace(good, `"principalId":""`, `"principalId":"private"`, 1), 200},
		{"extra metadata", strings.Replace(good, `"metadata":null`, `"metadata":{"id":"private"}`, 1), 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			wire := &Wire{PublicURL: "https://localhost", http: &http.Client{Transport: standingTestTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				require.Equal(t, "/operations/iop1", req.URL.Path)
				require.Equal(t, http.MethodGet, req.Method)
				require.Equal(t, "Bearer operator", req.Header.Get("Authorization"))
				return &http.Response{StatusCode: tc.code, Body: io.NopCloser(strings.NewReader(tc.raw))}, nil
			})}}
			err := wire.ConfirmPublicReceipt(t.Context(), "operator", "iop1")
			require.Equal(t, 1, requests)
			if tc.name == "complete" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.NotContains(t, err.Error(), "private")
			}
		})
	}
}
