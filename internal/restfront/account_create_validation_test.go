// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package restfront

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// IAM-ACC-CR-NEG-OWNER-MISSING. Человек имеет право начать создание,
// но указание владельца в теле отклоняется до выпуска операции.
func TestAccountCreateOwnerInBodyHTTPMapping(t *testing.T) {
	mux := newPublicMux()
	create := account.NewCreateAccountUseCase(nil, nil)
	handler := account.NewHandler(create, nil, nil, nil, nil)
	require.NoError(t, iamv1.RegisterAccountServiceHandlerServer(t.Context(), mux, handler))
	ctx := operations.WithPrincipal(t.Context(), operations.Principal{Type: "user", ID: "usr0000000000000abcd"})
	body := `{"name":"badowner-example","description":"owner-in-body reject","ownerUserId":"usr00000000000000bad"}`
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/iam/v1/accounts", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	var refusal struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		ID      string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &refusal))
	require.Equal(t, int(codes.InvalidArgument), refusal.Code)
	require.Equal(t, "Illegal argument ownerUserId (derived from caller)", refusal.Message)
	require.Empty(t, refusal.ID)
}
