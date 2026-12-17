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
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/testsupport/catalogfixture"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// Отказы синхронные. Обработчик обязан вернуть причину до записи роли
// и операции. Живой запрос с полномочиями администратора остаётся в Newman.
func TestRoleCreateValidationHTTPMapping(t *testing.T) {
	mux := newPublicMux()
	create := role.NewCreateRoleUseCase(nil, nil, catalogfixture.Source())
	handler := role.NewHandler(create, nil, nil, nil, nil)
	require.NoError(t, iamv1.RegisterRoleServiceHandlerServer(t.Context(), mux, handler))
	ctx := operations.WithPrincipal(t.Context(), operations.Principal{Type: "service_account", ID: "sva0000000000000abcd"})
	for _, tc := range []struct{ id, body, message string }{
		{
			"IAM-ROLE-F52-PERMS-REJECTED",
			`{"accountId":"acc0000000000000abcd","name":"f52permrole_example","rules":[{"module":"iam","resources":["user"],"verbs":["get"]}],"permissions":["iam.user.*.read"]}`,
			"Illegal argument permissions (compiled/output-only)",
		},
		{
			"IAM-ROL-CR-NEG-PERMISSIONS-REJECTED",
			`{"accountId":"acc0000000000000abcd","name":"permrole_example","rules":[{"module":"iam","resources":["user"],"verbs":["get"]}],"permissions":["iam.user.*.read"]}`,
			"Illegal argument permissions (compiled/output-only)",
		},
		{
			"IAM-ROL-CR-NEG-BOTH-SCOPES",
			`{"accountId":"acc0000000000000abcd","projectId":"prj0000000000000abcd","name":"bothscope_example","rules":[{"module":"iam","resources":["project"],"verbs":["get"]}]}`,
			"Illegal argument: exactly one of account_id / project_id (a custom role is account- XOR project-scoped)",
		},
		{
			"IAM-ROL-CR-RULES-EMPTY-DENY",
			`{"accountId":"acc0000000000000abcd","name":"emptyrules_example","rules":[]}`,
			"Illegal argument rules (must be non-empty)",
		},
	} {
		t.Run(tc.id, func(t *testing.T) {
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/iam/v1/roles", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			require.Equal(t, http.StatusBadRequest, rec.Code)
			var refusal struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &refusal))
			require.Equal(t, int(codes.InvalidArgument), refusal.Code)
			require.Equal(t, tc.message, refusal.Message)
		})
	}
}
