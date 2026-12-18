// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package restfront

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// Оба предела проверяются до обращения к списку. Через живой фронт
// Newman дополнительно проверяет отрицательное значение и разрешённые 1000.
func TestAccessBindingListPageSizeHTTPMapping(t *testing.T) {
	mux := newPublicMux()
	require.NoError(t, iamv1.RegisterAccessBindingServiceHandlerServer(t.Context(), mux, &access_binding.Handler{}))
	for _, tc := range []struct{ id, size string }{
		{"IAM-ACB-RD-LS-PAGESIZE-OVER-NEG", "2000"},
		{"IAM-ACB-RD-LS-PAGESIZE-NEGATIVE-VALUE-NEG", "-1"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/iam/v1/accessBindings?pageSize="+tc.size, nil)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			require.Equal(t, http.StatusBadRequest, rec.Code)
			var refusal struct {
				Code    int `json:"code"`
				Details []struct {
					Type       string `json:"@type"`
					Violations []struct {
						Field       string `json:"field"`
						Description string `json:"description"`
					} `json:"fieldViolations"`
				} `json:"details"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &refusal))
			require.Equal(t, int(codes.InvalidArgument), refusal.Code)
			require.Len(t, refusal.Details, 1)
			detail := refusal.Details[0]
			require.Equal(t, "type.googleapis.com/google.rpc.BadRequest", detail.Type)
			require.Len(t, detail.Violations, 1)
			require.Equal(t, "page_size", detail.Violations[0].Field)
			require.Contains(t, detail.Violations[0].Description, "page_size must be in [0..1000]")
		})
	}
}
