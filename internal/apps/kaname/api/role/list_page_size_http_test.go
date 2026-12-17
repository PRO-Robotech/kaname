// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package role

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/testsupport/catalogfixture"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// IAM-ROL-LS-BVA-PAGESIZE-MAX. Верхняя граница должна дать успешный
// ответ и дойти до репозитория без изменения размера страницы.
func TestRoleListMaxPageSizeHTTP(t *testing.T) {
	repo := newRoleListFakeRepo()
	seedSystemRole(repo, "rol0000000000000abcd")
	list := NewListRolesUseCase(repo, catalogfixture.Source()).WithRelationStore(newRoleFGAStub())
	mux := runtime.NewServeMux()
	require.NoError(t, iamv1.RegisterRoleServiceHandlerServer(t.Context(), mux, &Handler{list: list}))
	req := httptest.NewRequestWithContext(ctxUser("usr-u1"), http.MethodGet, "/iam/v1/roles?pageSize=1000", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.EqualValues(t, 1000, repo.lastFilter.PageSize)
}
