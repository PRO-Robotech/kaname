// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package restfront

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// TestAnonymousCallerHTTPMapping проверяет маршрутизацию и ответ политики
// публичного слушателя. В Newman остаются живая матрица authz-deny и IBT-10.
func TestAnonymousCallerHTTPMapping(t *testing.T) {
	listener := bufconn.Listen(1 << 20)
	t.Cleanup(func() { _ = listener.Close() })
	invoked := make(chan string, 1)
	policy := authzguard.NewPublicCallerPolicy(true, authzguard.PublicPeerCallableRPCs(), nil, presentedcred.Presented)
	observe := func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		select {
		case invoked <- info.FullMethod:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return next(ctx, req)
	}
	server := grpc.NewServer(grpc.ChainUnaryInterceptor(observe, policy.Unary()))
	iamv1.RegisterAccountServiceServer(server, &iamv1.UnimplementedAccountServiceServer{})
	iamv1.RegisterGroupServiceServer(server, &iamv1.UnimplementedGroupServiceServer{})
	iamv1.RegisterProjectServiceServer(server, &iamv1.UnimplementedProjectServiceServer{})
	iamv1.RegisterRoleServiceServer(server, &iamv1.UnimplementedRoleServiceServer{})
	iamv1.RegisterServiceAccountServiceServer(server, &iamv1.UnimplementedServiceAccountServiceServer{})
	iamv1.RegisterUserServiceServer(server, &iamv1.UnimplementedUserServiceServer{})
	iamv1.RegisterAuthorizeServiceServer(server, &iamv1.UnimplementedAuthorizeServiceServer{})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }),
	}
	front, err := NewPublic(t.Context(), "passthrough:///anonymous-caller", opts, Limits{}, PublicServices{})
	require.NoError(t, err)
	const acct = "acc00000000000000001"
	const query = "?accountId=" + acct
	const creation = `{"accountId":"` + acct + `","name":"example"}`
	for _, tc := range []struct{ id, method, path, body, rpc string }{
		{"IAM-ACC-GT-AUTHZ-ANON-DENY", http.MethodGet, "accounts/" + acct, "", iamv1.AccountService_Get_FullMethodName},
		{"IAM-ACC-LS-AUTHZ-ANON-DENY", http.MethodGet, "accounts", "", iamv1.AccountService_List_FullMethodName},
		{"IAM-GRP-CR-AUTHZ-ANON-DENY", http.MethodPost, "groups", creation, iamv1.GroupService_Create_FullMethodName},
		{"IAM-GRP-LS-AUTHZ-ANON-DENY", http.MethodGet, "groups" + query, "", iamv1.GroupService_List_FullMethodName},
		{"IAM-GRP-DL-AUTHZ-ANON-DENY", http.MethodDelete, "groups/grp00000000000notfnd", "", iamv1.GroupService_Delete_FullMethodName},
		{"IAM-PRJ-CR-AUTHZ-ANON-DENY", http.MethodPost, "projects", creation, iamv1.ProjectService_Create_FullMethodName},
		{"IAM-PRJ-LS-AUTHZ-ANON-DENY", http.MethodGet, "projects" + query, "", iamv1.ProjectService_List_FullMethodName},
		{"IAM-PRJ-GT-AUTHZ-ANON-DENY", http.MethodGet, "projects/prj00000000000000001", "", iamv1.ProjectService_Get_FullMethodName},
		{"IAM-PRJ-UP-AUTHZ-ANON-DENY", http.MethodPatch, "projects/prj00000000000000001", `{"description":"anon","updateMask":"description"}`, iamv1.ProjectService_Update_FullMethodName},
		{"IAM-PRJ-DL-AUTHZ-ANON-DENY", http.MethodDelete, "projects/prj00000000000notfnd", "", iamv1.ProjectService_Delete_FullMethodName},
		{"IAM-ROL-LS-AUTHZ-ANON", http.MethodGet, "roles", "", iamv1.RoleService_List_FullMethodName},
		{"IAM-SVA-CR-AUTHZ-ANON-DENY", http.MethodPost, "serviceAccounts", creation, iamv1.ServiceAccountService_Create_FullMethodName},
		{"IAM-SVA-LS-AUTHZ-ANON-DENY", http.MethodGet, "serviceAccounts" + query, "", iamv1.ServiceAccountService_List_FullMethodName},
		{"IAM-SVA-DL-AUTHZ-ANON-DENY", http.MethodDelete, "serviceAccounts/sva00000000000notfnd", "", iamv1.ServiceAccountService_Delete_FullMethodName},
		{"IAM-USR-LS-AUTHZ-ANON-DENY", http.MethodGet, "users" + query, "", iamv1.UserService_List_FullMethodName},
		{"IAM-USR-GT-AUTHZ-ANON-DENY", http.MethodGet, "users/usr00000000000000001", "", iamv1.UserService_Get_FullMethodName},
		{"IAM-WAI-GT-AUTHZ-ANON-DENY", http.MethodGet, "me", "", iamv1.AuthorizeService_WhoAmI_FullMethodName},
	} {
		t.Run(tc.id, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req := httptest.NewRequestWithContext(ctx, tc.method, "/iam/v1/"+tc.path, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			front.ServeHTTP(rec, req)
			require.Equal(t, http.StatusUnauthorized, rec.Code)
			var body struct {
				Code int `json:"code"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
			require.Equal(t, int(codes.Unauthenticated), body.Code)
			require.Equal(t, AuthenticationChallenge, rec.Header().Get("WWW-Authenticate"))
			select {
			case got := <-invoked:
				require.Equal(t, tc.rpc, got)
			default:
				t.Fatal("запрос не дошёл до gRPC")
			}
		})
	}
}
