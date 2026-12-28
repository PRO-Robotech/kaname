// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package restfront

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

func TestIdentityProviderRESTRejectsPurposeOnCommandsByID(t *testing.T) {
	listener := bufconn.Listen(1024 * 1024)
	t.Cleanup(func() { _ = listener.Close() })
	var calls atomic.Int32
	server := grpc.NewServer(grpc.UnaryInterceptor(func(_ context.Context, req any, _ *grpc.UnaryServerInfo, _ grpc.UnaryHandler) (any, error) {
		calls.Add(1)
		switch msg := req.(type) {
		case *iamv1.CreateIdentityProviderRequest:
			if msg.GetPurpose() != iamv1.IdentityProvider_WORKLOAD {
				return nil, status.Error(codes.InvalidArgument, "purpose was not decoded")
			}
		case *iamv1.CreateAccountRequest:
			if msg.GetName() != "test-account" {
				return nil, status.Error(codes.InvalidArgument, "name was not decoded")
			}
		case interface{ GetProviderId() string }:
			if msg.GetProviderId() != "wip_probe" {
				return nil, status.Error(codes.InvalidArgument, "provider ID was not decoded")
			}
			if _, ok := msg.(*iamv1.TestIdentityProviderRequest); ok {
				return &iamv1.TestIdentityProviderResponse{}, nil
			}
		default:
			return nil, status.Error(codes.Internal, "unexpected RPC")
		}
		return &operationpb.Operation{}, nil
	}))
	iamv1.RegisterIdentityProviderServiceServer(server, &iamv1.UnimplementedIdentityProviderServiceServer{})
	iamv1.RegisterAccountServiceServer(server, &iamv1.UnimplementedAccountServiceServer{})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	opts := []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) })}
	front, err := NewPublic(t.Context(), "passthrough:///identity-provider", opts, Limits{}, PublicServices{ChildRegistration: true})
	require.NoError(t, err)
	request := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)).WithContext(t.Context())
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		front.ServeHTTP(response, req)
		return response
	}

	for _, command := range []string{"test", "preparePolicy", "revokeKey", "updateConfig", "enable", "disable", "retire"} {
		t.Run(command, func(t *testing.T) {
			path := "/iam/v1/identityProviders/wip_probe:" + command
			before := calls.Load()
			for _, body := range []string{`{"purpose":"HUMAN_LOGIN"}`, `{"p\u0075rpose":null}`} {
				response := request(path, body)
				require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
				require.Contains(t, response.Body.String(), "purpose is immutable")
			}
			require.Equal(t, before, calls.Load())
			response := request(path, `{}`)
			require.Equal(t, http.StatusOK, response.Code, response.Body.String())
			require.Equal(t, before+1, calls.Load())
		})
	}

	create := request("/iam/v1/identityProviders", `{"purpose":"WORKLOAD"}`)
	require.Equal(t, http.StatusOK, create.Code, create.Body.String())
	account := request("/iam/v1/accounts", `{"name":"test-account","purpose":"future-field"}`)
	require.Equal(t, http.StatusOK, account.Code, account.Body.String())
}
