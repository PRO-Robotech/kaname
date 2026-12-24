// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package cluster_test

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	clusterapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/cluster"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type clusterReadRepo struct {
	kaname.Repository
	read *clusterReadProbe
}

func (r clusterReadRepo) OpenResourceSnapshot(context.Context) (kaname.ResourceSnapshot, error) {
	return r.read, nil
}

type clusterReadProbe struct {
	kaname.ResourceSnapshot
	scope    domain.OperationScope
	admin    bool
	checkErr error
	calls    []string
	subject  string
}

func (r *clusterReadProbe) OperationSession(_ context.Context, _ domain.UserID, sid domain.HumanSessionID, _ string) (domain.HumanSessionID, domain.OperationScope, bool, error) {
	r.calls = append(r.calls, "login")
	return sid, r.scope, true, nil
}

func (r *clusterReadProbe) Check(_ context.Context, subject, relation, object string) (bool, error) {
	r.calls = append(r.calls, relation+" "+object)
	r.subject = subject
	return r.admin, r.checkErr
}

func (r *clusterReadProbe) GetCluster(context.Context) (domain.Cluster, error) {
	r.calls = append(r.calls, "get cluster")
	return domain.Cluster{ID: domain.ClusterSingletonID}, nil
}

func (r *clusterReadProbe) ListActive(context.Context) ([]domain.ClusterAdminEntry, error) {
	r.calls = append(r.calls, "list admins")
	return nil, nil
}

func (r *clusterReadProbe) Rollback(context.Context) error {
	r.calls = append(r.calls, "close")
	return nil
}

func TestClusterReadsResolveLoginBeforeAdminOnSnapshot(t *testing.T) {
	const sessionID = "hss-00000000000000000"
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		principalwire.MetaPrincipalType, "user",
		principalwire.MetaPrincipalID, validUserA,
		edgecredential.MetaSessionID, sessionID,
	))
	var forwarded context.Context
	extractors := grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders())
	require.NotEmpty(t, extractors)
	extract := func(c context.Context, _ any) (any, error) {
		forwarded = c
		return nil, nil
	}
	info := &grpc.UnaryServerInfo{FullMethod: iamv1.InternalClusterService_Get_FullMethodName}
	for i := len(extractors) - 1; i >= 0; i-- {
		step, next := extractors[i], extract
		extract = func(c context.Context, req any) (any, error) { return step(c, req, info, next) }
	}
	_, err := extract(ctx, nil)
	require.NoError(t, err)
	require.NotNil(t, forwarded)

	machine := operations.WithPrincipal(context.Background(), operations.Principal{Type: "service_account", ID: validServiceAccount})
	const check = "system_admin " + "cluster:" + domain.ClusterSingletonID
	for _, tc := range []struct {
		name      string
		ctx       context.Context
		scope     domain.OperationScope
		admin     bool
		checkErr  error
		code      codes.Code
		wantCalls []string
		subject   string
	}{
		{"account login stops before model", forwarded, domain.OperationScope{AccountID: "test-account"}, true, nil, codes.PermissionDenied,
			[]string{"login"}, ""},
		{"global login reaches model", forwarded, domain.OperationScope{Global: true}, true, nil, codes.OK,
			[]string{"login", check}, "user:" + validUserA},
		{"model refusal", forwarded, domain.OperationScope{Global: true}, false, nil, codes.PermissionDenied,
			[]string{"login", check}, "user:" + validUserA},
		{"model unavailable", forwarded, domain.OperationScope{Global: true}, false, errors.New("decision unavailable"), codes.Unavailable,
			[]string{"login", check}, "user:" + validUserA},
		{"service account administrator", machine, domain.OperationScope{}, true, nil, codes.OK,
			[]string{check}, "service_account:" + validServiceAccount},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := &clusterReadProbe{scope: tc.scope, admin: tc.admin, checkErr: tc.checkErr}
			h := clusterapp.NewHandler(nil, nil, nil, nil).WithReadSnapshot(clusterReadRepo{read: read})
			for _, projection := range []struct {
				name string
				call func() error
			}{
				{"get cluster", func() error {
					_, err := h.Get(tc.ctx, &iamv1.GetClusterRequest{})
					return err
				}},
				{"list admins", func() error {
					_, err := h.ListAdmins(tc.ctx, &iamv1.ListClusterAdminsRequest{})
					return err
				}},
			} {
				read.calls = nil
				require.Equal(t, tc.code, status.Code(projection.call()), projection.name)
				want := append([]string(nil), tc.wantCalls...)
				if tc.code == codes.OK {
					want = append(want, projection.name)
				}
				require.Equal(t, append(want, "close"), read.calls)
				require.Equal(t, tc.subject, read.subject)
			}
		})
	}
}

func TestClusterReadsRequireConfiguredSnapshot(t *testing.T) {
	h := clusterapp.NewHandler(nil, nil, nil, nil).WithReadSnapshot(nil)
	_, err := h.Get(ctxUser(validUserA), &iamv1.GetClusterRequest{})
	require.Equal(t, codes.Unavailable, status.Code(err))
	_, err = h.ListAdmins(context.Background(), &iamv1.ListClusterAdminsRequest{})
	require.Equal(t, status.Convert(authzguard.PermissionDenied()).Proto(), status.Convert(err).Proto())
}
