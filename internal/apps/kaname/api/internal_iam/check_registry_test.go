// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestInternalCheckRegistryCannotFallThroughToSharedAuthorizer(t *testing.T) {
	ca := moduleroster.NewCA(t, "registry")
	const account = moduleidentity.AccountPrefix + "zot-a"
	roster, err := moduleidentity.ParseWithIssuers([]string{
		"registry-data/" + moduleidentity.AccountPrefix + "registry=data-plane",
		"registry-data/" + account + "=registry-check:reg_a@own",
	}, moduleidentity.IssuerSet{"own": {ca.Cert()}})
	require.NoError(t, err)
	scoped := ca.PeerContext(t, "spiffe://"+moduleroster.DomainName+"/ns/registry-data/sa/"+account)
	shared := moduleroster.IdentityContext(registryDataPlaneSAN)
	fallback := &fakeAuthorizer{result: &service.CheckResult{Allowed: true}}
	h := newCheckHandler(fallback).WithModuleRoster(roster)
	ask := func(ctx context.Context, object string) (*iamv1.CheckResponse, error) {
		return h.Check(ctx, &iamv1.CheckRequest{SubjectId: "system_class:anonymous", Relation: "v_get", Object: object, Consistency: iamv1.CheckRequest_HIGHER_CONSISTENCY})
	}
	wrong := moduleroster.NewCA(t, "other").PeerContext(t, "spiffe://"+moduleroster.DomainName+"/ns/registry-data/sa/"+account)
	_, err = ask(wrong, "registry_registry:reg_a")
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = ask(scoped, "registry_registry:reg_a")
	require.Equal(t, codes.Unavailable, status.Code(err))
	var calls int
	h.WithRegistryCheck(func(_ context.Context, target authzguard.RegistryTarget, q service.CheckRelationRequest) (*service.CheckResult, error) {
		calls++
		require.Equal(t, "reg_a", target.RegistryID)
		require.Equal(t, "system_class:anonymous", q.Subject)
		require.Equal(t, "v_get", q.Relation)
		require.True(t, q.HigherConsistency)
		switch target.RepositoryID {
		case "":
			require.Equal(t, "registry_registry:reg_a", q.Object)
			return &service.CheckResult{Allowed: true}, nil
		case "rep_opaque":
			require.Equal(t, "registry_repository:rep_opaque", q.Object)
			return &service.CheckResult{DenyReasons: []string{"ordinary denial"}}, nil
		case "rep_unavailable":
			return nil, iamerr.ErrUnavailable
		default:
			return nil, iamerr.ErrPermissionDenied
		}
	})
	for _, object := range []string{"registry_registry:reg_b", "project:reg_a", "registry_registry:reg_a#parent", "registry_repository:", "registry_repository:rep_opaque:reg_a", "registry_repository:rep_opaque ", "registry_registry:reg_a/fake"} {
		resp, err := ask(scoped, object)
		require.Nil(t, resp)
		require.Equal(t, codes.PermissionDenied, status.Code(err), object)
	}
	require.Zero(t, calls)
	resp, err := ask(scoped, "registry_registry:reg_a")
	require.NoError(t, err)
	require.True(t, resp.GetAllowed())
	resp, err = ask(scoped, "registry_repository:rep_opaque")
	require.NoError(t, err)
	require.False(t, resp.GetAllowed())
	require.Equal(t, "ordinary denial", resp.GetReason())
	_, err = ask(scoped, "registry_repository:reg_a/other")
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = ask(scoped, "registry_repository:rep_unavailable")
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Equal(t, 4, calls)
	require.Zero(t, fallback.callCnt)
	for _, object := range []string{"registry_registry:reg_a", "registry_registry:reg_b", "registry_repository:rep_opaque", "registry_repository:reg_a/other"} {
		resp, err = ask(shared, object)
		require.NoError(t, err, object)
		require.True(t, resp.GetAllowed())
	}
	require.Equal(t, 4, fallback.callCnt)
	require.Equal(t, 4, calls)
}
