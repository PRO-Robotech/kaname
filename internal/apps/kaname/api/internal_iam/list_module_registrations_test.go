// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type registrationPageStub struct {
	calls []kaname.RegistrationListQuery
	page  kaname.RegistrationPage
	err   error
}

func (s *registrationPageStub) ListModuleRegistrations(_ context.Context, q kaname.RegistrationListQuery) (kaname.RegistrationPage, error) {
	s.calls = append(s.calls, q)
	return s.page, s.err
}

func TestListModuleRegistrationsUsesAuthenticatedModuleOnEveryPage(t *testing.T) {
	ca := moduleroster.NewCA(t, "modules")
	const prefix = "spiffe://" + moduleroster.DomainName + "/ns/apps/sa/team-"
	roster, err := moduleidentity.ServiceForm("team-{service}").ParseWithIssuers([]string{
		"apps/team-registry=module-writer@own",
		"apps/team-vpc=module-writer@own",
		"apps/team-read=data-plane@own",
	}, moduleidentity.IssuerSet{"own": {ca.Cert()}})
	require.NoError(t, err)
	writer := ca.PeerContext(t, prefix+"registry")
	initial := kaname.RegistrationTarget{Type: "registry_registry", ID: "reg_a"}
	reader := &registrationPageStub{page: kaname.RegistrationPage{AccountID: "a", Items: []kaname.RegistrationTarget{initial}, More: true}}
	h := new(Handler).WithModuleRoster(roster).WithModuleRegistrationReader(reader)
	call := func(ctx context.Context, p string, size int64, token string, want codes.Code) *iamv1.ListModuleRegistrationsResponse {
		t.Helper()
		out, err := h.ListModuleRegistrations(ctx, &iamv1.ListModuleRegistrationsRequest{ProjectId: p, PageSize: size, PageToken: token})
		require.Equal(t, want, status.Code(err), err)
		if want != codes.OK {
			require.Nil(t, out)
		}
		return out
	}
	for _, ctx := range []context.Context{context.Background(), ca.PeerContext(t, prefix+"read"), moduleroster.NewCA(t, "foreign").PeerContext(t, prefix+"registry")} {
		call(ctx, "", 0, "", codes.PermissionDenied)
	}
	for _, bad := range []string{"", "..", "account:other"} {
		call(writer, bad, 0, "", codes.InvalidArgument)
	}
	for _, bad := range []int64{-1, 201} {
		call(writer, "p", bad, "", codes.InvalidArgument)
	}
	require.Empty(t, reader.calls)
	first := call(writer, "p", 1, "", codes.OK)
	require.Len(t, first.Registrations, 1)
	item := first.Registrations[0]
	require.Equal(t, []string{initial.Type, initial.ID, "p", "a"}, []string{item.ObjectType, item.ObjectId, item.ProjectId, item.AccountId})
	after := first.NextPageToken
	require.NotEmpty(t, after)
	for _, token := range []string{"x", "mr1.", after + "=", after + "AA", after[4:]} {
		call(writer, "p", 0, token, codes.InvalidArgument)
	}
	call(writer, "elsewhere", 0, after, codes.InvalidArgument)
	call(ca.PeerContext(t, prefix+"vpc"), "p", 1, after, codes.InvalidArgument)
	require.Len(t, reader.calls, 1)
	require.Equal(t, kaname.RegistrationListQuery{Service: "registry", Module: "registry", ProjectID: "p", Limit: 1}, reader.calls[0])
	reader.err = iamerr.ErrPermissionDenied
	call(writer, "p", 200, after, codes.PermissionDenied)
	reader.err = iamerr.ErrUnavailable
	call(writer, "p", 200, after, codes.Unavailable)
	reader.err = nil
	reader.page = kaname.RegistrationPage{AccountID: "other"}
	call(writer, "p", 200, after, codes.InvalidArgument)
	reader.page = kaname.RegistrationPage{AccountID: "a"}
	last := call(writer, "p", 0, after, codes.OK)
	require.Empty(t, last.NextPageToken)
	require.Empty(t, last.Registrations)
	require.Equal(t, kaname.RegistrationListQuery{Service: "registry", Module: "registry", ProjectID: "p", Limit: 50, After: initial, AfterAccount: "a"}, reader.calls[len(reader.calls)-1])
}
