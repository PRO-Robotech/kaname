// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authorize

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type enumerationOuterChecker struct {
	reader *enumerationReader
	checks int
}

func (c *enumerationOuterChecker) WithAccountDecisions(_ context.Context, targets []service.ResourceRef, read func(service.DecisionReader, time.Time, []bool) error) error {
	if len(targets) != 1 {
		return iamerr.ErrUnavailable
	}
	return read(c.reader, time.Unix(1, 0), []bool{true})
}

func (c *enumerationOuterChecker) Check(context.Context, string, string, string) (bool, error) {
	c.checks++
	return false, iamerr.ErrUnavailable
}

type enumerationReader struct {
	service.DecisionReader
	questions []string
	checkErr  error
	listCalls int
}

func (r *enumerationReader) TargetScope(target service.ResourceRef) service.TargetScope {
	return service.TargetScope{Kind: service.TargetScopeAccount, AccountID: domain.AccountID(target.ID), Active: true}
}

func (r *enumerationReader) Check(_ context.Context, subject, relation, object string) (bool, error) {
	r.questions = append(r.questions, subject+"|"+relation+"|"+object)
	return relation == "admin" && object == "account:"+lspAccountA && r.checkErr == nil, r.checkErr
}

func (*enumerationReader) ResourceVisibility(context.Context, domain.AccountID, string, []string, []string, bool) (string, error) {
	return "visibility-1", nil
}

func (r *enumerationReader) ListSubjects(context.Context, string, string, string, int, string) ([]string, string, error) {
	r.listCalls++
	return []string{"user:alice"}, "", nil
}

func (*enumerationReader) Sources(context.Context, string, string, string) ([]string, error) {
	return []string{"user:alice"}, nil
}

func TestEnumerationHandlersAskAuthorityOnVerdictSnapshot(t *testing.T) {
	reader := &enumerationReader{}
	authority := &enumerationOuterChecker{reader: reader}
	useCase := service.NewAuthorizeService(service.AuthorizeServiceConfig{AccountDecisions: authority})
	h := NewHandler(useCase, nil).WithCallerAuthority(authority)
	ctx := userCtx(lspCaller)
	resource := &iamv1.ResourceRef{Type: "account", Id: lspAccountA}

	page, err := h.ListSubjects(ctx, &iamv1.ListSubjectsRequest{Resource: resource, Action: "iam.account.viewer"})
	require.NoError(t, err)
	require.Equal(t, []string{"user:alice"}, page.GetSubjects())
	require.Contains(t, reader.questions, "user:"+lspCaller+"|admin|account:"+lspAccountA)
	reader.questions = nil

	_, err = h.ExpandRelations(ctx, &iamv1.ExpandRelationsRequest{Resource: resource, Relation: "viewer"})
	require.NoError(t, err)
	require.Contains(t, reader.questions, "user:"+lspCaller+"|admin|account:"+lspAccountA)
	require.Zero(t, authority.checks)
}

func TestListSubjectsChecksNamedAuthorityBeforeAction(t *testing.T) {
	for _, tc := range []struct {
		name, account string
		checkErr      error
		code          codes.Code
	}{
		{"delegated administrator", lspAccountA, nil, codes.InvalidArgument},
		{"no authority", lspAccountB, nil, codes.PermissionDenied},
		{"authority unavailable", lspAccountA, iamerr.ErrUnavailable, codes.Unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := &enumerationReader{checkErr: tc.checkErr}
			authority := &enumerationOuterChecker{reader: reader}
			useCase := service.NewAuthorizeService(service.AuthorizeServiceConfig{AccountDecisions: authority})
			h := NewHandler(useCase, nil).WithCallerAuthority(authority)
			page, err := h.ListSubjects(userCtx(lspCaller), &iamv1.ListSubjectsRequest{
				Resource: &iamv1.ResourceRef{Type: "account", Id: tc.account},
				Action:   "iam.account.unknown",
			})
			require.Equal(t, tc.code, status.Code(err))
			require.Nil(t, page)
			require.Contains(t, reader.questions, "user:"+lspCaller+"|admin|account:"+tc.account)
			require.Zero(t, reader.listCalls)
			require.Zero(t, authority.checks)
		})
	}
}
