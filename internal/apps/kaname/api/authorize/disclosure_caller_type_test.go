// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authorize

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type emailDisclosureVerdicts struct{ Authorizer }

func (emailDisclosureVerdicts) Check(context.Context, service.CheckRequest) (*service.CheckResult, error) {
	return &service.CheckResult{DenyReasons: []string{service.DenyReasonEmailNotVerified}}, nil
}

func (v emailDisclosureVerdicts) BatchCheck(ctx context.Context, reqs []service.CheckRequest) ([]*service.CheckResult, error) {
	results := make([]*service.CheckResult, len(reqs))
	for i, req := range reqs {
		results[i], _ = v.Check(ctx, req)
	}
	return results, nil
}

func (emailDisclosureVerdicts) NeutralDenyReasons(context.Context, service.CheckRequest) []string {
	return []string{"insufficient_permissions"}
}

type disclosureAuthority struct{}

func (disclosureAuthority) Check(context.Context, string, string, string) (bool, error) {
	return true, nil
}

func TestAuthorizeEmailDisclosureRequiresTheSameUserPrincipal(t *testing.T) {
	h := NewHandler(emailDisclosureVerdicts{}, nil).WithCallerAuthority(disclosureAuthority{})
	req := &iamv1.AuthorizeCheckRequest{
		Subject: "user:usr_alice", Resource: &iamv1.ResourceRef{Type: "vpc_network", Id: "vpcn_x"},
		Action: "vpc.networks.list", RequiredRelation: "viewer",
	}
	for _, tc := range []struct {
		name      string
		principal operations.Principal
		want      []string
	}{
		{"same user", operations.Principal{Type: "user", ID: "usr_alice"}, []string{service.DenyReasonEmailNotVerified}},
		{"other user", operations.Principal{Type: "user", ID: "usr_bob"}, []string{"insufficient_permissions"}},
		{"service account with matching ID", operations.Principal{Type: "service_account", ID: "usr_alice"}, []string{"insufficient_permissions"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := operations.WithPrincipal(t.Context(), tc.principal)
			check, err := h.Check(ctx, req)
			require.NoError(t, err)
			require.Equal(t, tc.want, check.GetDenyReasons())
			batch, err := h.BatchCheck(ctx, &iamv1.BatchAuthorizeCheckRequest{Checks: []*iamv1.AuthorizeCheckRequest{req}})
			require.NoError(t, err)
			require.Len(t, batch.GetResponses(), 1)
			require.Equal(t, tc.want, batch.GetResponses()[0].GetDenyReasons())
		})
	}
}
