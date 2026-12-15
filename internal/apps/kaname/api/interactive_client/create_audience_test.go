// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package interactiveclient

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestCreatePersistsOneInteractiveClientAudience(t *testing.T) {
	const defaultAudience = "https://edge.example"
	const selectedAudience = "https://api.example"
	allowedAudiences := []string{selectedAudience, "https://other.example"}

	for _, tc := range []struct {
		name      string
		requested *string
		want      string
	}{
		{name: "omitted uses existing default", want: defaultAudience},
		{name: "allowed selection", requested: proto.String(selectedAudience), want: selectedAudience},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo, ops := &insertRecordingRepo{}, &fakeOps{}
			uc := NewCreateUseCase(repo, confidential(), ops, defaultAudience, allowedAudiences, nil)
			req := createReq()
			req.Audience = tc.requested

			op, err := uc.Execute(context.Background(), req)
			require.NoError(t, err)
			require.True(t, op.GetDone())
			require.Len(t, repo.inserted, 1)
			require.Equal(t, []string{tc.want}, repo.inserted[0].Audiences)

			var response iamv1.CreateInteractiveClientResponse
			require.NoError(t, op.GetResponse().UnmarshalTo(&response))
			require.Equal(t, []string{tc.want}, response.GetInteractiveClient().GetAudiences())
		})
	}
}

func TestCreateRefusesUnapprovedInteractiveClientAudienceBeforeMutation(t *testing.T) {
	const allowed = "https://api.example"
	for _, tc := range []struct {
		name      string
		requested string
		allowlist []string
	}{
		{name: "empty", allowlist: []string{allowed}},
		{name: "unlisted", requested: "https://other.example", allowlist: []string{allowed}},
		{name: "whitespace", requested: allowed + " ", allowlist: []string{allowed}},
		{name: "different case", requested: "https://API.example", allowlist: []string{allowed}},
		{name: "appended slash", requested: allowed + "/", allowlist: []string{allowed}},
		{name: "no choices configured", requested: allowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo, provider, ops := &fakeRepo{}, &failingProvider{}, &fakeOps{}
			uc := NewCreateUseCase(repo, provider, ops, allowed, tc.allowlist, nil)
			req := createReq()
			req.Audience = proto.String(tc.requested)

			op, err := uc.Execute(context.Background(), req)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			require.ErrorContains(t, err, "audience")
			require.Nil(t, op)
			require.False(t, ops.created)
			require.False(t, provider.registered)
			require.False(t, repo.touched)
		})
	}
}
