// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestConfirmedOperationResult_ExactlyTheVisibleResource(t *testing.T) {
	pack := func(m proto.Message) *anypb.Any {
		t.Helper()
		v, err := anypb.New(m)
		require.NoError(t, err)
		return v
	}
	project := &iamv1.Project{Id: "p", AccountId: "a", Name: "visible"}
	target := domain.ResourceRef{Type: "iam.project", ID: "p"}
	meta := pack(&iamv1.UpdateProjectMetadata{ProjectId: "p", AccountId: "a"})
	payload := pack(project)
	out, ok := ConfirmedOperationResult(target, "a", "p", meta, payload, project)
	require.True(t, ok)
	require.True(t, proto.Equal(out.Response, payload))
	require.True(t, proto.Equal(out.Metadata, meta))
	for _, tc := range []struct {
		metadata, result *anypb.Any
	}{
		{pack(&iamv1.UpdateProjectMetadata{ProjectId: "q", AccountId: "a"}), payload},
		{pack(&iamv1.UpdateProjectMetadata{ProjectId: "p", AccountId: "b"}), payload},
		{pack(&iamv1.UpdateGroupMetadata{GroupId: "p", AccountId: "a"}), payload},
		{meta, pack(&iamv1.Project{Id: "p", AccountId: "a", Name: "previous"})},
		{meta, pack(&iamv1.Project{Id: "q", AccountId: "a", Name: "visible"})},
		{meta, pack(&iamv1.Group{Id: "p", AccountId: "a", Name: "visible"})},
		{meta, nil},
	} {
		leaked, allowed := ConfirmedOperationResult(target, "a", "p", tc.metadata, tc.result, project)
		require.False(t, allowed)
		require.Nil(t, leaked)
	}
	user := &iamv1.User{Id: "u"}
	out, ok = ConfirmedOperationResult(domain.ResourceRef{Type: "iam.user", ID: "u"}, "", "", pack(&iamv1.UpdateUserMetadata{UserId: "u", AccountId: "legacy"}), pack(user), user)
	require.True(t, ok)
	require.True(t, proto.Equal(out.Metadata, pack(&iamv1.UpdateUserMetadata{UserId: "u"})))
}
