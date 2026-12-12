// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package restfront_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestInternalFront_ResourceAuthorityStaysOutsideTheHop(t *testing.T) {
	const module = "spiffe://" + moduleroster.DomainName + "/ns/kacho/sa/kacho-vpc"
	for _, tc := range []struct {
		method            string
		request, response proto.Message
	}{
		{
			iamv1.InternalIAMService_RegisterResource_FullMethodName,
			&iamv1.RegisterResourceRequest{SubjectId: "project:prj_d", Relation: "project", Object: laneForeignObject},
			&iamv1.RegisterResourceResponse{},
		},
		{
			iamv1.InternalIAMService_UnregisterResource_FullMethodName,
			&iamv1.UnregisterResourceRequest{SubjectId: "project:prj_d", Relation: "project", Object: laneForeignObject},
			&iamv1.UnregisterResourceResponse{},
		},
		{
			iamv1.InternalIAMService_CloseChildParent_FullMethodName,
			&iamv1.CloseChildParentRequest{ResourceType: "vpc.network", ResourceId: "enp_x", SourceVersion: timestamppb.New(time.Unix(1, 0))},
			&iamv1.CloseChildParentResponse{},
		},
	} {
		t.Run(tc.method, func(t *testing.T) {
			w := newLaneWorld(t)
			err := w.dialGRPC(module).Invoke(t.Context(), tc.method, tc.request, tc.response)
			require.Equal(t, codes.Unavailable, status.Code(err), "прямой gRPC-вызов прошёл страж личности до отключённого писателя")
			require.Len(t, w.admissions, 1)
			require.Equal(t, laneAdmission{method: tc.method, san: module, verified: true, admitted: true}, <-w.admissions)

			body, err := protojson.Marshal(tc.request)
			require.NoError(t, err)
			code, reply := w.postJSON(module, tc.method, body)
			require.Equal(t, http.StatusForbidden, code)
			require.EqualValues(t, codes.PermissionDenied, reply["code"])
			require.Equal(t, "permission denied", reply["message"])
			require.Len(t, w.admissions, 1, "HTTP-вызов должен дойти до политики gRPC")
			require.Equal(t, laneAdmission{method: tc.method, san: laneFrontSAN, verified: true}, <-w.admissions)
		})
	}
}
