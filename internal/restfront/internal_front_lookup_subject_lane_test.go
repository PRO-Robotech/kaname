// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package restfront_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	repouser "github.com/PRO-Robotech/kaname/internal/repo/kaname/user"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const (
	lookupLaneExternalID = "front-reader-external-1024"
	lookupLaneUserID     = "usr-front-reader-1024"
)

type lookupLaneRepo struct {
	kanamerepo.Repository
	readerCalls atomic.Int64
}

func (r *lookupLaneRepo) Reader(context.Context) (kanamerepo.Reader, error) {
	r.readerCalls.Add(1)
	return lookupLaneReader{}, nil
}

type lookupLaneReader struct{ kanamerepo.Reader }

func (lookupLaneReader) Users() repouser.ReaderIface    { return lookupLaneUsers{} }
func (lookupLaneReader) Rollback(context.Context) error { return nil }

type lookupLaneUsers struct{ repouser.ReaderIface }

func (lookupLaneUsers) FindByExternalIDInStatuses(_ context.Context, id domain.ExternalSubject, statuses []domain.InviteStatus) ([]domain.User, error) {
	if id != lookupLaneExternalID || !slices.Equal(statuses, []domain.InviteStatus{domain.InviteStatusActive, domain.InviteStatusBlocked}) {
		return nil, fmt.Errorf("неожиданный запрос LookupSubject для %q со статусами %v", id, statuses)
	}
	return []domain.User{{
		ID: lookupLaneUserID, ExternalID: lookupLaneExternalID, InviteStatus: domain.InviteStatusActive,
	}}, nil
}

func TestInternalFront_LookupSubjectKeepsOwnHopDenied(t *testing.T) {
	const method = iamv1.InternalIAMService_LookupSubject_FullMethodName
	req := &iamv1.LookupSubjectRequest{
		Key: &iamv1.LookupSubjectRequest_ExternalId{ExternalId: lookupLaneExternalID},
	}

	t.Run("direct_grpc_verified_edge", func(t *testing.T) {
		repo := &lookupLaneRepo{}
		w := newLaneWorldWithLookup(t, internal_iam.NewLookupSubjectUseCase(repo))
		response, err := iamv1.NewInternalIAMServiceClient(w.dialGRPC(laneEdgeSAN)).LookupSubject(t.Context(), req)
		require.NoError(t, err)
		require.Equal(t, lookupLaneUserID, response.GetUser().GetId())
		require.Equal(t, lookupLaneExternalID, response.GetUser().GetExternalId())
		require.EqualValues(t, 1, repo.readerCalls.Load())
		require.Len(t, w.admissions, 1)
		require.Equal(t, laneAdmission{method: method, san: laneEdgeSAN, verified: true, admitted: true}, <-w.admissions)
	})

	for _, tc := range []struct {
		name, san   string
		reachesGRPC bool
	}{
		{name: "https_front_own_hop_denied", san: laneEdgeSAN, reachesGRPC: true},
		{name: "https_front_outsider_denied", san: laneOutsiderSAN},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &lookupLaneRepo{}
			w := newLaneWorldWithLookup(t, internal_iam.NewLookupSubjectUseCase(repo))
			body, err := protojson.Marshal(req)
			require.NoError(t, err)
			code, reply := w.postJSON(tc.san, "/iam/v1/internal/iam:lookupSubject", body)
			require.Equal(t, http.StatusForbidden, code)
			require.Equal(t, map[string]any{
				"code": float64(codes.PermissionDenied), "message": "permission denied", "details": []any{},
			}, reply)
			require.Zero(t, repo.readerCalls.Load(), "отказ произошёл до чтения репозитория")
			if tc.reachesGRPC {
				require.Len(t, w.admissions, 1)
				require.Equal(t, laneAdmission{method: method, san: laneFrontSAN, verified: true}, <-w.admissions)
			} else {
				require.Empty(t, w.admissions)
			}
		})
	}
}
