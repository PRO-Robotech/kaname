// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type registrationReadPort func(context.Context, kaname.RegistrationRead) (kaname.RegistrationReadResult, error)

func (f registrationReadPort) ReadRegistrationSnapshot(ctx context.Context, read kaname.RegistrationRead) (kaname.RegistrationReadResult, error) {
	return f(ctx, read)
}

type registrationReadGate func(context.Context, string) (string, bool)

func (f registrationReadGate) AuthorizeRegistrationRead(ctx context.Context, projectID string) (string, bool) {
	return f(ctx, projectID)
}

func TestCheckRegistrationRequiresExactScopeAndProof(t *testing.T) {
	ctx := context.Background()
	const account, project = "acc-canonical", "prj-canonical"
	gate := registrationReadGate(func(_ context.Context, projectID string) (string, bool) {
		return account, projectID == project
	})
	request := func() *iamv1.CheckRegistrationRequest {
		return &iamv1.CheckRegistrationRequest{Object: "iori_secret:ise-00000000000000001",
			ProjectId: project, AccountId: account, ModelRevision: 23, ModelDigest: "sha256:" + strings.Repeat("1", 64),
			SourceVersion: timestamppb.New(time.Unix(1810000000, 0)), TraceId: "fixture-trace",
			Ancestors: []string{"iori_environment:ien-00000000000000001", "iori_application:iap-00000000000000001", "project:" + project, "account:" + account}}
	}
	for _, tc := range []struct {
		name string
		edit func(*iamv1.CheckRegistrationRequest)
		code codes.Code
	}{
		{"foreign project", func(req *iamv1.CheckRegistrationRequest) { req.ProjectId = "prj-foreign" }, codes.PermissionDenied},
		{"foreign account", func(req *iamv1.CheckRegistrationRequest) { req.AccountId = "acc-foreign" }, codes.PermissionDenied},
		{"vault name", func(req *iamv1.CheckRegistrationRequest) { req.Object = "iori_secret:business-secret-name" }, codes.InvalidArgument},
		{"foreign type", func(req *iamv1.CheckRegistrationRequest) { req.Object = "vpc_network:vpc00000000000000001" }, codes.InvalidArgument},
		{"wrong ancestor order", func(req *iamv1.CheckRegistrationRequest) {
			req.Ancestors[2], req.Ancestors[3] = req.Ancestors[3], req.Ancestors[2]
		}, codes.InvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := request()
			tc.edit(req)
			reader := registrationReadPort(func(context.Context, kaname.RegistrationRead) (kaname.RegistrationReadResult, error) {
				t.Fatal("unauthorized or invalid input reached the registry")
				return kaname.RegistrationReadResult{}, nil
			})
			response, err := NewHandler(nil, nil).WithRegistrationReader(reader, gate).CheckRegistration(ctx, req)
			require.Equal(t, tc.code, status.Code(err))
			require.Nil(t, response)
		})
	}
	for _, tc := range []struct {
		name     string
		outcome  kaname.RegistrationOutcome
		complete bool
		want     iamv1.CheckRegistrationOutcome
	}{
		{"active", kaname.RegistrationConfirmed, true, iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_CONFIRMED},
		{"unknown active history", kaname.RegistrationConfirmed, false, iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_UNAVAILABLE},
		{"proven absence", kaname.RegistrationNeverRegistered, true, iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_NEVER_REGISTERED},
		{"unproven absence", kaname.RegistrationNeverRegistered, false, iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_UNAVAILABLE},
		{"foreign stored scope", kaname.RegistrationPermissionDenied, false, iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_PERMISSION_DENIED},
		{"retired", kaname.RegistrationMissingOrMismatch, true, iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_MISSING_OR_MISMATCH},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := registrationReadPort(func(_ context.Context, q kaname.RegistrationRead) (kaname.RegistrationReadResult, error) {
				require.Equal(t, account, q.AccountID)
				require.Equal(t, project, q.ProjectID)
				return kaname.RegistrationReadResult{Outcome: tc.outcome, Snapshot: &kaname.RegistrationSnapshot{
					Target: q.Target, AccountID: q.AccountID, ProjectID: q.ProjectID, Ancestors: q.Ancestors,
					Model: q.Model, ObservedAt: time.Unix(1810000001, 0), SourceVersion: q.SourceVersion,
					Active: tc.outcome == kaname.RegistrationConfirmed, HistoryComplete: tc.complete,
				}}, nil
			})
			response, err := NewHandler(nil, nil).WithRegistrationReader(reader, gate).CheckRegistration(ctx, request())
			require.NoError(t, err)
			require.Equal(t, tc.want, response.GetOutcome())
			if tc.want == iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_CONFIRMED ||
				tc.want == iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_NEVER_REGISTERED {
				require.Equal(t, request().GetAncestors(), response.GetSnapshot().GetAncestors())
			} else {
				require.Nil(t, response.GetSnapshot())
			}
		})
	}
	reader := registrationReadPort(func(context.Context, kaname.RegistrationRead) (kaname.RegistrationReadResult, error) {
		return kaname.RegistrationReadResult{}, errors.New("private storage failure")
	})
	response, err := NewHandler(nil, nil).WithRegistrationReader(reader, gate).CheckRegistration(ctx, request())
	require.NoError(t, err)
	require.Equal(t, registrationUnavailable(), response)
}
