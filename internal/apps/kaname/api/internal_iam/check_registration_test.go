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
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type registrationReadFunc func(context.Context, kaname.RegistrationRead) (*kaname.RegistrationSnapshot, error)

func (f registrationReadFunc) ReadRegistrationSnapshot(ctx context.Context, q kaname.RegistrationRead) (*kaname.RegistrationSnapshot, error) {
	return f(ctx, q)
}

func registrationRequest(t *testing.T) (context.Context, *iamv1.CheckRegistrationRequest) {
	t.Helper()
	ctx := moduleroster.IdentityContext(moduleroster.DeclaredVPC)
	return ctx, &iamv1.CheckRegistrationRequest{
		Object: "vpc_subnet:subnet/child", ProjectId: "prj-a", AccountId: "acc-a",
		Ancestors:     []string{"vpc_network:net-a", "project:prj-a", "account:acc-a"},
		SourceVersion: timestamppb.New(time.Unix(1700000000, 123456000)),
		TraceId:       "registration-proof", ModelRevision: 4, ModelDigest: "sha256:" + strings.Repeat("a", 64),
	}
}

func TestCheckRegistrationRejectsMalformedQueryOrUnverifiedCallerBeforeRead(t *testing.T) {
	ctx, good := registrationRequest(t)
	h := NewHandler(nil, nil).WithModuleRoster(moduleroster.Roster(t)).WithRegistrationReader(registrationReadFunc(
		func(context.Context, kaname.RegistrationRead) (*kaname.RegistrationSnapshot, error) {
			t.Fatal("inadmissible query reached the primary reader")
			return nil, nil
		}))
	for _, unauthenticated := range []context.Context{t.Context(), (moduleroster.Form{SAN: moduleroster.DeclaredVPC}).Context(t.Context())} {
		response, err := h.CheckRegistration(unauthenticated, good)
		require.Nil(t, response)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
	}
	for name, change := range map[string]func(*iamv1.CheckRegistrationRequest){
		"project target differs": func(q *iamv1.CheckRegistrationRequest) { q.Object = "project:prj-other" },
		"ancestor order": func(q *iamv1.CheckRegistrationRequest) {
			q.Ancestors[0], q.Ancestors[1] = q.Ancestors[1], q.Ancestors[0]
		},
		"ancestor cycle":         func(q *iamv1.CheckRegistrationRequest) { q.Ancestors[0] = q.Object },
		"unrelated account":      func(q *iamv1.CheckRegistrationRequest) { q.Ancestors[2] = "account:acc-other" },
		"sub-microsecond source": func(q *iamv1.CheckRegistrationRequest) { q.SourceVersion.Nanos = 1 },
		"malformed object":       func(q *iamv1.CheckRegistrationRequest) { q.Object = "vpc_subnet:x:y" },
		"malformed model":        func(q *iamv1.CheckRegistrationRequest) { q.ModelDigest = "unverified" },
	} {
		t.Run(name, func(t *testing.T) {
			q := proto.CloneOf(good)
			change(q)
			response, err := h.CheckRegistration(ctx, q)
			require.Nil(t, response)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
		})
	}
}

func TestCheckRegistrationConfirmsExactNativeProjectAndOwnedResource(t *testing.T) {
	ctx, resource := registrationRequest(t)
	project := proto.CloneOf(resource)
	project.Object, project.AccountId, project.Ancestors, project.SourceVersion = "project:prj-a", "", nil, nil
	for _, req := range []*iamv1.CheckRegistrationRequest{project, resource} {
		t.Run(req.Object, func(t *testing.T) {
			h := NewHandler(nil, nil).WithModuleRoster(moduleroster.Roster(t)).WithRegistrationReader(registrationReadFunc(
				func(_ context.Context, q kaname.RegistrationRead) (*kaname.RegistrationSnapshot, error) {
					require.Equal(t, "vpc", q.Service)
					require.Equal(t, "vpc", q.Module)
					s := &kaname.RegistrationSnapshot{Target: q.Target, AccountID: "acc-a", ProjectID: q.ProjectID,
						Ancestors: q.Ancestors, Version: q.Version, Model: q.Model, ObservedAt: time.Now()}
					if q.Target.Type == "project" {
						require.Empty(t, q.AccountID)
						s.Ancestors = []kaname.RegistrationTarget{{Type: "account", ID: "acc-a"}}
					}
					return s, nil
				}))
			response, err := h.CheckRegistration(ctx, req)
			require.NoError(t, err)
			require.Equal(t, iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_CONFIRMED, response.GetOutcome())
			s := response.GetSnapshot()
			require.Equal(t, req.GetObject(), s.GetObject())
			require.Equal(t, "acc-a", s.GetAccountId())
			require.Equal(t, "prj-a", s.GetProjectId())
			require.True(t, s.GetActive())
			require.False(t, s.GetHistoryComplete())
			require.NoError(t, s.GetObservedAt().CheckValid())
			ancestors := req.GetAncestors()
			if req == project {
				ancestors = []string{"account:acc-a"}
			}
			require.Equal(t, ancestors, s.GetAncestors())
			require.True(t, proto.Equal(req.GetSourceVersion(), s.GetSourceVersion()))
		})
	}
}

func TestCheckRegistrationNegativesCarryNoEvidence(t *testing.T) {
	ctx, req := registrationRequest(t)
	for _, test := range []struct {
		name    string
		value   *kaname.RegistrationSnapshot
		err     error
		outcome iamv1.CheckRegistrationOutcome
	}{
		{name: "unknown scope or resource", outcome: iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_MISSING_OR_MISMATCH},
		{name: "primary unavailable", err: errors.New("private driver details"), outcome: iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_UNAVAILABLE},
		{name: "invalid positive", value: &kaname.RegistrationSnapshot{AccountID: "acc-other"}, outcome: iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_UNAVAILABLE},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := NewHandler(nil, nil).WithModuleRoster(moduleroster.Roster(t)).WithRegistrationReader(registrationReadFunc(
				func(context.Context, kaname.RegistrationRead) (*kaname.RegistrationSnapshot, error) {
					return test.value, test.err
				}))
			response, err := h.CheckRegistration(ctx, req)
			require.NoError(t, err)
			require.Equal(t, &iamv1.CheckRegistrationResponse{Outcome: test.outcome}, response)
		})
	}
}
