// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type recordingRegistrationRunner struct {
	intents []kaname.ResourceDecisionIntent
}

type protectedRegistrationRunner struct {
	recordingRegistrationRunner
	installed bool
}

func (r *protectedRegistrationRunner) CanRegisterInitialAccessLabels() bool {
	return r != nil && r.installed
}

func (r *recordingRegistrationRunner) RunResourceDecision(_ context.Context, in kaname.ResourceDecisionIntent) (kaname.ResourceDecisionResult, error) {
	r.intents = append(r.intents, in)
	return kaname.ResourceDecisionResult{}, nil
}

func protectedRegisterRequest() *iamv1.RegisterResourceRequest {
	return &iamv1.RegisterResourceRequest{
		SubjectId:       "project:prj-one",
		Relation:        "project",
		Object:          "vpc_network:net-one",
		ParentProjectId: "prj-one",
		ParentAccountId: "acc-one",
		ParentChain:     []string{"project:prj-one", "account:acc-one"},
		SourceVersion:   timestamppb.New(time.Date(2026, 11, 26, 1, 0, 0, 0, time.UTC)),
		Labels:          map[string]string{"team": "ordinary"},
		AccessLabels:    map[string]string{"team": "protected"},
	}
}

func TestRegisterProtectedLabelsUseOnlyResourceDecisionRunner(t *testing.T) {
	in := protectedRegisterRequest()
	version := in.GetSourceVersion().AsTime()
	uc := (&RegisterResourceUseCase{}).WithRegistrationAuthority(&awAuthority{module: "vpc"})
	require.ErrorIs(t, uc.Register(t.Context(), in), iamerr.ErrFailedPrecondition)

	runner := &protectedRegistrationRunner{installed: true}
	require.NoError(t, uc.WithResourceDecisionRunner(runner))
	require.NoError(t, uc.Register(t.Context(), in))
	require.Len(t, runner.intents, 1)
	got := runner.intents[0]
	require.Equal(t, kaname.ResourceDecisionRegister, got.Action)
	require.Equal(t, in.Object, got.Tuple.Object)
	require.Equal(t, in.ParentChain, got.Mirror.ParentChain)
	require.Equal(t, version, got.Mirror.SourceVersion)
	require.Equal(t, map[string]string{"team": "ordinary"}, got.Mirror.Labels)
	require.Equal(t, domain.Labels{"team": "protected"}, got.InitialAccessLabels)

	in.AccessLabels["team"] = "changed-after-delivery"
	in.Labels["team"] = "also-changed"
	require.Equal(t, "ordinary", got.Mirror.Labels["team"])
	require.Equal(t, domain.LabelVal("protected"), got.InitialAccessLabels["team"])

	in.AccessLabels = map[string]string{"bad key": "protected"}
	require.Equal(t, codes.InvalidArgument, status.Code(uc.Register(t.Context(), in)))
	in.AccessLabels = map[string]string{"team": "protected"}
	in.SourceVersion = nil
	require.Equal(t, codes.InvalidArgument, status.Code(uc.Register(t.Context(), in)))
	in.SourceVersion = &timestamppb.Timestamp{Seconds: version.Unix(), Nanos: 1e9}
	require.Equal(t, codes.InvalidArgument, status.Code(uc.Register(t.Context(), in)))
	in.SourceVersion = timestamppb.New(version)
	in.SubjectId, in.Relation = "system_class:anonymous", "v_get"
	require.Equal(t, codes.InvalidArgument, status.Code(uc.Register(t.Context(), in)))
	require.Len(t, runner.intents, 1)
}

func TestRegisterResourceHandlerRoutesInitialAccessLabels(t *testing.T) {
	ctx := t.Context()
	uc := (&RegisterResourceUseCase{}).WithRegistrationAuthority(&awAuthority{module: "vpc"})
	runner := &protectedRegistrationRunner{installed: true}
	require.NoError(t, uc.WithResourceDecisionRunner(runner))
	gate := &fakeGate{domain: "vpc"}
	h := NewHandler(NewLookupSubjectUseCase(nil), nil).WithResourceRegistrar(uc, gate)
	req := protectedRegisterRequest()
	resp, err := h.RegisterResource(ctx, req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, 1, gate.callCnt)
	require.Len(t, runner.intents, 1)
	intent := runner.intents[0]
	require.Equal(t, kaname.ResourceDecisionRegister, intent.Action)
	require.Equal(t, req.GetSubjectId(), intent.Tuple.User)
	require.Equal(t, req.GetRelation(), intent.Tuple.Relation)
	require.Equal(t, req.GetObject(), intent.Tuple.Object)
	require.Equal(t, req.GetSourceVersion().AsTime(), intent.Mirror.SourceVersion)
	require.Equal(t, req.GetLabels(), intent.Mirror.Labels)
	require.Equal(t, domain.Labels{"team": "protected"}, intent.InitialAccessLabels)

	req.SourceVersion = nil
	_, err = h.RegisterResource(ctx, req)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	gate.err = proxyWriteRefusal()
	_, err = h.RegisterResource(ctx, protectedRegisterRequest())
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Len(t, runner.intents, 1)
}

func TestRegisterResourceHandlerRequiresInstalledInitialAccessLabels(t *testing.T) {
	plain := &recordingRegistrationRunner{}
	disabled := &protectedRegistrationRunner{}
	registrar := func(r ResourceDecisionRunner) *RegisterResourceUseCase {
		uc := (&RegisterResourceUseCase{}).WithRegistrationAuthority(&awAuthority{module: "vpc"})
		if r != nil {
			require.NoError(t, uc.WithResourceDecisionRunner(r))
		}
		return uc
	}
	for _, tc := range []struct {
		name string
		reg  resourceRegistrar
	}{
		{"missing registrar", nil},
		{"legacy registrar", &fakeRegistrar{registerErr: status.Error(codes.Internal, "unexpected registration")}},
		{"unconfigured use case", registrar(nil)},
		{"runner without protected route", registrar(plain)},
		{"protected route unavailable", registrar(disabled)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if uc, ok := tc.reg.(*RegisterResourceUseCase); ok {
				require.False(t, uc.CanRegisterInitialAccessLabels())
				require.ErrorIs(t, uc.Register(t.Context(), protectedRegisterRequest()), iamerr.ErrFailedPrecondition)
			}
			reply, err := newRegistrarHandler(tc.reg).RegisterResource(t.Context(), protectedRegisterRequest())
			require.Nil(t, reply)
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			require.Equal(t, "Protected accessLabels writer unavailable", status.Convert(err).Message())
		})
	}
	require.Empty(t, plain.intents)
	require.Empty(t, disabled.intents)

	uc := registrar(plain)
	req := protectedRegisterRequest()
	req.AccessLabels = map[string]string{}
	response, err := newRegistrarHandler(uc).RegisterResource(t.Context(), req)
	require.NoError(t, err)
	require.NotNil(t, response)
	require.Len(t, plain.intents, 1)
	require.Empty(t, plain.intents[0].InitialAccessLabels)
}
