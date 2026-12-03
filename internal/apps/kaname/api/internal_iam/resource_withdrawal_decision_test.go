// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var errRegistrationBegin = errors.New("registration participant called")

type registrationBeginProbe struct{ calls int }

func (p *registrationBeginProbe) Begin(context.Context) (service.Tx, error) {
	p.calls++
	return nil, errRegistrationBegin
}

func TestGen1ResourceDecisionsRouteWithdrawalAndPurePublication(t *testing.T) {
	ctx := grpcsrv.WithCertIdentityIn(t.Context(), grpcsrv.NewTrustDomain("kacho.cloud"),
		"spiffe://kacho.cloud/ns/kacho/sa/kacho-registry", true)
	version := timestamppb.New(time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC))
	withdrawal := &iamv1.UnregisterResourceRequest{SubjectId: "project:prj-one", Relation: "project",
		Object: "registry_registry:reg-one", SourceVersion: version}
	unpublish := &iamv1.UnregisterResourceRequest{SubjectId: "system_class:anonymous", Relation: "v_get",
		Object: "registry_repository:reg-one/repo-one", SourceVersion: version}
	register := &iamv1.RegisterResourceRequest{SubjectId: withdrawal.SubjectId, Relation: withdrawal.Relation,
		Object: withdrawal.Object, ParentProjectId: "prj-one", SourceVersion: version}
	publish := &iamv1.RegisterResourceRequest{SubjectId: unpublish.SubjectId, Relation: unpublish.Relation,
		Object: unpublish.Object, SourceVersion: version}

	for _, available := range []bool{true, false} {
		name := "ready"
		if !available {
			name = "unavailable"
		}
		t.Run(name, func(t *testing.T) {
			participant := &registrationBeginProbe{}
			uc := (&RegisterResourceUseCase{}).WithRegistrationAuthority(&awAuthority{module: "registry"}).WithResourceTxBeginner(participant)
			runner := &protectedRegistrationRunner{installed: true}
			wantWithdrawal := codes.OK
			wantRefusal := codes.PermissionDenied
			if available {
				require.NoError(t, uc.WithResourceWithdrawalDecisionRunner(runner))
			} else {
				require.Error(t, uc.WithResourceWithdrawalDecisionRunner(nil))
				wantWithdrawal, wantRefusal = codes.Unavailable, codes.Unavailable
			}
			require.False(t, uc.CanRegisterInitialAccessLabels())
			gate := &fakeGate{domain: "registry"}
			h := NewHandler(nil, nil).WithResourceRegistrar(uc, gate)
			_, err := h.UnregisterResource(ctx, withdrawal)
			require.Equal(t, wantWithdrawal, status.Code(err), "withdrawal")
			_, err = h.UnregisterResource(ctx, unpublish)
			require.Equal(t, wantWithdrawal, status.Code(err), "unpublish")
			gate.err = proxyWriteRefusal()
			_, err = h.UnregisterResource(ctx, withdrawal)
			require.Equal(t, wantRefusal, status.Code(err), "withdrawal refusal")
			require.Zero(t, participant.calls)

			if available {
				require.Len(t, runner.intents, 3)
				require.Equal(t, kaname.ResourceDecisionUnregister, runner.intents[0].Action)
				require.Equal(t, withdrawal.Object, runner.intents[0].Tuple.Object)
				require.Equal(t, kaname.ResourceDecisionUnpublish, runner.intents[1].Action)
				require.Equal(t, unpublish.Object, runner.intents[1].Tuple.Object)
				require.Equal(t, kaname.ResourceDecisionRecordRefusal, runner.intents[2].Action)
				require.True(t, runner.intents[2].RefusalUnregister)
				require.Equal(t, kaname.ResourceRefusalPermissionDenied, runner.intents[2].RefusalOutcome)
				for _, intent := range runner.intents {
					require.Equal(t, version.AsTime(), intent.Mirror.SourceVersion)
				}
			}
			count := len(runner.intents)
			gate.err = nil
			_, err = h.RegisterResource(ctx, register)
			require.Equal(t, codes.Unavailable, status.Code(err), "register participant error")
			_, err = h.RegisterResource(ctx, publish)
			require.Equal(t, wantWithdrawal, status.Code(err), "signed publication")
			require.ErrorIs(t, uc.RecordRefusal(ctx, register, false, "permission_denied"), errRegistrationBegin)
			if available {
				count++
				require.Len(t, runner.intents, count)
				require.Equal(t, kaname.ResourceDecisionPublish, runner.intents[count-1].Action)
				require.Equal(t, publish.Object, runner.intents[count-1].Tuple.Object)
				require.Equal(t, version.AsTime(), runner.intents[count-1].Mirror.SourceVersion)
			}
			require.Len(t, runner.intents, count)
			require.Equal(t, 2, participant.calls)

			gate.err = proxyWriteRefusal()
			_, err = h.UnregisterResource(grpcsrv.WithCertIdentityIn(t.Context(), grpcsrv.NewTrustDomain("kacho.cloud"),
				"spiffe://kacho.cloud/ns/kacho/sa/kacho-registry", false), withdrawal)
			require.Equal(t, codes.PermissionDenied, status.Code(err), "unverified caller")
			require.Len(t, runner.intents, count)
			require.Equal(t, 2, participant.calls)
		})
	}
}
