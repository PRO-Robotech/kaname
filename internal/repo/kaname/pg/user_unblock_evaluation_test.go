// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestUserUnblockNamedEffectsRequireExactHeldSpeaker(t *testing.T) {
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_target----------"}
	group := domain.Subject{Type: domain.SubjectTypeGroup, ID: "grp_held------------"}
	probe := &userUnblockHeldSources{target: target}
	decision := &userUnblockDecisionSources{bindings: []grantsource.BindingSource{{
		Binding:   domain.AccessBinding{ID: "acb_held------------", ResourceType: "account", ResourceID: "acc_held------------"},
		Recipient: group,
	}}, folded: []serviceAccountMaterializedSource{{
		binding: "acb_held------------", objectType: "account", objectID: "acc_held------------", relation: "viewer", subject: "group:grp_held------------#member",
	}}}
	_, err := probe.namedEffects(decision)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed, "the canonical self fact must actually be held")
	probe.standing = []restoreStandingFact{{"iam_user", "usr_target----------", "subject", "user:usr_target----------"}}
	folded, err := probe.namedEffects(decision)
	require.NoError(t, err)
	require.Len(t, folded, 1)
	require.Equal(t, group, folded[0].Source.Recipient)
	require.Equal(t, "acc_held------------", folded[0].Scope.ID)
	decision.folded[0].subject = "user:usr_other-----------"
	_, err = probe.namedEffects(decision)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed, "a matching binding ID does not prove a different speaker")
}

func TestUserUnblockCallerPreservesVerifiedMachineExemption(t *testing.T) {
	machine := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva_held------------"}
	human := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_held------------"}
	mp := operations.Principal{Type: string(machine.Type), ID: string(machine.ID)}
	hp := operations.Principal{Type: string(human.Type), ID: string(human.ID)}
	base := t.Context()
	machineContext := operations.WithPrincipal(base, mp)
	require.Error(t, requireUserUnblockCaller(machineContext, machine))
	presented := callerorigin.With(machineContext, callerorigin.PresentedCredential)
	require.NoError(t, requireUserUnblockCaller(presented, machine))
	require.Error(t, requireUserUnblockCaller(presented, human))
	require.Error(t, requireUserUnblockCaller(grpcsrv.WithTrustedPrincipal(machineContext, mp, false), machine))
	require.NoError(t, requireUserUnblockCaller(grpcsrv.WithTrustedPrincipal(machineContext, mp, true), machine))
	require.Error(t, requireUserUnblockCaller(grpcsrv.WithTrustedPrincipal(machineContext, hp, true), machine))
	humanContext := callerorigin.With(operations.WithPrincipal(base, hp), callerorigin.PresentedCredential)
	require.Error(t, requireUserUnblockCaller(humanContext, human))
	require.Error(t, requireUserUnblockCaller(callerorigin.WithAssurance(humanContext, "1"), human))
	require.NoError(t, requireUserUnblockCaller(callerorigin.WithAssurance(humanContext, "2"), human))
}

func TestUserUnblockImplicitEffectsIncludeHomeMirrorAndActiveAccounts(t *testing.T) {
	var scope userUnblockPhysicalScope
	require.NoError(t, json.Unmarshal([]byte(`{
		"home":"acc_home------------", "membership_rows":[
			{"account":"acc_foreign","state":"ACTIVE"},
			{"account":"acc_home------------","state":"PENDING","home_sync":true},
			{"account":"acc_pending---------","state":"PENDING"}
		]
	}`), &scope))
	accounts, err := userUnblockImplicitAccountEffects(scope, []domain.AccountID{"acc_past_binding", "acc_foreign"})
	require.NoError(t, err)
	require.Equal(t, []domain.AccountID{"acc_foreign", "acc_home------------", "acc_past_binding"}, accounts)
	scope.Memberships[2].HomeSync = true
	accounts, err = userUnblockImplicitAccountEffects(scope, []domain.AccountID{"acc_past_binding", "acc_foreign"})
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	require.Nil(t, accounts)
}

func TestUserUnblockActiveMirrorDeltaIsOnlyNewAccountDisclosure(t *testing.T) {
	decode := func(image string) userUnblockPhysicalScope {
		t.Helper()
		var scope userUnblockPhysicalScope
		require.NoError(t, json.Unmarshal([]byte(image), &scope))
		return scope
	}
	for _, tc := range []struct {
		name, image string
		scope       domain.AccountID
		fail        bool
	}{
		{"stable-home", `{"home":"acc_home------------","membership_rows":[{"account":"acc_home------------","state":"ACTIVE"}]}`, "", false},
		{"inviter-only", `{"home":"acc_home------------","membership_rows":[{"account":"acc_home------------","state":"ACTIVE","home_sync":true}]}`, "", false},
		{"home-promoted", `{"home":"acc_home------------","membership_rows":[{"account":"acc_home------------","state":"PENDING","home_sync":true}]}`, "acc_home------------", false},
		{"owner-already-visible", `{"home":"acc_home------------","membership_rows":[{"account":"acc_home------------","state":"PENDING","home_sync":true}],
			"account_rows":[{"id":"acc_home------------","owns":true}]}`, "", false},
		{"foreign-untouched", `{"home":"acc_home------------","membership_rows":[{"account":"acc_other-----------","state":"PENDING"}]}`, "", false},
		{"foreign-mirror-refused", `{"home":"acc_home------------","membership_rows":[{"account":"acc_other-----------","state":"PENDING","home_sync":true}]}`, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at, err := activeUnblockNewMembership(decode(tc.image))
			if tc.fail {
				require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.scope, at)
		})
	}
}
