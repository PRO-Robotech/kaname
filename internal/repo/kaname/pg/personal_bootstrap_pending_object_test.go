// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

func TestPendingRejectedProjectMember(t *testing.T) {
	const (
		id           = "usr00000000000000001"
		granteeID    = "usr00000000000000002"
		otherUser    = "usr00000000000000003"
		accountID    = "acc00000000000000001"
		projectID    = "prj00000000000000001"
		otherProject = "prj00000000000000002"
		bindingID    = "acb00000000000000001"
		otherBinding = "acb00000000000000002"
		customRole   = "rol00000000000000001"
		otherRole    = "rol00000000000000002"
	)
	ruleFP := (domain.Rule{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}}).Fingerprint()
	otherFP := (domain.Rule{Module: "iam", Resources: []string{"user"}, Verbs: []string{"get"}}).Fingerprint()
	tuple := domain.MembershipTuple{User: "user:" + granteeID, Relation: "v_get", Object: "iam_user:" + id}

	tests := []struct {
		name   string
		change func(*reconcile.CapturedObjectDiff, *domain.AccessBinding)
		want   bool
	}{
		{name: "matching rejected wildcard member", want: true},
		{name: "binding is pending", change: func(_ *reconcile.CapturedObjectDiff, binding *domain.AccessBinding) {
			binding.Status = domain.AccessBindingStatusPending
		}},
		{name: "binding has revocation time", change: func(_ *reconcile.CapturedObjectDiff, binding *domain.AccessBinding) {
			revoked := time.Unix(1, 0)
			binding.RevokedAt = &revoked
		}},
		{name: "account binding", change: func(input *reconcile.CapturedObjectDiff, binding *domain.AccessBinding) {
			binding.Scope = domain.ScopeAccount
			binding.ResourceType, binding.ResourceID = "account", accountID
			input.Binding.Scope = domain.ScopeAnchor{Type: "account", ID: accountID}
		}},
		{name: "project binding has an account anchor", change: func(input *reconcile.CapturedObjectDiff, binding *domain.AccessBinding) {
			binding.ResourceType, binding.ResourceID = "account", accountID
			input.Binding.Scope = domain.ScopeAnchor{Type: "account", ID: accountID}
		}},
		{name: "project anchor ID is empty", change: func(input *reconcile.CapturedObjectDiff, binding *domain.AccessBinding) {
			binding.ResourceID = ""
			input.Binding.Scope.ID = ""
		}},
		{name: "binding role is not built in", change: func(input *reconcile.CapturedObjectDiff, binding *domain.AccessBinding) {
			binding.RoleID = customRole
			input.Binding.RoleID = string(binding.RoleID)
			input.Current[0].RoleID = binding.RoleID
		}},
		{name: "binding also grants a relation", change: func(_ *reconcile.CapturedObjectDiff, binding *domain.AccessBinding) {
			binding.GrantedRelation = "viewer"
		}},
		{name: "implicit target", change: func(input *reconcile.CapturedObjectDiff, binding *domain.AccessBinding) {
			binding.Target = domain.AccessTarget{}
			input.Binding.Target = binding.Target
		}},
		{name: "whole scope mixed with explicit resources", change: func(input *reconcile.CapturedObjectDiff, binding *domain.AccessBinding) {
			binding.Target.Resources = []domain.ResourceRef{{Type: "iam.user", ID: id}}
			input.Binding.Target = binding.Target
		}},
		{name: "subject projection lies outside recipients", change: func(_ *reconcile.CapturedObjectDiff, binding *domain.AccessBinding) {
			binding.SubjectID = otherUser
		}},
		{name: "captured binding inactive", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Binding.Active = false
		}},
		{name: "captured binding ID differs", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Binding.BindingID = otherBinding
		}},
		{name: "captured role differs", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Binding.RoleID = otherRole
		}},
		{name: "captured scope type differs", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Binding.Scope.Type = "account"
		}},
		{name: "captured scope ID differs", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Binding.Scope.ID = otherProject
		}},
		{name: "captured recipients differ", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Binding.Subjects = nil
		}},
		{name: "missing current member", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Current = nil
		}},
		{name: "missing recomputed member", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Desired = nil
		}},
		{name: "multiple matching members", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Current = append(input.Current, input.Current[0])
			input.Desired = append(input.Desired, input.Desired[0])
		}},
		{name: "current member belongs to another binding", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Current[0].BindingID = otherBinding
		}},
		{name: "current member belongs to another role", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Current[0].RoleID = otherRole
		}},
		{name: "current member uses a different rule", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Current[0].RuleFP = otherFP
		}},
		{name: "both members use a different rule", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Current[0].RuleFP = otherFP
			input.Desired[0].RuleFP = otherFP
		}},
		{name: "current member has another coordinate", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Current[0].ObjectID = otherUser
		}},
		{name: "recomputed member has another coordinate", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Desired[0].ObjectType = "iam.serviceAccount"
		}},
		{name: "both members refer to another user", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Current[0].ObjectID = otherUser
			input.Desired[0].ObjectID = otherUser
		}},
		{name: "current member active", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Current[0].VerificationStatus = domain.VerificationActive
		}},
		{name: "recomputed member active", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Desired[0].Status = domain.VerificationActive
		}},
		{name: "recomputed member emits a tuple", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Desired[0].Tuples = []domain.MembershipTuple{tuple}
		}},
		{name: "ledger holds a tuple", change: func(input *reconcile.CapturedObjectDiff, _ *domain.AccessBinding) {
			input.Ledger = []reconcile.LedgerRow{{
				Member: reconcile.MemberCoord{ObjectType: "iam.user", ObjectID: id},
				Tuple:  tuple,
			}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			grantee := domain.Subject{Type: domain.SubjectTypeUser, ID: granteeID}
			binding := domain.AccessBinding{
				ID:           bindingID,
				RoleID:       domain.ClusterAdminRoleID,
				SubjectType:  grantee.Type,
				SubjectID:    grantee.ID,
				Subjects:     []domain.Subject{grantee},
				Scope:        domain.ScopeProject,
				ResourceType: "project",
				ResourceID:   projectID,
				Status:       domain.AccessBindingStatusActive,
				Target:       domain.AccessTarget{AllInScope: true},
			}
			input := reconcile.CapturedObjectDiff{
				Binding: reconcile.BindingScope{
					Active:    true,
					BindingID: binding.ID,
					RoleID:    string(binding.RoleID),
					Scope:     domain.ScopeAnchor{Type: "project", ID: projectID},
					Subjects:  []domain.Subject{grantee},
					Target:    binding.Target,
				},
				Current: []domain.TargetMember{{
					BindingID:          binding.ID,
					RoleID:             binding.RoleID,
					RuleFP:             ruleFP,
					ObjectType:         "iam.user",
					ObjectID:           id,
					VerificationStatus: domain.VerificationRejected,
				}},
				Desired: []reconcile.DesiredMember{{
					RuleFP:     ruleFP,
					ObjectType: "iam.user",
					ObjectID:   id,
					Status:     domain.VerificationRejected,
				}},
			}
			if tt.change != nil {
				tt.change(&input, &binding)
			}
			if got := pendingRejectedProjectMember(input, binding, id); got != tt.want {
				t.Errorf("pendingRejectedProjectMember = %t, want %t", got, tt.want)
			}
		})
	}
}
