// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func registrationMemberBundle(t *testing.T) *granteffect.Bundle {
	t.Helper()
	rows := catalog.Rows{Modules: []string{"iam"}, Resources: []catalog.ResourceRow{{Module: "iam", Resource: "account", ObjectType: "account", ParentTypes: []string{"cluster"}, ParentNames: []string{"cluster"}}}}
	for _, verb := range []string{"get", "list", "update", "delete"} {
		rows.Verbs = append(rows.Verbs, catalog.VerbRow{Module: "iam", Resource: "account", Verb: verb, PerObject: true})
	}
	bundle, err := granteffect.NewBundle(t.Context(), authzmodel.DSL, catalog.Halves{Live: rows}, granteffect.ProjectorVersion)
	require.NoError(t, err)
	return bundle
}

func TestRegistrationModernMemberLedgerNeedsExactEmittingMember(t *testing.T) {
	ctx := t.Context()
	bundle := registrationMemberBundle(t)
	scope := domain.ScopeAnchor{Type: "account", ID: "acc-a---------------"}
	role := domain.Role{ID: "rol-modern----------", Rules: domain.Rules{{Module: "iam", Resources: []string{"account"}, Verbs: []string{"*"}}}, Lifecycle: domain.RoleLifecycle{State: domain.RoleLifecycleDeclared}}
	holder := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-recipient-------"}
	b := domain.AccessBinding{ID: "acb-modern----------", RoleID: role.ID, SubjectType: holder.Type, SubjectID: holder.ID, Subjects: []domain.Subject{holder}, Scope: domain.ScopeAccount, ResourceType: "account", ResourceID: scope.ID, Status: domain.AccessBindingStatusActive, Target: domain.AccessTarget{AllInScope: true}}
	ref := domain.ResourceRef{Type: "iam.account", ID: scope.ID}
	objectKey := resourceSourceKey{kind: resourceSourceIAMObject, typ: ref.Type, id: ref.ID}
	memberKey := resourceSourceKey{kind: resourceSourceObjectMembers, typ: ref.Type, id: ref.ID}
	tests := []struct {
		name  string
		alter func(map[string]any, *initialRegistrationLedgerHolder, *initialRegistrationBindingGrant)
		pass  bool
	}{
		{"current scoped administrator", func(map[string]any, *initialRegistrationLedgerHolder, *initialRegistrationBindingGrant) {}, true},
		{"wrong rule fingerprint", func(m map[string]any, _ *initialRegistrationLedgerHolder, _ *initialRegistrationBindingGrant) {
			m["rule_fp"] = "retired"
		}, false},
		{"pending verification", func(m map[string]any, _ *initialRegistrationLedgerHolder, _ *initialRegistrationBindingGrant) {
			m["verification_status"] = "PENDING_VERIFICATION"
		}, false},
		{"foreign binding", func(m map[string]any, _ *initialRegistrationLedgerHolder, _ *initialRegistrationBindingGrant) {
			m["binding_id"] = "acb-foreign---------"
		}, false},
		{"different subject", func(_ map[string]any, h *initialRegistrationLedgerHolder, _ *initialRegistrationBindingGrant) {
			h.tuple.User = "user:usr-foreign"
		}, false},
		{"projection stronger than author", func(_ map[string]any, _ *initialRegistrationLedgerHolder, g *initialRegistrationBindingGrant) {
			g.binding.Role.Rules = domain.Rules{{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}}}
		}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			source := &resourceSourceCapture{lifetime: &resourceAttemptLifetime{bundle: bundle}, entries: map[resourceSourceKey][]resourceSourceRow{}}
			parents := &resourceParentCapture{source: source}
			parentCaptureRows(t, parents, objectKey, map[string]any{"id": ref.ID, "labels": map[string]string{}, "access_labels": map[string]string{}})
			h := initialRegistrationLedgerHolder{tuple: domain.MembershipTuple{User: "user:usr-recipient-------", Relation: "admin", Object: "account:" + ref.ID}, member: ref, binding: b, role: role, recipient: holder}
			g := &initialRegistrationBindingGrant{binding: granteffect.Binding{SourceID: string(b.ID), Role: role, Scope: scope, Target: b.Target, Recipient: holder, Subjects: b.Subjects, CapabilityVersion: 1}}
			row := map[string]any{"binding_id": b.ID, "role_id": role.ID, "rule_fp": "scope_self", "object_type": ref.Type, "object_id": ref.ID, "verification_status": "ACTIVE"}
			tc.alter(row, &h, g)
			parentCaptureRows(t, parents, memberKey, row)
			proof := registrationMemberProof{capture: &initialRegistrationCapture{initialRegistrationBindingCensus: &initialRegistrationBindingCensus{source: source}}, work: granteffect.NewProofBudget()}
			err := proof.confirm(ctx, h, g, time.Now().UTC())
			if tc.pass {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
			}
		})
	}
}

func TestRegistrationOwnerScopeSelfNeedsNativeOwnerAndActiveMember(t *testing.T) {
	bundle := registrationMemberBundle(t)
	account := domain.ResourceRef{Type: "iam.account", ID: "acc-a---------------"}
	scope := domain.ScopeAnchor{Type: "account", ID: account.ID}
	owner := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-owner-----------"}
	rule := domain.Rule{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}}
	role := domain.Role{ID: domain.OwnerRoleID, ClusterID: domain.ClusterSingletonID, IsSystem: true,
		Rules: domain.Rules{rule}, Lifecycle: domain.RoleLifecycle{State: domain.RoleLifecycleDeclared}}
	admin := domain.MembershipTuple{Object: "account:" + account.ID, Relation: "admin", User: "user:" + string(owner.ID)}
	for _, tc := range []struct {
		name           string
		ownerConfirmed bool
		memberStatus   domain.VerificationStatus
		alterAuthored  func(*domain.Role)
		want           error
	}{
		{"confirmed canonical owner", true, domain.VerificationActive, nil, nil},
		{"owner row not confirmed", false, domain.VerificationActive, nil, kaname.ErrSourceUnconfirmed},
		{"only wildcard content member is active", true, domain.VerificationPending, nil, kaname.ErrSourceUnconfirmed},
		{"unconfirmed authored wildcard", true, domain.VerificationActive, func(r *domain.Role) {
			r.Rules = domain.Rules{{Module: "iam", Resources: []string{"*"}, Verbs: []string{"*"}}}
		}, kaname.ErrSourceUnconfirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := &resourceSourceCapture{lifetime: &resourceAttemptLifetime{bundle: bundle}, entries: map[resourceSourceKey][]resourceSourceRow{}}
			parents := &resourceParentCapture{source: source}
			parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceIAMObject, typ: account.Type, id: account.ID},
				map[string]any{"id": account.ID, "labels": map[string]string{}, "access_labels": map[string]string{}})
			binding := domain.AccessBinding{ID: "acb-owner-----------", RoleID: role.ID, SubjectType: owner.Type, SubjectID: owner.ID, Subjects: []domain.Subject{owner},
				Scope: domain.ScopeAccount, ResourceType: "account", ResourceID: scope.ID, Status: domain.AccessBindingStatusActive, Target: domain.AccessTarget{AllInScope: true}}
			member := func(fp string, status domain.VerificationStatus) map[string]any {
				return map[string]any{"binding_id": binding.ID, "role_id": role.ID, "rule_fp": fp, "object_type": account.Type, "object_id": account.ID, "verification_status": status}
			}
			parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceObjectMembers, typ: account.Type, id: account.ID},
				member(rule.Fingerprint(), domain.VerificationActive), member("scope_self", tc.memberStatus))
			h := initialRegistrationLedgerHolder{tuple: admin, member: account, binding: binding, role: role, recipient: owner}
			g := &initialRegistrationBindingGrant{binding: granteffect.Binding{SourceID: string(binding.ID), Role: role, Scope: scope,
				Target: binding.Target, Recipient: owner, Subjects: binding.Subjects, CapabilityVersion: 1}}
			if tc.alterAuthored != nil {
				tc.alterAuthored(&g.binding.Role)
			}
			proof := registrationMemberProof{capture: &initialRegistrationCapture{initialRegistrationBindingCensus: &initialRegistrationBindingCensus{source: source}},
				work: granteffect.NewProofBudget(), accountOwners: make(map[domain.MembershipTuple]granteffect.Direct)}
			if tc.ownerConfirmed {
				direct := granteffect.Direct{ObjectType: "account", ObjectID: account.ID, Relation: "owner", Recipient: owner}
				proof.accountOwners[initialRelationTuple(direct)] = direct
			}
			require.ErrorIs(t, proof.confirm(t.Context(), h, g, time.Now().UTC()), tc.want)
		})
	}
}

func TestRegistrationBuiltinAdminScopeSelfNeedsExactActiveMember(t *testing.T) {
	bundle := registrationMemberBundle(t)
	account := domain.ResourceRef{Type: "iam.account", ID: "acc-a---------------"}
	scope := domain.ScopeAnchor{Type: "account", ID: account.ID}
	recipient := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva-account-admin---"}
	tuple := domain.MembershipTuple{Object: "account:" + account.ID, Relation: "admin", User: "service_account:" + string(recipient.ID)}
	decisionAt := time.Date(2026, 11, 30, 4, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name         string
		roleID       domain.RoleID
		memberStatus domain.VerificationStatus
		expiresAt    *time.Time
		want         error
	}{
		{"active built-in admin", domain.ClusterAdminRoleID, domain.VerificationActive, nil, nil},
		{"different system role with the same wildcard", "rol-foreign---------", domain.VerificationActive, nil, kaname.ErrSourceUnconfirmed},
		{"unverified member", domain.ClusterAdminRoleID, domain.VerificationPending, nil, kaname.ErrSourceUnconfirmed},
		{"expired binding", domain.ClusterAdminRoleID, domain.VerificationActive, &decisionAt, kaname.ErrSourceUnconfirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := domain.Rules{{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}}}
			role := domain.Role{ID: tc.roleID, ClusterID: domain.ClusterSingletonID, IsSystem: true,
				Rules: rules, Lifecycle: domain.RoleLifecycle{State: domain.RoleLifecycleDeclared}}
			binding := domain.AccessBinding{ID: "acb-admin-----------", RoleID: role.ID, SubjectType: recipient.Type, SubjectID: recipient.ID,
				Subjects: []domain.Subject{recipient}, Scope: domain.ScopeAccount, ResourceType: "account", ResourceID: scope.ID,
				Status: domain.AccessBindingStatusActive, Target: domain.AccessTarget{AllInScope: true}, ExpiresAt: tc.expiresAt}
			source := &resourceSourceCapture{lifetime: &resourceAttemptLifetime{bundle: bundle}, entries: map[resourceSourceKey][]resourceSourceRow{}}
			parents := &resourceParentCapture{source: source}
			parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceIAMObject, typ: account.Type, id: account.ID},
				map[string]any{"id": account.ID, "labels": map[string]string{}, "access_labels": map[string]string{}})
			parentCaptureRows(t, parents, resourceSourceKey{kind: resourceSourceObjectMembers, typ: account.Type, id: account.ID},
				map[string]any{"binding_id": binding.ID, "role_id": role.ID, "rule_fp": "scope_self", "object_type": account.Type,
					"object_id": account.ID, "verification_status": tc.memberStatus})
			h := initialRegistrationLedgerHolder{tuple: tuple, member: account, binding: binding, role: role, recipient: recipient}
			g := &initialRegistrationBindingGrant{binding: granteffect.Binding{SourceID: string(binding.ID), Role: role, Scope: scope,
				Target: binding.Target, Recipient: recipient, Subjects: binding.Subjects, CapabilityVersion: 1}}
			proof := registrationMemberProof{capture: &initialRegistrationCapture{initialRegistrationBindingCensus: &initialRegistrationBindingCensus{source: source}},
				work: granteffect.NewProofBudget()}
			require.ErrorIs(t, proof.confirm(t.Context(), h, g, decisionAt), tc.want)
		})
	}
}
