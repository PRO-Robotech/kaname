// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/account"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/group"
	"github.com/stretchr/testify/require"
)

type userUnblockGrantFixture struct {
	*accessLabelPolicyWriter
	clusterAdmin bool
}

func (w userUnblockGrantFixture) Groups() group.ReaderIface { return noUserUnblockGroup{} }
func (w userUnblockGrantFixture) AccessBindings() access_binding.ReaderIface {
	return noUserUnblockCarrier{}
}
func (w userUnblockGrantFixture) Accounts() account.ReaderIface { return userUnblockScopeAccount{} }
func (w userUnblockGrantFixture) CanonicalDirectSources(_ context.Context, f kaname.CanonicalSourceFilter) ([]kaname.CanonicalDirectSource, string, error) {
	if !w.clusterAdmin {
		return nil, "", nil
	}
	return []kaname.CanonicalDirectSource{{
		SourceID: "canonical-admin", SourceKind: kaname.CanonicalClusterAdmin,
		ObjectType: "cluster", ObjectID: domain.ClusterSingletonID, Relation: "system_admin", Recipient: f.Actor,
	}}, "", nil
}
func (w userUnblockGrantFixture) CanonicalCreatorSources(context.Context, kaname.CanonicalSourceFilter) ([]kaname.CanonicalCreatorSource, string, error) {
	return nil, "", nil
}
func (w userUnblockGrantFixture) ProducerSources(context.Context, kaname.CanonicalSourceFilter) (kaname.ProducerSourcePage, string, error) {
	return kaname.ProducerSourcePage{Cost: kaname.SourceReadCost{Reads: 1}}, "", nil
}

type noUserUnblockGroup struct{ group.ReaderIface }

func (noUserUnblockGroup) List(context.Context, group.ListFilter) ([]domain.Group, string, error) {
	return nil, "", nil
}

type noUserUnblockCarrier struct{ access_binding.ReaderIface }

func (noUserUnblockCarrier) ListBySubject(context.Context, domain.SubjectType, domain.SubjectID, access_binding.PageFilter) ([]domain.AccessBinding, string, error) {
	return nil, "", nil
}

type userUnblockScopeAccount struct{ account.ReaderIface }

func (userUnblockScopeAccount) Get(_ context.Context, id domain.AccountID) (domain.Account, error) {
	return domain.Account{ID: id}, nil
}

func TestUserUnblockRequiresMethodAndGrantForExactSources(t *testing.T) {
	bundle := metadataPolicyBundle(t)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_actor"}
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_target"}
	const method = "identity_suspender iam_user:usr_target"
	const cluster = "system_admin cluster:" + domain.ClusterSingletonID
	w := userUnblockGrantFixture{accessLabelPolicyWriter: &accessLabelPolicyWriter{
		metadataPolicyWriter: metadataPolicyWriter{bundle: bundle, at: time.Now().UTC(), allow: map[string]bool{
			"v_update iam_user:usr_target": true, "identity_suspender iam_user:usr_other": true,
		}},
	}}
	self := kaname.CanonicalDirectSource{
		SourceKind: kaname.CanonicalUserSelf, Recipient: target, ObjectType: "iam_user",
		ObjectID: string(target.ID), SourceID: string(target.ID), Relation: "subject",
	}
	b := metadataPolicyBinding("binding", target, nil)
	source := grantsource.BindingSource{Recipient: target, Role: &b.Role, CapabilityVersion: 1, Binding: domain.AccessBinding{
		ID: "acb_binding", RoleID: b.Role.ID, Status: domain.AccessBindingStatusActive,
		ResourceType: domain.ResourceType(b.Scope.Type), ResourceID: b.Scope.ID,
	}}
	fact := UserUnblockFoldedGrant{Scope: b.Scope, Source: granteffect.Direct{
		SourceID: string(source.Binding.ID), ObjectType: "account", ObjectID: b.Scope.ID, Relation: "viewer", Recipient: target,
	}}
	check := func(bindings []grantsource.BindingSource, direct []kaname.CanonicalDirectSource, folds []UserUnblockFoldedGrant) error {
		return RequireUserUnblockGrant(t.Context(), w, actor, target, bindings, nil, direct, nil, folds, nil, granteffect.NewProofBudget())
	}

	require.ErrorIs(t, check(nil, []kaname.CanonicalDirectSource{self}, nil), iamerr.ErrPermissionDenied)
	require.Equal(t, []string{method}, w.questions)
	w.allow[method] = true
	require.NoError(t, check(nil, []kaname.CanonicalDirectSource{self}, nil))
	require.ErrorIs(t, check(nil, nil, nil), kaname.ErrSourceUnconfirmed)
	badSelf := self
	badSelf.ObjectID = "usr_other"
	require.ErrorIs(t, check(nil, []kaname.CanonicalDirectSource{badSelf}, nil), kaname.ErrSourceUnconfirmed)
	require.ErrorIs(t, check([]grantsource.BindingSource{source}, []kaname.CanonicalDirectSource{self}, []UserUnblockFoldedGrant{fact}),
		iamerr.ErrPermissionDenied)
	w.clusterAdmin = true
	require.ErrorIs(t, check([]grantsource.BindingSource{source}, []kaname.CanonicalDirectSource{self}, nil), iamerr.ErrPermissionDenied,
		"the canonical row still needs the native live Grant check")
	implicit := []domain.AccountID{"acc_held", "acc_foreign"}
	require.ErrorIs(t, RequireUserUnblockGrant(t.Context(), w, actor, target, nil, nil, []kaname.CanonicalDirectSource{self},
		nil, nil, implicit, granteffect.NewProofBudget()), iamerr.ErrPermissionDenied)
	w.allow[cluster] = true
	require.NoError(t, RequireUserUnblockGrant(t.Context(), w, actor, target, nil, nil, []kaname.CanonicalDirectSource{self},
		nil, nil, implicit, granteffect.NewProofBudget()))
	require.NoError(t, check([]grantsource.BindingSource{source}, []kaname.CanonicalDirectSource{self}, []UserUnblockFoldedGrant{fact}))

	wildcard := domain.Role{ID: "rol_wild", ClusterID: domain.ClusterSingletonID, IsSystem: true,
		Rules: domain.Rules{{Module: "*", Resources: []string{"*"}, Verbs: []string{"get"}}}}
	open := source
	open.Role, open.Binding.RoleID = &wildcard, wildcard.ID
	open.Binding.ResourceType, open.Binding.ResourceID = "cluster", domain.ClusterSingletonID
	require.ErrorIs(t, check([]grantsource.BindingSource{open}, []kaname.CanonicalDirectSource{self}, nil), kaname.ErrSourceUnconfirmed)
}

func TestUserUnblockStaticRoleNeedsExactBindingAuthority(t *testing.T) {
	bundle := metadataPolicyBundle(t)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_actor"}
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_target"}
	scope := domain.ScopeAnchor{Type: "account", ID: "acc_held"}
	role := domain.Role{ID: domain.OwnerRoleID, ClusterID: domain.ClusterSingletonID, IsSystem: true,
		Rules: domain.Rules{{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}}}}
	binding := domain.AccessBinding{ID: "acb_owner", RoleID: role.ID, Status: domain.AccessBindingStatusActive,
		ResourceType: "account", ResourceID: scope.ID, Target: domain.AccessTarget{AllInScope: true}}
	sources := []grantsource.BindingSource{{Binding: binding, Recipient: target, Role: &role}}
	direct := []kaname.CanonicalDirectSource{{
		SourceKind: kaname.CanonicalUserSelf, Recipient: target, ObjectType: "iam_user",
		ObjectID: string(target.ID), SourceID: string(target.ID), Relation: "subject",
	}}
	w := userUnblockGrantFixture{clusterAdmin: true, accessLabelPolicyWriter: &accessLabelPolicyWriter{
		metadataPolicyWriter: metadataPolicyWriter{bundle: bundle, at: time.Now().UTC(),
			allow: map[string]bool{"identity_suspender iam_user:usr_target": true}},
	}}
	check := func(held UserUnblockStaticBinding) error {
		return RequireUserUnblockGrant(t.Context(), w, actor, target, sources,
			map[domain.AccessBindingID]UserUnblockStaticBinding{binding.ID: held}, direct, nil, nil, nil, granteffect.NewProofBudget())
	}
	canonical := UserUnblockStaticBinding{Scope: scope, Role: role.ID}
	require.ErrorIs(t, check(canonical), iamerr.ErrPermissionDenied)

	w.allow["system_admin cluster:"+domain.ClusterSingletonID] = true
	require.NoError(t, check(canonical))
	otherScope := canonical
	otherScope.Scope.ID = "acc_other"
	require.ErrorIs(t, check(otherScope), kaname.ErrSourceUnconfirmed)
	otherRole := canonical
	otherRole.Role = domain.ClusterAdminRoleID
	require.ErrorIs(t, check(otherRole), kaname.ErrSourceUnconfirmed)
}

func TestUserUnblockApplyRequiresExactNativeSources(t *testing.T) {
	bundle, err := granteffect.NewBundle(t.Context(), authzmodel.DSL, catalog.Halves{Live: catalog.Rows{
		Modules:   []string{"iam"},
		Resources: []catalog.ResourceRow{{Module: "iam", Resource: "accessLabel", ObjectType: grantcapability.AccessLabelObjectType}},
		Verbs:     []catalog.VerbRow{{Module: "iam", Resource: "accessLabel", Verb: "apply"}},
	}}, granteffect.ProjectorVersion)
	require.NoError(t, err)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_actor"}
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_target"}
	w := userUnblockGrantFixture{clusterAdmin: true, accessLabelPolicyWriter: &accessLabelPolicyWriter{
		metadataPolicyWriter: metadataPolicyWriter{bundle: bundle, at: time.Now().UTC(), allow: map[string]bool{
			"identity_suspender iam_user:usr_target": true, "system_admin cluster:" + domain.ClusterSingletonID: true,
		}},
	}}
	role := domain.Role{ID: "rol_apply", Rules: domain.Rules{
		{Module: "iam", Resources: []string{"accessLabel"}, Verbs: []string{"apply"}, ResourceNames: []string{"3d9cd5bf-906f-4bbe-8a8b-234ba2efa54a"}},
	}}
	source := grantsource.BindingSource{Recipient: target, Role: &role, CapabilityVersion: 1, Binding: domain.AccessBinding{
		ID: "acb_apply", RoleID: role.ID, Status: domain.AccessBindingStatusActive,
		ResourceType: "account", ResourceID: "acc_target", Target: domain.AccessTarget{AllInScope: true},
	}}
	scope := domain.ScopeAnchor{Type: "account", ID: "acc_target"}
	effect, _, err := compileIdentityRestoreBinding(bundle, target, source, scope, granteffect.NewProofBudget())
	require.NoError(t, err)
	require.True(t, effect.Complete(), "%+v", effect.Obligations())
	require.NotEmpty(t, effect.Effects())
	err = RequireUserUnblockGrant(t.Context(), w, actor, target, []grantsource.BindingSource{source}, nil, nil, nil, nil, nil, granteffect.NewProofBudget())
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	require.Equal(t, []string{"identity_suspender iam_user:usr_target"}, w.questions, "cluster/admin shortcuts must not run first")
}

func TestUserUnblockSelfCannotAuthorizeAnExtraModelEffect(t *testing.T) {
	base := metadataPolicyBundle(t)
	var halves catalog.Halves
	require.NoError(t, json.Unmarshal(base.CanonicalCatalog(), &halves))
	const extraRelation = "extra_self_relation"
	dsl := strings.Replace(authzmodel.DSL, "    define token_issuer: subject",
		"    define token_issuer: subject\n    define "+extraRelation+": subject", 1)
	require.NotEqual(t, authzmodel.DSL, dsl)

	admission, err := authzmodel.Admit(dsl)
	require.NoError(t, err)
	require.True(t, admission.TerminatedAtD7)
	require.Len(t, admission.Findings, 1)
	require.Equal(t, authzmodel.RuleD7Prefix, admission.Findings[0].Rule)
	_, err = granteffect.NewBundle(t.Context(), dsl, halves, granteffect.ProjectorVersion)
	require.ErrorIs(t, err, granteffect.ErrInvalidBundle)

	// The lower-level compiler lets the test exercise the unblock check in
	// isolation with the same extra effect that bundle admission rejects.
	compiler, err := granteffect.New(dsl, halves)
	require.NoError(t, err)
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_target"}
	source := kaname.CanonicalDirectSource{SourceKind: kaname.CanonicalUserSelf, Recipient: target, ObjectType: "iam_user",
		ObjectID: string(target.ID), SourceID: string(target.ID), Relation: "subject"}
	direct := granteffect.Direct{SourceID: source.SourceID, ObjectType: source.ObjectType,
		ObjectID: source.ObjectID, Relation: source.Relation, Recipient: target}
	require.NoError(t, requireCanonicalUnblockSelf(base.CompileDirect(direct), source, target, granteffect.NewProofBudget()))
	drifted := compiler.CompileDirect(direct)
	require.True(t, drifted.Complete(), "%+v", drifted.Obligations())
	require.True(t, slices.ContainsFunc(drifted.Effects(), func(effect granteffect.Effect) bool {
		return effect.Type == source.ObjectType &&
			effect.Action == (grantcoverage.Action{Kind: grantcoverage.Relation, Name: extraRelation})
	}), "mutation must add an effect on the target type to exercise the unblock check")
	require.ErrorIs(t, requireCanonicalUnblockSelf(drifted, source, target, granteffect.NewProofBudget()), kaname.ErrSourceUnconfirmed)
}
