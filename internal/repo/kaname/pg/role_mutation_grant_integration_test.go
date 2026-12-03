// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestRoleMutationHeldFocalGrantsThroughActualUpdate(t *testing.T) {
	w := delegationUCFixture(t)
	groupCreationOwner(t, w.r, lifecycleOwner(w.r))
	focus := roleFinalCreate(t, w, nil, "held_grant_focus")
	create := roleapp.NewCreateRoleUseCase(w.r.repo, w.ops, w.source)
	makeRole := func(name string, rule domain.Rule) domain.RoleID {
		t.Helper()
		op, err := create.Execute(declarerCtx(w.r.ctx, w.owner), domain.Role{
			AccountID: domain.AccountID(w.r.a), Name: domain.RoleName(name), Rules: domain.Rules{rule},
		})
		require.NoError(t, err)
		require.Nil(t, roleFinalAwaitOperation(t, w, op.ID).Error)
		var id domain.RoleID
		require.NoError(t, w.r.admin.QueryRow(w.r.ctx, "SELECT id FROM kaname.roles WHERE account_id=$1 AND name=$2", w.r.a, name).Scan(&id))
		return id
	}
	method := makeRole("held_grant_method", domain.Rule{Module: "iam", Resources: []string{"role"}, Verbs: []string{"update"}})
	selector := makeRole("held_grant_selector", domain.Rule{Module: "iam", Resources: []string{"role"}, Verbs: []string{"list"}, MatchLabels: map[string]string{"team": "green"}})
	seed, err := lifecycleOwner(w.r).Writer(w.r.ctx)
	require.NoError(t, err)
	roleFinalCleanup(t, seed)
	// The fixture account has an owner column. Add the exact additional
	// owner binding that Account.Create writes for real accounts.
	var viewer domain.RoleID
	require.NoError(t, w.r.admin.QueryRow(w.r.ctx, "SELECT id FROM kaname.roles WHERE name='view' AND is_system AND live").Scan(&viewer))
	ownerBinding, err := bindingset.Insert(w.r.ctx, seed.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID("acb")), RoleID: domain.OwnerRoleID,
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(w.owner), GrantedByUserID: domain.UserID(w.owner),
		ResourceType: "account", ResourceID: w.r.a, Scope: domain.ScopeAccount, Status: domain.AccessBindingStatusActive,
		DeletionProtection: true, Target: domain.AccessTarget{AllInScope: true},
	})
	require.NoError(t, err)
	require.True(t, ownerBinding.DeletionProtection)
	viewerBinding, err := bindingset.Insert(w.r.ctx, seed.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID("acb")), RoleID: viewer,
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(w.member),
		ResourceType: "account", ResourceID: w.r.a, Scope: domain.ScopeAccount, Status: domain.AccessBindingStatusActive,
		Target: domain.AccessTarget{AllInScope: true},
	})
	require.NoError(t, err)
	methodBinding, err := bindingset.Insert(w.r.ctx, seed.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID("acb")), RoleID: method,
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(w.member),
		ResourceType: "account", ResourceID: w.r.a, Scope: domain.ScopeAccount, Status: domain.AccessBindingStatusActive,
		Target: domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.role", ID: string(focus.ID)}}},
	})
	require.NoError(t, err)
	pending, err := bindingset.Insert(w.r.ctx, seed.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID("acb")), RoleID: selector,
		SubjectType: domain.SubjectTypeServiceAccount, SubjectID: domain.SubjectID(w.input.DelegateID),
		ResourceType: "account", ResourceID: w.r.a, Scope: domain.ScopeAccount,
		Status: domain.AccessBindingStatusPending, Target: domain.AccessTarget{AllInScope: true},
	})
	require.NoError(t, err)
	require.NoError(t, seed.Commit(w.r.ctx))
	engine := reconcile.New(kanamepg.NewReconcileAdapter(w.r.admin, w.source), slog.Default(), w.source)
	require.NoError(t, engine.ReconcileBinding(w.r.ctx, methodBinding.ID))
	require.NoError(t, engine.ReconcileBinding(w.r.ctx, ownerBinding.ID))
	require.NoError(t, engine.ReconcileBinding(w.r.ctx, viewerBinding.ID))
	canUpdate, err := w.door.Check(w.r.ctx, "user:"+w.member, "v_update", "iam_role:"+string(focus.ID))
	require.NoError(t, err)
	require.True(t, canUpdate)
	admin, err := w.door.Check(w.r.ctx, "user:"+w.member, "admin", "account:"+w.r.a)
	require.NoError(t, err)
	require.False(t, admin)

	pool, _, diagnostic := roleActorFiniteLogin(t, w.r)
	shared, full := fullContractActivate(t, w.r)
	actorRepo := kanamepg.New(pool, nil)
	contract, err := kanamepg.NewFullWriterContract(w.r.ctx, actorRepo, w.r.bundle)
	require.NoError(t, err)
	actorRepo, err = actorRepo.WithFullWriterContract(contract)
	require.NoError(t, err)
	factory, err := kanamepg.NewRolePolicyWriters(w.r.ctx, shared, actorRepo, w.r.bundle)
	require.NoError(t, err)
	writers := &finiteRoleWriterDiagnostic{RolePolicyWriters: factory, diagnostic: diagnostic}
	create = roleapp.NewCreateRoleUseCase(shared, w.ops, w.source).WithRoleAuthorityWriter(writers)
	update := roleapp.NewUpdateRoleUseCase(shared, w.ops, w.source).WithRoleAuthorityWriter(writers)
	handler := roleapp.NewHandler(create, update, nil, nil, nil)
	ownerCtx := full.Context(declarerCtx(w.r.ctx, w.owner))
	firstRow := domain.Role{ID: domain.RoleID(ids.NewID(domain.PrefixRole)), Name: "held_grant_owner_create",
		AccountID: domain.AccountID(w.r.a), Labels: domain.Labels{"team": "green"},
		Rules: domain.Rules{{Module: "iam", Resources: []string{"role"}, Verbs: []string{"list"}}}}
	direct, err := writers.RoleMutationWriter(ownerCtx, kaname.RoleMutationRequest{Role: firstRow, Create: true, Rules: true},
		domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(w.owner)})
	require.NoError(t, err)
	roleFinalCleanup(t, direct)
	require.NoError(t, grantpolicy.RequireRole(ownerCtx, direct, grantpolicy.Actor(ownerCtx), firstRow, true))
	require.NoError(t, insertPreparedRoleRoot(t, ownerCtx, direct, firstRow), "full owner first root before RPC mapping")
	require.NoError(t, direct.Rollback(ownerCtx))
	created, err := handler.Create(ownerCtx, &iamv1.CreateRoleRequest{
		AccountId: w.r.a, Name: "held_grant_owner_create",
		Rules:  []*iamv1.Rule{{Module: "iam", Resources: []string{"role"}, Verbs: []string{"list"}}},
		Labels: map[string]string{"team": "green"},
	})
	require.NoError(t, err)
	require.Nil(t, roleFinalAwaitOperation(t, w, created.GetId()).Error, "%s", diagnostic.snapshot())
	var createdID domain.RoleID
	require.NoError(t, w.r.admin.QueryRow(w.r.ctx, "SELECT id FROM kaname.roles WHERE account_id=$1 AND name='held_grant_owner_create' AND labels->>'team'='green'", w.r.a).Scan(&createdID))
	require.NotEmpty(t, createdID)
	request := &iamv1.UpdateRoleRequest{RoleId: string(focus.ID),
		Labels: map[string]string{"team": "green"}, UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels"}}}
	before := roleFinalSnapshot(t, w, focus.ID, pending.ID)
	rejected, err := handler.Update(full.Context(declarerCtx(w.r.ctx, w.member)), request)
	require.NoError(t, err)
	failed := roleFinalAwaitOperation(t, w, rejected.GetId())
	require.NotNil(t, failed.Error)
	require.EqualValues(t, codes.PermissionDenied, failed.Error.GetCode(), "%s", diagnostic.snapshot())
	require.JSONEq(t, before, roleFinalSnapshot(t, w, focus.ID, pending.ID))

	approved, err := handler.Update(ownerCtx, request)
	require.NoError(t, err)
	require.Nil(t, roleFinalAwaitOperation(t, w, approved.GetId()).Error, "%s", diagnostic.snapshot())
	var selected string
	require.NoError(t, w.r.admin.QueryRow(w.r.ctx, "SELECT labels->>'team' FROM kaname.roles WHERE id=$1", focus.ID).Scan(&selected))
	require.Equal(t, "green", selected)
}

func TestRoleCreateHeldAccountAncestorGrant(t *testing.T) {
	w := delegationUCFixture(t)
	groupCreationOwner(t, w.r, lifecycleOwner(w.r))
	sevenCRUDSystemRelation(t, w.r, w.member, "account", w.r.a, "editor")
	// This binding covers the proposed role contents and selects only groups.
	rule := domain.Rule{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}
	groupLifecycleBinding(t, w.r, w.r.a, w.member, "role_ancestor_content", rule)
	pool, _, diagnostic := roleActorFiniteLogin(t, w.r)
	shared, contract := fullContractActivate(t, w.r)
	writers := groupCreationRoleWriters(t, w.r, shared, pool)
	editorCtx := contract.Context(declarerCtx(w.r.ctx, w.member))
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(w.member)}
	role := domain.Role{ID: domain.RoleID(ids.NewID(domain.PrefixRole)), Name: "role_ancestor_child",
		AccountID: domain.AccountID(w.r.a), Rules: domain.Rules{rule}}
	// Establish the two earlier gates independently on a genuine prepared
	// writer. No existing binding selects iam.role in this fixture.
	probe, err := writers.RoleMutationWriter(editorCtx, kaname.RoleMutationRequest{Role: role, Create: true, Rules: true}, actor)
	require.NoError(t, err, "%s", diagnostic.snapshot())
	roleFinalCleanup(t, probe)
	token, err := probe.(kaname.CapturedProducerPopulationReader).CapturedProducerPopulation(editorCtx, actor)
	require.NoError(t, err)
	current := probe.(kaname.RecheckedProducerPopulationReader)
	at := probe.AuthorityFence().DecisionAt()
	complete, err := current.CurrentProducerPopulation(editorCtx, token, actor, at)
	require.NoError(t, err)
	require.True(t, complete)
	complete, err = current.CurrentProducerPopulation(editorCtx, token, actor, at.Add(-1))
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	require.False(t, complete)
	require.NoError(t, grantpolicy.RequireRole(editorCtx, probe, actor, role, true))
	require.NoError(t, grantpolicy.RequireRoleMutationGrants(editorCtx, probe, actor, nil, role, true, nil))
	require.ErrorIs(t, insertPreparedRoleRoot(t, editorCtx, probe, role), iamerr.ErrPermissionDenied,
		"actual first protected row before RPC mapping")
	require.NoError(t, probe.Rollback(editorCtx))
	complete, err = current.CurrentProducerPopulation(editorCtx, token, actor, at)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	require.False(t, complete)

	create := roleapp.NewCreateRoleUseCase(shared, w.ops, w.source).WithRoleAuthorityWriter(writers)
	handler := roleapp.NewHandler(create, nil, nil, nil, nil)
	request := &iamv1.CreateRoleRequest{AccountId: w.r.a, Name: string(role.Name),
		Rules: []*iamv1.Rule{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}}}
	denied, err := handler.Create(editorCtx, request)
	require.NoError(t, err)
	failure := roleFinalAwaitOperation(t, w, denied.GetId()).Error
	require.NotNil(t, failure)
	require.EqualValues(t, codes.PermissionDenied, failure.GetCode(), "%s", diagnostic.snapshot())
	state := func(id string) (bool, bool) {
		t.Helper()
		var row, pointer bool
		require.NoError(t, w.r.admin.QueryRow(w.r.ctx, `SELECT EXISTS(SELECT FROM kaname.roles WHERE id=$1),
 EXISTS(SELECT FROM kaname.relation_fact WHERE object_type='iam_role' AND object_id=$1 AND relation='account' AND subject=$2)`,
			id, "account:"+w.r.a).Scan(&row, &pointer))
		return row, pointer
	}
	metadata := &iamv1.CreateRoleMetadata{}
	require.NoError(t, denied.GetMetadata().UnmarshalTo(metadata))
	row, pointer := state(metadata.GetRoleId())
	require.False(t, row)
	require.False(t, pointer)

	created, err := handler.Create(contract.Context(declarerCtx(w.r.ctx, w.owner)), request)
	require.NoError(t, err)
	require.Nil(t, roleFinalAwaitOperation(t, w, created.GetId()).Error, "%s", diagnostic.snapshot())
	require.NoError(t, created.GetMetadata().UnmarshalTo(metadata))
	row, pointer = state(metadata.GetRoleId())
	require.True(t, row)
	require.True(t, pointer)
}

// Exercise the native root write below the LRO status mapper. The caller owns
// the surrounding transaction and always rolls back this isolated attempt.
func insertPreparedRoleRoot(t *testing.T, ctx context.Context, w kaname.SemanticAuthorityWriter, role domain.Role) error {
	t.Helper()
	prepared, ok := w.(interface {
		RecordRoleContentApproval(context.Context) error
		ProjectRoleMutationRules(context.Context, domain.Role) (catalog.GrantProjection, error)
	})
	require.True(t, ok)
	require.NoError(t, prepared.RecordRoleContentApproval(ctx), "prepared Role.Create content confirmation")
	projection, err := prepared.ProjectRoleMutationRules(ctx, role)
	require.NoError(t, err, "prepared Role.Create projection")
	role.Permissions = projection.Permissions
	_, err = w.RolesW().Insert(ctx, role)
	return err
}
