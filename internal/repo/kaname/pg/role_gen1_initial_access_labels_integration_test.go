// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func setupInitialRoleAccessLabels(t *testing.T) (protocolRig, *kanamepg.Repository, string) {
	t.Helper()
	r, owner := writerProtocolRigBeforePreparation(t)
	actor := groupCreationOwner(t, r, owner)
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, actor)
	require.NoError(t, err)
	declare := func(key string) string {
		t.Helper()
		defined, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
			Account: r.a, Module: "iam", Resource: "role", Key: key, Values: []string{"protected", "changed"},
		})
		require.NoError(t, err)
		return defined.ID
	}
	team := declare("team")
	declare("unissued")
	seedMetadataActualApplySource(t, r, actor, team)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	return r, owner, actor
}

func TestRoleGen1InitialOwnAccessLabelsRequireExactApply(t *testing.T) {
	r, owner, actor := setupInitialRoleAccessLabels(t)
	pool, _, diagnostic := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(pool, nil)
	install, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, install)
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_protocol_drain();
		SELECT kaname.authority_binding_gen1_metadata_install_v1();
		SELECT kaname.authority_role_gen1_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, install.Commit(r.ctx))
	base, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, seat, r.bundle)
	require.NoError(t, err)
	command, err := kanamepg.NewEnrolledRoleMutationWriter(r.ctx, base)
	require.NoError(t, err)
	ops := operations.NewRepo(r.runtime, "kaname")
	handler := roleapp.NewHandler(roleapp.NewCreateRoleUseCase(r.repo, ops, rolePolicyCatalog(t, r)),
		roleapp.NewUpdateRoleUseCase(r.repo, ops, rolePolicyCatalog(t, r)), nil, nil, nil).WithRoleMutationCommand(command)
	ctx := declarerCtx(r.ctx, actor)

	id := checkInitialRoleAccessLabels(t, ctx, r, handler, ops, "gen1_initial_role_team", "team", codes.OK, diagnostic.snapshot)
	checkInitialRoleAccessLabels(t, ctx, r, handler, ops, "gen1_initial_role_unissued", "unissued", codes.PermissionDenied, diagnostic.snapshot)
	whileDelivering := func(t *testing.T, role string) {
		t.Helper()
		peer, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		roleFinalCleanup(t, peer)
		_, err = peer.Exec(r.ctx, "LOCK TABLE ONLY kaname.audit_outbox, ONLY kaname.resource_reconcile_outbox IN ROW EXCLUSIVE MODE")
		require.NoError(t, err)
		checkRoleOwnAccessLabelsUpdate(t, ctx, r, handler, ops, role, diagnostic.snapshot, true)
		require.NoError(t, peer.Rollback(r.ctx))
	}
	t.Run("prepared_update", func(t *testing.T) { whileDelivering(t, id) })
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	active := checkInitialRoleAccessLabels(t, ctx, r, handler, ops, "gen1_initial_role_active", "team", codes.OK, diagnostic.snapshot)
	t.Run("active_update", func(t *testing.T) { whileDelivering(t, active) })
}

func TestRoleFullInitialOwnAccessLabelsRequireExactApply(t *testing.T) {
	r, _, actor := setupInitialRoleAccessLabels(t)
	pool, _, diagnostic := roleActorFiniteLogin(t, r)
	full, contract := fullContractActivate(t, r)
	writer := groupCreationRoleWriters(t, r, full, pool)
	ops := operations.NewRepo(r.runtime, "kaname")
	handler := roleapp.NewHandler(roleapp.NewCreateRoleUseCase(full, ops, rolePolicyCatalog(t, r)),
		roleapp.NewUpdateRoleUseCase(full, ops, rolePolicyCatalog(t, r)), nil, nil, nil).WithRoleAuthorityWriter(writer)
	ctx := contract.Context(declarerCtx(r.ctx, actor))
	id := checkInitialRoleAccessLabels(t, ctx, r, handler, ops, "full_initial_role_team", "team", codes.OK, diagnostic.snapshot)
	checkInitialRoleAccessLabels(t, ctx, r, handler, ops, "full_initial_role_unissued", "unissued", codes.PermissionDenied, diagnostic.snapshot)
	t.Run("update", func(t *testing.T) {
		checkRoleOwnAccessLabelsUpdate(t, ctx, r, handler, ops, id, diagnostic.snapshot, false)
	})
}

func checkInitialRoleAccessLabels(t *testing.T, ctx context.Context, r protocolRig, handler *roleapp.Handler,
	ops operations.Repo, name, key string, want codes.Code, diagnostic func() string) string {
	t.Helper()
	request := &iamv1.CreateRoleRequest{
		AccountId: r.a, Name: name, Labels: map[string]string{key: "ordinary"},
		AccessLabels: map[string]string{key: "protected"},
		Rules:        []*iamv1.Rule{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}},
	}
	op, err := handler.Create(ctx, request)
	require.NoError(t, err)
	done := awaitOperation(t, r.ctx, ops, op.GetId())
	metadata := new(iamv1.CreateRoleMetadata)
	require.NoError(t, done.Metadata.UnmarshalTo(metadata))
	if want != codes.OK {
		require.NotNil(t, done.Error)
		require.EqualValues(t, want, done.Error.Code, "%s: %s", done.Error.Message, diagnostic())
		var effects bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.roles WHERE id=$1)
				OR EXISTS(SELECT FROM ONLY kaname.audit_outbox WHERE event_payload->>'resource_id'=$1)
				OR EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.role' AND object_id=$1)`, metadata.GetRoleId()).Scan(&effects))
		require.False(t, effects)
		return ""
	}
	require.Nil(t, done.Error, "%s", diagnostic())
	resource := new(iamv1.Role)
	require.NoError(t, done.Response.UnmarshalTo(resource))
	require.Equal(t, metadata.GetRoleId(), resource.GetId())
	require.Equal(t, request.GetLabels(), resource.GetLabels())
	require.Equal(t, request.GetAccessLabels(), resource.GetAccessLabels())
	var labels, protected json.RawMessage
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT labels,access_labels FROM ONLY kaname.roles WHERE id=$1`, resource.GetId()).Scan(&labels, &protected))
	require.JSONEq(t, `{"team":"ordinary"}`, string(labels))
	require.JSONEq(t, `{"team":"protected"}`, string(protected))
	return resource.GetId()
}

func checkRoleOwnAccessLabelsUpdate(t *testing.T, ctx context.Context, r protocolRig, handler *roleapp.Handler,
	ops operations.Repo, id string, diagnostic func() string, checkReservation bool) {
	t.Helper()
	type roleState struct {
		version, description, labels, protected string
		audits, reconciles                      int
	}
	read := func(t *testing.T) roleState {
		t.Helper()
		var got roleState
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT xmin::text,description,labels::text,access_labels::text,
			(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_payload->>'resource_id'=$1),
			(SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.role' AND object_id=$1)
			FROM ONLY kaname.roles WHERE id=$1`, id).Scan(&got.version, &got.description, &got.labels, &got.protected, &got.audits, &got.reconciles))
		return got
	}
	update := func(t *testing.T, req *iamv1.UpdateRoleRequest, want codes.Code) {
		t.Helper()
		req.RoleId = id
		op, err := handler.Update(ctx, req)
		require.NoError(t, err)
		done := awaitOperation(t, r.ctx, ops, op.GetId())
		if want == codes.OK {
			require.Nil(t, done.Error, "%s", diagnostic())
			return
		}
		require.NotNil(t, done.Error)
		require.EqualValues(t, want, done.Error.Code, "%s: %s", done.Error.Message, diagnostic())
	}
	sequence := func() int64 {
		t.Helper()
		var last int64
		require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT last_value FROM kaname.resource_reconcile_outbox_id_seq").Scan(&last))
		return last
	}
	start := read(t)
	var before int64
	if checkReservation {
		before = sequence()
	}
	update(t, &iamv1.UpdateRoleRequest{
		AccessLabels: map[string]string{"team": "protected"}, ResourceVersion: start.version,
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"accessLabels"}},
	}, codes.OK)
	require.Equal(t, start, read(t))
	if checkReservation {
		// The table prewait takes one nextval to hold RowExclusiveLock
		// through the decision. There must be no second (event) ID.
		require.Equal(t, before+1, sequence(), "prewait only on unchanged access labels")
	}
	update(t, &iamv1.UpdateRoleRequest{
		Description: "ignored protected body", AccessLabels: map[string]string{"unissued": "protected"},
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"description"}},
	}, codes.OK)
	unchangedMap := read(t)
	require.Equal(t, start.protected, unchangedMap.protected)
	if checkReservation {
		require.Equal(t, start.audits+1, unchangedMap.audits)
		require.Equal(t, start.reconciles, unchangedMap.reconciles)
		require.Equal(t, before+2, sequence(), "one prewait per transaction, no event reservation")
	}
	update(t, &iamv1.UpdateRoleRequest{
		Labels: map[string]string{"team": "ordinary-replacement"}, AccessLabels: map[string]string{"unissued": "protected"},
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels", "accessLabels"}},
	}, codes.PermissionDenied)
	require.Equal(t, unchangedMap, read(t))
	if checkReservation {
		before = sequence() // authorization may reject before the table prewait
	}
	update(t, &iamv1.UpdateRoleRequest{
		Labels: map[string]string{"team": "ordinary-replacement"}, AccessLabels: map[string]string{"team": "changed"},
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels", "accessLabels"}},
	}, codes.OK)
	replaced := read(t)
	require.NotEqual(t, unchangedMap.version, replaced.version)
	require.JSONEq(t, `{"team":"ordinary-replacement"}`, replaced.labels)
	require.JSONEq(t, `{"team":"changed"}`, replaced.protected)
	require.Equal(t, unchangedMap.audits+1, replaced.audits)
	require.Equal(t, unchangedMap.reconciles+1, replaced.reconciles)
	if checkReservation {
		require.Equal(t, before+2, sequence(), "one prewait and exactly one event")
	}
	update(t, &iamv1.UpdateRoleRequest{UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"access_labels"}}}, codes.OK)
	cleared := read(t)
	require.JSONEq(t, `{}`, cleared.protected)
	require.Equal(t, replaced.labels, cleared.labels)
	if checkReservation {
		require.Equal(t, replaced.audits+1, cleared.audits)
		require.Equal(t, replaced.reconciles+1, cleared.reconciles)
		require.Equal(t, before+4, sequence())
	}
}
