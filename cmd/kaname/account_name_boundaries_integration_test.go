// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// Ф4-29, Ф4-30. Проверяем состояние в PostgreSQL после завершения операций.
// В Newman остаются публичный HTTP, маски в JSON и чтение по Bearer.
func TestFullStartupAccountNameBoundaries(t *testing.T) {
	const personal = "personal-cloud-owner1"
	var home string
	f := prepareFullCRUDStartup(t, false, fullCRUDStartupOptions{seed: func(ctx context.Context, owner *pgxpool.Pool, actor, account string) {
		// У исходного владельца уже есть личный аккаунт к моменту активации FULL.
		home = account
		w, err := kanamepg.New(owner, nil).Writer(ctx)
		require.NoError(t, err)
		defer func() { _ = w.Rollback(context.WithoutCancel(ctx)) }()
		a, err := w.AccountsW().Update(ctx, domain.Account{ID: domain.AccountID(home), Name: personal}, []string{"name"})
		require.NoError(t, err)
		require.Equal(t, actor, string(a.OwnerUserID))
		var facts []service.RelationTuple
		for _, fact := range a.StructuralFacts() {
			facts = append(facts, service.RelationTuple{User: fact.User, Relation: fact.Relation, Object: fact.Object})
		}
		require.NoError(t, w.EmitFGARelationWrite(ctx, facts))
		require.NoError(t, w.Commit(ctx))
	}})
	ctx := f.actorContext()
	read := func(id, name string, labels map[string]string) {
		t.Helper()
		var got string
		var saved map[string]string
		require.NoError(t, f.runtime.QueryRow(ctx, `SELECT name,labels FROM kaname.accounts WHERE id=$1`, id).Scan(&got, &saved))
		require.Equal(t, name, got)
		require.Equal(t, labels, saved)
	}
	empty := map[string]string{}
	read(home, personal, empty)
	const reserved = "personal-cloud-abc123"
	const refusal = "Illegal argument name: prefix 'personal-cloud-' is reserved for personal accounts"
	create := func(name string) (*operationpb.Operation, error) {
		return f.services.accountHandler.Create(ctx, &iamv1.CreateAccountRequest{Name: name})
	}
	op, err := create(reserved)
	require.Nil(t, op)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Equal(t, refusal, status.Convert(err).Message())
	var exists bool
	require.NoError(t, f.runtime.QueryRow(ctx, `SELECT EXISTS(SELECT FROM kaname.accounts WHERE name=$1)`, reserved).Scan(&exists))
	require.False(t, exists)
	for _, name := range []string{"personal-cloud-ABC123", "ACME-abc123"} {
		op, err = create(name)
		require.Nil(t, op)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.Regexp(t, "^Illegal argument name: must match ", status.Convert(err).Message())
		require.NotContains(t, status.Convert(err).Message(), "is reserved for personal accounts")
	}

	const twin = "personal-cloudabc123"
	op, err = create(twin)
	require.NoError(t, err)
	fullStartupAwait(t, ctx, f.ops, op.GetId())
	var meta iamv1.CreateAccountMetadata
	require.NoError(t, op.GetMetadata().UnmarshalTo(&meta))
	id := meta.GetAccountId()
	require.NotEmpty(t, id)
	read(id, twin, empty)
	// IAM-PRJ-CR-NEG-NAME-INVALID. Недопустим только регистр имени.
	op, err = f.services.projectHandler.Create(ctx, &iamv1.CreateProjectRequest{AccountId: id, Name: "PRJ-INVALID-abc123"})
	require.Nil(t, op)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Contains(t, status.Convert(err).Message(), "Illegal argument name")

	const validProject = "prj-invalid-abc123"
	op, err = f.services.projectHandler.Create(ctx, &iamv1.CreateProjectRequest{AccountId: id, Name: validProject})
	require.NoError(t, err)
	fullStartupAwait(t, ctx, f.ops, op.GetId())
	var project iamv1.CreateProjectMetadata
	require.NoError(t, op.GetMetadata().UnmarshalTo(&project))
	var savedName string
	require.NoError(t, f.runtime.QueryRow(ctx, `SELECT name FROM kaname.projects WHERE id=$1 AND account_id=$2`,
		project.GetProjectId(), id).Scan(&savedName))
	require.Equal(t, validProject, savedName)

	update := func(id, field, name string, labels map[string]string) (*operationpb.Operation, error) {
		return f.services.accountHandler.Update(ctx, &iamv1.UpdateAccountRequest{
			AccountId: id, Name: name, Labels: labels,
			UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{field}},
		})
	}
	op, err = update(id, "name", reserved, nil)
	require.Nil(t, op)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Equal(t, refusal, status.Convert(err).Message())
	read(id, twin, empty)
	const renamed = "personal-cloudzabc123"
	op, err = update(id, "name", renamed, nil)
	require.NoError(t, err)
	fullStartupAwait(t, ctx, f.ops, op.GetId())
	read(id, renamed, empty)
	labels := map[string]string{"f430": "abc123"}
	op, err = update(home, "labels", "", labels)
	require.NoError(t, err)
	fullStartupAwait(t, ctx, f.ops, op.GetId())
	read(home, personal, labels)
	op, err = update(home, "name", personal, nil)
	require.NoError(t, err)
	fullStartupAwait(t, ctx, f.ops, op.GetId())
	read(home, personal, labels)
	op, err = update(home, "labels", "", empty)
	require.NoError(t, err)
	fullStartupAwait(t, ctx, f.ops, op.GetId())
	read(home, personal, empty)
}
