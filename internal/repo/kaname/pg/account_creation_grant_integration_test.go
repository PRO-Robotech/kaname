// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const retiredAccountID = "godjee-retired"
const unissuedAccountID = "godjee-unissued"

// AID-30. Удаление уже закоммичено. До завершения фонового сведения
// ссылка от дочерней учётки ещё присутствует. Контроль с такой же
// ссылкой для невыданного ID обязан остановить создание.
func seedAccountReplay(t *testing.T, r protocolRig, owner string) {
	t.Helper()
	_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.accounts(id,name,owner_user_id) VALUES ($1,'aid30-before',$2)`, retiredAccountID, owner)
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, `DELETE FROM kaname.accounts WHERE id=$1`, retiredAccountID)
	require.NoError(t, err)
	for _, id := range []string{retiredAccountID, unissuedAccountID} {
		_, err = r.admin.Exec(r.ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
  VALUES ('iam_service_account',$1,'account',$2)`, ids.NewID(domain.PrefixServiceAccount), "account:"+id)
		require.NoError(t, err)
	}
}

func requireAccountReplay(t *testing.T, w sevenCRUDPublicWorld, handler *accountapp.Handler, ops operations.Repo, admin, caller string) {
	t.Helper()
	before := accountCreationGrantSnapshot(t, w)
	request := &iamv1.CreateAccountRequest{Id: retiredAccountID}
	op, err := handler.Create(declarerCtx(w.ctx, caller), request)
	require.Nil(t, op)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	for _, name := range []string{"", "aid30-replay"} {
		op, err := handler.Create(declarerCtx(w.ctx, admin), &iamv1.CreateAccountRequest{Id: retiredAccountID, Name: name})
		require.NoError(t, err)
		done := awaitOperation(t, w.ctx, ops, op.GetId())
		require.Nil(t, done.Response)
		require.NotNil(t, done.Error)
		require.Equal(t, int32(codes.AlreadyExists), done.Error.Code)
		require.Equal(t, "Account "+retiredAccountID+" already exists", done.Error.Message)
	}
	op, err = handler.Create(declarerCtx(w.ctx, admin), &iamv1.CreateAccountRequest{Id: unissuedAccountID})
	require.NoError(t, err)
	done := awaitOperation(t, w.ctx, ops, op.GetId())
	require.Nil(t, done.Response)
	require.NotNil(t, done.Error)
	require.Contains(t, []codes.Code{codes.Internal, codes.Unavailable}, status.FromProto(done.Error).Code())
	require.Equal(t, before, accountCreationGrantSnapshot(t, w))
}

func TestFullAccountCreateRequiresGrantForNewHolders(t *testing.T) {
	var holder string
	var reader domain.AccessBindingID
	w := sevenCRUDPublicFixture(t, "account.create", "", func(w *sevenCRUDPublicWorld) {
		seedAccountReplay(t, w.r, w.outsider)
		holder = w.outsider
		reader = scopedGroupLifecycleBinding(t, w.r,
			domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}, holder, "account_creation_reader",
			domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"},
				MatchLabels: map[string]string{"signup-cohort": "shared"}},
		)
		tx, err := w.r.admin.Begin(w.r.ctx)
		require.NoError(t, err)
		lifecycleRollback(t, tx)
		_, _, err = kanamepg.NewClusterAdminGrantWriter(w.r.admin).Grant(w.r.ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(w.owner), w.owner)
		require.NoError(t, err)
		require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(w.r.ctx, tx, fgaTuplesGrantSystemAdmin(w.owner)))
		require.NoError(t, tx.Commit(w.r.ctx))
	})
	for _, grant := range []struct {
		user string
		held bool
	}{{w.actor, false}, {w.owner, true}, {holder, false}} {
		held, err := w.door.Check(w.ctx, "user:"+grant.user, "system_admin", "cluster:"+domain.ClusterSingletonID)
		require.NoError(t, err)
		require.Equal(t, grant.held, held)
	}
	require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.accounts
		WHERE labels @> '{"signup-cohort":"shared"}'::jsonb`))
	r := w.r
	r.repo = w.full
	r.ctx = w.ctx
	engine := bindingStageEngine(t, r, nil)
	require.NoError(t, engine.ReconcileBinding(w.ctx, reader))
	require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.access_binding_emitted_tuples
		WHERE binding_id=$1 AND fga_user=$2 AND relation='v_get'`, reader, "user:"+holder))

	handler := accountapp.NewHandler(accountapp.NewCreateAccountUseCase(w.full, w.ops).
		WithRelationStore(w.door, nil).WithAccountCreateWriter(w.factory), nil, nil, nil, nil)
	t.Run("retired_id_with_pending_child", func(t *testing.T) {
		requireAccountReplay(t, w, handler, w.ops, w.owner, w.actor)
		sevenCRUDObserveResult(t, w, false)
	})
	create := func(t *testing.T, caller string, req *iamv1.CreateAccountRequest, want codes.Code) *operations.Operation {
		t.Helper()
		op, err := handler.Create(declarerCtx(w.ctx, caller), req)
		sevenCRUDObserveResult(t, w, err != nil)
		require.NoError(t, err)
		require.NotEmpty(t, op.GetId())
		result := sevenCRUDOwnOperation(t, w, op.GetId())
		got := codes.OK
		if result.Error != nil {
			got = status.FromProto(result.Error).Code()
		}
		sevenCRUDObserveResult(t, w, got != want)
		require.Equal(t, want, got, "%v", result.Error)
		if want == codes.OK {
			require.NotNil(t, result.Response)
		}
		return result
	}
	checkCreated := func(t *testing.T, caller string, request *iamv1.CreateAccountRequest, result *operations.Operation, source string, wantRead bool) {
		t.Helper()
		requireSignedAccountCreationRecovery(t, w.ctx, w.full, result)
		meta := accountCreateGrantMetadata(t, result)
		id := meta.GetAccountId()
		require.True(t, ids.IsValid(id, domain.PrefixAccount))
		if source == "supplied" {
			require.Equal(t, request.GetId(), id)
		}
		labels, err := json.Marshal(request.GetLabels())
		require.NoError(t, err)
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.accounts
			WHERE id=$1 AND owner_user_id=$2 AND name=$3 AND labels=$4::jsonb`, id, caller, request.GetName(), string(labels)))
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.projects
			WHERE id=$1 AND account_id=$2 AND name='default'`, meta.GetDefaultProjectId(), id))
		sevenCRUDFact(t, w, "user:"+caller, "owner", "account:"+id, true)
		sevenCRUDFact(t, w, "user:"+holder, "owner", "account:"+id, false)
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.access_bindings b
			JOIN kaname.access_binding_subjects s ON s.binding_id=b.id
			WHERE b.resource_type='account' AND b.resource_id=$1 AND b.role_id=$2
			AND b.deletion_protection AND b.status='ACTIVE' AND s.subject_type='user' AND s.subject_id=$3`,
			id, string(domain.OwnerRoleID), caller))
		auditWorld := w
		auditWorld.actor = caller
		sevenCRUDCommitted(t, auditWorld, "iam.account.created", "account", "iam.account", id)
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_outbox
			WHERE event_type='iam.account.created' AND event_payload->>'resource_id'=$1 AND event_payload->>'id_source'=$2`, id, source))
		require.NoError(t, engine.ReconcileBinding(w.ctx, reader))
		require.Equal(t, wantRead, ledgerHasTuple(t, w.ctx, w.r.runtime, reader, "user:"+holder, "v_get", "account:"+id))
		allowed, err := w.door.Check(w.ctx, "user:"+holder, "v_get", "account:"+id)
		require.NoError(t, err)
		require.Equal(t, wantRead, allowed)
	}

	t.Run("generated_without_growth", func(t *testing.T) {
		request := &iamv1.CreateAccountRequest{Name: "account-create-own", Labels: map[string]string{"signup-cohort": "private"}}
		checkCreated(t, w.actor, request, create(t, w.actor, request, codes.OK), "generated", false)
	})
	t.Run("generated_with_new_holder", func(t *testing.T) {
		request := &iamv1.CreateAccountRequest{Name: "account-create-shared", Labels: map[string]string{"signup-cohort": "shared"}}
		before := accountCreationGrantSnapshot(t, w)
		rejected := create(t, w.actor, request, codes.PermissionDenied)
		meta := accountCreateGrantMetadata(t, rejected)
		require.NotEmpty(t, meta.GetAccountId())
		require.NotEmpty(t, meta.GetDefaultProjectId())
		require.Equal(t, before, accountCreationGrantSnapshot(t, w))
		checkCreated(t, w.owner, request, create(t, w.owner, request, codes.OK), "generated", true)
	})
	t.Run("supplied_requires_native_system_admin", func(t *testing.T) {
		request := &iamv1.CreateAccountRequest{
			Id: ids.NewID(domain.PrefixAccount), Name: "account-create-supplied",
			Labels: map[string]string{"signup-cohort": "shared"},
		}
		before := accountCreationGrantSnapshot(t, w)
		ctx := declarerCtx(w.ctx, w.actor)
		op, err := handler.Create(ctx, request)
		require.Nil(t, op)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		require.Equal(t, before, accountCreationGrantSnapshot(t, w))
		// A nonmatching label isolates the native supplied-ID method veto from
		// the independent Grant check for a matching reader.
		actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(w.actor)}
		native, err := w.factory.AccountCreateWriter(ctx, kaname.AccountCreateAuthority{
			Account: domain.Account{
				ID: domain.AccountID(request.GetId()), Name: domain.AccountName(request.GetName()),
				Labels: domain.Labels{"signup-cohort": "private"}, OwnerUserID: domain.UserID(w.actor),
			},
			DefaultProjectID: domain.ProjectID(ids.NewID(domain.PrefixProject)),
			OwnerBindingID:   domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)),
			IDSource:         "supplied",
		}, actor)
		if native != nil {
			require.NoError(t, native.Rollback(w.ctx))
		}
		sevenCRUDObserveResult(t, w, !errors.Is(err, iamerr.ErrPermissionDenied))
		require.Nil(t, native)
		require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
		require.Equal(t, before, accountCreationGrantSnapshot(t, w))
		checkCreated(t, w.owner, request, create(t, w.owner, request, codes.OK), "supplied", true)
	})
}

func accountCreateGrantMetadata(t *testing.T, result *operations.Operation) *iamv1.CreateAccountMetadata {
	t.Helper()
	require.NotNil(t, result.Metadata)
	var meta iamv1.CreateAccountMetadata
	require.NoError(t, result.Metadata.UnmarshalTo(&meta))
	return &meta
}

func accountCreationGrantSnapshot(t *testing.T, w sevenCRUDPublicWorld) [2]string {
	t.Helper()
	var extra string
	require.NoError(t, w.r.admin.QueryRow(w.ctx, `SELECT jsonb_build_array(
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM kaname.identity_admission_windows t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM kaname.project_resource_quotas t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM kaname.subject_change_outbox t))::text`).Scan(&extra))
	return [2]string{sevenCRUDSnapshot(t, w), extra}
}
