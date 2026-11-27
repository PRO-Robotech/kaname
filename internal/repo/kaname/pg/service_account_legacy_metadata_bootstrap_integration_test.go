// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestLegacyServiceAccountLabelUpdateAcrossOwnerBootstrap(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	sa := seedSA(t, r.ctx, owner, domain.AccountID(r.a), "bootstrap-labels")
	actor := seedMemberUser(t, r.ctx, r.admin, r.a, "bootstrap-editor")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, actor)
	require.NoError(t, err)
	binding := groupLifecycleBinding(t, r, r.a, actor, "bootstrap_sa_editor",
		domain.Rule{Module: "iam", Resources: []string{"serviceAccount"}, Verbs: []string{"update"}})
	catalog := rolePolicyCatalog(t, r)
	engine := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, catalog), slog.Default(), catalog)
	require.NoError(t, engine.ReconcileBinding(r.ctx, binding))
	var editor bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT EXISTS(
	 SELECT 1 FROM kaname.access_binding_emitted_tuples
	 WHERE binding_id=$1 AND object=$2 AND relation='v_update' AND fga_user=$3)`,
		string(binding), "iam_service_account:"+string(sa.ID), "user:"+actor).Scan(&editor))
	require.True(t, editor)

	ops := operations.NewRepo(r.runtime, "kaname")
	update := saapp.NewUpdateServiceAccountUseCase(r.repo, ops)
	run := func(in saapp.UpdateServiceAccountInput, want codes.Code) {
		t.Helper()
		op, err := update.Execute(declarerCtx(r.ctx, actor), in)
		require.NoError(t, err)
		require.NotNil(t, op)
		result := awaitOperation(t, r.ctx, ops, op.ID)
		if want == codes.OK {
			require.Nil(t, result.Error)
			return
		}
		require.NotNil(t, result.Error)
		require.Equal(t, int32(want), result.Error.Code, result.Error.Message)
	}
	type state struct {
		description, labels string
		audits, reconciles  int
	}
	read := func() state {
		t.Helper()
		var got state
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT s.description,s.labels::text,
		  (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.service_account.updated' AND event_payload->>'resource_id'=s.id),
		  (SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type='iam.serviceAccount' AND object_id=s.id AND event_type='mirror.upsert')
		 FROM kaname.service_accounts s WHERE s.id=$1`, sa.ID).Scan(&got.description, &got.labels, &got.audits, &got.reconciles))
		return got
	}

	factory, required, err := r.repo.LoadLegacyLabelAuthority(r.ctx, r.bundle.ModelSource())
	require.NoError(t, err)
	require.False(t, required)
	require.Nil(t, factory)
	description := domain.Description("before owner bootstrap")
	run(saapp.UpdateServiceAccountInput{ID: sa.ID, Description: &description}, codes.OK)
	before := read()
	require.Equal(t, string(description), before.description)
	require.JSONEq(t, `{}`, before.labels)
	run(saapp.UpdateServiceAccountInput{ID: sa.ID, UpdateMask: []string{"labels"}}, codes.OK)
	require.Equal(t, before, read())

	// Проверяем конкретный guard обычным LOGIN: код LRO сам по себе не указывает,
	// какой именно SQL-контракт отказал.
	_, err = r.runtime.Exec(r.ctx, `UPDATE kaname.service_accounts SET labels='{"team":"ops"}'::jsonb WHERE id=$1`, sa.ID)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "42501", pgErr.Code)
	require.Contains(t, pgErr.Message, "staged label mutation requires protected metadata participant")
	request := saapp.UpdateServiceAccountInput{ID: sa.ID, Labels: domain.Labels{"team": "ops"}}
	run(request, codes.Internal)
	require.Equal(t, before, read())

	created, err := owner.BootstrapMetadataAuthority(r.ctx, r.bundle, r.role)
	require.NoError(t, err)
	require.True(t, created)
	lifecycleState(t, r, "prepared", "compatibility")
	factory, required, err = r.repo.LoadLegacyLabelAuthority(r.ctx, r.bundle.ModelSource())
	require.NoError(t, err)
	require.True(t, required)
	require.NotNil(t, factory)
	update.WithServiceAccountLabelAuthorityWriter(factory)
	run(request, codes.OK)
	after := read()
	require.JSONEq(t, `{"team":"ops"}`, after.labels)
	require.Equal(t, before.description, after.description)
	require.Equal(t, before.audits+1, after.audits)
	require.Equal(t, before.reconciles+1, after.reconciles)
	run(request, codes.OK)
	require.Equal(t, after, read())
}
