// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"maps"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestServiceAccountCreationEnrolledPublicOperation(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	ownerID := groupCreationOwner(t, r, owner)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(ownerID)}
	editor := seedMemberUser(t, r.ctx, r.admin, r.a, "sa-create-method-only")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, editor)
	require.NoError(t, err)
	sevenCRUDSystemRelation(t, r, editor, "account", r.a, "editor")
	// The new object would activate this existing read grant. Its recipient has
	// no authority to grant it merely by invoking the Create method.
	reader := groupLifecycleBinding(t, r, r.a, editor, "sa_create_label_reader", domain.Rule{
		Module: "iam", Resources: []string{"serviceAccount"}, Verbs: []string{"get"},
		MatchLabels: map[string]string{"team": "blue"},
	})
	declare := func(key, value string) string {
		t.Helper()
		definition, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
			Account: r.a, Module: "iam", Resource: "serviceAccount", Key: key, Values: []string{value},
		})
		require.NoError(t, err)
		require.NotEmpty(t, definition.ID)
		return definition.ID
	}
	team := declare("team", "private")
	declare("handling", "standard")
	seedMetadataActualApplySource(t, r, ownerID, team)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))

	seatPool, seatName, _ := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(seatPool, nil)
	inactive, err := kanamepg.NewStagedServiceAccountCreation(r.ctx, r.repo, seat, r.bundle)
	require.NoError(t, err)
	require.Nil(t, inactive)
	const install = `SELECT kaname.authority_sa_create_install_v1($1::regrole,$2::regrole)`
	for _, pool := range []*pgxpool.Pool{r.runtime, seatPool} {
		_, err := pool.Exec(r.ctx, install, r.role, seatName)
		requireAccessDefinitionSQLState(t, err, "42501")
	}
	target := kanamepg.WriterEnrollment{Bundle: r.bundle, RuntimeRole: r.role, ExecutorRole: seatName}
	t.Run("second installer failure rolls back SAKey", func(t *testing.T) {
		quoted := pgx.Identifier{seatName}.Sanitize()
		_, err := r.admin.Exec(r.ctx, "GRANT INSERT ON kaname.service_accounts TO "+quoted)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := r.admin.Exec(r.ctx, "REVOKE INSERT ON kaname.service_accounts FROM "+quoted)
			require.NoError(t, err)
		})
		err = owner.EnrollServiceAccountWriters(r.ctx, seat, target, "")
		require.ErrorContains(t, err, "install ServiceAccount.Create")
		requireAccessDefinitionSQLState(t, err, "42501")
		active, err := r.repo.SAKeyIssueAdmissionActive(r.ctx)
		require.NoError(t, err)
		require.False(t, active)
		var pinInstalled bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.authority_sa_key_bootstrap_pin)`).Scan(&pinInstalled))
		require.False(t, pinInstalled)
	})
	require.NoError(t, owner.EnrollServiceAccountWriters(r.ctx, seat, target, ""))
	active, err := r.repo.ServiceAccountCreationActive(r.ctx)
	require.NoError(t, err)
	require.True(t, active)
	var ordinaryEntries, executorEntries int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
 count(*) FILTER (WHERE has_function_privilege($1::regrole, entry, 'EXECUTE')),
 count(*) FILTER (WHERE has_function_privilege($2::regrole, entry, 'EXECUTE'))
 FROM unnest(ARRAY[
   'kaname.authority_sa_create_ready_v1(oid,text)'::regprocedure,
   'kaname.authority_sa_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)'::regprocedure,
   'kaname.authority_sa_create_apply_v1(timestamptz,integer,integer,oid,text)'::regprocedure]) entry`, r.role, seatName).
		Scan(&ordinaryEntries, &executorEntries))
	require.Zero(t, ordinaryEntries)
	require.Equal(t, 3, executorEntries)
	_, err = seatPool.Exec(r.ctx, `SELECT kaname.authority_sa_create_apply_v1(clock_timestamp(),100,100,$1::text::regrole::oid,$1::text)`, r.role)
	requireAccessDefinitionSQLState(t, err, "42501")

	plans, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	door := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
	method, ok := r.bundle.ContainerVerb("iam.serviceAccount", "create")
	require.True(t, ok)
	require.Equal(t, "account", method.ParentType)
	ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	run := func(t *testing.T, ctx context.Context, repo *kanamepg.Repository, command saapp.ServiceAccountCreateCommand, prefix string) {
		t.Helper()
		allowed, err := door.Check(ctx, "user:"+editor, method.Relation, "account:"+r.a)
		require.NoError(t, err)
		require.True(t, allowed, "the editor has the live method permission")
		allowed, err = door.Check(ctx, "user:"+editor, "admin", "account:"+r.a)
		require.NoError(t, err)
		require.False(t, allowed)

		participants, err := kanamepg.NewResourceObjectParticipant(ctx, repo, r.bundle)
		require.NoError(t, err)
		reconciler, err := participants.NewObjectReconciler(slog.Default())
		require.NoError(t, err)
		create := saapp.NewCreateServiceAccountUseCase(repo, ops).
			WithServiceAccountCreateCommand(command).WithObjectReconciler(reconciler)
		handler := saapp.NewHandler(create, nil, nil, nil, nil, nil, nil)

		for _, tc := range []struct {
			name      string
			issuer    string
			protected map[string]string
			refusal   string
		}{
			{name: "method-only", issuer: editor, refusal: "Grant authority denied"},
			{name: "missing-apply", issuer: ownerID, protected: map[string]string{"team": "private", "handling": "standard"}, refusal: "Apply access label authority denied"},
			{name: "empty-protected", issuer: ownerID},
			{name: "grant-and-apply", issuer: ownerID, protected: map[string]string{"team": "private"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := &iamv1.CreateServiceAccountRequest{
					AccountId: r.a, Name: prefix + "-" + tc.name, Description: "enrolled service account creation",
					Labels: map[string]string{"team": "blue"}, AccessLabels: tc.protected,
				}
				op, err := handler.Create(declarerCtx(ctx, tc.issuer), req)
				require.NoError(t, err)
				done := awaitOperation(t, ctx, ops, op.GetId())
				requireResourceOperationEffect(t, r, done.ID, tc.refusal == "")
				require.Equal(t, tc.issuer, done.CreatedBy)
				require.Equal(t, tc.issuer, done.Principal.ID)
				require.Equal(t, "user", done.Principal.Type)
				metadata := new(iamv1.CreateServiceAccountMetadata)
				require.NoError(t, done.Metadata.UnmarshalTo(metadata))
				id := metadata.GetServiceAccountId()
				require.NotEmpty(t, id)
				require.Equal(t, r.a, metadata.GetAccountId())
				if tc.refusal != "" {
					require.NotNil(t, done.Error)
					require.Equal(t, int32(codes.PermissionDenied), done.Error.Code, done.Error.Message)
					require.Equal(t, tc.refusal, done.Error.Message)
					require.Nil(t, done.Response)
					requireNoServiceAccountCreationEffects(t, r, id)
					return
				}
				require.Nil(t, done.Error)
				result := new(iamv1.ServiceAccount)
				require.NoError(t, done.Response.UnmarshalTo(result))
				require.Equal(t, id, result.GetId())
				require.Equal(t, req.GetAccountId(), result.GetAccountId())
				require.Equal(t, req.GetName(), result.GetName())
				require.Equal(t, req.GetDescription(), result.GetDescription())
				require.True(t, result.GetEnabled())
				require.NotNil(t, result.GetCreatedAt())
				require.True(t, maps.Equal(req.GetLabels(), result.GetLabels()))
				require.True(t, maps.Equal(req.GetAccessLabels(), result.GetAccessLabels()))
				requireServiceAccountCreationEffects(t, r, result, actor, reader)
			})
		}

		forged := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: actor.ID}
		raw := domain.ServiceAccount{
			ID: domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount)), AccountID: domain.AccountID(r.a),
			Name: domain.SvcAccountName(prefix + "-forged-actor"), CreatedBy: forged,
		}
		_, err = command.CreateServiceAccount(declarerCtx(ctx, ownerID), raw, forged)
		require.ErrorIs(t, err, iamerr.ErrUnauthenticated)
		requireNoServiceAccountCreationEffects(t, r, string(raw.ID))

		_, err = r.runtime.Exec(ctx, `INSERT INTO kaname.service_accounts(id,account_id,name) VALUES($1,$2,$3)`, raw.ID, r.a, raw.Name)
		requireAccessDefinitionSQLState(t, err, "42501")
		requireNoServiceAccountCreationEffects(t, r, string(raw.ID))
	}

	t.Run("prepared", func(t *testing.T) {
		writer, err := kanamepg.NewStagedServiceAccountCreation(r.ctx, r.repo, seat, r.bundle)
		require.NoError(t, err)
		require.NotNil(t, writer)
		run(t, r.ctx, r.repo, writer, "prepared")
	})
	t.Run("active", func(t *testing.T) {
		require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		writer, err := kanamepg.NewStagedServiceAccountCreation(r.ctx, r.repo, seat, r.bundle)
		require.NoError(t, err)
		require.NotNil(t, writer)
		run(t, r.ctx, r.repo, writer, "active")
	})
	t.Run("full", func(t *testing.T) {
		require.NoError(t, owner.CloseAuthorityBundle(r.ctx))
		full, contract := fullContractActivate(t, r)
		roles := groupCreationRoleWriters(t, r, full, seatPool)
		writer, err := roles.InstalledServiceAccountCreation(r.ctx)
		require.NoError(t, err)
		require.NotNil(t, writer)
		run(t, contract.Context(r.ctx), full, writer, "full")
	})
}

func requireNoServiceAccountCreationEffects(t *testing.T, r protocolRig, id string) {
	t.Helper()
	var object, audit, pointer, fact, journal, reconcile, member, ledger, quota int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
 (SELECT count(*) FROM kaname.service_accounts WHERE id=$1),
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_payload->>'resource_id'=$1),
 (SELECT count(*) FROM kaname.fga_outbox WHERE payload->>'object'='iam_service_account:'||$1),
 (SELECT count(*) FROM kaname.relation_fact WHERE object_type='iam_service_account' AND object_id=$1),
 (SELECT count(*) FROM kaname.resource_journal WHERE resource_kind='iam_service_account' AND resource_id=$1),
 (SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type='iam.serviceAccount' AND object_id=$1),
 (SELECT count(*) FROM kaname.access_binding_target_members WHERE object_type='iam.serviceAccount' AND object_id=$1),
 (SELECT count(*) FROM kaname.access_binding_emitted_tuples WHERE object='iam_service_account:'||$1),
 (SELECT count(*) FROM kaname.project_resource_quotas WHERE carrier_type='iam.serviceAccount' AND carrier_id=$1)`, id).
		Scan(&object, &audit, &pointer, &fact, &journal, &reconcile, &member, &ledger, &quota))
	require.Equal(t, [9]int{}, [9]int{object, audit, pointer, fact, journal, reconcile, member, ledger, quota})
}

func requireServiceAccountCreationEffects(t *testing.T, r protocolRig, result *iamv1.ServiceAccount, actor domain.Subject, reader domain.AccessBindingID) {
	t.Helper()
	var ordinary, protected map[string]string
	var count, audit, pointer, fact, journal, reconcile, member, ledger int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
 (SELECT count(*) FROM kaname.service_accounts WHERE id=$1 AND account_id=$2 AND name=$3 AND description=$4
   AND created_by_type=$5 AND created_by_id=$6 AND enabled AND date_trunc('second',created_at)=$7),
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.service_account.created' AND tenant_account_id=$2
   AND event_payload=jsonb_build_object('actor',$6::text,'resource_type','service_account','resource_id',$1::text,'account_id',$2::text,'name',$3::text)),
 (SELECT count(*) FROM kaname.fga_outbox WHERE event_type='fga.tuple.write'
   AND payload=jsonb_build_object('user','account:'||$2,'relation','account','object','iam_service_account:'||$1)),
 (SELECT count(*) FROM kaname.relation_fact WHERE object_type='iam_service_account' AND object_id=$1
   AND relation='account' AND subject='account:'||$2 AND condition_name='' AND condition_params='{}'::jsonb),
 (SELECT count(*) FROM kaname.resource_journal WHERE resource_kind='iam_service_account' AND resource_id=$1
   AND event_type='CREATED' AND payload->>'id'=$1),
 (SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type='iam.serviceAccount' AND object_id=$1 AND event_type='mirror.upsert'),
 (SELECT count(*) FROM kaname.access_binding_target_members WHERE binding_id=$8 AND object_type='iam.serviceAccount'
   AND object_id=$1 AND verification_status='ACTIVE'),
 (SELECT count(*) FROM kaname.access_binding_emitted_tuples WHERE binding_id=$8 AND object='iam_service_account:'||$1 AND relation='v_get'),
 (SELECT labels FROM kaname.service_accounts WHERE id=$1),
 (SELECT access_labels FROM kaname.service_accounts WHERE id=$1)`, result.GetId(), r.a, result.GetName(), result.GetDescription(),
		actor.Type, actor.ID, result.GetCreatedAt().AsTime(), reader).
		Scan(&count, &audit, &pointer, &fact, &journal, &reconcile, &member, &ledger, &ordinary, &protected))
	require.Equal(t, [8]int{1, 1, 1, 1, 1, 1, 1, 1}, [8]int{count, audit, pointer, fact, journal, reconcile, member, ledger})
	require.NotNil(t, ordinary)
	require.NotNil(t, protected)
	require.True(t, maps.Equal(result.GetLabels(), ordinary))
	require.True(t, maps.Equal(result.GetAccessLabels(), protected))
}
