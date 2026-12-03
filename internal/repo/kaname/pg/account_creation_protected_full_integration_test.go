// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestFullAccountCreateProtectedApplyAndGrant(t *testing.T) {
	const cohort = "signup-cohort"
	const memberCohort = "signup-member-cohort"
	const withheld = "withheld-cohort"
	const matched = "shared"
	const unmatched = "private"
	cluster := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	var reader domain.AccessBindingID
	var definitions [2]kanamepg.AccessLabelDeclarationResult
	w := sevenCRUDPublicFixture(t, "account.create", "", func(w *sevenCRUDPublicWorld) {
		r := w.r
		require.NoError(t, pgx.BeginFunc(r.ctx, r.admin, func(tx pgx.Tx) error {
			if _, _, err := kanamepg.NewClusterAdminGrantWriter(r.admin).Grant(r.ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(w.owner), w.owner); err != nil {
				return err
			}
			return kanamepg.NewFGAOutboxEmitter().EmitWriteTx(r.ctx, tx, fgaTuplesGrantSystemAdmin(w.owner))
		}))
		owner := lifecycleOwner(r)
		for i, key := range []string{memberCohort, cohort} {
			definition, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
				Cluster: true, Module: "iam", Resource: "account", Key: key, Values: []string{matched, unmatched},
			})
			require.NoError(t, err)
			definitions[i] = definition
		}
		_, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
			Cluster: true, Module: "iam", Resource: "account", Key: withheld, Values: []string{matched},
		})
		require.NoError(t, err)
		reader = scopedGroupLifecycleBinding(t, r, cluster, w.outsider, "full-account-protected-reader", domain.Rule{
			Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}, MatchAccessLabels: map[string]string{cohort: matched},
		})
		scopedGroupLifecycleBinding(t, r, cluster, w.outsider, "full-account-member-protected-reader", domain.Rule{
			Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}, MatchAccessLabels: map[string]string{memberCohort: matched},
		})
	})
	for i, recipient := range []string{w.actor, w.owner} {
		issued, err := lifecycleOwner(w.r).IssueInitialClusterAccessLabelApply(w.ctx, kanamepg.InitialClusterAccessLabelApply{
			Recipient: domain.UserID(recipient), DefinitionID: domain.AccessLabelDefinitionID(definitions[i].ID),
			ExpectedRevision: definitions[i].Revision,
		}, w.r.bundle)
		require.NoError(t, err)
		require.NotEmpty(t, issued.BindingID)
	}
	_, err := w.r.runtime.Exec(w.ctx, `SELECT kaname.authority_account_create_full_protected_insert_v1('{}'::jsonb,100000,4096)`)
	requireAccessDefinitionSQLState(t, err, "42501")
	uc := accountapp.NewCreateAccountUseCase(w.full, w.ops).WithRelationStore(w.door, nil).WithAccountCreateWriter(w.factory)
	get := accountapp.NewGetAccountUseCase(w.full).WithRelationStore(w.door)
	handler := accountapp.NewHandler(uc, nil, nil, get, nil)
	call := func(actor string, request *iamv1.CreateAccountRequest, want codes.Code, message string) (*iamv1.Account, *iamv1.CreateAccountMetadata) {
		t.Helper()
		w.observer.take()
		op, err := handler.Create(declarerCtx(w.ctx, actor), request)
		require.NoError(t, err)
		require.NotNil(t, op)
		result := sevenCRUDOwnOperation(t, w, op.GetId())
		meta := accountCreateGrantMetadata(t, result)
		require.NotEmpty(t, meta.GetAccountId())
		require.NotEmpty(t, meta.GetDefaultProjectId())
		actual := codes.OK
		if result.Error != nil {
			actual = status.FromProto(result.Error).Code()
		}
		if actual != want {
			sevenCRUDObserveResult(t, w, true)
		}
		if want != codes.OK {
			require.NotNil(t, result.Error)
			require.Equal(t, want, status.FromProto(result.Error).Code(), "%v", result.Error)
			require.Contains(t, result.Error.Message, message)
			require.Nil(t, result.Response)
			return nil, meta
		}
		require.Nil(t, result.Error)
		require.NotNil(t, result.Response)
		var out iamv1.Account
		require.NoError(t, result.Response.UnmarshalTo(&out))
		require.Equal(t, meta.GetAccountId(), out.GetId())
		return &out, meta
	}
	protected := func(name, key, value string) *iamv1.CreateAccountRequest {
		return &iamv1.CreateAccountRequest{Name: name, Labels: map[string]string{key: "ordinary"}, AccessLabels: map[string]string{key: value}}
	}
	before := accountCreationGrantSnapshot(t, w)
	call(w.actor, protected("full-account-grant-refused", memberCohort, matched), codes.PermissionDenied, "Grant authority denied")
	require.Equal(t, before, accountCreationGrantSnapshot(t, w))
	call(w.owner, protected("full-account-apply-refused", withheld, matched), codes.PermissionDenied, "Apply access label authority denied")
	require.Equal(t, before, accountCreationGrantSnapshot(t, w))

	ordinary, _ := call(w.actor, &iamv1.CreateAccountRequest{Name: "full-account-ordinary", Labels: map[string]string{cohort: matched}}, codes.OK, "")
	require.Empty(t, ordinary.GetAccessLabels())
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.audit_outbox
		WHERE event_type='iam.account.created' AND event_payload->>'resource_id'=$1 AND NOT (event_payload ? 'access_labels')`, ordinary.GetId()))
	require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox
		WHERE event_type='mirror.upsert' AND object_type='iam.account' AND object_id=$1`, ordinary.GetId()))

	private, _ := call(w.actor, protected("full-account-private", memberCohort, unmatched), codes.OK, "")
	require.Equal(t, map[string]string{memberCohort: unmatched}, private.GetAccessLabels())
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.audit_outbox
		WHERE event_type='iam.account.created' AND event_payload->>'resource_id'=$1
		AND event_payload->>'id_source'='generated' AND event_payload->'access_labels'=jsonb_build_object($2::text,$3::text)`,
		private.GetId(), memberCohort, unmatched))

	request := protected("full-account-protected", cohort, matched)
	request.Id = ids.NewID(domain.PrefixAccount)
	created, meta := call(w.owner, request, codes.OK, "")
	require.Equal(t, request.GetId(), created.GetId())
	require.Equal(t, map[string]string{cohort: "ordinary"}, created.GetLabels())
	require.Equal(t, map[string]string{cohort: matched}, created.GetAccessLabels())
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.accounts a
		JOIN ONLY kaname.projects p ON p.account_id=a.id AND p.id=$2 AND p.name='default' AND p.xmin=a.xmin
		JOIN ONLY kaname.access_bindings b ON b.resource_type='account' AND b.resource_id=a.id
			AND b.role_id=$6 AND b.deletion_protection AND b.status='ACTIVE' AND b.xmin=a.xmin
		JOIN ONLY kaname.audit_outbox e ON e.event_type='iam.account.created' AND e.tenant_account_id=a.id
			AND e.event_payload->>'resource_id'=a.id AND e.event_payload->>'actor'=$5
			AND e.event_payload->>'id_source'='supplied' AND e.event_payload->'access_labels'=a.access_labels AND e.xmin=a.xmin
		JOIN ONLY kaname.resource_reconcile_outbox q ON q.event_type='mirror.upsert'
			AND q.object_type='iam.account' AND q.object_id=a.id AND q.xmin=a.xmin
		WHERE a.id=$1 AND a.owner_user_id=$5 AND a.labels=$3::jsonb AND a.access_labels=$4::jsonb`,
		created.GetId(), meta.GetDefaultProjectId(), request.Labels, request.AccessLabels, w.owner, domain.OwnerRoleID))

	r := w.r
	r.repo, r.ctx = w.full, w.ctx
	require.NoError(t, bindingStageEngine(t, r, nil).ReconcileBinding(w.ctx, reader))
	allowed, err := w.door.Check(w.ctx, "user:"+w.outsider, "v_get", "account:"+created.GetId())
	require.NoError(t, err)
	require.True(t, allowed)
	read, err := handler.Get(declarerCtx(w.ctx, w.outsider), &iamv1.GetAccountRequest{AccountId: created.GetId()})
	require.NoError(t, err)
	require.Equal(t, created.GetLabels(), read.GetLabels())
	require.Equal(t, created.GetAccessLabels(), read.GetAccessLabels())
	allowed, err = w.door.Check(w.ctx, "user:"+w.outsider, "v_get", "account:"+ordinary.GetId())
	require.NoError(t, err)
	require.False(t, allowed)
	allowed, err = w.door.Check(w.ctx, "user:"+w.outsider, "v_get", "account:"+private.GetId())
	require.NoError(t, err)
	require.False(t, allowed)

	before = accountCreationGrantSnapshot(t, w)
	checkConflict := func(request *iamv1.CreateAccountRequest, constraint, message string) {
		t.Helper()
		call(w.owner, request, codes.AlreadyExists, message)
		var dbErr *pgconn.PgError
		require.ErrorAs(t, w.observer.last(), &dbErr)
		require.Equal(t, "23505", dbErr.Code)
		require.Equal(t, constraint, dbErr.ConstraintName)
	}
	checkConflict(request, "accounts_pkey", "Account "+created.GetId()+" already exists")
	idOnly := protected("full-account-free-name", cohort, matched)
	idOnly.Id = created.GetId()
	checkConflict(idOnly, "accounts_pkey", "Account "+created.GetId()+" already exists")
	nameOnly := protected(created.GetName(), cohort, matched)
	checkConflict(nameOnly, "accounts_name_unique", "Account with name "+created.GetName()+" already exists")

	applyDenied := protected(created.GetName(), withheld, matched)
	applyDenied.Id = created.GetId()
	call(w.owner, applyDenied, codes.PermissionDenied, "Apply access label authority denied")
	call(w.actor, protected(created.GetName(), memberCohort, matched), codes.PermissionDenied, "Grant authority denied")

	occupiedOp, occupiedErr := handler.Create(declarerCtx(w.ctx, w.actor), request)
	require.Nil(t, occupiedOp)
	require.Equal(t, codes.PermissionDenied, status.Code(occupiedErr))
	free := protected(idOnly.GetName(), cohort, matched)
	free.Id = ids.NewID(domain.PrefixAccount)
	freeOp, freeErr := handler.Create(declarerCtx(w.ctx, w.actor), free)
	require.Nil(t, freeOp)
	require.Equal(t, codes.PermissionDenied, status.Code(freeErr))
	require.Equal(t, status.Convert(occupiedErr).Message(), status.Convert(freeErr).Message())

	require.Equal(t, before, accountCreationGrantSnapshot(t, w))
	requireAccountDeleteRejectsConflictingGraphImage(t, w, created.GetId())
}

func requireAccountDeleteRejectsConflictingGraphImage(t *testing.T, w sevenCRUDPublicWorld, accountID string) {
	t.Helper()
	_, err := w.r.admin.Exec(w.ctx, `
		WITH source AS (
			SELECT jsonb_build_object('kind','crud','command','account.delete','actor','user:'||$2::text,'input',a.id) AS intent,
				to_jsonb(a) AS account
			FROM ONLY kaname.accounts a WHERE a.id=$1::text
		)
		SELECT kaname._authority_crud_graph_index_v3(
			intent,
			jsonb_build_object('descriptor',kaname._authority_crud_intent_v3(intent),
				'tables','{}'::jsonb,'authority_graph','{}'::jsonb,'primary',jsonb_build_object('row',account)),
			kaname._authority_crud_image_v3(1,'accounts','DELETE',account||'{"description":"different"}'::jsonb,NULL)
		)
		FROM source`, accountID, w.owner)
	var dbErr *pgconn.PgError
	require.ErrorAs(t, err, &dbErr)
	require.Equal(t, "42501", dbErr.Code)
	require.Equal(t, "CRUD metadata identity has conflicting images", dbErr.Message)
}
