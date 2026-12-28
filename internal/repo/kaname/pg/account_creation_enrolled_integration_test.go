// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAccountCreationEnrolledPublicOperation(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	caller := seedMemberUser(t, r.ctx, r.admin, r.a, "account-create-caller")
	holder := seedMemberUser(t, r.ctx, r.admin, r.b, "account-create-reader")
	// Each administrator issues two successful requests, below the per-user
	// limit. The phases share one enrolled runtime/executor pair.
	preparedAdmin := seedMemberUser(t, r.ctx, r.admin, r.a, "account-create-prepared-admin")
	activeAdmin := seedMemberUser(t, r.ctx, r.admin, r.a, "account-create-active-admin")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`,
		[]string{caller, holder, preparedAdmin, activeAdmin})
	require.NoError(t, err)
	for _, admin := range []string{preparedAdmin, activeAdmin} {
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		lifecycleRollback(t, tx)
		_, _, err = kanamepg.NewClusterAdminGrantWriter(r.admin).Grant(r.ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(admin), admin)
		require.NoError(t, err)
		require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(r.ctx, tx, fgaTuplesGrantSystemAdmin(admin)))
		require.NoError(t, tx.Commit(r.ctx))
	}
	reader := scopedGroupLifecycleBinding(t, r,
		domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}, holder, "enrolled_account_creation_reader",
		domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"},
			MatchLabels: map[string]string{"signup-cohort": "shared"}},
	)
	seedAccountReplay(t, r, holder)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seatPool, seatName, _ := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(seatPool, nil)
	inactive, err := kanamepg.NewStagedAccountCreation(r.ctx, r.repo, seat, r.bundle)
	require.NoError(t, err)
	require.Nil(t, inactive)
	ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	w := sevenCRUDPublicWorld{r: r, ctx: r.ctx}
	beforeInstall := accountCreationGrantSnapshot(t, w)
	unavailable := accountapp.NewHandler(accountapp.NewCreateAccountUseCase(r.repo, ops).
		WithAccountCreationCommand(inactive), nil, nil, nil, nil)
	op, err := unavailable.Create(declarerCtx(r.ctx, caller), &iamv1.CreateAccountRequest{Name: "account-unenrolled"})
	require.NoError(t, err)
	done := awaitOperation(t, r.ctx, ops, op.GetId())
	requireResourceOperationEffect(t, r, done.ID, false)
	require.NotNil(t, done.Error)
	require.Equal(t, codes.Unavailable, status.FromProto(done.Error).Code(), done.Error.Message)
	require.Equal(t, beforeInstall, accountCreationGrantSnapshot(t, w))

	const install = `SELECT kaname.authority_account_create_install_v1($1::regrole,$2::regrole)`
	_, err = r.runtime.Exec(r.ctx, install, r.role, seatName)
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = seatPool.Exec(r.ctx, install, r.role, seatName)
	requireAccessDefinitionSQLState(t, err, "42501")
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`)
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, install, r.role, seatName)
	require.NoError(t, err)
	// The signed account command still owns step two under the Project.Create guard.
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_project_create_gen1_install_v1($1::regrole,$2::regrole)`, r.role, seatName)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
	var ordinaryEntries, executorEntries int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		count(*) FILTER (WHERE has_function_privilege($1::regrole, entry, 'EXECUTE')),
		count(*) FILTER (WHERE has_function_privilege($2::regrole, entry, 'EXECUTE'))
		FROM unnest(ARRAY[
			'kaname.authority_account_create_capture_v1(jsonb,integer,integer,oid,text)'::regprocedure,
			'kaname.authority_account_create_enter_v1(jsonb,jsonb,text,text,text,oid,text)'::regprocedure,
			'kaname.authority_account_create_prewait_v1(jsonb,integer,integer)'::regprocedure,
			'kaname.authority_account_create_clock_v1(jsonb,integer,integer)'::regprocedure,
			'kaname.authority_account_create_apply_v1(timestamptz)'::regprocedure]) entry`,
		r.role, seatName).Scan(&ordinaryEntries, &executorEntries))
	require.Zero(t, ordinaryEntries)
	require.Equal(t, 5, executorEntries)
	_, err = seatPool.Exec(r.ctx, `SELECT kaname.authority_account_create_apply_v1(clock_timestamp())`)
	requireAccessDefinitionSQLState(t, err, "42501")

	plans, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	door := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
	for _, phase := range []struct {
		name  string
		admin string
	}{
		{name: "prepared", admin: preparedAdmin},
		{name: "active", admin: activeAdmin},
	} {
		t.Run(phase.name, func(t *testing.T) {
			// Both phases share the database, with a separate deadline for each operation sequence.
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), time.Minute)
			defer cancel()
			r := r
			r.ctx = ctx
			w := sevenCRUDPublicWorld{r: r, ctx: ctx}
			if phase.name == "active" {
				require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
			}
			var currentPhase string
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT phase FROM kaname.authority_semantic_identity WHERE singleton`).Scan(&currentPhase))
			require.Equal(t, phase.name, currentPhase)
			command, err := kanamepg.NewStagedAccountCreation(r.ctx, r.repo, seat, r.bundle)
			require.NoError(t, err)
			require.NotNil(t, command)

			admin, err := door.Check(r.ctx, "user:"+caller, "system_admin", "cluster:"+domain.ClusterSingletonID)
			require.NoError(t, err)
			require.False(t, admin)
			admin, err = door.Check(r.ctx, "user:"+phase.admin, "system_admin", "cluster:"+domain.ClusterSingletonID)
			require.NoError(t, err)
			require.True(t, admin)

			handler := accountapp.NewHandler(accountapp.NewCreateAccountUseCase(r.repo, ops).
				WithRelationStore(door, nil).WithAccountCreationCommand(command), nil, nil, nil, nil)
			requireAccountReplay(t, w, handler, ops, phase.admin, caller)
			engine := bindingStageEngine(t, r, nil)
			create := func(actor string, request *iamv1.CreateAccountRequest) *operations.Operation {
				t.Helper()
				op, err := handler.Create(declarerCtx(r.ctx, actor), request)
				require.NoError(t, err)
				require.NotEmpty(t, op.GetId())
				done := awaitOperation(t, r.ctx, ops, op.GetId())
				requireResourceOperationEffect(t, r, done.ID, done.Error == nil)
				require.Equal(t, actor, done.CreatedBy)
				require.Equal(t, actor, done.Principal.ID)
				require.Equal(t, "user", done.Principal.Type)
				return done
			}
			run := func(actor string, request *iamv1.CreateAccountRequest, source string, wantRead bool) {
				t.Helper()
				done := create(actor, request)
				require.Nil(t, done.Error)
				require.NotNil(t, done.Response)
				meta := accountCreateGrantMetadata(t, done)
				created := new(iamv1.Account)
				require.NoError(t, done.Response.UnmarshalTo(created))
				require.Equal(t, meta.GetAccountId(), created.GetId())
				if source == "supplied" {
					require.Equal(t, request.GetId(), created.GetId())
					require.True(t, domain.IsAccountID(created.GetId()))
				} else {
					require.True(t, ids.IsValid(created.GetId(), domain.PrefixAccount))
				}
				require.Equal(t, actor, created.GetOwnerUserId())
				require.Equal(t, request.GetName(), created.GetName())
				require.Equal(t, request.GetLabels(), created.GetLabels())
				requireEnrolledAccountCreationEffects(t, w, meta, actor, source)
				requireSignedAccountCreationRecovery(t, r.ctx, r.repo, done)
				require.NoError(t, engine.ReconcileBinding(r.ctx, reader))
				object := "account:" + created.GetId()
				require.Equal(t, wantRead, ledgerHasTuple(t, r.ctx, r.runtime, reader, "user:"+holder, "v_get", object))
				allowed, err := door.Check(r.ctx, "user:"+holder, "v_get", object)
				require.NoError(t, err)
				require.Equal(t, wantRead, allowed)
			}

			run(caller, &iamv1.CreateAccountRequest{
				Name: phase.name + "-account-own", Labels: map[string]string{"signup-cohort": "private"},
			}, "generated", false)

			matching := &iamv1.CreateAccountRequest{
				Name: phase.name + "-account-shared", Labels: map[string]string{"signup-cohort": "shared"},
			}
			before := accountCreationGrantSnapshot(t, w)
			denied := create(caller, matching)
			require.NotNil(t, denied.Error)
			require.Equal(t, codes.PermissionDenied, status.FromProto(denied.Error).Code(), denied.Error.Message)
			require.Nil(t, denied.Response)
			meta := accountCreateGrantMetadata(t, denied)
			require.NotEmpty(t, meta.GetAccountId())
			require.NotEmpty(t, meta.GetDefaultProjectId())
			require.Equal(t, before, accountCreationGrantSnapshot(t, w))
			run(phase.admin, matching, "generated", true)

			// IAM-ACC-CR-NEG-NAME-DUP: второй Create принят, а отказ относится к его операции.
			before = accountCreationGrantSnapshot(t, w)
			duplicate := create(phase.admin, &iamv1.CreateAccountRequest{
				Name: matching.GetName(), Description: "duplicate request",
			})
			require.True(t, duplicate.Done)
			require.NotNil(t, duplicate.Error)
			require.Nil(t, duplicate.Response)
			require.Equal(t, int32(codes.AlreadyExists), duplicate.Error.Code)
			require.Equal(t, "Account with name "+matching.GetName()+" already exists", duplicate.Error.Message)
			require.Equal(t, before, accountCreationGrantSnapshot(t, w))

			supplied := &iamv1.CreateAccountRequest{
				Id: ids.NewID(domain.PrefixAccount), Name: phase.name + "-account-supplied",
				Labels: map[string]string{"signup-cohort": "shared"},
			}
			before = accountCreationGrantSnapshot(t, w)
			op, err := handler.Create(declarerCtx(r.ctx, caller), supplied)
			require.Nil(t, op)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			require.Equal(t, before, accountCreationGrantSnapshot(t, w))

			// Keep the reader out of this request so the native denial proves the
			// supplied-ID method requirement apart from the Grant requirement.
			actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(caller)}
			_, err = command.CreateAccount(declarerCtx(r.ctx, caller), kaname.AccountCreateAuthority{
				Account: domain.Account{
					ID: domain.AccountID(supplied.GetId()), Name: domain.AccountName(supplied.GetName()),
					OwnerUserID: domain.UserID(caller), Labels: domain.Labels{"signup-cohort": "private"},
				},
				DefaultProjectID: domain.ProjectID(ids.NewID(domain.PrefixProject)),
				OwnerBindingID:   domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)),
				IDSource:         "supplied",
			}, actor)
			require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
			require.Equal(t, before, accountCreationGrantSnapshot(t, w))
			run(phase.admin, supplied, "supplied", true)
			// Both roles must go through the checked write. Neither may edit the key.
			for _, role := range []string{r.role, seatName} {
				var exposed bool
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
                    has_table_privilege($1::regrole,'kaname.authority_account_handles',
                        'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
                    OR has_function_privilege($1::regrole,'kaname.account_handles_follow()', 'EXECUTE')
                    OR has_function_privilege($1::regrole,'kaname.account_insert_conflict()', 'EXECUTE')`, role).Scan(&exposed))
				require.False(t, exposed, "account handle access for %s", role)
			}
			clientID := "godjee"
			if phase.name == "active" {
				clientID = "dlputi1u"
			}
			run(phase.admin, &iamv1.CreateAccountRequest{
				Id: clientID, Name: phase.name + "-account-client",
				Labels: map[string]string{"signup-cohort": "shared"},
			}, "supplied", true)

			before = accountCreationGrantSnapshot(t, w)
			_, err = r.runtime.Exec(r.ctx, `INSERT INTO kaname.accounts(id,name,owner_user_id) VALUES($1,$2,$3)`,
				ids.NewID(domain.PrefixAccount), phase.name+"-account-unsigned", caller)
			requireAccessDefinitionSQLState(t, err, "42501")
			require.Equal(t, before, accountCreationGrantSnapshot(t, w))
		})
	}
}

func requireEnrolledAccountCreationEffects(t *testing.T, w sevenCRUDPublicWorld, meta *iamv1.CreateAccountMetadata, actor, source string) {
	t.Helper()
	account, project := meta.GetAccountId(), meta.GetDefaultProjectId()
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.accounts WHERE id=$1 AND owner_user_id=$2`, account, actor))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.issued_account_ids WHERE id=$1`, account))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.projects WHERE id=$1 AND account_id=$2 AND name='default'`, project, account))
	var binding domain.AccessBindingID
	require.NoError(t, w.r.admin.QueryRow(w.ctx, `SELECT b.id FROM kaname.access_bindings b
		JOIN kaname.access_binding_subjects s ON s.binding_id=b.id
		WHERE b.resource_type='account' AND b.resource_id=$1 AND b.role_id=$2
		AND b.deletion_protection AND b.status='ACTIVE' AND s.subject_type='user' AND s.subject_id=$3`,
		account, string(domain.OwnerRoleID), actor).Scan(&binding))
	require.True(t, ledgerHasTuple(t, w.ctx, w.r.runtime, binding, "user:"+actor, "owner", "account:"+account))
	require.True(t, ledgerHasTuple(t, w.ctx, w.r.runtime, binding, "account:"+account, "account", "iam_access_binding:"+string(binding)))
	sevenCRUDFact(t, w, "user:"+actor, "owner", "account:"+account, true)
	sevenCRUDFact(t, w, "cluster:"+domain.ClusterSingletonID, "cluster", "account:"+account, true)
	sevenCRUDFact(t, w, "account:"+account, "account", "project:"+project, true)
	sevenCRUDFact(t, w, "cluster:"+domain.ClusterSingletonID, "cluster", "project:"+project, true)
	w.actor = actor
	sevenCRUDCommitted(t, w, "iam.account.created", "account", "iam.account", account)
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_outbox
		WHERE event_type='iam.account.created' AND event_payload->>'resource_id'=$1 AND event_payload->>'id_source'=$2`, account, source))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.resource_reconcile_outbox
		WHERE object_type='iam.project' AND object_id=$1 AND event_type='mirror.upsert'`, project))
}
