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
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestStagedAccountCreateProtectedApplyAndGrant(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	caller := seedMemberUser(t, r.ctx, r.admin, r.a, "protected-account-caller")
	admin := seedMemberUser(t, r.ctx, r.admin, r.a, "protected-account-admin")
	holder := seedMemberUser(t, r.ctx, r.admin, r.b, "protected-account-holder")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`,
		[]string{caller, admin, holder})
	require.NoError(t, err)
	require.NoError(t, pgx.BeginFunc(r.ctx, r.admin, func(tx pgx.Tx) error {
		if _, _, err := kanamepg.NewClusterAdminGrantWriter(r.admin).Grant(r.ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(admin), admin); err != nil {
			return err
		}
		return kanamepg.NewFGAOutboxEmitter().EmitWriteTx(r.ctx, tx, fgaTuplesGrantSystemAdmin(admin))
	}))

	const matched = "managed"
	const alternative = "private"
	keys := [2]domain.LabelKey{"caller-cohort", "admin-cohort"}
	users := [2]string{caller, admin}
	var definitions [2]kanamepg.AccessLabelDeclarationResult
	var readers [2]domain.AccessBindingID
	cluster := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	for i, key := range keys {
		definitions[i], err = owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
			Cluster: true, Module: "iam", Resource: "account", Key: string(key), Values: []string{matched, alternative},
		})
		require.NoError(t, err)
		readers[i] = scopedGroupLifecycleBinding(t, r, cluster, holder, "protected-account-reader-"+string(key),
			domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"},
				MatchAccessLabels: map[string]string{string(key): matched}})
	}

	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seatPool, seatName, _ := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(seatPool, nil)
	require.NoError(t, pgx.BeginFunc(r.ctx, r.admin, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
			return err
		}
		_, err := tx.Exec(r.ctx, `SELECT kaname.authority_account_create_install_v1($1::regrole,$2::regrole)`, r.role, seatName)
		return err
	}))
	for i, def := range definitions {
		issued, err := owner.IssueInitialStagedClusterAccessLabelApply(r.ctx, kanamepg.InitialClusterAccessLabelApply{
			Recipient: domain.UserID(users[i]), DefinitionID: domain.AccessLabelDefinitionID(def.ID), ExpectedRevision: def.Revision,
		}, r.bundle)
		require.NoError(t, err)
		require.NotEmpty(t, issued.BindingID)
	}
	_, err = r.runtime.Exec(r.ctx, `SELECT kaname.authority_account_create_apply_protected_v1(clock_timestamp(),100000,4096)`)
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = seatPool.Exec(r.ctx, `SELECT kaname.authority_account_create_apply_protected_v1(clock_timestamp(),100000,4096)`)
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = r.runtime.Exec(r.ctx, `INSERT INTO kaname.accounts(id,name,owner_user_id,access_labels)
		VALUES($1,'unsigned-protected-account',$2,jsonb_build_object($3::text,'managed'))`,
		ids.NewID(domain.PrefixAccount), admin, keys[1])
	requireAccessDefinitionSQLState(t, err, "42501")

	plans, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	door := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
	for _, phase := range []string{"prepared", "active"} {
		t.Run(phase, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), time.Minute)
			defer cancel()
			r := r
			r.ctx = ctx
			if phase == "active" {
				require.NoError(t, owner.ActivateAuthorityBundle(ctx, r.bundle))
			}
			var actualPhase string
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT phase FROM ONLY kaname.authority_semantic_identity WHERE singleton`).Scan(&actualPhase))
			require.Equal(t, phase, actualPhase)
			w := sevenCRUDPublicWorld{r: r, ctx: ctx}
			command, err := kanamepg.NewStagedAccountCreation(ctx, r.repo, seat, r.bundle)
			require.NoError(t, err)
			require.NotNil(t, command)

			request := func(actor, suffix string, key domain.LabelKey, value domain.LabelVal, protected, supplied bool) kaname.AccountCreateAuthority {
				account := domain.Account{OwnerUserID: domain.UserID(actor), Name: domain.AccountName(phase + "-account-" + suffix),
					Labels: domain.Labels{key: matched}}
				if protected {
					account.Labels[key] = "ordinary"
					account.AccessLabels = domain.Labels{key: value}
				}
				if supplied {
					account.ID = domain.AccountID(ids.NewID(domain.PrefixAccount))
				}
				request := kaname.NewAccountCreateAuthority(account)
				request.DefaultProjectID = domain.ProjectID(ids.NewID(domain.PrefixProject))
				request.OwnerBindingID = domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding))
				return request
			}
			create := func(request kaname.AccountCreateAuthority) (domain.Account, error) {
				actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(request.Account.OwnerUserID)}
				return command.CreateAccount(declarerCtx(ctx, string(actor.ID)), request, actor)
			}
			refuse := func(request kaname.AccountCreateAuthority, message string) {
				t.Helper()
				before := accountCreationGrantSnapshot(t, w)
				_, err := create(request)
				require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
				require.ErrorContains(t, err, message)
				require.Equal(t, before, accountCreationGrantSnapshot(t, w))
			}

			refuse(request(caller, "grant-refused", keys[0], matched, true, false), "Grant authority denied")
			refuse(request(admin, "apply-refused", keys[0], matched, true, false), "Apply access label authority denied")
			refuse(request(caller, "id-refused", keys[0], alternative, true, true), "CRUD authority denied")

			ordinaryReq := request(caller, "ordinary", keys[0], matched, false, false)
			ordinary, err := create(ordinaryReq)
			require.NoError(t, err)
			require.Equal(t, ordinaryReq.Account.Labels, ordinary.Labels)
			require.Empty(t, ordinary.AccessLabels)
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.audit_outbox
				WHERE event_type='iam.account.created' AND event_payload->>'resource_id'=$1 AND NOT (event_payload ? 'access_labels')`, ordinary.ID))
			require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox
				WHERE event_type='mirror.upsert' AND object_type='iam.account' AND object_id=$1`, ordinary.ID))

			protectedReq := request(admin, "protected", keys[1], matched, true, phase == "active")
			created, err := create(protectedReq)
			require.NoError(t, err)
			require.Equal(t, protectedReq.Account.ID, created.ID)
			require.Equal(t, protectedReq.Account.Labels, created.Labels)
			require.Equal(t, protectedReq.Account.AccessLabels, created.AccessLabels)
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.accounts a
				JOIN ONLY kaname.projects p ON p.account_id=a.id AND p.id=$2 AND p.name='default' AND p.xmin=a.xmin
				JOIN ONLY kaname.access_bindings b ON b.resource_type='account' AND b.resource_id=a.id AND b.id=$3
					AND b.role_id=$8 AND b.deletion_protection AND b.status='ACTIVE' AND b.xmin=a.xmin
				JOIN ONLY kaname.audit_outbox e ON e.event_type='iam.account.created' AND e.tenant_account_id=a.id
					AND e.event_payload->>'resource_id'=a.id AND e.event_payload->>'actor'=$4 AND e.event_payload->>'id_source'=$7
					AND e.event_payload->'access_labels'=a.access_labels AND e.xmin=a.xmin
				JOIN ONLY kaname.resource_reconcile_outbox q ON q.event_type='mirror.upsert'
					AND q.object_type='iam.account' AND q.object_id=a.id AND q.xmin=a.xmin
				WHERE a.id=$1 AND a.owner_user_id=$4 AND a.labels=$5::jsonb AND a.access_labels=$6::jsonb`,
				created.ID, protectedReq.DefaultProjectID, protectedReq.OwnerBindingID, admin,
				created.Labels, created.AccessLabels, protectedReq.IDSource, domain.OwnerRoleID))
			rd, err := r.repo.Reader(ctx)
			require.NoError(t, err)
			read, err := rd.Accounts().Get(ctx, created.ID)
			require.NoError(t, rd.Rollback(ctx))
			require.NoError(t, err)
			require.Equal(t, created.ID, read.ID)
			require.Equal(t, created.OwnerUserID, read.OwnerUserID)
			require.Equal(t, created.Name, read.Name)
			require.Equal(t, created.Labels, read.Labels)
			require.Equal(t, created.AccessLabels, read.AccessLabels)
			require.True(t, created.CreatedAt.Equal(read.CreatedAt))

			ops := operations.NewRepo(r.runtime, "kaname")
			useCase := accountapp.NewCreateAccountUseCase(r.repo, ops).
				WithRelationStore(door, nil).
				WithAccountCreationCommand(command)
			get := accountapp.NewGetAccountUseCase(r.repo).WithRelationStore(door)
			handler := accountapp.NewHandler(useCase, nil, nil, get, nil)
			labelKey := string(keys[1])
			operation, err := handler.Create(declarerCtx(ctx, admin), &iamv1.CreateAccountRequest{
				Name: phase + "-public-protected-account", Labels: map[string]string{labelKey: "ordinary"},
				AccessLabels: map[string]string{labelKey: matched},
			})
			require.NoError(t, err)
			require.NotNil(t, operation)
			done := awaitOperation(t, ctx, ops, operation.GetId())
			require.Nil(t, done.Error)
			require.NotNil(t, done.Response)
			var publicAccount iamv1.Account
			require.NoError(t, done.Response.UnmarshalTo(&publicAccount))
			require.Equal(t, map[string]string{labelKey: "ordinary"}, publicAccount.GetLabels())
			require.Equal(t, map[string]string{labelKey: matched}, publicAccount.GetAccessLabels())

			engine := bindingStageEngine(t, r, nil)
			for _, reader := range readers {
				require.NoError(t, engine.ReconcileBinding(ctx, reader))
			}
			allowed, err := door.Check(ctx, "user:"+holder, "v_get", "account:"+string(ordinary.ID))
			require.NoError(t, err)
			require.False(t, allowed)
			allowed, err = door.Check(ctx, "user:"+holder, "v_get", "account:"+string(created.ID))
			require.NoError(t, err)
			require.True(t, allowed)
			publicRead, err := handler.Get(declarerCtx(ctx, holder), &iamv1.GetAccountRequest{AccountId: publicAccount.GetId()})
			require.NoError(t, err)
			require.Equal(t, publicAccount.GetLabels(), publicRead.GetLabels())
			require.Equal(t, publicAccount.GetAccessLabels(), publicRead.GetAccessLabels())
		})
	}
}
