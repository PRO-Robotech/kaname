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
	"google.golang.org/protobuf/proto"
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

			ops := operations.NewRepo(r.runtime, "kaname")
			useCase := accountapp.NewCreateAccountUseCase(r.repo, ops).
				WithRelationStore(door, nil).
				WithAccountCreationCommand(command)
			get := accountapp.NewGetAccountUseCase(r.repo).WithRelationStore(door)
			handler := accountapp.NewHandler(useCase, nil, nil, get, nil)
			labelKey := string(keys[1])
			// The admin's account admission quota is shared across both phases.
			protectedReq := &iamv1.CreateAccountRequest{
				Name: phase + "-public-protected-account", Labels: map[string]string{labelKey: "ordinary"},
				AccessLabels: map[string]string{labelKey: matched},
			}
			idSource := "generated"
			if phase == "active" {
				protectedReq.Id = ids.NewID(domain.PrefixAccount)
				idSource = "supplied"
			}
			operation, err := handler.Create(declarerCtx(ctx, admin), protectedReq)
			require.NoError(t, err)
			require.NotEmpty(t, operation.GetId())
			done := awaitOperation(t, ctx, ops, operation.GetId())
			require.Nil(t, done.Error)
			require.NotNil(t, done.Response)
			meta := accountCreateGrantMetadata(t, done)
			var created iamv1.Account
			require.NoError(t, done.Response.UnmarshalTo(&created))
			accountID := created.GetId()
			require.Equal(t, meta.GetAccountId(), accountID)
			require.True(t, ids.IsValid(accountID, domain.PrefixAccount))
			if protectedReq.GetId() != "" {
				require.Equal(t, protectedReq.GetId(), accountID)
			}
			require.NotEmpty(t, meta.GetDefaultProjectId())
			require.Equal(t, admin, created.GetOwnerUserId())
			require.Equal(t, protectedReq.GetName(), created.GetName())
			require.Equal(t, protectedReq.GetLabels(), created.GetLabels())
			require.Equal(t, protectedReq.GetAccessLabels(), created.GetAccessLabels())
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.accounts a
				JOIN ONLY kaname.projects p ON p.account_id=a.id AND p.id=$2 AND p.name='default'
					AND p.created_at=a.created_at AND p.xmin=a.xmin
				JOIN ONLY kaname.access_bindings b ON b.resource_type='account' AND b.resource_id=a.id
					AND b.role_id=$7 AND b.deletion_protection AND b.status='ACTIVE' AND b.xmin=a.xmin
				JOIN ONLY kaname.access_binding_subjects s ON s.binding_id=b.id AND s.resource_type=b.resource_type
					AND s.resource_id=b.resource_id AND s.subject_type='user' AND s.subject_id=$3 AND s.xmin=a.xmin
				JOIN ONLY kaname.audit_outbox e ON e.event_type='iam.account.created' AND e.tenant_account_id=a.id
					AND e.event_payload->>'resource_id'=a.id AND e.event_payload->>'actor'=$3 AND e.event_payload->>'id_source'=$6
					AND e.event_payload->'access_labels'=a.access_labels AND e.xmin=a.xmin
				JOIN ONLY kaname.resource_reconcile_outbox q ON q.event_type='mirror.upsert'
					AND q.object_type='iam.account' AND q.object_id=a.id AND q.xmin=a.xmin
				WHERE a.id=$1 AND a.owner_user_id=$3 AND a.labels=$4::jsonb AND a.access_labels=$5::jsonb`,
				accountID, meta.GetDefaultProjectId(), admin, protectedReq.GetLabels(), protectedReq.GetAccessLabels(), idSource, domain.OwnerRoleID))
			rd, err := r.repo.Reader(ctx)
			require.NoError(t, err)
			read, err := rd.Accounts().Get(ctx, domain.AccountID(accountID))
			require.NoError(t, rd.Rollback(ctx))
			require.NoError(t, err)
			require.Equal(t, accountID, string(read.ID))
			require.Equal(t, created.GetOwnerUserId(), string(read.OwnerUserID))
			require.Equal(t, created.GetName(), string(read.Name))
			require.Equal(t, domain.Labels{keys[1]: "ordinary"}, read.Labels)
			require.Equal(t, domain.Labels{keys[1]: matched}, read.AccessLabels)
			require.NotNil(t, created.GetCreatedAt())
			require.True(t, created.GetCreatedAt().AsTime().Equal(read.CreatedAt.Truncate(time.Second)))

			engine := bindingStageEngine(t, r, nil)
			for _, reader := range readers {
				require.NoError(t, engine.ReconcileBinding(ctx, reader))
			}
			allowed, err := door.Check(ctx, "user:"+holder, "v_get", "account:"+string(ordinary.ID))
			require.NoError(t, err)
			require.False(t, allowed)
			allowed, err = door.Check(ctx, "user:"+holder, "v_get", "account:"+accountID)
			require.NoError(t, err)
			require.True(t, allowed)
			publicRead, err := handler.Get(declarerCtx(ctx, holder), &iamv1.GetAccountRequest{AccountId: accountID})
			require.NoError(t, err)
			require.True(t, proto.Equal(&created, publicRead))
		})
	}
}
