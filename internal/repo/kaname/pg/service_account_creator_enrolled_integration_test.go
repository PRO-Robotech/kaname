// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestServiceAccountCreationEnrolledCreator(t *testing.T) {
	// This bootstrap applies the embedded manifest and its real selector projection.
	w := nativeMutationCreatorWorld(t)
	r, owner := w.r, lifecycleOwner(w.r)
	ownerID := groupCreationOwner(t, r, owner)
	creator := seedSAID(t, r.ctx, r.admin, r.b, "native-creator")
	outsider := seedSAID(t, r.ctx, r.admin, r.b, "native-no-creator-role")
	accountAdmin := seedSAID(t, r.ctx, r.admin, r.a, "native-account-admin")
	reader := groupLifecycleBinding(t, r, r.a, w.member, "sa_creator_conditional_reader", domain.Rule{
		Module: "iam", Resources: []string{"serviceAccount"}, Verbs: []string{"get"},
		MatchLabels: map[string]string{"team": "blue"},
	})

	seatPool, seatName, _ := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(seatPool, nil)
	require.NoError(t, owner.EnrollServiceAccountWriters(r.ctx, seat, kanamepg.WriterEnrollment{
		Bundle: r.bundle, RuntimeRole: r.role, ExecutorRole: seatName,
	}, ""))
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))

	var creatorRole domain.RoleID
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT id FROM kaname.roles
		WHERE name='iam.service_account.creator' AND is_system AND owner_module IS NULL AND live`).Scan(&creatorRole))
	grantRole := func(t *testing.T, ctx context.Context, repo *kanamepg.Repository, role domain.RoleID, subject string) {
		t.Helper()
		writers, err := kanamepg.NewGrantPolicyWriters(ctx, repo, r.bundle)
		require.NoError(t, err)
		grant := bindingapp.NewCreateAccessBindingUseCase(repo, w.ops, w.source).WithBindingDecisions(writers)
		participant, err := kanamepg.NewGroupMembershipParticipant(ctx, repo, r.bundle)
		require.NoError(t, err)
		staged, err := participant.NewBindingStageParticipant(ctx, slog.Default())
		require.NoError(t, err)
		ownerCtx := declarerCtx(ctx, ownerID)
		op, err := grant.Execute(ownerCtx, domain.AccessBinding{
			RoleID: role, ResourceType: "account", ResourceID: r.a, Scope: domain.ScopeAccount,
			Subjects: []domain.Subject{{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(subject)}},
			Target:   domain.AccessTarget{AllInScope: true},
		})
		require.NoError(t, err)
		granted := awaitOperation(t, ctx, w.ops, op.ID)
		require.Nil(t, granted.Error, "%v", granted.Error)
		metadata := new(iamv1.CreateAccessBindingMetadata)
		require.NoError(t, granted.Metadata.UnmarshalTo(metadata))
		require.NoError(t, staged.ReconcileStagedBinding(ownerCtx, domain.AccessBindingID(metadata.GetAccessBindingId()), false, nil))
	}
	grantRole(t, r.ctx, r.repo, creatorRole, creator)

	plans, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	door := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
	method, ok := r.bundle.ContainerVerb("iam.serviceAccount", "create")
	require.True(t, ok)
	accountRef := "account:" + r.a
	creatorRef := "service_account:" + creator
	for _, check := range []struct {
		subject, relation string
		allowed           bool
	}{
		{creatorRef, method.Relation, true},
		{creatorRef, "editor", false},
		{creatorRef, "admin", false},
		{"service_account:" + outsider, method.Relation, false},
	} {
		allowed, err := door.Check(r.ctx, check.subject, check.relation, accountRef)
		require.NoError(t, err)
		require.Equal(t, check.allowed, allowed, "%s on %s", check.relation, accountRef)
	}
	require.Equal(t, domain.AccessBindingStatusActive, bindingRow(t, r, reader).Status)

	run := func(t *testing.T, ctx context.Context, repo *kanamepg.Repository, command saapp.ServiceAccountCreateCommand, name string) {
		t.Helper()
		participants, err := kanamepg.NewResourceObjectParticipant(ctx, repo, r.bundle)
		require.NoError(t, err)
		reconciler, err := participants.NewObjectReconciler(slog.Default())
		require.NoError(t, err)
		create := saapp.NewCreateServiceAccountUseCase(repo, w.ops).
			WithServiceAccountCreateCommand(command).WithObjectReconciler(reconciler)
		handler := saapp.NewHandler(create, nil, nil, nil, nil, nil, nil)
		call := func(t *testing.T, actor, label string) (*operations.Operation, string) {
			t.Helper()
			caller := operations.WithPrincipal(ctx, operations.Principal{Type: "service_account", ID: actor})
			op, err := handler.Create(caller, &iamv1.CreateServiceAccountRequest{
				AccountId: r.a, Name: name, Labels: map[string]string{"team": label},
			})
			require.NoError(t, err)
			done := awaitOperation(t, ctx, w.ops, op.GetId())
			require.Equal(t, actor, done.Principal.ID)
			require.Equal(t, "service_account", done.Principal.Type)
			metadata := new(iamv1.CreateServiceAccountMetadata)
			require.NoError(t, done.Metadata.UnmarshalTo(metadata))
			require.Equal(t, r.a, metadata.GetAccountId())
			require.NotEmpty(t, metadata.GetServiceAccountId())
			return done, metadata.GetServiceAccountId()
		}
		t.Run("wrong-creator", func(t *testing.T) {
			done, id := call(t, outsider, "green")
			require.NotNil(t, done.Error)
			require.Equal(t, int32(codes.PermissionDenied), done.Error.GetCode(), done.Error.GetMessage())
			require.Nil(t, done.Response)
			requireNoServiceAccountCreationEffects(t, r, id)
		})
		t.Run("forged-creator", func(t *testing.T) {
			actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(creator)}
			caller := operations.WithPrincipal(ctx, operations.Principal{Type: string(actor.Type), ID: string(actor.ID)})
			candidate := domain.ServiceAccount{
				ID: domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount)), AccountID: domain.AccountID(r.a),
				Name: domain.SvcAccountName(name), Labels: domain.Labels{"team": "green"},
				AccessLabels: domain.Labels{}, Enabled: true,
				CreatedBy: domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(outsider)},
			}
			_, err := command.CreateServiceAccount(caller, candidate, actor)
			require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
			requireNoServiceAccountCreationEffects(t, r, string(candidate.ID))
		})
		t.Run("uncovered-reader", func(t *testing.T) {
			done, id := call(t, creator, "blue")
			require.NotNil(t, done.Error)
			require.Equal(t, int32(codes.PermissionDenied), done.Error.GetCode())
			require.Equal(t, "Grant authority denied", done.Error.GetMessage())
			require.Nil(t, done.Response)
			requireNoServiceAccountCreationEffects(t, r, id)
		})
		t.Run("ordinary-creator", func(t *testing.T) {
			done, id := call(t, creator, "green")
			require.Nil(t, done.Error, "%v", done.Error)
			result := new(iamv1.ServiceAccount)
			require.NoError(t, done.Response.UnmarshalTo(result))
			require.Equal(t, id, result.GetId())
			require.Equal(t, r.a, result.GetAccountId())
			require.Equal(t, name, result.GetName())
			require.True(t, result.GetEnabled())
			require.Equal(t, map[string]string{"team": "green"}, result.GetLabels())
			var recordedCreator, recordedType string
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT created_by_id,created_by_type
				FROM kaname.service_accounts WHERE id=$1`, id).Scan(&recordedCreator, &recordedType))
			require.Equal(t, creator, recordedCreator)
			require.Equal(t, "service_account", recordedType)
			for _, verb := range []string{"v_get", "v_list", "v_update", "v_delete"} {
				allowed, err := door.Check(ctx, creatorRef, verb, "iam_service_account:"+id)
				require.NoError(t, err)
				require.True(t, allowed, "creator's own %s", verb)
			}
		})
	}

	t.Run("gen1", func(t *testing.T) {
		writer, err := kanamepg.NewStagedServiceAccountCreation(r.ctx, r.repo, seat, r.bundle)
		require.NoError(t, err)
		require.NotNil(t, writer)
		run(t, r.ctx, r.repo, writer, "creator-gen1")
	})
	t.Run("full", func(t *testing.T) {
		require.NoError(t, owner.CloseAuthorityBundle(r.ctx))
		full, contract := fullContractActivate(t, r)
		roles := groupCreationRoleWriters(t, r, full, seatPool)
		writer, err := roles.InstalledServiceAccountCreation(r.ctx)
		require.NoError(t, err)
		require.NotNil(t, writer)
		ctx := contract.Context(r.ctx)
		run(t, ctx, full, writer, "creator-full")
		t.Run("discretionary-admin", func(t *testing.T) {
			grantRole(t, ctx, full, domain.ClusterAdminRoleID, accountAdmin)
			allowed, err := door.Check(ctx, "service_account:"+accountAdmin, "admin", accountRef)
			require.NoError(t, err)
			require.True(t, allowed)
			actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(creator)}
			caller := operations.WithPrincipal(ctx, operations.Principal{Type: string(actor.Type), ID: string(actor.ID)})
			candidate := domain.ServiceAccount{
				ID: domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount)), AccountID: domain.AccountID(r.a),
				Name: "creator-with-discretionary-admin", Labels: domain.Labels{"team": "green"},
				AccessLabels: domain.Labels{}, Enabled: true, CreatedBy: actor,
			}
			_, err = writer.CreateServiceAccount(caller, candidate, actor)
			require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
			require.ErrorContains(t, err, "Grant authority denied")
			requireNoServiceAccountCreationEffects(t, r, string(candidate.ID))
		})
	})
}
