// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestPublicServiceAccountEnableRequiresGrantForInstalledRegistrationWriter(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	editor := bindingPublicOwner(t, r)
	var issuer, serviceAccountTenant string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, r.b).Scan(&issuer))
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT name FROM kaname.accounts WHERE id=$1`, r.a).Scan(&serviceAccountTenant))

	const assignmentID = "state-restore-registry"
	const module = "registry"
	saID := authzguard.ServiceAccountIDForService(module)
	require.NoError(t, kanamepg.NewModuleSeedWriteRepo(r.admin).RunInWriteTx(r.ctx, func(ctx context.Context, w moduleseed.Writer) error {
		_, err := w.UpsertServiceAccount(ctx, serviceAccountTenant, "kacho-registry", "registration writer state restoration")
		return err
	}))
	roster, err := moduleidentity.Parse([]string{"modules/kacho-registry=module-writer"})
	require.NoError(t, err)
	require.NoError(t, seed.ApplyRegistrationAccountWriters(r.ctx, kanamepg.NewRegistrationAccountWriterStore(r.admin), roster,
		seed.RegistrationWriterPlan{Assignments: []domain.RegistrationAccountWriter{
			{AssignmentID: assignmentID, AccountID: r.b, Module: module},
		}}))
	assignment := func(t *testing.T) (domain.AccessBindingID, string) {
		t.Helper()
		var binding domain.AccessBindingID
		var state string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT binding_id,to_jsonb(a)::text FROM kaname.registration_account_writer_assignment a
 WHERE assignment_id=$1 AND account_id=$2 AND module=$3 AND removed_at IS NULL`, assignmentID, r.b, module).Scan(&binding, &state))
		return binding, state
	}
	binding, assignmentBefore := assignment(t)
	installed := bindingRow(t, r, binding)
	require.Equal(t, r.b, installed.ResourceID)
	require.Equal(t, domain.ResourceType("account"), installed.ResourceType)
	require.Equal(t, domain.AccessBindingStatusActive, installed.Status)
	require.Equal(t, authzguard.RelationWriteRelation, installed.GrantedRelation)
	require.True(t, installed.System)
	require.True(t, installed.DeletionProtection)
	require.Empty(t, installed.RoleID)
	require.Equal(t, []domain.Subject{{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(saID)}}, installed.Subjects)

	// The editor owns the service account's tenant. The issuer owns the separate
	// installation tenant and holds the service account's method permission.
	seedMembership(t, r.ctx, r.admin, domain.UserID(issuer), domain.AccountID(r.a), "ACTIVE")
	foreignProject := seedProject(t, r.ctx, owner, domain.AccountID(r.a), "state-restore-foreign")
	setup, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(setup)
	require.NoError(t, setup.EmitFGARelationWrite(r.ctx, []service.RelationTuple{
		{User: "user:" + editor, Relation: "owner", Object: "account:" + r.a},
		{User: "user:" + issuer, Relation: "owner", Object: "account:" + r.b},
		{User: "account:" + r.a, Relation: "account", Object: "iam_service_account:" + saID},
	}))
	seedResourceParticipantStructuralFacts(t, r.ctx, setup, registrationscene.Scene{
		Account: r.a, Project: string(foreignProject.ID),
	})
	require.NoError(t, setup.Commit(r.ctx))
	rule := domain.Rule{Module: "iam", Resources: []string{"serviceAccount"}, Verbs: []string{"update"}}
	source := rolePolicyCatalog(t, r)
	reconciler := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, source), slog.Default(), source)
	for _, actor := range []struct{ id, role string }{{editor, "state_installation_editor"}, {issuer, "state_installation_issuer"}} {
		grant := groupLifecycleBinding(t, r, r.a, actor.id, actor.role, rule)
		require.NoError(t, reconciler.ReconcileBinding(r.ctx, grant))
	}
	installedProject := seedProject(t, r.ctx, owner, domain.AccountID(r.b), "state-restore-installed")
	// RegisterResource adds inherited access for a new project pointer. Give the
	// module the ordinary Grant only in the account that installed the writer.
	seedResourceParticipantGrant(t, r, registrationscene.Scene{
		Account: r.b, Project: string(installedProject.ID),
	}, source, module, domain.ScopeAccount)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	grantPool, _, _ := roleActorFiniteLogin(t, r)
	grantRepo := kanamepg.New(grantPool, nil)

	door := delegationNativeDoor{r}
	ops := operations.NewRepo(r.runtime, "kaname")
	sa := domain.ServiceAccount{ID: domain.ServiceAccountID(saID), AccountID: domain.AccountID(r.a)}
	world := saStateWorld{r: r, sa: sa, ops: ops}
	gate := authzguard.NewRelationWriteGate(door).WithModuleRoster(roster)
	assertNative := func(t *testing.T, actor, relation, object string, want bool) {
		t.Helper()
		allowed, err := door.Check(r.ctx, "user:"+actor, relation, object)
		require.NoError(t, err)
		require.Equal(t, want, allowed, "%s %s %s", actor, relation, object)
	}
	run := func(t *testing.T, ctx context.Context, repo *kanamepg.Repository, bundle *granteffect.Bundle,
		factory *kanamepg.ServiceAccountStateWriters, grantContract *kanamepg.FullWriterContract) {
		t.Helper()
		assertNative(t, editor, "v_update", "iam_service_account:"+saID, true)
		assertNative(t, issuer, "v_update", "iam_service_account:"+saID, true)
		assertNative(t, editor, "admin", "account:"+r.a, true)
		assertNative(t, editor, "admin", "account:"+r.b, false)
		assertNative(t, issuer, "admin", "account:"+r.b, true)

		runner, err := kanamepg.NewResourceDecisionRunner(ctx, repo, bundle, gate)
		require.NoError(t, err)
		if grantContract == nil {
			runner, err = runner.WithGen1PublicationExecutor(ctx, grantRepo)
			require.NoError(t, err)
		} else {
			seat, err := grantRepo.WithFullWriterContract(grantContract)
			require.NoError(t, err)
			policy, err := kanamepg.NewRolePolicyWriters(ctx, repo, seat, bundle)
			require.NoError(t, err)
			runner, err = runner.WithInstalledFirstRegistration(ctx, policy)
			require.NoError(t, err)
			require.True(t, runner.CanRegisterInitialAccessLabels(), "FULL first-registration writer is installed")
			runner, err = runner.WithFullPublicationExecutor(ctx, policy)
			require.NoError(t, err)
		}
		moduleCtx := grpcsrv.WithCertIdentityIn(ctx, grpcsrv.NewTrustDomain("kacho.cloud"), "spiffe://kacho.cloud/ns/modules/sa/kacho-registry", true)
		register := func(project domain.Project, want codes.Code) {
			t.Helper()
			projectID, accountID := string(project.ID), string(project.AccountID)
			objectID := ids.NewID(ids.PrefixRegistry)
			result, err := runner.RunResourceDecision(moduleCtx, kaname.ResourceDecisionIntent{
				Action: kaname.ResourceDecisionRegister,
				Tuple:  outboxtypes.RelationTuple{User: "project:" + projectID, Relation: "project", Object: "registry_registry:" + objectID},
				Mirror: outboxtypes.ResourceMirrorRow{ObjectType: "registry_registry", ObjectID: objectID,
					ParentProjectID: projectID, ParentAccountID: accountID, ParentChain: []string{"project:" + projectID, "account:" + accountID},
					SourceVersion: time.Now().UTC()},
			})
			if want == codes.OK {
				resourcePublicRequireNoError(t, err)
				require.True(t, result.Changed)
				require.Equal(t, "registry.registries", result.CatalogType)
				return
			}
			require.Equal(t, want, status.Code(err), "%s", resourcePublicErrorDetails(err))
			require.Equal(t, kaname.ResourceDecisionResult{}, result)
		}

		handler := saapp.NewHandler(nil, nil, nil, nil, nil,
			saapp.NewDisableServiceAccountUseCase(repo, ops).WithServiceAccountStateWriter(factory),
			saapp.NewEnableServiceAccountUseCase(repo, ops).WithServiceAccountStateWriter(factory))
		register(installedProject, codes.OK)
		disable, err := handler.Disable(declarerCtx(ctx, editor), &iamv1.DisableServiceAccountRequest{ServiceAccountId: saID})
		require.NoError(t, err)
		require.Nil(t, awaitOperation(t, ctx, ops, disable.GetId()).Error)
		require.False(t, saStateEnabled(t, world))
		var cutoff string
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT to_jsonb(c)::text FROM kaname.minted_token_revocations c WHERE subject=$1`, saID).Scan(&cutoff))
		register(installedProject, codes.PermissionDenied)

		enableAuditCount := func() int {
			t.Helper()
			var count int
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(*) FROM kaname.audit_outbox
 WHERE event_type='iam.service_account.enabled' AND event_payload->>'resource_id'=$1
   AND event_payload->>'actor'=$2 AND event_payload->>'account_id'=$3
   AND event_payload->>'enabled'='true'`, saID, issuer, r.a).Scan(&count))
			return count
		}
		beforeAudits := enableAuditCount()
		before := saWholeSnapshot(t, world)
		request := &iamv1.EnableServiceAccountRequest{ServiceAccountId: saID}
		denied, err := handler.Enable(declarerCtx(ctx, editor), request)
		require.NoError(t, err)
		failed := awaitOperation(t, ctx, ops, denied.GetId())
		require.Equal(t, editor, failed.CreatedBy)
		require.NotNil(t, failed.Error)
		require.EqualValues(t, codes.PermissionDenied, failed.Error.Code, failed.Error.Message)
		require.Contains(t, strings.ToLower(failed.Error.Message), "grant")
		require.Nil(t, failed.Response)
		require.Equal(t, before, saWholeSnapshot(t, world), "denial preserves state, cutoff, audit, journals, and authority")
		_, afterDenial := assignment(t)
		require.Equal(t, assignmentBefore, afterDenial)
		register(installedProject, codes.PermissionDenied)

		approved, err := handler.Enable(declarerCtx(ctx, issuer), request)
		require.NoError(t, err)
		done := awaitOperation(t, ctx, ops, approved.GetId())
		require.Equal(t, issuer, done.CreatedBy)
		require.Nil(t, done.Error)
		var metadata iamv1.EnableServiceAccountMetadata
		require.NoError(t, done.Metadata.UnmarshalTo(&metadata))
		require.Equal(t, saID, metadata.GetServiceAccountId())
		require.Equal(t, r.a, metadata.GetAccountId())
		var response iamv1.ServiceAccount
		require.NoError(t, done.Response.UnmarshalTo(&response))
		require.Equal(t, saID, response.GetId())
		require.True(t, response.GetEnabled())
		require.True(t, saStateEnabled(t, world))
		var retainedCutoff string
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT to_jsonb(c)::text FROM kaname.minted_token_revocations c WHERE subject=$1`, saID).Scan(&retainedCutoff))
		require.Equal(t, cutoff, retainedCutoff)
		require.Equal(t, beforeAudits+1, enableAuditCount())
		require.Equal(t, installed, bindingRow(t, r, binding))
		_, afterApproval := assignment(t)
		require.Equal(t, assignmentBefore, afterApproval)
		register(installedProject, codes.OK)
		register(foreignProject, codes.PermissionDenied)
	}
	runGen1 := func(t *testing.T, phase, enforcement string) {
		t.Helper()
		lifecycleState(t, r, phase, enforcement)
		bundle, err := r.repo.LoadAuthorityBundle(r.ctx, r.bundle.ModelSource())
		require.NoError(t, err)
		metadata, err := kanamepg.NewStagedMetadataMutationWriters(r.ctx, r.repo, bundle)
		require.NoError(t, err)
		factory, err := metadata.WithInstalledServiceAccountState(r.ctx)
		require.NoError(t, err)
		run(t, r.ctx, r.repo, bundle, factory, nil)
	}
	t.Run("prepared", func(t *testing.T) { runGen1(t, "prepared", "compatibility") })
	t.Run("active", func(t *testing.T) {
		require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		runGen1(t, "active", "strict")
	})
	t.Run("full", func(t *testing.T) {
		require.NoError(t, owner.CloseAuthorityBundle(r.ctx))
		full, contract := fullContractActivate(t, r)
		factory, err := kanamepg.NewServiceAccountStateWriters(r.ctx, full, r.bundle)
		require.NoError(t, err)
		ctx := contract.Context(r.ctx)
		grantContract, err := kanamepg.NewFullWriterContract(ctx, grantRepo, r.bundle)
		require.NoError(t, err)
		run(t, ctx, full, r.bundle, factory, grantContract)
	})
	t.Run("published", func(t *testing.T) {
		publication, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
		require.NoError(t, err)
		contract, err := kanamepg.NewPublishedFullWriterContract(r.ctx, r.repo, publication)
		require.NoError(t, err)
		full, err := r.repo.WithFullWriterContract(contract)
		require.NoError(t, err)
		factory, err := kanamepg.NewServiceAccountStateWriters(r.ctx, full, publication.Bundle)
		require.NoError(t, err)
		ctx := contract.Context(r.ctx)
		grantContract, err := kanamepg.NewPublishedFullWriterContract(ctx, grantRepo, publication)
		require.NoError(t, err)
		run(t, ctx, full, publication.Bundle, factory, grantContract)
	})
}
