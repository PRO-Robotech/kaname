// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestModuleRegistrationListRequiresCurrentWriterAndLiveScope(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	project := func(account, name string) string {
		return string(seedProject(t, r.ctx, owner, domain.AccountID(account), name).ID)
	}
	p := project(r.b, "list-one")
	adjacent := project(r.b, "list-two")
	foreign := project(r.a, "list-foreign")
	var tenant string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT name FROM kaname.accounts WHERE id=$1`, r.a).Scan(&tenant))
	var entries []string
	var plan seed.RegistrationWriterPlan
	for _, svc := range []string{"registry", "vpc"} {
		name := moduleidentity.AccountPrefix + svc
		require.NoError(t, kanamepg.NewModuleSeedWriteRepo(r.admin).RunInWriteTx(r.ctx, func(ctx context.Context, w moduleseed.Writer) error {
			_, err := w.UpsertServiceAccount(ctx, tenant, name, "registration reader")
			return err
		}))
		entries = append(entries, "apps/"+name+"=module-writer")
		plan.Assignments = append(plan.Assignments, domain.RegistrationAccountWriter{AssignmentID: "reader-" + svc, AccountID: r.b, Module: svc})
	}
	// A grant to enroll specific types does not entitle the service to
	// enumerate an entire project, even in the exact assigned project.
	plan.Assignments = append(plan.Assignments, domain.RegistrationAccountWriter{
		AssignmentID: "reader-finite", AccountID: r.a, Module: "registry",
		InitialRegistrationScopes: []domain.RegistrationInitialScope{{
			ProjectID: foreign, ResourceTypes: []string{"registry.registries"},
		}},
	})
	roster, err := moduleidentity.Parse(entries)
	require.NoError(t, err)
	require.NoError(t, seed.ApplyRegistrationAccountWriters(r.ctx, kanamepg.NewRegistrationAccountWriterStore(r.admin), roster, plan))
	add := func(kind, dotted, id, scope, mirrorProject string) {
		t.Helper()
		if mirrorProject != "" {
			_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.resource_mirror(object_type,object_id,parent_project_id,parent_account_id)
   VALUES($1,$2,$3,$4)`, dotted, id, mirrorProject, r.b)
			require.NoError(t, err)
		}
		if scope != "" {
			_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.resource_registration_scope(object_type,object_id,project_id,account_id)
   VALUES($1,$2,$3,$4)`, kind, id, scope, r.b)
			require.NoError(t, err)
		}
	}
	add("registry_registry", "registry.registries", "same", p, p)
	add("registry_repository", "registry.repositories", "same", p, p)
	add("registry_repository", "registry.repositories", "third", p, p)
	add("registry_repository", "registry.repositories", "absent", p, "")
	add("registry_repository", "registry.repositories", "moved", p, adjacent)
	add("registry_repository", "registry.repositories", "adjacent", adjacent, adjacent)
	add("registry_repository", "registry.repositories", "unconfirmed", "", p)
	add("vpc_network", "vpc.network", "same", p, p)
	editor := bindingPublicOwner(t, r)
	sa := authzguard.ServiceAccountIDForService("registry")
	setup, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(setup)
	require.NoError(t, setup.EmitFGARelationWrite(r.ctx, []service.RelationTuple{
		{User: "user:" + editor, Relation: "owner", Object: "account:" + r.a},
		{User: "account:" + r.a, Relation: "account", Object: "iam_service_account:" + sa},
	}))
	require.NoError(t, setup.Commit(r.ctx))
	source := rolePolicyCatalog(t, r)
	reconciler := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, source), slog.Default(), source)
	grant := groupLifecycleBinding(t, r, r.a, editor, "registration_reader_editor", domain.Rule{Module: "iam", Resources: []string{"serviceAccount"}, Verbs: []string{"update"}})
	require.NoError(t, reconciler.ReconcileBinding(r.ctx, grant))
	fullContractActivate(t, r)
	head, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
	require.NoError(t, err)
	active, err := kanamepg.NewCatalogRepo(r.runtime).LoadActivePublication(r.ctx)
	require.NoError(t, err)
	ctx, err := authzsnapshot.WithContext(r.ctx, &active)
	require.NoError(t, err)
	q := kaname.RegistrationListQuery{Service: "registry", Module: "registry", ProjectID: p, Limit: 1}
	var after kaname.RegistrationListQuery
	for _, limit := range []int{1, 2, 200} {
		current := q
		current.Limit = limit
		var got []kaname.RegistrationTarget
		for {
			page, err := r.repo.ListModuleRegistrations(ctx, current)
			require.NoError(t, err)
			require.Equal(t, r.b, page.AccountID)
			require.LessOrEqual(t, len(page.Items), limit)
			got = append(got, page.Items...)
			require.LessOrEqual(t, len(got), 3)
			if !page.More {
				break
			}
			require.Len(t, page.Items, limit)
			current.After = page.Items[len(page.Items)-1]
			current.AfterAccount = page.AccountID
			after = current
		}
		require.Equal(t, []kaname.RegistrationTarget{
			{Type: "registry_registry", ID: "same"}, {Type: "registry_repository", ID: "same"}, {Type: "registry_repository", ID: "third"},
		}, got)
	}
	other := q
	other.Service, other.Module = "vpc", "vpc"
	page, err := r.repo.ListModuleRegistrations(ctx, other)
	require.NoError(t, err)
	require.Equal(t, []kaname.RegistrationTarget{{Type: "vpc_network", ID: "same"}}, page.Items)
	require.False(t, page.More)
	denied := func(ctx context.Context, query kaname.RegistrationListQuery, want error) {
		t.Helper()
		page, err := r.repo.ListModuleRegistrations(ctx, query)
		require.ErrorIs(t, err, want)
		require.Empty(t, page)
	}
	setSuspensionFixture(t, r, r.b, true, 0)
	denied(ctx, q, iamerr.ErrPermissionDenied)
	denied(ctx, after, iamerr.ErrPermissionDenied)
	denied(ctx, other, iamerr.ErrPermissionDenied)
	setSuspensionFixture(t, r, r.b, false, 1)
	restored, err := r.repo.ListModuleRegistrations(ctx, after)
	require.NoError(t, err)
	require.Equal(t, r.b, restored.AccountID)
	require.NotEmpty(t, restored.Items)
	denied(r.ctx, q, iamerr.ErrUnavailable)
	outdated := active
	outdated.Revision++
	stale, err := authzsnapshot.WithContext(r.ctx, &outdated)
	require.NoError(t, err)
	denied(stale, q, iamerr.ErrUnavailable)
	unassigned := other
	unassigned.ProjectID = foreign
	denied(ctx, unassigned, iamerr.ErrPermissionDenied)
	for _, project := range []string{foreign, "missing"} {
		wrong := q
		wrong.ProjectID = project
		denied(ctx, wrong, iamerr.ErrPermissionDenied)
	}
	// Keep the receipt and cursor intact and revoke the service account's
	// ability to exercise the assignment via the public state writer.
	contract, err := kanamepg.NewPublishedFullWriterContract(r.ctx, r.repo, head)
	require.NoError(t, err)
	full, err := r.repo.WithFullWriterContract(contract)
	require.NoError(t, err)
	factory, err := kanamepg.NewServiceAccountStateWriters(r.ctx, full, head.Bundle)
	require.NoError(t, err)
	ops := operations.NewRepo(r.runtime, "kaname")
	handler := saapp.NewHandler(nil, nil, nil, nil, nil, saapp.NewDisableServiceAccountUseCase(full, ops).WithServiceAccountStateWriter(factory), nil)
	writer := declarerCtx(contract.Context(r.ctx), editor)
	operation, err := handler.Disable(writer, &iamv1.DisableServiceAccountRequest{ServiceAccountId: sa})
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, writer, ops, operation.GetId()).Error)
	denied(ctx, after, iamerr.ErrPermissionDenied)
	remaining, err := r.repo.ListModuleRegistrations(ctx, other)
	require.NoError(t, err)
	require.Equal(t, page, remaining)
}
