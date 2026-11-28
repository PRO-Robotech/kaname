// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGen1StartupRetiresQueuedRoleGenerations(t *testing.T) {
	cfg := fullStartupCompositionConfig(t)
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant"}
	cfg.AuthN.TrustDomainName = "kacho.cloud"
	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	scene := registrationscene.Seed(t, ctx, owner)
	privileged := kanamepg.New(owner, nil)
	writer, err := privileged.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(ctx) }()
	seedRole := func(name string) domain.RoleID {
		t.Helper()
		role, err := writer.RolesW().Insert(ctx, domain.Role{ID: domain.RoleID(ids.NewID(domain.PrefixRole)),
			AccountID: domain.AccountID(scene.Account), Name: domain.RoleName(name),
			Rules: domain.Rules{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}}})
		require.NoError(t, err)
		return role.ID
	}
	role := seedRole("role_generation_root")
	author := seedRole("role_generation_author")
	group, err := writer.GroupsW().Insert(ctx, domain.Group{ID: domain.GroupID(ids.NewID(domain.PrefixGroup)),
		AccountID: domain.AccountID(scene.Account), Name: "role-generation-output"})
	require.NoError(t, err)
	require.NoError(t, writer.Commit(ctx))
	seedGeneration := func(root domain.RoleID, objectType, model, objectID string) int64 {
		t.Helper()
		var event int64
		require.NoError(t, owner.QueryRow(ctx, `WITH root AS (
			INSERT INTO kaname.authority_access_label_dirty_root(root_type,root_id,generation,new_labels)
			VALUES ('iam.role',$1,gen_random_uuid(),'{}') RETURNING root_type,root_id,generation
		), blocked AS (
			INSERT INTO kaname.authority_access_label_dirty_fact(root_type,root_id,generation,object_type,object_id,relation,subject)
			SELECT root_type,root_id,generation,$3,$4,'viewer','user:role-generation-marker' FROM root
		) INSERT INTO kaname.resource_reconcile_outbox(object_type,object_id,event_type)
		SELECT $2,$4,'mirror.upsert' FROM root RETURNING id`, root, objectType, model, objectID).Scan(&event))
		return event
	}
	roleEvent := seedGeneration(role, "iam.role", "iam_role", string(role))
	groupEvent := seedGeneration(author, "iam.group", "iam_group", string(group.ID))
	var userEvent int64
	var uid string
	require.NoError(t, owner.QueryRow(ctx, `SELECT owner_user_id FROM ONLY kaname.accounts WHERE id=$1`, scene.Account).Scan(&uid))
	require.NoError(t, owner.QueryRow(ctx, `WITH root AS (
		INSERT INTO kaname.authority_access_label_dirty_root(root_type,root_id,generation,new_labels)
		SELECT 'iam.user',id,gen_random_uuid(),access_labels FROM ONLY kaname.users WHERE id=$1
		RETURNING root_type,root_id,generation
	), blocked AS (
		INSERT INTO kaname.authority_access_label_dirty_fact(root_type,root_id,generation,object_type,object_id,relation,subject)
		SELECT root_type,root_id,generation,'iam_user',root_id,'viewer','user:role-generation-marker' FROM root
	) INSERT INTO kaname.resource_reconcile_outbox(object_type,object_id,event_type)
	SELECT root_type,root_id,'mirror.upsert' FROM root RETURNING id`, uid).Scan(&userEvent))

	runtime := fullStartupRuntimePool(t, ctx, owner)
	runtime, trace := resourceStartupObservedPool(t, ctx, runtime)
	model, bundle := fullStartupTestBundle(t, ctx, owner)
	require.NoError(t, privileged.PrepareAuthorityBundle(ctx, bundle))
	require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
	ctx, profile, err := prepareFullStartup(ctx, cfg, runtime, logger)
	require.NoError(t, err)
	require.Nil(t, profile)
	repo := kanamepg.New(runtime, nil)
	rows := kanamepg.NewCatalogRepo(runtime)
	halves, err := rows.ReadCatalogHalves(ctx)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	source := catalog.Fixed{F: facts}
	svcs := buildServices(runtime, nil, operations.NewRepo(runtime, "kaname"), repo, repo, source, nil,
		rows, metrics.NewRegistry(), cfg, testModuleRoster(), nil, logger, model.plans)
	handed, err := loadGroupParticipationBundle(ctx, cfg.AuthorityProtocol, repo, model)
	require.NoError(t, err)
	resources, err := kanamepg.NewResourceObjectParticipant(ctx, repo, handed)
	require.NoError(t, err)
	require.NoError(t, svcs.wireGen1ResourceRegistration(ctx, repo, handed, resources, runtime))
	objects, err := resources.NewObjectReconciler(logger)
	require.NoError(t, err)
	membership, err := kanamepg.NewGroupMembershipParticipant(ctx, repo, handed)
	require.NoError(t, err)
	bindings, err := membership.NewBindingStageParticipant(ctx, logger)
	require.NoError(t, err)
	groups, err := membership.NewGroupObjectReconciler(logger)
	require.NoError(t, err)
	queue := kanamepg.NewReconcileAdapter(runtime, source)
	engine := reconcile.New(queue, logger, source)
	require.NoError(t, wireBackgroundAuthorityParticipants(engine, bindings, objects, groups))
	require.NoError(t, svcs.wireGen1RoleOrBindingGenerationWorker(engine))

	worker := seed.NewReconcileWorker(engine, queue, seed.ReconcileWorkerConfig{DrainInterval: 25 * time.Millisecond, Logger: logger})
	workerCtx, stop := context.WithCancel(context.WithValue(ctx, resourceStartupTraceScope{}, trace))
	defer stop()
	done := make(chan error, 1)
	go func() { done <- worker.Run(workerCtx) }()
	t.Cleanup(func() { trace.report(t) })
	require.EventuallyWithT(t, func(check *assert.CollectT) {
		var acknowledged int
		var rolePending, userPending bool
		require.NoError(check, owner.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE id IN ($1,$2,$3)
			 AND sent_at IS NOT NULL AND attempt_count=0),
			EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.role' AND root_id IN ($4,$5)),
			EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.user' AND root_id=$6)`,
			roleEvent, groupEvent, userEvent, role, author, uid).Scan(&acknowledged, &rolePending, &userPending))
		require.Equal(check, 3, acknowledged)
		require.False(check, rolePending)
		require.True(check, userPending, "the native User event uses its ordinary callback")
	}, 10*time.Second, 50*time.Millisecond)
	stop()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("Role generation worker did not stop")
	}
	signed := trace.signedCalls()
	require.GreaterOrEqual(t, signed.enterV2, uint64(2))
	require.GreaterOrEqual(t, signed.finalize, uint64(2))
}
