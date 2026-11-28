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
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGen1StartupBindingDeleteDrainsPendingGeneration(t *testing.T) {
	cfg := fullStartupCompositionConfig(t)
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant"}
	cfg.AuthN.TrustDomainName = "kacho.cloud"
	cfg.Repository.Postgres.ReplicaBudget = 1
	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	actor, account := fullStartupSeedPerson(t, ctx, owner, "binding-delete-owner")
	recipient, _ := fullStartupSeedPerson(t, ctx, owner, "binding-delete-recipient")
	_, err := owner.Exec(ctx, `INSERT INTO kaname.memberships(id,user_id,account_id,state)
		VALUES(kaname.membership_mirror_id($1,$2),$1,$2,'ACTIVE')`, recipient, account)
	require.NoError(t, err)
	model, bundle := fullStartupTestBundle(t, ctx, owner)
	privileged := kanamepg.New(owner, nil)
	w, err := privileged.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	accountRow := domain.Account{ID: domain.AccountID(account), OwnerUserID: domain.UserID(actor)}
	var parents []service.RelationTuple
	for _, fact := range accountRow.StructuralFacts() {
		parents = append(parents, service.RelationTuple{User: fact.User, Relation: fact.Relation, Object: fact.Object})
	}
	seedBinding := func(name, subject string, rule domain.Rule) domain.AccessBindingID {
		t.Helper()
		role := domain.Role{ID: domain.RoleID(ids.NewID(domain.PrefixRole)), AccountID: domain.AccountID(account),
			Name: domain.RoleName(name), Rules: domain.Rules{rule}}
		permissions, err := domain.CompileRules(role.Rules)
		require.NoError(t, err)
		role.Permissions = permissions
		projection, err := bundle.Projection(role)
		require.NoError(t, err)
		_, err = w.RolesW().Insert(ctx, role)
		require.NoError(t, err)
		require.NoError(t, w.RolesW().ReplaceRuleSelectors(ctx, role.ID, projection.Selectors))
		require.NoError(t, w.RolesW().ReplaceRoleVerbs(ctx, role.ID, projection.Verbs))
		require.NoError(t, w.RolesW().ReplaceRuleRefs(ctx, role.ID, domain.RuleRefsOf(role.Rules)))
		b, err := bindingset.Insert(ctx, w.AccessBindingsW(), domain.AccessBinding{
			ID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)), RoleID: role.ID,
			Scope: domain.ScopeAccount, ResourceType: "account", ResourceID: account, Target: domain.AccessTarget{AllInScope: true},
			Status: domain.AccessBindingStatusActive, SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(subject),
		})
		require.NoError(t, err)
		parent, ok := b.StructuralParent()
		require.True(t, ok)
		parents = append(parents, service.RelationTuple{User: parent.User, Relation: parent.Relation, Object: parent.Object})
		return b.ID
	}
	target := seedBinding("startup_binding_delete_target", recipient, domain.Rule{
		Module: "iam", Resources: []string{"account"}, ResourceNames: []string{account}, Verbs: []string{"get"},
	})
	method := seedBinding("startup_binding_delete_method", actor, domain.Rule{
		Module: "iam", Resources: []string{"accessBinding"}, ResourceNames: []string{string(target)}, Verbs: []string{"delete"},
	})
	require.NoError(t, w.EmitFGARelationWrite(ctx, parents))
	require.NoError(t, w.Commit(ctx))

	runtime := fullStartupRuntimePool(t, ctx, owner)
	login, password := fullStartupRestrictedLogin(t, ctx, owner)
	_, err = owner.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`,
		runtime.Config().ConnConfig.User, login)
	require.NoError(t, err)
	const passwordEnv = "KANAME_TEST_BINDING_GEN1_WITHDRAWAL_WRITER_PASSWORD"
	t.Setenv(passwordEnv, password)
	cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: login, PasswordFromEnv: passwordEnv, MaxConns: 2}
	install, err := owner.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = install.Rollback(ctx) }()
	_, err = install.Exec(ctx, `SELECT kaname.authority_protocol_drain();
		SELECT kaname.authority_binding_gen1_metadata_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, install.Commit(ctx))
	require.NoError(t, privileged.PrepareAuthorityBundle(ctx, bundle))
	require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
	ctx, profile, err := prepareFullStartup(ctx, cfg, runtime, logger)
	require.NoError(t, err)
	require.Nil(t, profile)
	repo := kanamepg.New(runtime, nil)
	seat, fullWriters, err := prepareRolePolicyPool(ctx, cfg, runtime, profile)
	require.NoError(t, err)
	require.Nil(t, fullWriters)
	require.NotNil(t, seat)
	t.Cleanup(seat.Close)
	enrolled, err := prepareEnrolledBindingMetadata(ctx, repo, seat, profile, model)
	require.NoError(t, err)
	require.NotNil(t, enrolled)
	rows := kanamepg.NewCatalogRepo(runtime)
	halves, err := rows.ReadCatalogHalves(ctx)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	source := catalog.Fixed{F: facts}
	ops := operations.NewRepo(runtime, "kaname")
	operations.Start()
	svcs := buildServices(runtime, nil, ops, repo, repo, source, nil,
		rows, metrics.NewRegistry(), cfg, testModuleRoster(), nil, logger, model.plans)
	svcs.accessBindingHandler.WithEnrolledBindingMetadata(enrolled)
	require.NoError(t, wireGen1BindingCreation(ctx, svcs.accessBindingHandler, enrolled))
	handed, err := loadGroupParticipationBundle(ctx, cfg.AuthorityProtocol, repo, model)
	require.NoError(t, err)
	resources, err := kanamepg.NewResourceObjectParticipant(ctx, repo, handed)
	require.NoError(t, err)
	require.NoError(t, svcs.wireGen1ResourceRegistration(ctx, repo, handed, resources, runtime, seat))
	objects, err := resources.NewObjectReconciler(logger)
	require.NoError(t, err)
	membership, err := kanamepg.NewGroupMembershipParticipant(ctx, repo, handed)
	require.NoError(t, err)
	stages, err := membership.NewBindingStageParticipant(ctx, logger)
	require.NoError(t, err)
	groups, err := membership.NewGroupObjectReconciler(logger)
	require.NoError(t, err)
	require.ErrorContains(t, svcs.wireGen1BindingLifecycle(nil), "binding stage is absent")
	require.NoError(t, svcs.wireGen1BindingLifecycle(stages))
	require.NoError(t, svcs.bindingReconciler.ReconcileBinding(ctx, method))
	var methodGranted bool
	require.NoError(t, owner.QueryRow(ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples
		WHERE binding_id=$1 AND object=$2 AND relation='v_delete' AND fga_user=$3)`,
		method, "iam_access_binding:"+string(target), "user:"+actor).Scan(&methodGranted))
	require.True(t, methodGranted, "the account owner holds the ordinary Delete verb on this binding")

	// Enter with a protected generation already queued. Delete and the worker
	// must discharge it through the same routes that production startup installs.
	var generation string
	require.NoError(t, owner.QueryRow(ctx, `WITH root AS (
		INSERT INTO kaname.authority_access_label_dirty_root(root_type,root_id,generation,new_labels)
		SELECT 'iam.accessBinding',id,gen_random_uuid(),access_labels FROM ONLY kaname.access_bindings WHERE id=$1
		RETURNING root_type,root_id,generation
	), pending AS (
		INSERT INTO kaname.authority_access_label_dirty_fact(root_type,root_id,generation,object_type,object_id,relation,subject)
		SELECT root_type,root_id,generation,'iam_access_binding',root_id,'viewer',$2 FROM root
	), queued AS (
		INSERT INTO kaname.resource_reconcile_outbox(object_type,object_id,event_type)
		SELECT root_type,root_id,'mirror.upsert' FROM root
	) SELECT generation::text FROM root`, target, "user:"+recipient).Scan(&generation))
	call := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: actor})
	op, err := svcs.accessBindingHandler.Delete(call, &iamv1.DeleteAccessBindingRequest{AccessBindingId: string(target)})
	require.NoError(t, err)
	require.Equal(t, actor, fullStartupAwait(t, ctx, ops, op.GetId()).CreatedBy)
	var present, deleteQueued bool
	var witnesses int
	require.NoError(t, owner.QueryRow(ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.access_bindings WHERE id=$1),
		(SELECT count(*) FROM ONLY kaname.authority_binding_generation_deletion d
		 JOIN ONLY kaname.resource_journal j ON j.sequence_no=d.journal_id
		 WHERE d.root_type='iam.accessBinding' AND d.root_id=$1 AND d.generation=$2::uuid
		 AND j.resource_kind='iam_access_binding' AND j.resource_id=$1 AND j.event_type='DELETED'),
		EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox
		 WHERE object_type='iam.accessBinding' AND object_id=$1 AND event_type=$3 AND sent_at IS NULL)`,
		target, generation, shared.ReconcileEventDelete).Scan(&present, &witnesses, &deleteQueued))
	require.False(t, present)
	require.Equal(t, 1, witnesses)
	require.True(t, deleteQueued)

	queue := kanamepg.NewReconcileAdapter(runtime, source)
	engine := reconcile.New(queue, logger, source)
	require.NoError(t, wireBackgroundAuthorityParticipants(engine, stages, objects, groups))
	require.NoError(t, svcs.wireGen1RoleOrBindingGenerationWorker(engine))
	worker := seed.NewReconcileWorker(engine, queue, seed.ReconcileWorkerConfig{DrainInterval: 25 * time.Millisecond, Logger: logger})
	workerCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- worker.Run(workerCtx) }()
	require.EventuallyWithT(t, func(check *assert.CollectT) {
		var pending, witnessed, acknowledged, remaining bool
		require.NoError(check, owner.QueryRow(ctx, `SELECT
			EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root
			 WHERE root_type='iam.accessBinding' AND root_id=$1 AND generation=$2::uuid),
			EXISTS(SELECT FROM ONLY kaname.authority_binding_generation_deletion WHERE root_id=$1 AND generation=$2::uuid),
			EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox
			 WHERE object_type='iam.accessBinding' AND object_id=$1 AND event_type=$3 AND sent_at IS NOT NULL AND attempt_count=0),
			EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox
			 WHERE object_type='iam.accessBinding' AND object_id=$1 AND sent_at IS NULL)`,
			target, generation, shared.ReconcileEventDelete).Scan(&pending, &witnessed, &acknowledged, &remaining))
		require.False(check, pending)
		require.False(check, witnessed)
		require.True(check, acknowledged)
		require.False(check, remaining)
	}, 10*time.Second, 50*time.Millisecond)
	stop()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("Binding generation worker did not stop")
	}
}
