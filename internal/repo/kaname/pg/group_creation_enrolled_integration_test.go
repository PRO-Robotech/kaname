// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"log/slog"
	"maps"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	appshared "github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/migrationsteps"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func groupCreationOwner(t *testing.T, r protocolRig, owner *kanamepg.Repository) string {
	t.Helper()
	uid := bindingPublicOwner(t, r)
	w, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	require.NoError(t, w.EmitFGARelationWrite(r.ctx, []service.RelationTuple{
		{User: "user:" + uid, Relation: "owner", Object: "account:" + r.a},
		{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + r.a},
	}))
	require.NoError(t, w.Commit(r.ctx))
	return uid
}

func groupCreationRoleWriters(t *testing.T, r protocolRig, shared *kanamepg.Repository, pool *pgxpool.Pool) *kanamepg.RolePolicyWriters {
	t.Helper()
	executor := kanamepg.New(pool, nil)
	contract, err := kanamepg.NewFullWriterContract(r.ctx, executor, r.bundle)
	require.NoError(t, err)
	executor, err = executor.WithFullWriterContract(contract)
	require.NoError(t, err)
	roles, err := kanamepg.NewRolePolicyWriters(r.ctx, shared, executor, r.bundle)
	require.NoError(t, err)
	return roles
}

func declareGroupCreationLabel(t *testing.T, r protocolRig, owner *kanamepg.Repository, account, key string) string {
	t.Helper()
	definition, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
		Account: account, Module: "iam", Resource: "group", Key: key, Values: []string{"private"},
	})
	require.NoError(t, err)
	return definition.ID
}

func requireResourceOperationEffect(t *testing.T, r protocolRig, id string, want bool) {
	t.Helper()
	var recorded bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT COALESCE(execution_effect='applied', false)
		FROM ONLY kaname.operations WHERE id=$1`, id).Scan(&recorded))
	require.Equal(t, want, recorded)
}

func TestGroupCreationEnrolledPublicOperation(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	uid := groupCreationOwner(t, r, owner)
	other := seedMemberUser(t, r.ctx, r.admin, r.b, "group-create-outsider")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`, []string{uid, other})
	require.NoError(t, err)
	team := declareGroupCreationLabel(t, r, owner, r.a, "team")
	declareGroupCreationLabel(t, r, owner, r.a, "restricted")
	declareGroupCreationLabel(t, r, owner, r.a, "foreign")
	foreign := declareGroupCreationLabel(t, r, owner, r.b, "foreign")
	expiring := declareGroupCreationLabel(t, r, owner, r.a, "expiring")
	seedMetadataActualApplySource(t, r, uid, team)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(uid)}
	expiry := time.Now().UTC().Add(time.Hour)
	expiredBinding := seedMetadataActualApplyForSubject(t, r, actor, domain.ScopeAnchor{Type: "account", ID: r.a}, "group_expiring_apply", &expiry, expiring)
	_, err = r.admin.Exec(r.ctx, `UPDATE ONLY kaname.access_bindings SET created_at=clock_timestamp()-interval '2 hours',
	    expires_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, expiredBinding)
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, `INSERT INTO kaname.memberships(id,user_id,account_id,state)
	    VALUES(kaname.membership_mirror_id($1,$2),$1,$2,'ACTIVE') ON CONFLICT DO NOTHING`, uid, r.b)
	require.NoError(t, err)
	seedMetadataActualApplyForSubject(t, r, actor, domain.ScopeAnchor{Type: "account", ID: r.b}, "group_foreign_apply", nil, foreign)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	pool, name, _ := roleActorFiniteLogin(t, r)
	shared, _ := fullContractActivate(t, r)
	roles := groupCreationRoleWriters(t, r, shared, pool)
	writer, err := roles.InstalledGroupCreation(r.ctx)
	require.NoError(t, err)
	require.Nil(t, writer)
	ops, err := kanamepg.NewOperationRepo(r.runtime, appshared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	makeHandler := func(writer kaname.GroupCreationWriter) *groupapp.Handler {
		return groupapp.NewHandler(groupapp.NewCreateGroupUseCase(r.repo, ops), nil, nil, nil, nil, nil, nil, nil).WithGroupCreationWriter(writer)
	}
	refusals := make(map[string]string)
	create := func(h *groupapp.Handler, actor string, req *iamv1.CreateGroupRequest, code codes.Code) string {
		t.Helper()
		op, err := h.Create(declarerCtx(r.ctx, actor), req)
		require.NoError(t, err)
		done := awaitOperation(t, r.ctx, ops, op.GetId())
		requireResourceOperationEffect(t, r, done.ID, code == codes.OK)
		require.Equal(t, actor, done.CreatedBy)
		m := new(iamv1.CreateGroupMetadata)
		require.NoError(t, done.Metadata.UnmarshalTo(m))
		require.Equal(t, r.a, m.GetAccountId())
		require.NotEmpty(t, m.GetGroupId())
		if code != codes.OK {
			require.NotNil(t, done.Error)
			require.Equal(t, int32(code), done.Error.Code)
			refusals[m.GetGroupId()] = done.Error.Message
		} else {
			require.Nil(t, done.Error)
			g := new(iamv1.Group)
			require.NoError(t, done.Response.UnmarshalTo(g))
			require.Equal(t, m.GetGroupId(), g.GetId())
			require.Equal(t, req.GetLabels(), g.GetLabels())
			require.True(t, maps.Equal(req.GetAccessLabels(), g.GetAccessLabels()))
		}
		return m.GetGroupId()
	}
	req := &iamv1.CreateGroupRequest{AccountId: r.a, Name: "enrolled-public-create", Description: "held native command", Labels: map[string]string{"team": "blue"}}
	before := create(makeHandler(nil), uid, req, codes.Unavailable)
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`)
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_group_create_install_v1($1::regrole,$2::regrole)`, r.role, name)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
	writer, err = roles.InstalledGroupCreation(r.ctx)
	require.NoError(t, err)
	require.NotNil(t, writer)
	// The common finite role profile resets ACL even for a same-pair refresh.
	// Both refresh and transfer must leave the physical group executor intact.
	for _, pair := range [][2]string{{r.role, name}, {name, r.role}} {
		_, err = r.admin.Exec(r.ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, pair[0], pair[1])
		requireAccessDefinitionSQLState(t, err, "55000")
	}
	var paired, ordinaryCanPrepare bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(
          SELECT FROM ONLY kaname.authority_role_actor_login r JOIN ONLY kaname.authority_group_create_executor e
          ON (e.runtime_oid,e.executor_oid)=(r.runtime_oid,r.role_oid)
          WHERE r.singleton AND e.singleton AND e.runtime_oid=$1::regrole AND e.executor_oid=$2::regrole),
          has_function_privilege($1::regrole,'kaname.authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)'::regprocedure,'EXECUTE')`, r.role, name).Scan(&paired, &ordinaryCanPrepare))
	require.True(t, paired)
	require.False(t, ordinaryCanPrepare)
	checked, err := roles.InstalledGroupCreation(r.ctx)
	require.NoError(t, err)
	require.NotNil(t, checked)
	unbound := domain.Group{ID: domain.GroupID(ids.NewID(domain.PrefixGroup)), AccountID: domain.AccountID(r.a), Name: "unbound-issuer"}
	_, err = checked.CreateGroup(declarerCtx(r.ctx, other), unbound, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(uid)})
	require.ErrorIs(t, err, iamerr.ErrUnauthenticated)
	var unboundExists bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.groups WHERE id=$1)`, unbound.ID).Scan(&unboundExists))
	require.False(t, unboundExists)
	h := makeHandler(writer)
	invalid, err := h.Create(declarerCtx(r.ctx, uid), &iamv1.CreateGroupRequest{AccountId: r.a, Name: "%invalid%"})
	require.Nil(t, invalid)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	deniedID := create(h, other, req, codes.PermissionDenied)
	goodID := create(h, uid, req, codes.OK)
	deniedOccupied := create(h, other, req, codes.PermissionDenied)
	require.Equal(t, refusals[deniedID], refusals[deniedOccupied], "occupation of the same name must not change the Grant refusal")
	duplicate := create(h, uid, req, codes.AlreadyExists)
	require.Equal(t, "Group with name "+req.Name+" already exists", refusals[duplicate])
	require.NotEqual(t, goodID, duplicate)
	protected := &iamv1.CreateGroupRequest{AccountId: r.a, Name: "enrolled-protected-create",
		Labels: map[string]string{"team": "display"}, AccessLabels: map[string]string{"team": "private"}}
	protectedID := create(h, uid, protected, codes.OK)
	var protectedRefusals []string
	for _, refusal := range []struct {
		name   string
		labels map[string]string
	}{
		{"enrolled-protected-refused", map[string]string{"team": "private", "restricted": "private"}},
		{protected.GetName(), map[string]string{"team": "private", "restricted": "private"}},
		{"enrolled-protected-invalid-value", map[string]string{"team": "unlisted"}},
		{"enrolled-protected-expired-apply", map[string]string{"expiring": "private"}},
		{"enrolled-protected-wrong-scope", map[string]string{"foreign": "private"}},
	} {
		id := create(h, uid, &iamv1.CreateGroupRequest{AccountId: r.a, Name: refusal.name, AccessLabels: refusal.labels}, codes.PermissionDenied)
		require.Contains(t, refusals[id], "Apply access label authority denied")
		protectedRefusals = append(protectedRefusals, id)
	}

	raw := domain.Group{ID: domain.GroupID(ids.NewID(domain.PrefixGroup)), AccountID: domain.AccountID(r.a), Name: "ordinary-insert-after-enrollment"}
	participant, err := kanamepg.NewGroupMembershipParticipant(r.ctx, shared, r.bundle)
	require.NoError(t, err)
	direct, err := participant.GroupLifecycleWriter(r.ctx, kaname.GroupCreate, raw)
	if err == nil {
		_, err = direct.GroupsW().Insert(r.ctx, raw)
		require.NoError(t, direct.Rollback(r.ctx))
	}
	require.Error(t, err)
	for _, id := range append([]string{before, deniedID, deniedOccupied, goodID, duplicate, protectedID, string(raw.ID)}, protectedRefusals...) {
		var groups, audits, pointers, folds, reconcile, journals int
		err := r.admin.QueryRow(r.ctx, `SELECT
           (SELECT count(*) FROM kaname.groups WHERE id=$1),
           (SELECT count(*) FROM kaname.audit_outbox WHERE event_payload->>'resource_id'=$1 AND event_type='iam.group.created'),
           (SELECT count(*) FROM kaname.fga_outbox WHERE payload->>'object'='iam_group:'||$1),
           (SELECT count(*) FROM kaname.relation_fact WHERE object_type='iam_group' AND object_id=$1),
           (SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type='iam.group' AND object_id=$1),
           (SELECT count(*) FROM kaname.resource_journal WHERE resource_kind='iam_group' AND resource_id=$1)`, id).Scan(&groups, &audits, &pointers, &folds, &reconcile, &journals)
		require.NoError(t, err)
		want := 0
		if id == goodID || id == protectedID {
			want = 1
		}
		require.Equal(t, []int{want, want, want, want, want, want}, []int{groups, audits, pointers, folds, reconcile, journals})
	}
	var recordedActor string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT event_payload->>'actor' FROM kaname.audit_outbox WHERE event_type='iam.group.created' AND tenant_account_id=$1 AND event_payload->>'resource_id'=$2`, r.a, goodID).Scan(&recordedActor))
	require.Equal(t, uid, recordedActor)
	var exact bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT g.labels='{"team":"display"}'::jsonb
	    AND g.access_labels='{"team":"private"}'::jsonb
	    AND EXISTS(SELECT FROM ONLY kaname.audit_outbox a WHERE a.event_type='iam.group.created'
	        AND a.event_payload->>'resource_id'=g.id AND a.event_payload->'access_labels'=g.access_labels
	        AND a.xmin=g.xmin)
	    AND EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox q WHERE q.object_type='iam.group'
	        AND q.object_id=g.id AND q.xmin=g.xmin)
	    FROM ONLY kaname.groups g WHERE g.id=$1`, protectedID).Scan(&exact))
	require.True(t, exact)
	_, err = r.admin.Exec(r.ctx, `SELECT kaname.authority_group_create_uninstall_v1()`)
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, r.role, name)
	require.NoError(t, err)
	checked, err = roles.InstalledGroupCreation(r.ctx)
	require.NoError(t, err)
	require.Nil(t, checked)
}

// The editor reaches the public Create route but cannot delegate the new
// group's matching read grant. The account owner covers that same grant.
func TestGroupCreationGen1SignedGrantAndEffects(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	uid := groupCreationOwner(t, r, owner)
	editor, _ := seedInviteEditor(t, r, "gen1-group-editor", "gen1_group_editor")
	holder := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-group-holder")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`, []string{uid, holder})
	require.NoError(t, err)
	binding := groupLifecycleBinding(t, r, r.a, holder, "gen1_group_holder_read", domain.Rule{
		Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"team": "blue"},
	})
	protectedBinding := groupLifecycleBinding(t, r, r.a, holder, "gen1_group_protected_read", domain.Rule{
		Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}, MatchAccessLabels: map[string]string{"team": "private"},
	})
	team := declareGroupCreationLabel(t, r, owner, r.a, "team")
	seedMetadataActualApplySource(t, r, uid, team)
	seedMetadataActualApplyForSubject(t, r, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(editor)},
		domain.ScopeAnchor{Type: "account", ID: r.a}, "gen1_group_editor_apply", nil, team)
	catalog := rolePolicyCatalog(t, r)
	engine := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, catalog), slog.Default(), catalog)
	for _, id := range []domain.AccessBindingID{binding, protectedBinding} {
		require.NoError(t, engine.ReconcileBinding(r.ctx, id))
	}
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	pool, seat, _ := roleActorFiniteLogin(t, r)
	install, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, install)
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`)
	require.NoError(t, err)
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_group_create_install_v1($1::regrole,$2::regrole)`, r.role, seat)
	require.NoError(t, err)
	require.NoError(t, install.Commit(r.ctx))
	ops := operations.NewRepo(r.runtime, "kaname")
	for _, phase := range []string{"prepared", "active"} {
		t.Run(phase, func(t *testing.T) {
			if phase == "active" {
				require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
			}
			raw := domain.Group{ID: domain.GroupID(ids.NewID(domain.PrefixGroup)), AccountID: domain.AccountID(r.a), Name: "unsigned-" + domain.GroupName(phase)}
			participant, err := kanamepg.NewGroupMembershipParticipant(r.ctx, r.repo, r.bundle)
			require.NoError(t, err)
			direct, err := participant.GroupLifecycleWriter(r.ctx, kaname.GroupCreate, raw)
			if err == nil {
				_, err = direct.GroupsW().Insert(r.ctx, raw)
				require.NoError(t, direct.Rollback(r.ctx))
			}
			require.Error(t, err)
			var present bool
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.groups WHERE id=$1)`, raw.ID).Scan(&present))
			require.False(t, present)
			writer, err := kanamepg.NewStagedGroupCreation(r.ctx, r.repo, kanamepg.New(pool, nil), r.bundle)
			require.NoError(t, err)
			require.NotNil(t, writer)
			h := groupapp.NewHandler(groupapp.NewCreateGroupUseCase(r.repo, ops), nil, nil, nil, nil, nil, nil, nil).WithGroupCreationWriter(writer)
			cases := []*iamv1.CreateGroupRequest{
				{AccountId: r.a, Name: "gen1-" + phase, Labels: map[string]string{"team": "blue"}},
				{AccountId: r.a, Name: "gen1-protected-" + phase, Labels: map[string]string{"team": "display"},
					AccessLabels: map[string]string{"team": "private"}},
			}
			for _, req := range cases {
				for _, actor := range []string{editor, uid} {
					op, err := h.Create(declarerCtx(r.ctx, actor), req)
					require.NoError(t, err)
					done := awaitOperation(t, r.ctx, ops, op.GetId())
					meta := new(iamv1.CreateGroupMetadata)
					require.NoError(t, done.Metadata.UnmarshalTo(meta))
					id := meta.GetGroupId()
					require.NotEmpty(t, id)
					want := 0
					if actor == editor {
						require.NotNil(t, done.Error)
						require.EqualValues(t, codes.PermissionDenied, done.Error.Code, done.Error.Message)
						require.Nil(t, done.Response)
						if len(req.AccessLabels) != 0 {
							require.Contains(t, done.Error.Message, "Grant authority denied")
						}
					} else {
						require.Nil(t, done.Error)
						group := new(iamv1.Group)
						require.NoError(t, done.Response.UnmarshalTo(group))
						require.Equal(t, id, group.GetId())
						require.Equal(t, req.Labels, group.GetLabels())
						require.True(t, maps.Equal(req.GetAccessLabels(), group.GetAccessLabels()))
						want = 1
					}
					var effects []int64
					require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT ARRAY[
						(SELECT count(*) FROM kaname.groups WHERE id=$1 AND account_id=$2),
						(SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.group.created' AND event_payload->>'resource_id'=$1 AND event_payload->>'actor'=$3),
						(SELECT count(*) FROM kaname.fga_outbox WHERE event_type='fga.tuple.write' AND payload->>'object'='iam_group:'||$1),
						(SELECT count(*) FROM kaname.relation_fact WHERE object_type='iam_group' AND object_id=$1 AND relation='account' AND subject='account:'||$2),
						(SELECT count(*) FROM kaname.resource_journal WHERE resource_kind='iam_group' AND resource_id=$1 AND event_type='CREATED'),
						(SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type='iam.group' AND object_id=$1 AND event_type='mirror.upsert')
					]`, id, r.a, actor).Scan(&effects))
					require.Len(t, effects, 6)
					for _, count := range effects {
						require.EqualValues(t, want, count)
					}
				}
			}
		})
	}
}

func TestGroupCreationDowngradeRequiresExplicitOwnerDeactivation(t *testing.T) {
	const version = int64(20261130039000)
	source := migrationsteps.FS(t)
	r, owner := writerProtocolRigBeforePreparation(t, migrationStage{source: source})
	db := stdlib.OpenDB(*r.admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	migrationsProvider := stagedMigrationProvider(t, db, source)
	latest, err := migrationsProvider.GetDBVersion(r.ctx)
	require.NoError(t, err)
	require.GreaterOrEqual(t, latest, version)
	_, err = migrationsProvider.DownTo(r.ctx, version)
	require.NoError(t, err)
	uid := groupCreationOwner(t, r, owner)
	dedicated, name, _ := roleActorFiniteLogin(t, r)
	t.Cleanup(func() { _, err := migrationsProvider.UpTo(r.ctx, latest); require.NoError(t, err) })
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	shared, _ := fullContractActivate(t, r)
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`)
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_group_create_install_v1($1::regrole,$2::regrole)`, r.role, name)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))

	state := func(want bool) {
		t.Helper()
		var enrolled, guard bool
		var rights int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
            EXISTS(SELECT FROM ONLY kaname.authority_group_create_executor WHERE singleton AND runtime_oid=$1::regrole AND executor_oid=$2::regrole),
            EXISTS(SELECT FROM pg_trigger WHERE tgrelid='kaname.groups'::regclass AND tgname='groups_creation_command_before_insert' AND tgenabled='O'),
            (SELECT count(*) FROM unnest(ARRAY[
                'kaname.authority_group_create_ready_v1(oid,text)'::regprocedure,
                'kaname.authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)'::regprocedure,
                'kaname.authority_group_create_apply_v1(timestamptz,integer,integer,oid,text)'::regprocedure]) f
                WHERE has_function_privilege($2::regrole,f,'EXECUTE'))`, r.role, name).Scan(&enrolled, &guard, &rights))
		require.Equal(t, want, enrolled)
		require.True(t, guard)
		if want {
			require.Equal(t, 3, rights)
		} else {
			require.Zero(t, rights)
		}
	}
	state(true)
	roles := groupCreationRoleWriters(t, r, shared, dedicated)
	retained, err := roles.InstalledGroupCreation(r.ctx)
	require.NoError(t, err)
	require.NotNil(t, retained)
	candidate := domain.Group{ID: domain.GroupID(ids.NewID(domain.PrefixGroup)), AccountID: domain.AccountID(r.a), Name: "retained-group-writer"}
	stale := func(sqlstate string) {
		t.Helper()
		got, err := retained.CreateGroup(declarerCtx(r.ctx, uid), candidate, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(uid)})
		require.Empty(t, got.ID)
		require.ErrorIs(t, err, iamerr.ErrUnavailable)
		requireAccessDefinitionSQLState(t, err, sqlstate)
		var empty bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
            NOT EXISTS(SELECT FROM kaname.groups WHERE id=$1)
            AND NOT EXISTS(SELECT FROM kaname.audit_outbox WHERE event_payload->>'resource_id'=$1)
            AND NOT EXISTS(SELECT FROM kaname.resource_journal WHERE resource_kind='iam_group' AND resource_id=$1)
            AND NOT EXISTS(SELECT FROM kaname.fga_outbox WHERE payload->>'object'='iam_group:'||$1)
            AND NOT EXISTS(SELECT FROM kaname.resource_reconcile_outbox WHERE object_type='iam.group' AND object_id=$1)`, candidate.ID).Scan(&empty))
		require.True(t, empty)
	}
	_, err = dedicated.Exec(r.ctx, `SELECT kaname.authority_group_create_uninstall_v1()`)
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = migrationsProvider.Down(r.ctx)
	requireAccessDefinitionSQLState(t, err, "55000")
	current, err := migrationsProvider.GetDBVersion(r.ctx)
	require.NoError(t, err)
	require.Equal(t, version, current)
	state(true)
	historicalActiveAccounts(t, r)
	// A signed ordinary participant still cannot insert after the failed Down.
	participant, err := kanamepg.NewGroupMembershipParticipant(r.ctx, shared, r.bundle)
	require.NoError(t, err)
	raw := domain.Group{ID: domain.GroupID(ids.NewID(domain.PrefixGroup)), AccountID: domain.AccountID(r.a), Name: "group-downgrade-refusal"}
	ordinary, err := participant.GroupLifecycleWriter(r.ctx, kaname.GroupCreate, raw)
	require.NoError(t, err)
	_, err = ordinary.GroupsW().Insert(r.ctx, raw)
	require.Error(t, err)
	require.NoError(t, ordinary.Rollback(r.ctx))

	_, err = r.admin.Exec(r.ctx, `SELECT kaname.authority_group_create_uninstall_v1()`)
	require.NoError(t, err)
	state(false)
	stale("42501")
	removed, err := migrationsProvider.Down(r.ctx)
	require.NoError(t, err)
	require.Equal(t, version, removed.Source.Version)
	stale("42883")
	var restored bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
        to_regclass('kaname.authority_group_create_executor') IS NULL AND
        to_regprocedure('kaname.authority_group_create_uninstall_v1()') IS NULL AND
        to_regprocedure('kaname.authority_group_create_apply_v1(timestamptz,integer,integer,oid,text)') IS NULL AND
        NOT EXISTS(SELECT FROM pg_trigger WHERE tgrelid='kaname.groups'::regclass AND tgname='groups_creation_command_before_insert') AND
        NOT has_function_privilege($1::regrole,p.oid,'EXECUTE') AND
        encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='da42e7370d3d94434d430d7333f79610ab0dac6e900d7ae8b7bce3a8a2fa3cb9'
        FROM pg_proc p WHERE p.oid='kaname._authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer)'::regprocedure`, name).Scan(&restored))
	require.True(t, restored)
}
