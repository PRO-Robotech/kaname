// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/servicemanifest"
	"github.com/PRO-Robotech/kaname/internal/testsupport/migrationsteps"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func installGroupMetadataSeat(t *testing.T, r protocolRig) *kanamepg.EnrolledBindingMetadataWriter {
	t.Helper()
	seat, _, _ := roleActorFiniteLogin(t, r)
	install, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer func() { _ = install.Rollback(context.WithoutCancel(r.ctx)) }()
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`)
	require.NoError(t, err)
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_binding_gen1_metadata_install_v1()`)
	require.NoError(t, err)
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_group_gen1_metadata_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, install.Commit(r.ctx))
	base, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, kanamepg.New(seat, nil), r.bundle)
	require.NoError(t, err)
	return base
}

func enrolledGroupMetadata(t *testing.T, r protocolRig) *kanamepg.EnrolledGroupMetadataWriter {
	t.Helper()
	base := installGroupMetadataSeat(t, r)
	writer, err := kanamepg.NewEnrolledGroupMetadataWriter(r.ctx, base)
	require.NoError(t, err)
	return writer
}

// Delay ordinary writer entry until a second operation has removed the label.
type delayedGroupRepository struct {
	*kanamepg.Repository
	resume <-chan struct{}
}

func (r delayedGroupRepository) Writer(ctx context.Context) (kaname.Writer, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-r.resume:
		return r.Repository.Writer(ctx)
	}
}

type delayedGroupParticipant struct {
	*kanamepg.GroupMembershipParticipant
	resume <-chan struct{}
}

func (p delayedGroupParticipant) GroupLifecycleWriter(ctx context.Context, kind kaname.GroupMutation, g domain.Group) (kaname.Writer, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.resume:
		return p.GroupMembershipParticipant.GroupLifecycleWriter(ctx, kind, g)
	}
}

func TestGroupGen1MetadataGuardAndEnrolledHandler(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	baseCtx := context.WithoutCancel(r.ctx)
	g := seedGroup(t, r.ctx, owner, domain.AccountID(r.a), "group-gen1-metadata")
	tx, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(r.ctx)) }()
	require.NoError(t, tx.EmitFGARelationWrite(r.ctx, []service.RelationTuple{{User: "account:" + r.a, Relation: "account", Object: "iam_group:" + string(g.ID)}}))
	require.NoError(t, tx.Commit(r.ctx))
	editor := seedMemberUser(t, r.ctx, r.admin, r.a, "group-gen1-editor")
	covered := seedMemberUser(t, r.ctx, r.admin, r.a, "group-gen1-covered")
	recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "group-gen1-recipient")
	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`, []string{editor, covered, recipient})
	require.NoError(t, err)
	native := rolePolicyCatalog(t, r)
	engine := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, native), slog.Default(), native)
	for _, grant := range []struct {
		uid   string
		name  domain.RoleName
		verbs []string
	}{{editor, "group_gen1_update", []string{"update"}}, {covered, "group_gen1_update_get", []string{"update", "get"}}} {
		id := groupMetadataEditorBinding(t, r, grant.uid, grant.name, grant.verbs...)
		require.NoError(t, engine.ReconcileBinding(r.ctx, id))
	}
	labelGrant := groupLifecycleBinding(t, r, r.a, recipient, "group_gen1_receive", domain.Rule{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"share": "yes"}})
	witness := func() string {
		t.Helper()
		var got string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(to_jsonb(g),g.xmin::text,g.ctid::text,
         (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.group.updated' AND event_payload->>'resource_id'=g.id),
         (SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type='iam.group' AND object_id=g.id),
         (SELECT count(*) FROM kaname.resource_journal WHERE resource_kind='iam_group' AND resource_id=g.id),
         (SELECT to_jsonb(e) FROM kaname.authority_policy_epoch e WHERE key='group:'||g.id),
         (SELECT to_jsonb(e) FROM kaname.authority_binding_epoch e WHERE scope=g.account_id))::text
         FROM ONLY kaname.groups g WHERE id=$1`, g.ID).Scan(&got))
		return got
	}
	denyRaw := func() {
		t.Helper()
		before := witness()
		_, err := r.runtime.Exec(r.ctx, `UPDATE ONLY kaname.groups SET labels='{"share":"yes"}' WHERE id=$1`, g.ID)
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "42501", pgErr.Code)
		require.Equal(t, "group_gen1_metadata_grant", pgErr.ConstraintName)
		require.Equal(t, before, witness())
	}
	require.NoError(t, r.repo.ValidateGroupGen1MetadataGuard(r.ctx))
	_, err = r.runtime.Exec(r.ctx, `UPDATE ONLY kaname.groups SET labels='{"irrelevant":"safe"}' WHERE id=$1`, g.ID)
	require.NoError(t, err)
	denyRaw()
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	writer := enrolledGroupMetadata(t, r)
	var login string
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT role_name FROM ONLY kaname.authority_role_actor_login WHERE singleton").Scan(&login))
	denyRaw()
	for _, mode := range []string{"prepared", "active"} {
		r = bindingFunctionalRequestRig(t, r, baseCtx)
		t.Run(mode, func(t *testing.T) {
			ops := operations.NewRepo(r.runtime, "kaname")
			if mode == "active" {
				require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
			}
			participant := membershipParticipant(t, r)
			uc := groupapp.NewUpdateGroupUseCase(r.repo, ops).WithLifecycleWriter(participant)
			objects, err := participant.NewGroupObjectReconciler(slog.Default())
			require.NoError(t, err)
			handler := groupapp.NewHandler(nil, uc, nil, nil, nil, nil, nil, nil).WithEnrolledGroupMetadata(writer)
			apply := func(actor string, labels map[string]string, expected codes.Code) {
				t.Helper()
				op, err := handler.Update(declarerCtx(r.ctx, actor), &iamv1.UpdateGroupRequest{GroupId: string(g.ID), Labels: labels, UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels"}}})
				require.NoError(t, err)
				done := awaitDelegatedOperation(t, r.ctx, ops, op.GetId())
				if expected != codes.OK {
					require.NotNil(t, done.Error)
					require.Equal(t, int32(expected), done.Error.Code, done.Error.Message)
					return
				}
				require.Nil(t, done.Error)
				var updated iamv1.Group
				require.NoError(t, done.Response.UnmarshalTo(&updated))
				require.Equal(t, len(labels), len(updated.Labels))
				for k, v := range labels {
					require.Equal(t, v, updated.Labels[k])
				}
			}
			before := witness()
			const prepareSig = "kaname.authority_group_gen1_metadata_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,text,jsonb,oid,text)"
			_, err = r.admin.Exec(r.ctx, "REVOKE EXECUTE ON FUNCTION "+prepareSig+" FROM "+pgx.Identifier{login}.Sanitize())
			require.NoError(t, err)
			apply(covered, map[string]string{"share": "yes"}, codes.Unavailable)
			require.Equal(t, before, witness())
			_, err = r.admin.Exec(r.ctx, "GRANT EXECUTE ON FUNCTION "+prepareSig+" TO "+pgx.Identifier{login}.Sanitize())
			require.NoError(t, err)
			apply(editor, map[string]string{"share": "yes"}, codes.PermissionDenied)
			require.Equal(t, before, witness())
			require.NoError(t, objects.ReconcileObject(r.ctx, "iam.group", string(g.ID)))
			require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, labelGrant, "user:"+recipient, "v_get", "iam_group:"+string(g.ID)))
			apply(covered, map[string]string{"share": "yes"}, codes.OK)
			require.NoError(t, objects.ReconcileObject(r.ctx, "iam.group", string(g.ID)))
			require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, labelGrant, "user:"+recipient, "v_get", "iam_group:"+string(g.ID)))
			same := witness()
			apply(editor, map[string]string{"share": "yes"}, codes.OK)
			require.Equal(t, same, witness())
			// The first Reader sees share=yes and a missing mask. Its worker
			// must apply only description after the newer operation has cleared it.
			hold, resume := context.WithCancel(r.ctx)
			defer resume()
			stale := groupapp.NewUpdateGroupUseCase(delayedGroupRepository{r.repo, hold.Done()}, ops).
				WithLifecycleWriter(delayedGroupParticipant{participant, hold.Done()})
			delayed := groupapp.NewHandler(nil, stale, nil, nil, nil, nil, nil, nil).WithEnrolledGroupMetadata(writer)
			op, err := delayed.Update(declarerCtx(r.ctx, editor), &iamv1.UpdateGroupRequest{GroupId: string(g.ID), Description: "concurrent-" + mode})
			require.NoError(t, err)
			apply(editor, nil, codes.OK)
			resume()
			edited := awaitDelegatedOperation(t, r.ctx, ops, op.GetId())
			require.Nil(t, edited.Error)
			var final iamv1.Group
			require.NoError(t, edited.Response.UnmarshalTo(&final))
			require.Equal(t, "concurrent-"+mode, final.Description)
			require.Empty(t, final.Labels)
			require.NoError(t, objects.ReconcileObject(r.ctx, "iam.group", string(g.ID)))
			require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, labelGrant, "user:"+recipient, "v_get", "iam_group:"+string(g.ID)))
		})
	}
}

func TestGroupGen1MetadataDowngradeKeepsRawGuard(t *testing.T) {
	source := migrationsteps.FS(t)
	r, owner := writerProtocolRigBeforePreparation(t, migrationStage{source: source})
	g := seedGroup(t, r.ctx, owner, domain.AccountID(r.a), "group-meta-down")
	recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "group-meta-down-recipient")
	groupLifecycleBinding(t, r, r.a, recipient, "group_meta_down_read", domain.Rule{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"share": "yes"}})
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	base := installGroupMetadataSeat(t, r)
	ready, err := kanamepg.RegistryGroupReadyForTest(r.ctx, base)
	require.NoError(t, err)
	require.True(t, ready)
	current, err := kanamepg.NewEnrolledGroupMetadataWriter(r.ctx, base)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.Nil(t, current, "the current writer requires the operation port absent at RegistryTip")
	db := stdlib.OpenDB(*r.admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, source)
	const version int64 = 20261130042000
	latest, err := provider.GetDBVersion(t.Context())
	require.NoError(t, err)
	require.GreaterOrEqual(t, latest, version)
	t.Cleanup(func() {
		_, err := provider.UpTo(context.WithoutCancel(t.Context()), latest)
		require.NoError(t, err)
	})
	_, err = provider.DownTo(t.Context(), version)
	require.NoError(t, err)
	_, err = provider.Down(t.Context())
	require.NoError(t, err)
	var retired bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT to_regprocedure('kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)') IS NULL`).Scan(&retired))
	require.True(t, retired)
	require.NoError(t, r.repo.ValidateGroupGen1MetadataGuard(r.ctx))
	_, err = r.runtime.Exec(r.ctx, `UPDATE ONLY kaname.groups SET labels='{"unrelated":"safe"}' WHERE id=$1`, g.ID)
	require.NoError(t, err)
	_, err = r.runtime.Exec(r.ctx, `UPDATE ONLY kaname.groups SET labels='{"share":"yes"}' WHERE id=$1`, g.ID)
	var refusal *pgconn.PgError
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, "group_gen1_metadata_grant", refusal.ConstraintName)
	var labels string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT labels::text FROM ONLY kaname.groups WHERE id=$1`, g.ID).Scan(&labels))
	require.JSONEq(t, `{"unrelated":"safe"}`, labels)
	// Coordinate checks precede even a shrink of the old label map.
	_, err = r.runtime.Exec(r.ctx, `UPDATE ONLY kaname.groups SET id=$2,labels='{}' WHERE id=$1`, g.ID, ids.NewID(domain.PrefixGroup))
	require.Error(t, err)
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT labels::text FROM ONLY kaname.groups WHERE id=$1`, g.ID).Scan(&labels))
	require.JSONEq(t, `{"unrelated":"safe"}`, labels)
	_, err = provider.UpTo(t.Context(), version)
	require.NoError(t, err)
	require.NoError(t, r.repo.ValidateGroupGen1MetadataGuard(r.ctx))
	// Strict generation one requires participant entry even for the old
	// binary. Downgrade while active, then exercise that actual API route.
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	_, err = provider.Down(t.Context())
	require.NoError(t, err)
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	ops := operations.NewRepo(r.runtime, "kaname")
	historicalActiveAccounts(t, r)
	ordinary := groupapp.NewUpdateGroupUseCase(r.repo, ops).WithLifecycleWriter(membershipParticipant(t, r))
	h := groupapp.NewHandler(nil, ordinary, nil, nil, nil, nil, nil, nil)
	actor := bindingPublicOwner(t, r)
	for _, tc := range []struct {
		labels map[string]string
		want   codes.Code
	}{
		{map[string]string{"unrelated": "active"}, codes.OK},
		{map[string]string{"share": "yes"}, codes.PermissionDenied},
	} {
		op, err := h.Update(declarerCtx(r.ctx, actor), &iamv1.UpdateGroupRequest{GroupId: string(g.ID), Labels: tc.labels, UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels"}}})
		require.NoError(t, err)
		done := awaitDelegatedOperation(t, r.ctx, ops, op.GetId())
		if tc.want == codes.OK {
			require.Nil(t, done.Error)
		} else {
			require.NotNil(t, done.Error)
			require.Equal(t, int32(tc.want), done.Error.Code, done.Error.Message)
		}
	}
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT labels::text FROM ONLY kaname.groups WHERE id=$1`, g.ID).Scan(&labels))
	require.JSONEq(t, `{"unrelated":"active"}`, labels)
	_, err = provider.UpTo(t.Context(), version)
	require.NoError(t, err)
	require.NoError(t, r.repo.ValidateGroupGen1MetadataGuard(r.ctx))
}

func TestGroupGen1MetadataReservesOutputKeysBeforeGrant(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	g := seedGroup(t, r.ctx, owner, domain.AccountID(r.a), "group-meta-prewait")
	actor := bindingPublicOwner(t, r)
	pool, _, _ := roleActorFiniteLogin(t, r)
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`)
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_group_gen1_metadata_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	var physical, population json.RawMessage
	require.NoError(t, pool.QueryRow(r.ctx, `SELECT jsonb_build_array(g.xmin::text,g.ctid::text,to_jsonb(g)),
       jsonb_build_object('generation',p.generation,'count',p.row_count,'revision',p.revision_sum)
       FROM ONLY kaname.groups g CROSS JOIN kaname.authority_policy_population_read(100000) p WHERE g.id=$1`, g.ID).Scan(&physical, &population))
	const auditID = "evt_0123456789abcdefghjkmn"
	id := r.bundle.Identity()
	for _, tc := range []struct {
		name, key, message string
		namespace          int
	}{
		{"audit", auditID, "group audit slot occupied", 1262569298},
		{"reconcile", "150000001", "group reconcile slot occupied", 1262569299},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "reconcile" {
				_, err := r.admin.Exec(r.ctx, `SELECT setval('kaname.resource_reconcile_outbox_id_seq',$1::bigint,false)`, int64(150000001))
				require.NoError(t, err)
			}
			holder, err := r.admin.Begin(r.ctx)
			require.NoError(t, err)
			defer func() { _ = holder.Rollback(r.ctx) }()
			_, err = holder.Exec(r.ctx, `SELECT pg_advisory_xact_lock($1,hashtext($2))`, tc.namespace, tc.key)
			require.NoError(t, err)
			cmd, err := pool.Begin(r.ctx)
			require.NoError(t, err)
			defer func() { _ = cmd.Rollback(r.ctx) }()
			_, err = cmd.Exec(r.ctx, `SET LOCAL lock_timeout='1s'`)
			require.NoError(t, err)
			var at time.Time
			err = cmd.QueryRow(r.ctx, `SELECT kaname.authority_group_gen1_metadata_prepare_v1(
               jsonb_build_object('type','user','id',$1::text),$2,$3,'{"labels":{"mark":"next"}}',$4,$5,$6,$7,$8,$9::text::regrole::oid,$9::text)`, actor, g.ID, physical, auditID, id.ModelID, id.CatalogID, id.ProjectorVersion, population, r.role).Scan(&at)
			var conflict *pgconn.PgError
			require.ErrorAs(t, err, &conflict)
			require.Equal(t, "40001", conflict.Code)
			require.Equal(t, tc.message, conflict.Message)
			var actual json.RawMessage
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(g.xmin::text,g.ctid::text,to_jsonb(g)) FROM ONLY kaname.groups g WHERE g.id=$1`, g.ID).Scan(&actual))
			require.JSONEq(t, string(physical), string(actual))
		})
	}
}

// Group's only declared parent is account. Scope anchors cannot own nested
// role rules in the only public authoring route that accepts children.
func TestGroupGen1MetadataPublishedParentContract(t *testing.T) {
	m, err := servicemanifest.Load()
	require.NoError(t, err)
	parents := map[string][]string{}
	for _, resource := range m.Resources {
		for _, parent := range resource.Parents {
			parents[resource.Name] = append(parents[resource.Name], parent.Type)
		}
	}
	require.Equal(t, []string{"account"}, parents["group"])
	require.Equal(t, []string{"cluster"}, parents["account"])
	for _, anchor := range []string{"account", "project"} {
		t.Run(anchor, func(t *testing.T) {
			rule := "        resources: [" + anchor + "]\n        classes: [list, get]"
			original := string(servicemanifest.Raw())
			require.Contains(t, original, rule)
			modified := strings.Replace(original, rule, rule+"\n        children:\n          - resources: [group]\n            classes: [get]", 1)
			_, err := manifest.Load([]byte(modified))
			require.ErrorIs(t, err, manifest.ErrRoleRuleNestingMalformed)
		})
	}
}

func TestGroupGen1MetadataScopedCarrierAndPhysicalParents(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	project := seedProject(t, r.ctx, owner, domain.AccountID(r.b), "group-meta-carrier")
	home := seedGroup(t, r.ctx, owner, domain.AccountID(r.a), "group-meta-home")
	existing := seedGroup(t, r.ctx, owner, domain.AccountID(r.a), "group-meta-existing")
	actor := bindingPublicOwner(t, r)
	recipient := seedMemberUser(t, r.ctx, r.admin, r.b, "group-meta-nested-recipient")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`, []string{actor, recipient})
	require.NoError(t, err)
	tx, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(r.ctx)) }()
	for _, g := range []domain.Group{home, existing} {
		require.NoError(t, tx.EmitFGARelationWrite(r.ctx, []service.RelationTuple{{User: "account:" + r.a, Relation: "account", Object: "iam_group:" + string(g.ID)}}))
	}
	require.NoError(t, tx.Commit(r.ctx))
	for _, g := range []domain.Group{home, existing} {
		_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.resource_parent_edge(object_type,object_id,parent_type,parent_id,depth)
			VALUES('iam_group',$1,'account',$2,1)`, g.ID, r.a)
		require.NoError(t, err)
	}
	// A persisted noncanonical edge is still readable by selection and must
	// be refused when its historical role cannot be proved by the live bundle.
	_, err = r.admin.Exec(r.ctx, `INSERT INTO kaname.resource_parent_edge(object_type,object_id,parent_type,parent_id,depth)
		VALUES('iam_group',$1,'project',$2,2)`, existing.ID, project.ID)
	require.NoError(t, err)
	rule := domain.Rule{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}, ResourceNames: []string{string(project.ID)},
		Children: []domain.Rule{{Resources: []string{"group"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"mark": "yes"}}}}
	binding := scopedGroupLifecycleBinding(t, r, domain.ScopeAnchor{Type: "project", ID: string(project.ID)}, recipient, "group_meta_nested", rule)
	editor := groupLifecycleBinding(t, r, r.a, actor, "group_meta_scope_update", domain.Rule{Module: "iam", Resources: []string{"group"}, Verbs: []string{"update"}})
	catalog := rolePolicyCatalog(t, r)
	engine := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, catalog), slog.Default(), catalog)
	require.NoError(t, engine.ReconcileBinding(r.ctx, editor))
	raw := func(g domain.Group) error {
		_, err := r.runtime.Exec(r.ctx, `UPDATE ONLY kaname.groups SET labels='{"mark":"yes"}' WHERE id=$1`, g.ID)
		return err
	}
	require.NoError(t, raw(home))
	var denied *pgconn.PgError
	require.ErrorAs(t, raw(existing), &denied)
	require.Equal(t, "group_gen1_metadata_grant", denied.ConstraintName)
	_, err = r.runtime.Exec(r.ctx, `UPDATE ONLY kaname.groups SET labels='{}' WHERE id=$1`, home.ID)
	require.NoError(t, err)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	enrolled := enrolledGroupMetadata(t, r)
	baseCtx := context.WithoutCancel(r.ctx)
	for _, mode := range []string{"prepared", "active"} {
		r = bindingFunctionalRequestRig(t, r, baseCtx)
		t.Run(mode, func(t *testing.T) {
			if mode == "active" {
				require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
			}
			apply := func(g domain.Group, labels domain.Labels) error {
				g.Labels = labels
				_, _, err := enrolled.UpdateGroupMetadata(r.ctx, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actor)}, g, []string{"labels"})
				return err
			}
			require.NoError(t, apply(home, domain.Labels{"mark": "yes"}))
			require.ErrorIs(t, apply(existing, domain.Labels{"mark": "yes"}), iamerr.ErrPermissionDenied)
			reconciler, err := membershipParticipant(t, r).NewGroupObjectReconciler(slog.Default())
			require.NoError(t, err)
			require.NoError(t, reconciler.ReconcileObject(r.ctx, "iam.group", string(home.ID)))
			require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, binding, "user:"+recipient, "v_get", "iam_group:"+string(home.ID)))
			require.NoError(t, apply(home, domain.Labels{}))
		})
	}
}
