// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding_test

import (
	"database/sql"
	"log/slog"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/pgtest"

	accessbindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/testsupport/iampgtest"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// TestFreshRoleCutoverCanonicalGrantJudgments checks ordinary API use after a
// clean installation. There is no pre-cutover binding or legacy ID write.
func TestFreshRoleCutoverCanonicalGrantJudgments(t *testing.T) {
	t.Run("SRCI-05", checkCanonicalGrantJudgments)
}

func checkCanonicalGrantJudgments(t *testing.T) {
	w := newSRCIWorld(t)
	ctx := w.ctx
	owner := mustSeedUser(t, ctx, w.pool, "freshowner")
	u1 := mustSeedUser(t, ctx, w.pool, "freshu1")
	u2 := mustSeedUser(t, ctx, w.pool, "freshu2")
	u3 := w.u3
	u4 := mustSeedUser(t, ctx, w.pool, "freshu4")
	acc := seedAccountByOwner(t, ctx, w.pool, "fresh-a1", owner)
	project := seedProjectInAccount(t, ctx, w.pool, acc, "fresh-p1")
	seedMirrorObject(t, ctx, w.pool, scTargetType, scObj1, string(project), string(acc))
	groupID := seedGroup(t, ctx, w.pool, acc, "fresh-g1")
	for _, user := range []domain.UserID{u1, u2, u3} {
		gdSeedMembership(t, ctx, w.pool, user, acc, string(domain.MembershipStateActive))
	}
	verifyAddresses(t, ctx, w.pool)
	seedLiveHumanSession(t, w.scWorld, owner)
	addMember := groupapp.NewAddMemberUseCase(w.repo, w.ops).
		WithGrantAuthority(accessbindingapp.NewScopeGrantAuthority(w.repo, w.door))
	groups := groupapp.NewHandler(nil, nil, nil, nil, nil, addMember, nil, nil)
	membership, err := groups.AddMember(asUser(ctx, owner), &iamv1.AddGroupMemberRequest{
		GroupId: groupID, MemberType: "user", MemberId: string(u2),
	})
	require.NoError(t, err, "G1: AddMember")
	require.Nil(t, awaitOp(t, ctx, w.ops, membership.GetId()).Error, "G1: committed AddMember")

	checks := []struct {
		label   string
		user    domain.UserID
		verb    string
		allowed bool
	}{
		{"Ч1", u1, "update", true},
		{"Ч2", u2, "get", true},
		{"Ч3", u2, "update", false},
		{"Ч4", u3, "get", false},
		{"Ч5", u3, "update", false},
	}
	for _, c := range checks {
		response, err := w.check("user:"+string(c.user), c.verb, scObj1)
		require.NoError(t, err, c.label+" before grants")
		require.NotNil(t, response)
		require.False(t, response.GetAllowed(), c.label+" before grants")
	}

	actor := asUser(ctx, w.k)
	create := func(label string, subject *iamv1.Subject, role, scopeType, scopeId string) string {
		t.Helper()
		target := allInScopeTarget()
		id := w.createDone(actor, &iamv1.CreateAccessBindingRequest{
			Subjects: []*iamv1.Subject{subject}, RoleId: role,
			ScopeType: scopeType, ScopeId: scopeId, Target: target,
		}, label)
		got := w.getBinding(id)
		require.Equal(t, id, got.GetId(), label+" id")
		require.Equal(t, role, got.GetRoleId(), label+" canonical role")
		require.Equal(t, scopeType, got.GetScopeType(), label+" scope type")
		require.Equal(t, scopeId, got.GetScopeId(), label+" scope id")
		require.NotNil(t, got.GetCreatedAt(), label+" createdAt")
		require.NoError(t, got.GetCreatedAt().CheckValid(), label+" createdAt")
		require.Len(t, got.GetSubjects(), 1, label+" subjects")
		require.True(t, proto.Equal(subject, got.GetSubjects()[0]), label+" subject")
		require.True(t, proto.Equal(target, got.GetTarget()), label+" target")
		t.Logf("%s: ordinary Create and Get returned canonical role and expected subject/scope/target", label)
		return id
	}
	b1 := create("B1", userSubject(u1), domain.SystemAdminRoleID, "iam.account", string(acc))
	create("B2", groupSubject(groupID), domain.SystemViewerRoleID, "iam.account", string(acc))
	b6 := w.clusterAllInScope(domain.SystemAdminRoleID)
	b6.Subjects = []*iamv1.Subject{userSubject(u4)}
	w.requireAdminRefusal(b6)

	for _, c := range checks {
		if c.allowed {
			w.pollCheck("user:"+string(c.user), c.verb, scObj1, true, c.label)
		}
	}
	for _, c := range checks {
		response, err := w.check("user:"+string(c.user), c.verb, scObj1)
		require.NoError(t, err, c.label+" after grants")
		require.NotNil(t, response)
		require.Equal(t, c.allowed, response.GetAllowed(), c.label)
		t.Logf("%s: Check %s/%s = %v", c.label, c.verb, scTierOfVerb[c.verb], response.GetAllowed())
	}

	w.ab.WithListByRole(accessbindingapp.NewListByRoleUseCase(w.repo).WithRelationStore(w.door, nil))
	listed, err := w.ab.ListByRole(actor, &iamv1.ListAccessBindingsByRoleRequest{
		RoleId: domain.SystemAdminRoleID, PageSize: 100,
	})
	require.NoError(t, err, "ListByRole for canonical administrator")
	require.NotNil(t, listed)
	observed := map[string]bool{}
	for _, binding := range listed.GetAccessBindings() {
		observed[binding.GetId()] = true
	}
	require.True(t, observed[b1], "ListByRole must contain B1")
	for _, b := range listed.GetAccessBindings() {
		for _, sub := range b.GetSubjects() {
			require.NotEqual(t, string(u4), sub.GetId(), "ListByRole must omit refused B6")
		}
	}
	t.Log("ListByRole: canonical system.admin contains B1 and omits refused B6")
}

// TestFreshRoleCutoverRefusalPreservesExistingCanonicalBinding checks the
// forward-only behavior: a failed Down leaves a legitimate new-ID grant intact.
func TestFreshRoleCutoverRefusalPreservesExistingCanonicalBinding(t *testing.T) {
	t.Run("SRCI-10b", checkCutoverRefusalPreservesCanonicalBinding)
}

func checkCutoverRefusalPreservesCanonicalBinding(t *testing.T) {
	if testing.Short() {
		t.Skip("нужен Postgres: пропуск в -short")
	}
	const cutoverVersion int64 = 20261214090000
	subj := srciReadSubject(t)
	require.Equal(t, cutoverVersion, subj.migration)
	ctx := t.Context()
	dsn := pgtest.NewEmptyDB(t)
	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS,
		goose.WithTableName("public.goose_db_version"), goose.WithDisableGlobalRegistry(true))
	require.NoError(t, err)
	_, err = provider.UpTo(ctx, cutoverVersion)
	require.NoError(t, err)
	version, err := provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, cutoverVersion, version, "must test Down from the cutover itself")

	w := wireSRCIWorld(t, dsn, subj)
	owner := mustSeedUser(t, ctx, w.pool, "b4owner")
	acc := seedAccountByOwner(t, ctx, w.pool, "b4-account", owner)
	gdSeedMembership(t, ctx, w.pool, w.u3, acc, string(domain.MembershipStateActive))
	verifyAddresses(t, ctx, w.pool)
	halves, err := kanamepg.NewCatalogRepo(w.pool).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	bundle, err := granteffect.NewBundle(ctx, authzmodel.DSL, halves, granteffect.ProjectorVersion)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	plans, err := authzmodel.New(bundle.ModelSource())
	require.NoError(t, err)

	runtime := fbOpenAuthorityLogin(t, ctx, w.pool, "")
	iampgtest.PreSuspensionAccounts(t, db, runtime.Config().ConnConfig.User)
	repo := fbActivateFullResourceWriter(t, ctx, w.repo, kanamepg.New(runtime, nil), bundle)
	require.NoError(t, repo.ValidateFullAuthorityBundle(ctx, bundle))
	writers, err := kanamepg.NewGrantPolicyWriters(ctx, repo, bundle)
	require.NoError(t, err)

	logger := slog.Default()
	door := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(runtime, plans), personmarks.New(runtime))
	w.ops = operations.NewRepo(runtime, "kaname")
	// The grant and its outbox commit together. This fixture has no background
	// materializer, so the rollback comparison observes a settled database.
	create := accessbindingapp.NewCreateAccessBindingUseCase(repo, w.ops, catalog.Fixed{F: facts}).
		WithRelationStore(door, logger).
		WithRegisteredKeys(kanamepg.NewRegisteredKeys(runtime)).
		WithBindingDecisions(writers)
	get := accessbindingapp.NewGetAccessBindingUseCase(repo).
		WithRelationStore(door, logger).
		WithRelationQueries(door)
	w.ab = accessbindingapp.NewHandler(create, nil, get, nil, nil, nil, nil)

	b4 := w.clusterAllInScope(domain.SystemAdminRoleID)
	b4.ScopeType, b4.ScopeId = "iam.account", string(acc)
	id := w.createDone(asUser(ctx, w.k), b4, "B4")
	before := w.getBinding(id)
	require.Equal(t, id, before.GetId())
	require.Equal(t, domain.SystemAdminRoleID, before.GetRoleId())

	snapshot := func() string {
		t.Helper()
		var row, roleID string
		var capabilityVersion int16
		require.NoError(t, db.QueryRowContext(ctx, `
			SELECT to_jsonb(b)::text, b.role_id, b.grant_capability_version
			FROM kaname.access_bindings b WHERE b.id = $1`, id).Scan(&row, &roleID, &capabilityVersion))
		require.Equal(t, domain.SystemAdminRoleID, roleID, "B4 stored canonical role")
		require.Equal(t, int16(1), capabilityVersion, "B4 committed through the FULL writer")
		return row
	}
	row := snapshot()
	state := iampgtest.SnapshotKanameRows(t, db)

	_, err = provider.Down(ctx)
	var refusal *pgconn.PgError
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, "55000", refusal.Code)
	require.Equal(t, "system role ID cutover is irreversible; use a fresh installation", refusal.Message)

	version, err = provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, cutoverVersion, version)
	require.Equal(t, state, iampgtest.SnapshotKanameRows(t, db), "B4 stored state changed after the refusal")
	require.True(t, proto.Equal(before, w.getBinding(id)), "B4 API response changed after the refusal")
	require.Equal(t, row, snapshot(), "B4 stored row changed after the refusal")
	t.Logf("B4: FULL CreateAccessBinding committed; Down refused with SQLSTATE %s; version %d and API/SQL snapshots unchanged", refusal.Code, version)
}
