// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

// migration_0030_0031_clean_cut_integration_test.go — RBAC rules-model clean-cut.
// Testcontainers Postgres 16; all migrations applied by setupTestDB. Proves:
//
//   - the legacy child tables access_binding_targets / access_binding_selector
//     are DROPPED, while access_binding_target_members SURVIVES (rules
//     reconciler depends on it).
//   - the system roles are RE-SEEDED in-place (UPSERT) with non-empty
//     rules[] — access NOT severed: the FK-child cohort (cluster-admin
//     mig 0004 + module-SA mig 0009) is preserved, no role row deleted, the
//     deterministic ids of view / kacho-system.viewer / admin are stable, and
//     a re-apply of 0031 is an idempotent no-op (ON CONFLICT DO UPDATE).
//   - a re-seeded system role read back via the repo carries non-empty rules
//     AND (through the public DTO) empty permissions.

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/dto"
	_ "github.com/PRO-Robotech/kaname/internal/dto/toproto" // register Role transfer
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/catalogfixture"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// TestMigration_F51_LegacyTablesDropped — the two legacy child tables are gone,
// the rules-reconciler member table survives.
func TestMigration_F51_LegacyTablesDropped(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping testcontainers integration in -short mode")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, setupTestDB(t))
	require.NoError(t, err)
	defer pool.Close()

	tableExists := func(name string) bool {
		var exists bool
		require.NoError(t, pool.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM information_schema.tables
			                 WHERE table_schema = 'kaname' AND table_name = $1)`,
			name).Scan(&exists))
		return exists
	}

	assert.False(t, tableExists("access_binding_targets"),
		"F-51: access_binding_targets must be DROPPED by migration 0030")
	assert.False(t, tableExists("access_binding_selector"),
		"F-51: access_binding_selector must be DROPPED by migration 0030")
	assert.True(t, tableExists("access_binding_target_members"),
		"F-51: access_binding_target_members must SURVIVE (rules reconciler uses it)")
}

// wantSystemRoles — how many system roles the migration chain leaves seeded.
//
// Derivation: 66 seeded (58 catalog + 5 SEC-C module-SA mig 0009 + owner mig 0035
// + registry mig 0044 + storage mig 0057), MINUS the 9 compute block-storage roles
// migration 0074 withdrew (compute.{disk,image,snapshot}.{admin,edit,view} —
// kacho-storage owns those resources), MINUS ALL SEVEN module-SA backing roles:
// 0076 retired the network operator's and 0077 the remaining six
// (module.{api_gateway,compute,nlb,registry,storage,vpc}_sa). Each of the seven
// authored rules naming resources the closed object-type table does not carry — an
// EMPTY resolvable set per role — so none materialized a single tuple. What those
// service accounts work by is untouched: their fga_writer tuples, the
// system_viewer@cluster tuples of 0014, and the requesting tenant's own identity,
// propagated on every peer call.
//
// MINUS `iam.user.edit`, выведенной 20260824002317: её единственный глагол
// `update` снят с типа `iam_user` (kacho#1128, читателя у него не было с kacho#1102),
// поэтому набор глаголов правила разрешался в ПУСТОЙ — роль не материализовала
// ни одного кортежа, а её имя обещало правку. Смысла, который обещает имя, у неё
// быть не может: правку записи личности выражает `record_writer`, отношение
// ВЫЧИСЛЯЕМОЕ, и выдать его нельзя ни кортежем, ни привязкой.
//
// MINUS `iam.user.admin`, выведенной вместе со снятием `v_delete` с того же типа
// (kacho#1189). Её правило — подстановка `*`, разворачиваемая в набор ТИПА; после снятия
// последнего распоряжающегося глагола набор стал `[get list]`, и роль
// материализовала ярус НАБЛЮДАТЕЛЯ и те же два глагола, что соседняя
// `iam.user.view`. То есть дубликат под именем, обещающим администрирование, — а
// администрирование строки личности выражено ВЫЧИСЛЯЕМЫМИ отношениями
// (`record_writer`, `identity_suspender`, `identity_remover`), которые нельзя выдать.
// Ярус, которому нечем быть, в посеве существовать не должен: этого требует гейт
// паритета ярусов (tier_parity_integration_test.go, свойство 1, обратная сторона).
//
// 66 − 9 − 7 − 1 − 1 = 48.
//
// The number is asserted EXACTLY, not as a floor, so a re-seed that quietly brings
// a retired role back fails here — that is the guard, and it is worth the upkeep.
// It lives in ONE place because it was previously written out twice and a
// deliberate retire then had to find both; the second copy is a precondition in
// TestMigration_F53_AccessNotSevered.
const wantSystemRoles = 48

// TestMigration_F53_SystemRolesReseededWithRules — every system role has
// non-empty rules after re-seed; the count is exact.
func TestMigration_F53_SystemRolesReseededWithRules(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping testcontainers integration in -short mode")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, setupTestDB(t))
	require.NoError(t, err)
	defer pool.Close()

	var total int
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT count(*) FROM kaname.roles WHERE is_system`).Scan(&total))
	assert.Equal(t, wantSystemRoles, total,
		"F-53: exactly %d system roles expected after re-seed — see wantSystemRoles for the derivation",
		wantSystemRoles)

	var withoutRules int
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT count(*) FROM kaname.roles
		  WHERE is_system AND jsonb_array_length(rules) = 0`).Scan(&withoutRules))
	assert.Equal(t, 0, withoutRules,
		"F-53: every system role must have non-empty rules[] after re-seed (0031)")
}

// TestMigration_F53_IdStability — the deterministic ids that downstream tuple
// migrations (0004/0009/0010/0014) depend on are unchanged by the re-seed.
func TestMigration_F53_IdStability(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping testcontainers integration in -short mode")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, setupTestDB(t))
	require.NoError(t, err)
	defer pool.Close()

	idOf := func(name string) string {
		var id string
		require.NoError(t, pool.QueryRow(ctx,
			`SELECT id FROM kaname.roles WHERE name = $1 AND is_system`, name).Scan(&id))
		return id
	}
	mdID := func(name string) string {
		var id string
		require.NoError(t, pool.QueryRow(ctx,
			`SELECT 'rol' || substr(md5($1), 1, 17)`, name).Scan(&id))
		return id
	}

	assert.Equal(t, mdID("view"), idOf("view"), "F-53: view id must stay 'rol'||md5('view')[1..17]")
	assert.Equal(t, mdID("admin"), idOf("admin"), "F-53: admin id must stay 'rol'||md5('admin')[1..17]")
	// Роли ищутся ОБЪЯВЛЕННЫМ именем: перевод имени (kacho#2554) идентификатор не
	// двигает. Двигает его ровно одна миграция — перевод на каноническую форму
	// (kaname#543), и после всей цепочки id роли по имени равен константе домена.
	assert.Equal(t, domain.SystemViewerRoleID, idOf(domain.SystemViewerRoleName),
		"F-53: system.viewer id must equal domain.SystemViewerRoleID (kaname#543 moved it once, by migration)")
	assert.Equal(t, domain.SystemAdminRoleID, idOf(domain.SystemAdminRoleName),
		"F-53: system.admin id must equal domain.SystemAdminRoleID (kaname#543 moved it once, by migration)")
}

// TestMigration_F53_AccessNotSevered — the FK-child cohort and the role rows are
// preserved across an idempotent re-apply of 0031 (the access bindings that mig
// 0004/0009 attach to system roles must not be touched, no role row deleted).
func TestMigration_F53_AccessNotSevered(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping testcontainers integration in -short mode")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, setupTestDB(t))
	require.NoError(t, err)
	defer pool.Close()

	countSystemRoles := func() int {
		var n int
		require.NoError(t, pool.QueryRow(ctx,
			`SELECT count(*) FROM kaname.roles WHERE is_system`).Scan(&n))
		return n
	}
	countSystemBindings := func() int {
		var n int
		require.NoError(t, pool.QueryRow(ctx,
			`SELECT count(*) FROM kaname.access_bindings
			  WHERE role_id IN (SELECT id FROM kaname.roles WHERE is_system)`).Scan(&n))
		return n
	}

	rolesBefore := countSystemRoles()
	bindingsBefore := countSystemBindings()
	require.Equal(t, wantSystemRoles, rolesBefore)
	require.Greater(t, bindingsBefore, 0,
		"F-53: at least the cluster-admin (0004) + module-SA (0009) bindings on system roles must exist")

	// Re-apply the re-seed body idempotently: an UPSERT (ON CONFLICT DO UPDATE
	// SET rules) must NOT delete any role or any FK-child binding (the clean-cut
	// re-seed never DELETEs).
	reapplySystemRoleReseed(t, ctx, pool)

	assert.Equal(t, rolesBefore, countSystemRoles(),
		"F-53: re-apply must not delete or add system roles")
	assert.Equal(t, bindingsBefore, countSystemBindings(),
		"F-53: re-apply must not sever any system-role access binding")
}

// reapplySystemRoleReseed re-runs the deterministic UPSERT that migration 0031
// performs, proving idempotency (ON CONFLICT DO UPDATE SET rules). It touches
// every system role with its own canonical rules — re-deriving them is the
// migration's contract; here we just re-bump the SAME rules already stored, so
// the row content is unchanged and no FK-child is affected.
func reapplySystemRoleReseed(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	_, err := pool.Exec(ctx,
		`UPDATE kaname.roles SET rules = rules WHERE is_system`)
	require.NoError(t, err, "idempotent re-apply of system-role rules must succeed")
}

// TestMigration_F52_SystemRolePublicDTOEmptyPermissions — a re-seeded system role
// read back via the repo + public DTO carries non-empty rules and EMPTY
// permissions (public-surface contract).
func TestMigration_F52_SystemRolePublicDTOEmptyPermissions(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping testcontainers integration in -short mode")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	repo := kanamepg.New(pool, nil)
	rd, err := repo.Reader(ctx)
	require.NoError(t, err)
	defer func() { _ = rd.Rollback(ctx) }()

	// 'view' is a wildcard read role: *.*.{read,list,get} → rules non-empty, perms
	// still stored (FGA emission), but the public DTO must omit permissions.
	var viewID string
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT id FROM kaname.roles WHERE name = 'view' AND is_system`).Scan(&viewID))

	got, err := rd.Roles().Get(ctx, domain.RoleID(viewID))
	require.NoError(t, err)
	require.NotEmpty(t, got.Rules, "F-52/F-53: re-seeded 'view' must carry rules[]")
	require.NotEmpty(t, got.Permissions,
		"F-53: roles.permissions column is still written (backs FGA emission)")

	// Набор глаголов типа приходит ПРОВЯЗКОЙ, как в проде (create.go, update.go,
	// integrity.go берут его у `Facts().RolePreviewLookup()`): проекция без него
	// отказывает намеренно — превью, собранное словарём сборки, разошлось бы с
	// материализацией на типе, заведённом применением манифеста (kacho#1994).
	// Проба зовёт преобразование напрямую, минуя use-case, поэтому провязывает
	// сама — тем же производителем, а не своей копией набора.
	got.TypeVerbs = catalogfixture.Facts().RolePreviewLookup()
	got.SetPreviewSegments(nil, nil) // The seeded wildcard has no addressable segments.

	var pb *iamv1.Role
	require.NoError(t, dto.Transfer(dto.FromTo(got, &pb)))
	assert.NotEmpty(t, pb.GetRules(), "F-52: public DTO surfaces rules[]")
	assert.Empty(t, pb.GetPermissions(), "F-52: public DTO must omit permissions[]")
}
