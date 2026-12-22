// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding_test

// Прежние ID разбираются из применённых миграций, чтобы проверить отсутствие
// старого адреса у обеих ролей. Положительные сценарии читают и выдают роли
// в новой базе после полной цепочки миграций.

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/pgtest"

	internaliamapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/testsupport/catalogfixture"
	"github.com/PRO-Robotech/kaname/internal/testsupport/iampgtest"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// srciAcceptance — имя приёмки, которое цитирует испытуемая миграция.
const srciAcceptance = "system-roles-carry-canonical-ids.md"

// srciSubject — что о предмете известно из дерева.
type srciSubject struct {
	versions  []int64
	migration int64  // 0 — миграции, цитирующей приёмку, нет
	oldAdmin  string // прежний id admin — разбором 0001
	oldViewer string // прежний id viewer — разбором 0001
	seeded    []string
}

var (
	reSRCIRoleInsert = regexp.MustCompile(`^INSERT INTO kaname\.roles \(id, [^)]*\) VALUES \('([^']*)', (?:NULL|'[^']*'), '([^']*)'`)
	reSRCIRename     = regexp.MustCompile(`\('(rol[0-9a-z]*)',\s*'([^']*)',\s*'([^']*)'\)`)
)

func srciSortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// srciReadSubject — перепись каталога миграций и разбор посева ролей.
func srciReadSubject(t *testing.T) srciSubject {
	t.Helper()
	entries, err := fs.ReadDir(migrations.FS, ".")
	require.NoError(t, err, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): каталог миграций читается")
	var s srciSubject
	bodies := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".sql") {
			continue
		}
		prefix, _, ok := strings.Cut(name, "_")
		require.True(t, ok, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): имя миграции %s без версии", name)
		v, err := strconv.ParseInt(prefix, 10, 64)
		require.NoError(t, err, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): версия миграции %s", name)
		s.versions = append(s.versions, v)
		body, err := fs.ReadFile(migrations.FS, name)
		require.NoError(t, err, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): тело миграции %s", name)
		if strings.Contains(string(body), srciAcceptance) && (s.migration == 0 || v < s.migration) {
			s.migration = v
		}
		bodies[name] = string(body)
	}
	// Вставка свода: id → имя, которым она его посеяла.
	seededName := map[string]string{}
	for _, line := range strings.Split(bodies["0001_initial.sql"], "\n") {
		if m := reSRCIRoleInsert.FindStringSubmatch(line); m != nil {
			s.seeded = append(s.seeded, m[1])
			seededName[m[1]] = m[2]
		}
	}
	// Перевод имени — тройка (id, прежнее имя, объявленное имя) ВЕРХНЕЙ половины применённой
	// миграции. Тройка засчитывается, лишь когда свод посеял именно этот id именно
	// под прежним именем: так разбор адресует строку вставки свода по имени, а
	// прежнее написание имени в этом файле не выписывается.
	found := map[string][]string{}
	for _, name := range srciSortedKeys(bodies) {
		for _, m := range reSRCIRename.FindAllStringSubmatch(migrations.MigrationUpSection(bodies[name]), -1) {
			if seededName[m[1]] == m[2] && (m[3] == domain.SystemAdminRoleName || m[3] == domain.SystemViewerRoleName) {
				found[m[3]] = append(found[m[3]], m[1])
			}
		}
	}
	sort.Slice(s.versions, func(i, j int) bool { return s.versions[i] < s.versions[j] })
	require.NotEmpty(t, s.versions, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): каталог миграций пуст")
	require.Len(t, s.seeded, 48, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): разбор вставок ролей 0001 (§0.1 приёмки — 48)")
	require.Lenf(t, found[domain.SystemAdminRoleName], 1, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): вставка свода роли %s по переводу имени", domain.SystemAdminRoleName)
	require.Lenf(t, found[domain.SystemViewerRoleName], 1, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): вставка свода роли %s по переводу имени", domain.SystemViewerRoleName)
	s.oldAdmin, s.oldViewer = found[domain.SystemAdminRoleName][0], found[domain.SystemViewerRoleName][0]
	// Контроль разборщика: найдено ровно два прежних id, и оба судье формы фундамента
	// негодны — иначе разобрано не то, о чём приёмка.
	require.NotEqual(t, s.oldAdmin, s.oldViewer, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): прежние id admin и viewer совпали")
	require.False(t, ids.HasKnownPrefix(s.oldAdmin), "НЕ-ВЫПОЛНИЛОСЬ(фикстура): разобранный прежний id admin годен судье формы")
	require.False(t, ids.HasKnownPrefix(s.oldViewer), "НЕ-ВЫПОЛНИЛОСЬ(фикстура): разобранный прежний id viewer годен судье формы")
	return s
}

// head — старшая миграция дерева.
func (s srciSubject) head() int64 { return s.versions[len(s.versions)-1] }

// preceding — версия «все миграции кроме новой»: старшая ниже испытуемой, а без
// испытуемого — голова.
func (s srciSubject) preceding() int64 {
	var best int64
	for _, v := range s.versions {
		if (s.migration == 0 || v < s.migration) && v > best {
			best = v
		}
	}
	return best
}

// absent — чего из предмета нет; пусто — предмет есть.
func (s srciSubject) absent() []string {
	var out []string
	if s.migration == 0 {
		out = append(out, fmt.Sprintf("миграции, цитирующей %s, нет (миграций %d, голова %d)",
			srciAcceptance, len(s.versions), s.head()))
	}
	for _, c := range []struct{ name, now, old string }{
		{"domain.SystemAdminRoleID", domain.SystemAdminRoleID, s.oldAdmin},
		{"domain.SystemViewerRoleID", domain.SystemViewerRoleID, s.oldViewer},
	} {
		switch {
		case c.now == c.old:
			out = append(out, c.name+" равна прежнему id — нового id нет")
		case !ids.HasKnownPrefix(c.now):
			out = append(out, fmt.Sprintf("%s=%q не проходит ids.HasKnownPrefix", c.name, c.now))
		}
	}
	return out
}

// requireSubject — испытуемый обязан существовать. Зовётся ПОСЛЕ проверки фикстуры.
func (s srciSubject) requireSubject(t *testing.T, scenario string) {
	t.Helper()
	if a := s.absent(); len(a) > 0 {
		t.Fatalf("%s: ИСПЫТУЕМОГО НЕТ: %s", scenario, strings.Join(a, "; "))
	}
}

type srciWorld struct {
	*scWorld
	subj  srciSubject
	roles *roleapp.Handler
	iiam  *internaliamapp.Handler
	k     domain.UserID
	u3    domain.UserID
}

func newSRCIWorld(t *testing.T) *srciWorld {
	t.Helper()
	if testing.Short() {
		t.Skip("нужен Postgres: пропуск в -short")
	}
	return wireSRCIWorld(t, setupTestDB(t), srciReadSubject(t))
}

// Исторический двойник SRCI-01б поднимает свою пустую базу только до
// предшественника смены ID. Он проверяет исходную форму посева.
func newSRCIPredecessorWorld(t *testing.T, subj srciSubject) *srciWorld {
	t.Helper()
	if testing.Short() {
		t.Skip("нужен Postgres: пропуск в -short")
	}
	dsn, db := openSRCIPredecessorDB(t, subj.preceding())
	iampgtest.PreSuspensionAccounts(t, db, "")
	return wireSRCIWorld(t, dsn, subj)
}

func openSRCIPredecessorDB(t *testing.T, version int64) (string, *sql.DB) {
	t.Helper()
	dsn := pgtest.NewEmptyDB(t)
	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS,
		goose.WithTableName("public.goose_db_version"), goose.WithDisableGlobalRegistry(true))
	require.NoError(t, err)
	_, err = provider.UpTo(t.Context(), version)
	require.NoError(t, err, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): накат до %d", version)
	applied, err := provider.GetDBVersion(t.Context())
	require.NoError(t, err)
	require.Equal(t, version, applied, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): версия предшественника")
	return dsn, db
}

func readSRCIPredecessorRules(t *testing.T, subj srciSubject) map[string]domain.Rules {
	t.Helper()
	_, db := openSRCIPredecessorDB(t, subj.preceding())
	rows, err := db.QueryContext(t.Context(), `
		SELECT name, rules
		FROM kaname.roles
		WHERE name IN ($1, $2) AND is_system AND live AND cluster_id = $3`,
		domain.SystemAdminRoleName, domain.SystemViewerRoleName, domain.ClusterSingletonID)
	require.NoError(t, err, "SRCI-03: read authored rules from the pristine predecessor")
	defer func() { _ = rows.Close() }()

	byName := make(map[string]domain.Rules, 2)
	for rows.Next() {
		var name string
		var raw []byte
		require.NoError(t, rows.Scan(&name, &raw))
		require.NotContains(t, byName, name, "SRCI-03: duplicate predecessor role")
		rules, err := domain.DecodeRules(raw)
		require.NoErrorf(t, err, "SRCI-03: decode predecessor rules for %s", name)
		require.NotEmptyf(t, rules, "SRCI-03: empty predecessor rules for %s", name)
		byName[name] = rules
	}
	require.NoError(t, rows.Err())
	require.Contains(t, byName, domain.SystemAdminRoleName)
	require.Contains(t, byName, domain.SystemViewerRoleName)
	t.Logf("SRCI-03: read authored rules for both roles from pristine migration version %d", subj.preceding())
	return byName
}

func wireSRCIWorld(t *testing.T, dsn string, subj srciSubject) *srciWorld {
	t.Helper()
	ctx := context.Background()
	sc := wireSCWorld(t, ctx, poolFromDSN(t, dsn))
	w := &srciWorld{scWorld: sc, subj: subj}
	cat := catalogfixture.Source()
	w.roles = roleapp.NewHandler(nil, nil, nil,
		roleapp.NewGetRoleUseCase(sc.repo, cat),
		roleapp.NewListRolesUseCase(sc.repo, cat).WithRelationStore(sc.door))
	w.iiam = internaliamapp.NewHandler(nil, nil).
		WithRoleCompiledReader(roleapp.NewGetRoleCompiledUseCase(sc.repo))

	// Старт службы пересчитывает проекции системных ролей (`cmd/kaname/serve.go`) тем
	// же порядком: селекторы правил (:2141, тело `BackfillOwnerBindings`), глаголы
	// (:2162), сегменты правил (:2201). Без этого шага мир был бы базой, которую служба
	// ни разу не поднимала: селекторов у системных ролей нет, и правило-подстановка не
	// адресует ни одного объекта.
	require.NoError(t, seed.SyncAllSystemRoleSelectors(ctx, sc.pool),
		"НЕ-ВЫПОЛНИЛОСЬ(фикстура): пересчёт селекторов правил системных ролей")
	_, err := seed.ReseedSystemRoleVerbs(ctx, sc.repo, sc.pool, catalogfixture.Facts(), nil)
	require.NoError(t, err, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): пересчёт проекции глаголов системных ролей")
	_, err = seed.ReseedSystemRoleRuleRefs(ctx, sc.repo, sc.pool, nil)
	require.NoError(t, err, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): пересчёт проекции сегментов правил системных ролей")

	// K — кластерный администратор объявленным путём (роль `admin`, не предмет),
	// с подтверждённым адресом и живой сессией уровня «2»; U3 — без выдач.
	w.k = mustSeedUser(t, ctx, sc.pool, "srcik")
	w.u3 = mustSeedUser(t, ctx, sc.pool, "srciu3")
	verifyAddresses(t, ctx, sc.pool)
	_, err = sc.pool.Exec(ctx, `SELECT kaname.restore_cluster_admin('user', $1)`, string(w.k))
	require.NoError(t, err, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): кластерный администратор объявленным путём")
	seedLiveHumanSession(t, sc, w.k)
	return w
}

// getBinding — выдача глазами K.
func (w *srciWorld) getBinding(id string) *iamv1.AccessBinding {
	w.t.Helper()
	pb, err := w.ab.Get(asUser(w.ctx, w.k), &iamv1.GetAccessBindingRequest{AccessBindingId: id})
	require.NoErrorf(w.t, err, "Get выдачи %s", id)
	return pb
}

// clusterAllInScope — тело SRCI-08: U3 → роль, кластер, «все объекты области».
func (w *srciWorld) clusterAllInScope(role string) *iamv1.CreateAccessBindingRequest {
	return &iamv1.CreateAccessBindingRequest{
		Subjects: []*iamv1.Subject{userSubject(w.u3)}, RoleId: role,
		ScopeType: "iam.cluster", ScopeId: domain.ClusterSingletonID, Target: allInScopeTarget(),
	}
}

func (w *srciWorld) opsCount() int {
	w.t.Helper()
	var n int
	require.NoError(w.t, w.pool.QueryRow(w.ctx, `SELECT count(*) FROM kaname.operations`).Scan(&n))
	return n
}

// listAllRoles — все страницы `List` глазами K.
func (w *srciWorld) listAllRoles() []*iamv1.Role {
	w.t.Helper()
	var out []*iamv1.Role
	token := ""
	for page := 0; ; page++ {
		require.Less(w.t, page, 100, "List: страниц больше 100 — обход не сходится")
		resp, err := w.roles.List(asUser(w.ctx, w.k), &iamv1.ListRolesRequest{PageSize: 1000, PageToken: token})
		require.NoError(w.t, err, "List ролей")
		out = append(out, resp.GetRoles()...)
		token = resp.GetNextPageToken()
		if token == "" {
			return out
		}
	}
}
