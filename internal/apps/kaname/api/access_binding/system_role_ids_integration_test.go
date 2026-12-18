// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding_test

// Пробы SRCI-01–04, SRCI-07б и SRCI-08 приёмки
// docs/engineering/acceptance/system-roles-carry-canonical-ids.md (kaname#543).

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// srciMalformed — роли ответа, которым судья формы фундамента отказывает.
func srciMalformed(roles []*iamv1.Role) []string {
	var bad []string
	for _, r := range roles {
		if !ids.HasKnownPrefix(r.GetId()) {
			bad = append(bad, r.GetName())
		}
	}
	sort.Strings(bad)
	return bad
}

// SRCI-01 — после всей цепочки каждый id роли, который отдаёт List, канонической
// формы; близнец SRCI-01б — без новой миграции таких ровно две, и это роли предмета.
func TestSystemRoleIDs_SRCI01_SeededRoleIDsAreCanonical(t *testing.T) {
	w := newSRCIWorld(t)

	roles := w.listAllRoles()
	t.Logf("SRCI-01: прочитано ролей %d (голова цепочки %d)", len(roles), w.subj.head())
	require.GreaterOrEqual(t, len(roles), 48, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): List отдал меньше посеянных ролей")

	byName := map[string]string{}
	for _, r := range roles {
		byName[r.GetName()] = r.GetId()
	}
	assert.Empty(t, srciMalformed(roles), "SRCI-01: роли, чей id не проходит ids.HasKnownPrefix")
	assert.Equal(t, domain.SystemAdminRoleID, byName[domain.SystemAdminRoleName], "SRCI-01: id system.admin")
	assert.Equal(t, domain.SystemViewerRoleID, byName[domain.SystemViewerRoleName], "SRCI-01: id system.viewer")
}

func TestSystemRoleIDs_SRCI01b_WithoutTheMigrationExactlyTheTwoAreMalformed(t *testing.T) {
	subj := srciReadSubject(t)
	w := newSRCIPredecessorWorld(t, subj)

	roles := w.listAllRoles()
	t.Logf("SRCI-01б: прочитано ролей %d на версии %d", len(roles), subj.preceding())
	require.GreaterOrEqual(t, len(roles), 48, "НЕ-ВЫПОЛНИЛОСЬ(фикстура): List отдал меньше посеянных ролей")
	assert.Equal(t, []string{domain.SystemAdminRoleName, domain.SystemViewerRoleName}, srciMalformed(roles),
		"SRCI-01б: без новой миграции не в форме ровно две роли предмета")
}

// SRCI-02 — константы домена канонической формы, различны и не совпадают ни с
// одним из прочих посеянных id; близнец SRCI-02б — прежние id формы не проходят.
func TestSystemRoleIDs_SRCI02_ConstantsAreCanonical(t *testing.T) {
	subj := srciReadSubject(t)

	// Близнец SRCI-02б — первым: он же контроль разбора прежних id.
	assert.False(t, ids.HasKnownPrefix(subj.oldAdmin), "SRCI-02б: прежний id admin проходит судью формы")
	assert.False(t, ids.HasKnownPrefix(subj.oldViewer), "SRCI-02б: прежний id viewer проходит судью формы")

	assert.True(t, ids.HasKnownPrefix(domain.SystemAdminRoleID), "SRCI-02: SystemAdminRoleID не канонической формы")
	assert.True(t, ids.HasKnownPrefix(domain.SystemViewerRoleID), "SRCI-02: SystemViewerRoleID не канонической формы")
	assert.NotEqual(t, domain.SystemAdminRoleID, domain.SystemViewerRoleID, "SRCI-02: значения различны")
	for _, id := range subj.seeded {
		if id == subj.oldAdmin || id == subj.oldViewer {
			continue
		}
		assert.NotEqual(t, id, domain.SystemAdminRoleID, "SRCI-02: SystemAdminRoleID совпал с посеянным id")
		assert.NotEqual(t, id, domain.SystemViewerRoleID, "SRCI-02: SystemViewerRoleID совпал с посеянным id")
	}
}

// SRCI-03 — роль читается по НОВОМУ id: Get и GetRoleCompiled.
func TestSystemRoleIDs_SRCI03_RoleIsReadByTheNewID(t *testing.T) {
	if testing.Short() {
		t.Skip("нужен Postgres: пропуск в -short")
	}
	subj := srciReadSubject(t)
	authored := readSRCIPredecessorRules(t, subj)
	w := wireSRCIWorld(t, setupTestDB(t), subj)

	for _, c := range []struct{ id, name string }{
		{domain.SystemAdminRoleID, domain.SystemAdminRoleName},
		{domain.SystemViewerRoleID, domain.SystemViewerRoleName},
	} {
		t.Run(c.name, func(t *testing.T) {
			expectedRules := authored[c.name]
			t.Run("GetRules", func(t *testing.T) {
				r, err := w.roles.Get(asUser(w.ctx, w.k), &iamv1.GetRoleRequest{RoleId: c.id})
				require.NoError(t, err)
				assert.Equal(t, c.id, r.GetId(), "SRCI-03: id")
				assert.Equal(t, c.name, r.GetName(), "SRCI-03: name")
				assert.True(t, r.GetIsSystem(), "SRCI-03: isSystem")

				// The generated Go JSON tags use the stored rule field names.
				rawRules, err := json.Marshal(r.GetRules())
				require.NoError(t, err, "SRCI-03: encode Get.rules")
				actualRules, err := domain.DecodeRules(rawRules)
				require.NoError(t, err, "SRCI-03: decode Get.rules for comparison")
				assert.ElementsMatch(t, expectedRules, actualRules,
					"SRCI-03: Get.rules differs from the predecessor's authored rules")
			})
			t.Run("GetRoleCompiled", func(t *testing.T) {
				compiled, err := w.iiam.GetRoleCompiled(w.ctx, &iamv1.GetRoleCompiledRequest{RoleId: c.id})
				require.NoError(t, err)
				assert.Equal(t, c.id, compiled.GetRoleId(), "SRCI-03: GetRoleCompiled.roleId")

				projected, err := domain.CompileRules(expectedRules)
				require.NoError(t, err, "SRCI-03: compile the predecessor's authored rules")
				require.NotEmpty(t, projected, "SRCI-03: empty expected F5 projection")
				expected := make([]string, len(projected))
				for index, permission := range projected {
					expected[index] = string(permission)
				}
				assert.ElementsMatch(t, expected, compiled.GetPermissions(),
					"SRCI-03: F5 projection differs from the predecessor's authored rules")
			})
		})
	}
	// Читается ли роль по ИМЕННО новому id, а не по прежнему, — предмет.
	w.subj.requireSubject(t, "SRCI-03")
}

// SRCI-04 — прежние id не адресуют ничего: Get admin — NOT_FOUND, Get viewer —
// INVALID_ARGUMENT, выдача на прежний id admin — FAILED_PRECONDITION без операции.
// Близнецы — SRCI-03 (Get по новому id) и SRCI-08 (выдача на новый id).
func TestSystemRoleIDs_SRCI04_OldIDsAddressNothing(t *testing.T) {
	w := newSRCIWorld(t)
	old := w.subj

	// Контроль пути: тот же глагол с id той же формы и длины, что у прежнего id
	// admin, отвечает тем же отказом «нет такой роли» — путь отказа жив.
	ghost := domain.PrefixRole + strings.Repeat("z", domain.ShortIDLen-len(domain.PrefixRole))
	_, err := w.roles.Get(asUser(w.ctx, w.k), &iamv1.GetRoleRequest{RoleId: ghost})
	requireSyncRefusal(t, err, codes.NotFound, "Role "+ghost+" not found", "SRCI-04 контроль: несуществующая роль")

	_, err = w.roles.Get(asUser(w.ctx, w.k), &iamv1.GetRoleRequest{RoleId: old.oldAdmin})
	assert.Equal(t, codes.NotFound, status.Code(err), "SRCI-04: Get прежнего id admin — код (ошибка %v)", err)
	assert.Equal(t, "Role "+old.oldAdmin+" not found", status.Convert(err).Message(), "SRCI-04: Get прежнего id admin — текст")
	assert.Empty(t, fieldViolations(status.Convert(err)), "SRCI-04: Get прежнего id admin без нарушений полей")

	_, err = w.roles.Get(asUser(w.ctx, w.k), &iamv1.GetRoleRequest{RoleId: old.oldViewer})
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "SRCI-04: Get прежнего id viewer — код (ошибка %v)", err)
	assert.Equal(t, "invalid role id '"+old.oldViewer+"'", status.Convert(err).Message(), "SRCI-04: Get прежнего id viewer — текст")
	assert.Empty(t, fieldViolations(status.Convert(err)), "SRCI-04: Get прежнего id viewer без нарушений полей")

	before := w.opsCount()
	op, err := w.ab.Create(asUser(w.ctx, w.k), w.clusterAllInScope(old.oldAdmin))
	assert.Nil(t, op, "SRCI-04: структурный отказ не возвращает Operation")
	if op != nil {
		// Операция всё же отчеканена: доводим её до конца, чтобы фон не писал в
		// базу, которую снимает уборка.
		awaitOp(t, w.ctx, w.ops, op.GetId())
	}
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "SRCI-04: выдача на прежний id admin — код (ошибка %v)", err)
	assert.Equal(t, "Role "+old.oldAdmin+" not found", status.Convert(err).Message(), "SRCI-04: выдача на прежний id admin — текст")
	assert.Empty(t, fieldViolations(status.Convert(err)), "SRCI-04: структурный отказ без нарушений полей")
	assert.Equal(t, before, w.opsCount(), "SRCI-04: отказ отчеканил Operation")
}

// SRCI-07б — в новой базе выдача system.viewer публикует событие о субъекте.
func TestSystemRoleIDs_SRCI07b_CreatePublishesSubjectChange(t *testing.T) {
	w := newSRCIWorld(t)
	acc := seedAccountByOwner(t, w.ctx, w.pool, "acc-srci-07", w.k)
	iiam := w.iiam.WithSubjectChange(service.NewSubjectChangeService(kanamepg.NewSubjectChangeRepo(w.pool, nil)))

	before, err := iiam.PollSubjectChanges(w.ctx, &iamv1.PollSubjectChangesRequest{})
	require.NoError(t, err, "SRCI-07б: начальный курсор")
	require.NotNil(t, before)
	cursor := before.GetHeadId()
	fromCursor := &iamv1.PollSubjectChangesRequest{SinceId: cursor}
	baseline, err := iiam.PollSubjectChanges(w.ctx, fromCursor)
	require.NoError(t, err, "SRCI-07б: опрос непосредственно перед выдачей")
	require.NotNil(t, baseline)
	require.Empty(t, baseline.GetChanges(), "SRCI-07б: до выдачи нет новых изменений")
	require.Equal(t, cursor, baseline.GetHeadId(), "SRCI-07б: до выдачи курсор не меняется")

	w.createDone(asUser(w.ctx, w.k), &iamv1.CreateAccessBindingRequest{
		Subjects:  []*iamv1.Subject{userSubject(w.u3)},
		RoleId:    domain.SystemViewerRoleID,
		ScopeType: "iam.account",
		ScopeId:   string(acc),
		Target:    allInScopeTarget(),
	}, "SRCI-07б: выдача system.viewer")

	after, err := iiam.PollSubjectChanges(w.ctx, fromCursor)
	require.NoError(t, err, "SRCI-07б: опрос после выдачи")
	require.NotNil(t, after)
	assert.Greater(t, after.GetHeadId(), cursor, "SRCI-07б: курсор продвинулся")
	assert.True(t, slices.ContainsFunc(after.GetChanges(), func(change *iamv1.SubjectChange) bool {
		return change.GetId() > cursor && change.GetSubjectId() == string(w.u3) &&
			change.GetSubjectType() == string(domain.SubjectTypeUser) && change.GetOp() == "binding_upsert"
	}), "SRCI-07б: ожидается событие выдачи о %s, получено %v", w.u3, after.GetChanges())
}

// CA-01, CA-02 и SRCI-08б. Меняем только область одной и той же заявки.
func TestSystemRoleIDs_SRCI08_GlobalRefusalAndAccountGrant(t *testing.T) {
	w := newSRCIWorld(t)
	const trunkRule = "GLOBAL scope requires names or labels selector for non-cluster-admin roles"

	before := w.opsCount()
	_, err := w.ab.Create(asUser(w.ctx, w.k), w.clusterAllInScope(domain.SystemViewerRoleID))
	requireSyncRefusal(t, err, codes.InvalidArgument, trunkRule, "SRCI-08б: роль наблюдателя на кластере")
	assert.Equal(t, before, w.opsCount(), "SRCI-08б: отказ отчеканил Operation")

	w.subj.requireSubject(t, "SRCI-08")

	owner := mustSeedUser(t, w.ctx, w.pool, "caowner")
	acc := seedAccountByOwner(t, w.ctx, w.pool, "ca-account", owner)
	prj := seedProjectInAccount(t, w.ctx, w.pool, acc, "ca-project")
	seedMirrorObject(t, w.ctx, w.pool, scTargetType, scObj1, string(prj), string(acc))
	gdSeedMembership(t, w.ctx, w.pool, w.u3, acc, string(domain.MembershipStateActive))
	verifyAddresses(t, w.ctx, w.pool)
	req := w.clusterAllInScope(domain.SystemAdminRoleID)
	actor := asUser(w.ctx, w.k)
	_, err = w.ab.Create(asUser(w.ctx, owner), req)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.NotContains(t, status.Convert(err).Message(), "GLOBAL")
	require.Equal(t, before, w.opsCount())

	w.requireAdminRefusal(req)
	req.ScopeType, req.ScopeId = "iam.account", string(acc)
	id := w.createDone(actor, req, "CA-02")
	granted := w.getBinding(id)
	require.Equal(t, domain.SystemAdminRoleID, granted.GetRoleId())
	require.Equal(t, req.ScopeType, granted.GetScopeType())
	require.Equal(t, req.ScopeId, granted.GetScopeId())
	require.Len(t, granted.GetSubjects(), 1)
	require.Equal(t, string(w.u3), granted.GetSubjects()[0].GetId())
	w.pollCheck("user:"+string(w.u3), "update", scObj1, true, "CA-02")
	w.requireNoClusterRight(string(w.u3))
}

func (w *srciWorld) requireNoClusterRight(user string) {
	w.t.Helper()
	allowed, err := w.door.Check(w.ctx, "user:"+user, "system_admin", "cluster:"+domain.ClusterSingletonID)
	require.NoError(w.t, err)
	require.False(w.t, allowed, "CA-01/02: subject acquired cluster administration")
}

func (w *srciWorld) requireAdminRefusal(req *iamv1.CreateAccessBindingRequest) {
	w.t.Helper()
	count := func() int {
		var n int
		require.NoError(w.t, w.pool.QueryRow(w.ctx, "SELECT count(*) FROM kaname.access_bindings").Scan(&n))
		return n
	}
	user := req.GetSubjects()[0].GetId()
	w.requireNoClusterRight(user)
	ops, bindings := w.opsCount(), count()
	op, err := w.ab.Create(asUser(w.ctx, w.k), req)
	requireSyncRefusal(w.t, err, codes.InvalidArgument, "Cannot grant a cluster administrator role through an access binding at GLOBAL scope", "CA-01")
	require.Nil(w.t, op)
	require.Equal(w.t, ops, w.opsCount())
	require.Equal(w.t, bindings, count())
	w.requireNoClusterRight(user)
}
