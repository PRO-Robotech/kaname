// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// system_grant_surface_integration_test.go — У СВЕЖЕЙ ПЛАТФОРМЫ НЕТ ДЕЙСТВУЮЩЕГО
// ДОСТУПА ПОМИМО ПОВЕРХНОСТИ ВЫДАЧ.
//
// ─────────────────────────────────────────────────────────────────────────────
// ПРЕДМЕТ
//
// Администратор отвечает на вопрос «кому что выдано» перечислением выдач. Пока
// часть действующих оснований заведена помимо этой поверхности — прямыми
// фактами посева, — ответ неполон ровно на всё встроенное, и «ничего не выдано»
// неотличимо от «выдано в обход». Отозвать такое тоже нечем: отзыв работает над
// выдачей, а её нет.
//
// Здесь это свойство измеряется, а не утверждается: проба поднимает пустую базу,
// прогоняет всю цепочку миграций и требует для каждого основания доступа
// действующую выдачу. Прямой системный факт сверяется с системной выдачей,
// а владение штатным аккаунтом — с защищённой выдачей роли владельца и её
// журналом эффектов.
//
// ─────────────────────────────────────────────────────────────────────────────
// ЧТО ОСНОВАНИЕМ ДОСТУПА ЗДЕСЬ НЕ СЧИТАЕТСЯ — И ПОЧЕМУ ЭТО НАЗВАНО, А НЕ УМОЛЧАНО
//
// ЧЛЕНСТВО (`member` на объекте группы) — не выдача, а состав группы, и у него
// СВОЯ поверхность: состав виден перечислением членов. Требовать под него выдачу
// значило бы завести второе место об одном предмете.
//
// КЛАСТЕРНЫЙ АДМИНИСТРАТОР живёт отдельной таблицей со своей поверхностью
// (выдать / отозвать / перечислить), и она остаётся раздельной по решению
// (kacho#914, решение 2 в `docs/engineering/architecture/grant-surface-boundaries.md`):
// его выдают и отзывают иначе, и это единственный доступ, обязанный работать,
// когда сломано всё остальное. Сведено ЧТЕНИЕ — перечисление выдач возвращает и
// его записи, называя вид, — а выдача осталась своей. Перепись его СЧИТАЕТ и
// печатает, чтобы «не покрыт» было отличимо от «не существует».
//
// ─────────────────────────────────────────────────────────────────────────────
// ПОЧЕМУ НА СВЕЖЕЙ БАЗЕ, А НЕ НА ЖИВОЙ
//
// На работающей платформе владение и указатель на предка производит регистрация
// ресурса. Миграция Registry создаёт те же два структурных факта для штатного
// аккаунта, который существовал до нативной регистрации. Перепись проверяет
// их точное происхождение отдельно, а указатель на кластер учитывает как
// топологию иерархии.

package migrations_test

import (
	"database/sql"
	"fmt"
	"slices"
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

// membershipRelation — отношение состава группы, которое перепись считает отдельно.
const membershipRelation = "member"

// hierarchyAnchors — якоря, на которых выдача выразима. Факты вне иерархии
// считаются отдельно. Их число должно быть нулём.
const hierarchyAnchors = `('cluster', 'account', 'project')`

// Постоянные идентификаторы штатного аккаунта и выдачи из 0001_initial.sql.
// Миграция Registry подтверждает их при записи структурных фактов.
const (
	stockAccountID      = "acc1a18042d81fb438d6"
	stockOwnerID        = "usr1a18042d81fb438d6"
	stockOwnerBindingID = "acb13303edeb2b3605c8"
)

// accessBasis позволяет сверить точный факт в контрольной пробе.
type accessBasis struct {
	ObjectType string
	ObjectID   string
	Relation   string
	Subject    string
}

// grantSurfaceCensus — что перепись прочитала. Печатается ВСЕГДА: «ноль
// находок» обязано быть отличимо от «ноль прочитанного».
type grantSurfaceCensus struct {
	Bases          int // оснований доступа всего
	Membership     int // из них членство (своя поверхность — состав группы)
	OffHierarchy   int // из них на якоре вне иерархии (выдачей не выражается)
	Hierarchy      int // из них факты на якорях иерархии
	Matched        int // из иерархии — с парной действующей системной выдачей
	StockOwner     int // из иерархии — штатное владение с подтверждённой выдачей
	StockParent    int // из иерархии — подтверждённый указатель штатного аккаунта
	SystemGrants   int // системных выдач в таблице выдач
	OrdinaryGrants int // обычных выдач
	ClusterAdmins  int // строк отдельной таблицы кластерных администраторов
	Findings       []accessBasis
}

func (c grantSurfaceCensus) report() string {
	return fmt.Sprintf(
		"осмотрено: фактов %d = в иерархии %d + членство %d + вне иерархии %d; "+
			"в иерархии: с парной системной выдачей %d, штатное владение %d, штатный указатель %d, находок %d; "+
			"выдач системных %d, обычных %d; кластерных администраторов отдельной таблицей %d",
		c.Bases, c.Hierarchy, c.Membership, c.OffHierarchy, c.Matched, c.StockOwner, c.StockParent, len(c.Findings),
		c.SystemGrants, c.OrdinaryGrants, c.ClusterAdmins)
}

// upAllIAMMigrations доводит цепочку до конца.
func upAllIAMMigrations(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	goose.SetBaseFS(migrations.FS)
	require.NoError(t, goose.SetDialect("postgres"))
	require.NoError(t, goose.Up(db, "."),
		"цепочка обязана доходить до конца — иначе перепись говорит не о том дереве")
	return db
}

// subjectRefSQL — субъект выдачи в той же форме, в какой он лежит у основания.
// Форма ОДНА и производится в дереве `domain.FGASubjectRef`; здесь она
// воспроизведена запросом, потому что перепись идёт по базе, а не по коду.
const subjectRefSQL = `CASE b.subject_type
                         WHEN 'service_account' THEN 'service_account:' || b.subject_id
                         WHEN 'group'           THEN 'group:' || b.subject_id || '#member'
                         WHEN 'system_class'    THEN 'system_class:' || b.subject_id
                         ELSE                        'user:' || b.subject_id
                       END`

// У обоих штатных фактов есть точная запись в журнале производителя без условия.
const stockAccountJournalSQL = `
	SELECT count(*) FROM ONLY kaname.accounts a
	JOIN ONLY kaname.users u ON u.id = a.owner_user_id
	JOIN ONLY kaname.fga_outbox o ON o.created_at = f.source_version
	WHERE a.id = f.object_id AND u.id = $2
	  AND (f.condition_name, f.condition_params) = ('', '{}'::jsonb)
	  AND o.event_type = 'fga.tuple.write'
	  AND o.payload = jsonb_build_object('user', f.subject, 'relation', f.relation, 'object', 'account:' || f.object_id)`

// Штатное владение видно и отзывается через его обычную выдачу роли владельца.
const stockOwnerMatchSQL = `
	SELECT 1 FROM ONLY kaname.access_bindings b
	JOIN ONLY kaname.roles r ON r.id = b.role_id
	JOIN ONLY kaname.access_binding_subjects s ON s.binding_id = b.id
	JOIN ONLY kaname.access_binding_emitted_tuples e ON e.binding_id = b.id
	WHERE b.id = $3 AND r.id = $4 AND r.live
	  AND (b.subject_type, b.subject_id, b.resource_type, b.resource_id) = ('user', $2, 'account', f.object_id)
	  AND b.status = 'ACTIVE' AND b.scope = $5 AND b.deletion_protection
	  AND b.expires_at IS NULL AND b.revoked_at IS NULL AND b.narrowed_at IS NULL
	  AND b.target = '{"allInScope":true}'::jsonb AND b.target_digest = 'all'
	  AND b.granted_relation = '' AND NOT b.is_system
	  AND (s.subject_type, s.subject_id, s.resource_type, s.resource_id, s.ordinal) = ('user', $2, 'account', f.object_id, 0)
	  AND (SELECT count(*) FROM ONLY kaname.access_binding_subjects WHERE binding_id = b.id) = 1
	  AND (e.fga_user, e.relation, e.object, e.source, e.member_object_type, e.member_object_id)
	      = (f.subject, 'owner', 'account:' || f.object_id, 'binding', '', '')
	  AND (SELECT count(*) FROM ONLY kaname.access_binding_emitted_tuples l
	       WHERE (l.object, l.relation) = (e.object, e.relation)) = 1`

// censusOfEffectiveAccess перечисляет основания доступа и сверяет каждое с
// поверхностью выдач.
func censusOfEffectiveAccess(t *testing.T, db queryer) grantSurfaceCensus {
	t.Helper()
	var c grantSurfaceCensus

	require.NoError(t, db.QueryRow(`SELECT count(*) FROM kaname.relation_fact`).Scan(&c.Bases))
	require.NoError(t, db.QueryRow(
		`SELECT count(*) FROM kaname.relation_fact WHERE object_type = 'group' AND relation = $1`, membershipRelation).
		Scan(&c.Membership))
	require.NoError(t, db.QueryRow(
		`SELECT count(*) FROM kaname.access_bindings WHERE is_system`).Scan(&c.SystemGrants))
	require.NoError(t, db.QueryRow(
		`SELECT count(*) FROM kaname.access_bindings WHERE NOT is_system`).Scan(&c.OrdinaryGrants))
	require.NoError(t, db.QueryRow(
		`SELECT count(*) FROM kaname.cluster_admin_grants`).Scan(&c.ClusterAdmins))

	const systemMatchSQL = `
		SELECT 1 FROM kaname.access_bindings b
		 WHERE b.is_system
		   AND b.status = 'ACTIVE'
		   AND b.revoked_at IS NULL
		   AND b.granted_relation = f.relation
		   AND b.resource_type    = f.object_type
		   AND b.resource_id      = f.object_id
		   AND ` + subjectRefSQL + ` = f.subject`

	// Для штатного владения и указателя требуется их собственное подтверждение.
	rows, err := db.Query(`
		SELECT f.object_type, f.object_id, f.relation, f.subject,
		       CASE WHEN (f.object_type, f.object_id) = ('account', $1) AND f.relation IN ('owner', 'cluster') THEN
		           CASE WHEN (`+stockAccountJournalSQL+`) <> 1 THEN 'finding'
		                WHEN f.relation = 'owner' AND f.subject = 'user:' || $2
		                     AND EXISTS (`+stockOwnerMatchSQL+`) THEN 'stock_owner'
		                WHEN f.relation = 'cluster' AND f.subject = 'cluster:' || kaname.cluster_anchor()
		                     AND EXISTS (SELECT 1 FROM ONLY kaname.relation_fact o
		                                 WHERE (o.object_type, o.object_id, o.relation, o.subject)
		                                     = ('account', f.object_id, 'owner', 'user:' || $2)
		                                   AND (o.condition_name, o.condition_params) = ('', '{}'::jsonb)) THEN 'stock_parent'
		                ELSE 'finding'
		           END
		           WHEN EXISTS (`+systemMatchSQL+`) THEN 'system_grant'
		           ELSE 'finding'
		       END
		  FROM kaname.relation_fact f
		 WHERE f.object_type IN `+hierarchyAnchors+`
		 ORDER BY 1, 2, 3, 4`, stockAccountID, stockOwnerID, stockOwnerBindingID, domain.OwnerRoleID, domain.ScopeAccount)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var b accessBasis
		var coverage string
		require.NoError(t, rows.Scan(&b.ObjectType, &b.ObjectID, &b.Relation, &b.Subject, &coverage))
		c.Hierarchy++
		switch coverage {
		case "system_grant":
			c.Matched++
		case "stock_owner":
			c.StockOwner++
		case "stock_parent":
			c.StockParent++
		default:
			c.Findings = append(c.Findings, b)
		}
	}
	require.NoError(t, rows.Err())
	// Остаток сохраняет в переписи каждый факт вне двух явно подсчитанных классов.
	c.OffHierarchy = c.Bases - c.Membership - c.Hierarchy
	return c
}

// TestIntegration_R893_NoEffectiveAccessOutsideTheGrantSurface — предикат снятия
// kacho#893/#895: у свежеразвёрнутой платформы нет действующего основания доступа,
// которого не видно перечислением выдач.
func TestIntegration_R893_NoEffectiveAccessOutsideTheGrantSurface(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	db := upAllIAMMigrations(t, pgtest.NewEmptyDB(t))
	defer func() { _ = db.Close() }()

	c := censusOfEffectiveAccess(t, db)
	t.Log(c.report())

	// Предпосылка переписи. «Ноль находок» на пустой таблице истинно
	// тождественно, поэтому объём осмотренного утверждается ОТДЕЛЬНО.
	require.NotZero(t, c.Matched, "встроенные системные выдачи не покрывают ни одного факта. %s", c.report())
	require.NotZero(t, c.SystemGrants,
		"системных выдач ноль — встроенный доступ на поверхность не переехал. %s", c.report())
	require.Equal(t, 1, c.StockOwner, "ожидается ровно одно подтверждённое штатное владение. %s", c.report())
	require.Equal(t, 1, c.StockParent, "ожидается ровно один подтверждённый штатный указатель. %s", c.report())

	// Якорь вне иерархии — предмет решения 1 (kacho#914,
	// docs/engineering/architecture/grant-surface-boundaries.md). Решено:
	// словарь якорей выдачи за пределы трёх ярусов НЕ растёт, а способность
	// модуля писать кортежи выражается КЛАСТЕРНЫМ отношением и обычной
	// системной выдачей. Значит остаток обязан быть нулевым: основание на
	// якоре, у которого нет ни яруса, ни владельца, отозвать нечем, и
	// перечисление выдач о нём молчит.
	require.Zero(t, c.OffHierarchy,
		"основание доступа на якоре ВНЕ иерархии: такую выдачу некому отозвать и не видно "+
			"перечислением. Решение 1 задачи kacho#914 — перенести способность на кластерное "+
			"отношение. %s", c.report())

	require.Zero(t, len(c.Findings), "в иерархии есть факты без подтверждённого источника. %s", c.report())
}

// queryer — то немногое от базы, что нужно переписи. Инъекция гоняет её внутри
// транзакции, чтобы возврат состояния держался откатом, а не второй правкой:
// правка «обратно» может быть неверной и молча оставить дерево испорченным.
type queryer interface {
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// TestIntegration_R893_TheCensusCanFail — для каждой пробы снимает подтверждение
// и требует, чтобы перепись отметила тот же факт. После отката находок нет.
//
// Для системного факта проверяются отсутствие и отзыв выдачи. У штатного
// владельца проверяется связь с выдачей через журнал эффектов, у штатного
// указателя — связь с записью производителя в журнале кортежей.
func TestIntegration_R893_TheCensusCanFail(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	db := upAllIAMMigrations(t, pgtest.NewEmptyDB(t))
	defer func() { _ = db.Close() }()

	before := censusOfEffectiveAccess(t, db)
	require.Zero(t, len(before.Findings), "предпосылка инъекции: до неё находок нет. %s", before.report())
	require.Equal(t, 1, before.StockOwner, "штатное владение подтверждено до пробы. %s", before.report())
	require.Equal(t, 1, before.StockParent, "штатный указатель подтверждён до пробы. %s", before.report())

	var id, subject, relation, objType, objID string
	require.NoError(t, db.QueryRow(`
		SELECT b.id, f.subject, f.relation, f.object_type, f.object_id
		  FROM kaname.access_bindings b
		  JOIN kaname.relation_fact f
		    ON (f.object_type, f.object_id, f.relation, f.subject)
		     = (b.resource_type, b.resource_id, b.granted_relation, `+subjectRefSQL+`)
		 WHERE b.is_system AND b.status = 'ACTIVE' AND b.revoked_at IS NULL
		 ORDER BY b.id
		 LIMIT 1`).Scan(&id, &subject, &relation, &objType, &objID),
		"инъекции нечего снимать — системных выдач нет")

	systemFact := accessBasis{ObjectType: objType, ObjectID: objID, Relation: relation, Subject: subject}
	ownerFact := accessBasis{ObjectType: "account", ObjectID: stockAccountID, Relation: "owner", Subject: "user:" + stockOwnerID}
	parentFact := accessBasis{ObjectType: "account", ObjectID: stockAccountID, Relation: "cluster"}
	require.NoError(t, db.QueryRow(`SELECT 'cluster:' || kaname.cluster_anchor()`).Scan(&parentFact.Subject))

	injections := []struct {
		name string
		stmt string
		args []any
		want accessBasis
	}{
		{
			name: "выдачи нет вовсе",
			stmt: `DELETE FROM kaname.access_bindings WHERE id = $1`,
			args: []any{id},
			want: systemFact,
		},
		{
			name: "выдача отозвана",
			stmt: `UPDATE kaname.access_bindings
				   SET status = 'REVOKED', revoked_at = now()
				 WHERE id = $1`,
			args: []any{id},
			want: systemFact,
		},
		{
			name: "штатное владение без записи эффекта",
			stmt: `DELETE FROM ONLY kaname.access_binding_emitted_tuples
			       WHERE (binding_id, fga_user, relation, object, source, member_object_type, member_object_id)
			           = ($1, $2, 'owner', $3, 'binding', '', '')`,
			args: []any{stockOwnerBindingID, ownerFact.Subject, "account:" + stockAccountID},
			want: ownerFact,
		},
		{
			name: "штатный указатель без записи журнала",
			stmt: `DELETE FROM ONLY kaname.fga_outbox
			       WHERE event_type = 'fga.tuple.write'
			         AND payload = jsonb_build_object('user', $1::text, 'relation', 'cluster', 'object', $2::text)`,
			args: []any{parentFact.Subject, "account:" + stockAccountID},
			want: parentFact,
		},
	}

	for _, inj := range injections {
		t.Run(inj.name, func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()

			result, err := tx.Exec(inj.stmt, inj.args...)
			require.NoError(t, err)
			affected, err := result.RowsAffected()
			require.NoError(t, err)
			require.Equal(t, int64(1), affected, "проба должна снять ровно одну запись подтверждения")

			after := censusOfEffectiveAccess(t, tx)
			require.True(t, slices.Contains(after.Findings, inj.want),
				"перепись обязана отметить факт, у которого сняли подтверждение. %s", after.report())

			require.NoError(t, tx.Rollback())

			restored := censusOfEffectiveAccess(t, db)
			require.Equal(t, before.report(), restored.report(), "после отката исходные счётчики восстановлены")
		})
	}
}
