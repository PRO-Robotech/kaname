// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// visibility_repo.go — pgx implementation of visibility.ReaderIface: the
// structural facts of ONE caller, resolved in ONE statement.
//
// Read the port's doc first (internal/repo/kaname/visibility). The two decisions
// worth restating where the SQL lives:
//
//   - PENDING, expired and wildcard bindings remain candidates. Explicit
//     membership restrictions narrow tenant candidates while retaining the
//     original account set for continuation revisions;
//   - the type name is read in BOTH dictionaries. `access_bindings.resource_type`
//     speaks the model's ("project"), while a row that came through the resource
//     mirror may speak the catalog's ("iam.project"). A join that matched only one
//     spelling would never match the other, and would do so silently — the same
//     class migration 0091 fixed for the scope chain.
//
// # Сведение двух словарей — ПЕРЕВОДОМ У ВЛАДЕЛЬЦА, а не разбором строки (kacho#2003)
//
// Здесь стояло ОТРЕЗАНИЕ последнего сегмента после точки, и оно переводом не
// является: правило «отрезать» не следует ни из чего. Совпадало оно с переводом
// у ДВУХ типов из семи (`iam.account` → `account`, `iam.project` → `project`) —
// и ровно этими двумя проверяют «работает ли вообще», поэтому промах на
// остальных пяти был тихим. Замер по закрытой таблице: отрезание даёт верное имя
// у 2 точечных ключей из 27.
//
// Вывести имя типа из пары «модуль.ресурс» нельзя НИ ОДНИМ выражением, и это не
// оценка, а объявленный факт дерева: правило `objectType ← <module>_<resource>`
// снято целиком (миграция `catalog_resource_carries_the_model_type`), потому что
// у `storage`/`registry` имя ресурса множественное при единственном типе
// (`storage.volumes` → `storage_volume`), а у ярусных предков тип идёт вовсе без
// приставки модуля (`iam.account` → `account`). Имя обязано ПРИЕХАТЬ строкой
// манифеста — и приезжает: колонкой `catalog_resource.object_type`.
//
// Отсюда перевод стоит В ЗАПРОСЕ, а не в Go:
//
//	точки НЕТ  → это уже словарь модели → тождество. Пересечения у словарей нет
//	             by construction (CHECK `access_bindings_resource_ck` не пускает
//	             точку в колонку выдачи), поэтому другого прочтения не существует;
//	точка ЕСТЬ → это словарь каталога → имя берётся у ЖИВОЙ СТРОКИ, тем же
//	             оператором и в том же снимке, что и чтение кандидатов.
//
// Это ТОТ ЖЕ ход, каким переведён производитель зеркала (kacho#1982,
// `resource_mirror/model_dictionary.go`), и то же его обоснование. Разница одна:
// там перевод — условие ЗАПИСИ, и промах обязан быть громким отказом; здесь это
// путь ЧТЕНИЯ, где отказывать не на чем — непереводимый точечный ключ остаётся
// собой и попадает под имя, которого не спрашивает ни один вызывающий. То есть
// сужает, а не открывает: выдумать имя было бы хуже промаха.
//
// ЛИВНОСТЬ НЕ СПРАШИВАЕТСЯ, и это решение, а не упущение — то же, что у
// производителя: тип, снятый с платформы ПОСЛЕ выдачи, обязан продолжать
// резолвиться, иначе уже выданное тихо перестало бы попадать в кандидаты при
// живой строке выдачи. Снятие типа мягкое (`live = false`, строка остаётся),
// поэтому промах перевода означает тип, которого у платформы не было НИКОГДА.
//
// Перевод одним оператором сохраняет и то, ради чего памятка вообще заведена:
// один проход независимо от числа дозаполнений страницы. Строка каталога
// однозначна by construction — PK (module, resource) плюс CHECK
// `dotted = module || '.' || resource` при бесточечном модуле, — поэтому левое
// соединение не может размножить строку выдачи.

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/visibility"
)

// visibilityReader — visibility.ReaderIface over pgx.Tx, so the memo shares the
// snapshot of the page reads it feeds.
type visibilityReader struct {
	tx pgx.Tx
}

// scopeOfQuery returns two kinds of row:
//
//	('own',   '',      <account id>)  — the subject owns this account
//	('grant', <type>,  <object id>)   — a grant of his names this object
//
// One statement, so the memo is one round-trip regardless of how many refills
// the page later needs.
const scopeOfQuery = `
WITH grp AS (
    SELECT gm.group_id, CASE WHEN $1 = 'user' THEN coalesce(kaname.membership_access_allowed(g.account_id,$2),true)
                            ELSE true END AS effective
      FROM kaname.group_members gm
      LEFT JOIN ONLY kaname.groups g ON g.id=gm.group_id
     WHERE gm.member_type = $1 AND gm.member_id = $2
),
grant_holder(binding_id, effective) AS (
    SELECT s.binding_id, true
      FROM kaname.access_binding_subjects s
     WHERE s.subject_type=$1 AND s.subject_id=$2
    UNION ALL
    SELECT s.binding_id, grp.effective
      FROM grp
      JOIN kaname.access_binding_subjects s ON s.subject_type='group' AND s.subject_id=grp.group_id
),
bnd AS (
    SELECT ab.id, ab.scope, ab.resource_type, ab.resource_id, holder.effective
      FROM (SELECT binding_id, bool_or(effective) AS effective FROM grant_holder GROUP BY binding_id) holder
      JOIN kaname.access_bindings ab ON ab.id=holder.binding_id
     WHERE ab.status <> 'REVOKED'
),
tgt AS (
    SELECT b.resource_type AS otype, b.resource_id AS oid, b.scope, b.resource_type, b.resource_id, b.effective FROM bnd b
    UNION ALL
    SELECT m.object_type, m.object_id, b.scope, b.resource_type, b.resource_id, b.effective
      FROM kaname.access_binding_target_members m
      JOIN bnd b ON b.id = m.binding_id
)
SELECT 'own'::text AS kind, ''::text AS otype, a.id AS oid, coalesce(kaname.membership_access_allowed(a.id,$2),true) AS effective
  FROM kaname.accounts a
 WHERE $1 = 'user' AND a.owner_user_id = $2
UNION ALL
SELECT 'grant'::text, COALESCE(cr.object_type, t.otype), t.oid,
       bool_or(t.effective AND CASE WHEN $1 <> 'user' OR t.scope=1 THEN true ELSE
           coalesce(kaname.membership_access_allowed(coalesce({{target_account}},
               kaname.authority_policy_object_account(t.resource_type,t.resource_id)), $2),true) END)
  FROM tgt t
  LEFT JOIN kaname.catalog_resource cr ON cr.dotted = t.otype
 GROUP BY COALESCE(cr.object_type, t.otype), t.oid`

func (r *visibilityReader) ScopeOf(ctx context.Context, s visibility.Subject) (visibility.Scope, error) {
	out := visibility.Scope{GrantedObjects: map[string][]string{}}
	// An unnamed subject reaches nothing. Asked rather than assumed, because the
	// zero Scope has to mean "no candidates" and not "everything".
	if s.Type == "" || s.ID == "" {
		return out, nil
	}

	sql := strings.Replace(scopeOfQuery, "{{target_account}}", relverdict.MembershipAccount("COALESCE(cr.object_type, t.otype)", "t.oid"), 1)
	rows, err := r.tx.Query(ctx, sql, s.Type, s.ID)
	if err != nil {
		return visibility.Scope{}, mapErr(err, "", "")
	}
	defer rows.Close()

	candidates := make(map[string]struct{})
	original := visibility.Scope{GrantedObjects: map[string][]string{}}
	originalAccounts := make(map[string]struct{})
	filtered := false
	for rows.Next() {
		var kind, otype, oid string
		var effective bool
		if err := rows.Scan(&kind, &otype, &oid, &effective); err != nil {
			return visibility.Scope{}, mapErr(err, "", "")
		}
		if oid == "" {
			continue
		}
		addVisibilityCandidate(&original, originalAccounts, kind, otype, oid)
		if effective {
			addVisibilityCandidate(&out, candidates, kind, otype, oid)
		} else {
			filtered = true
		}
	}
	if err := rows.Err(); err != nil {
		return visibility.Scope{}, mapErr(err, "", "")
	}

	out.ScopedAccounts = make([]string, 0, len(candidates))
	for id := range candidates {
		out.ScopedAccounts = append(out.ScopedAccounts, id)
	}
	if filtered {
		out.RevisionAccounts = make([]string, 0, len(originalAccounts))
		for id := range originalAccounts {
			out.RevisionAccounts = append(out.RevisionAccounts, id)
		}
		out.RevisionObjects = original.GrantedObjects
		out.RevisionUnrestricted = original.Unrestricted
	}
	return out, nil
}

func addVisibilityCandidate(scope *visibility.Scope, accounts map[string]struct{}, kind, objectType, id string) {
	switch {
	case kind == "own":
		scope.OwnedAccounts = append(scope.OwnedAccounts, id)
		accounts[id] = struct{}{}
	case objectType == "" || objectType == "*" || objectType == "cluster" || id == "*":
		scope.Unrestricted = true
	case objectType == "account":
		accounts[id] = struct{}{}
	default:
		scope.GrantedObjects[objectType] = append(scope.GrantedObjects[objectType], id)
	}
}

var _ visibility.ReaderIface = (*visibilityReader)(nil)
