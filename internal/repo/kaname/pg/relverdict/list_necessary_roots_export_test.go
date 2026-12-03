// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package relverdict

import "strings"

// Только тестовый SQL: исходные CTE и все 12 аргументов остаются на месте.
// Наблюдение не добавляет счётчиков или полей в продуктовый List.
func ListNecessaryRootCountsSQLForTest(labelTable string, nesting bool) string {
	sql, err := listQuerySQL(labelTable, nesting)
	if err != nil {
		panic(err)
	}
	const tail = `
SELECT c.object_id, CASE WHEN a.object_id IS NULL THEN false ELSE a.allowed END AS allowed
  FROM candidate c
  LEFT JOIN adjudicated a ON a.object_id = c.object_id
 ORDER BY c.object_id`
	ctes, ok := strings.CutSuffix(sql, tail)
	if !ok {
		panic("List necessary-root diagnostic anchor changed")
	}
	return ctes + `
SELECT
    (SELECT count(*) FROM candidate),
    (SELECT count(*) FROM needed_candidate),
    (SELECT count(*) FROM adjudicated),
    (SELECT count(*) FROM adjudicated WHERE allowed)`
}
