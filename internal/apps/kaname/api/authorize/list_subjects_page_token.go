// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authorize

import (
	"strings"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/pagetoken"
)

const listSubjectsPageTokenPrefix = "ks1."

func encodeListSubjectsPageToken(afterID string) string {
	if afterID == "" {
		return ""
	}
	// В хранилище граница страницы задаётся только ключом субъекта.
	// Нулевая метка времени позволяет использовать общий кодек IAM.
	return listSubjectsPageTokenPrefix + pagetoken.Encode(pagetoken.Cursor{ID: afterID})
}

func decodeListSubjectsPageToken(token string) (string, bool) {
	if token == "" {
		return "", true
	}
	body, ok := strings.CutPrefix(token, listSubjectsPageTokenPrefix)
	if !ok {
		return "", false
	}
	cursor, ok := pagetoken.Decode(body)
	if !ok || cursor == nil || !cursor.CreatedAt.IsZero() {
		return "", false
	}
	// Ключ должен быть пригоден для сравнения с полем text в PostgreSQL.
	if !utf8.ValidString(cursor.ID) || strings.ContainsRune(cursor.ID, 0) {
		return "", false
	}
	// Повторное кодирование проверяет каноническую форму токена.
	if encodeListSubjectsPageToken(cursor.ID) != token {
		return "", false
	}
	return cursor.ID, true
}
