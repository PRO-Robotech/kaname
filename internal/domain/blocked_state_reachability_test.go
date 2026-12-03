// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package domain_test

// blocked_state_reachability_test.go — гейт на связку «запрет ↔ путь снятия».
//
// Восстановление пароля не снимает административную блокировку (продуктовое
// решение: самостоятельное действие не отменяет административное). Решение полно
// ровно до тех пор, пока у запрета есть административный путь СНЯТИЯ: иначе
// заблокированный оказался бы заперт навсегда.
//
// ЧТО ИЗМЕНИЛОСЬ. Писатель запрета теперь СУЩЕСТВУЕТ — `UserService.Block` /
// `Unblock` (use-case `internal/apps/kaname/api/user/set_blocked.go`, запись
// `userWriter.SetInviteStatus`). Прежняя редакция этого комментария утверждала,
// что продуктового пути нет вовсе; с посадкой действий это стало бы ложью, а
// комментарий, противоречащий коду, — ловушка: следующий читатель «починит» код
// под неверное описание. Гейт с тех пор проверяет не «писателей нет», а «каждый
// писатель ОБЪЯВЛЕН и назвал путь снятия» — см. blockedWriters.
//
// Зачем это по-прежнему гейт: путей записи может появиться второй (групповая
// блокировка, импорт, административный сценарий в другом слое), и он способен
// приехать БЕЗ обратного направления. Тогда человек снова заперт. Гейт делает
// такое изменение упавшей сборкой, а не открытием.
//
// Форма, которую писатель обязан принять, посажена на машинном двойнике
// (`ServiceAccountService.Disable`/`Enable`) и повторена здесь: состояние доступа
// меняется ДЕЙСТВИЕМ, а не изменяемым полем. Довод переносится дословно — при
// пустой маске конвенция предписывает полную замену объекта, а enum в proto3
// неотличим от незаданного, поэтому клиент, не приславший поле, отключил бы
// личность тихо и массово. Действие вдобавок видно в аудите событием, несёт ярус
// повышенной аутентификации (это изменение постуры безопасности) и идемпотентно
// по построению, потому что аргумент — состояние, а не переход.
//
// Гейт проверяет СВОЮ предпосылку и объявляет объём осмотренного: если он не
// прочитал ни одного файла (переехало дерево, сменилось имя пакета), он падает
// — «ноль находок» обязано быть отличимо от «ноль прочитанного».

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/stretchr/testify/require"
)

const unblockMigrationSection = "20261130065000_user_unblock_owner_atomic_effect.sql"
const registryDeliveryPath = "../../internal/migrations/" + migrations.RegistryDeliveryFile

// blockedWriters — известные и обоснованные места, которые ЗАПИСЫВАЮТ состояние
// членства. Ключ — путь в форме, которую даёт filepath.Walk от scanRoots;
// значение — административный путь СНЯТИЯ, ради которого запись разрешена.
//
// Запись без такой ссылки смысла не имеет: гейт существует ровно для того, чтобы
// запрет и путь его снятия появлялись вместе.
var blockedWriters = map[string]string{
	"../../internal/repo/kaname/pg/user_repo.go": "UserService.Unblock — административное снятие " +
		"(use-case services/iam/internal/apps/kaname/api/user/set_blocked.go, " +
		"право identity_suspender@iam_user = админ аккаунта + каскад облака). Писатель — " +
		"userWriter.SetInviteStatus; тот же метод обслуживает и снятие, поэтому " +
		"односторонним контроль быть не может by construction.",
	registryDeliveryPath + "#" + unblockMigrationSection: "Владелец " +
		"подписанной операции UserService.Unblock меняет точный сохранённый образ пользователя на ACTIVE " +
		"после выбора эффекта и проверяет записанный образ и сохранность обеих границ отзыва токенов.",
}

// scanRoots — поддеревья продуктового кода iam, в которых ищется писатель.
var scanRoots = []string{
	"../../internal",
	"../../cmd",
}

// SQL writes qualify by statement and target. A status used in a JOIN,
// predicate, or attestation tuple does not alter the user row.
const (
	blockedUserTable = `(?:(?:kaname|"kaname")\s*\.\s*)?(?:users\b|"users")`
	insertUser       = `\binsert\s+into\s+` + blockedUserTable
)

var (
	updateUser          = regexp.MustCompile(`(?i)\bupdate\s+(?:only\s+)?` + blockedUserTable + `\s+(?:(?:as\s+)?[a-z_]\w*\s+)?set\b\s*`)
	upsertUser          = regexp.MustCompile(`(?i)` + insertUser + `[^;\x60]*?\bon\s+conflict\b[^;\x60]*?\bdo\s+update\s+set\b\s*`)
	updateSetToken      = regexp.MustCompile(`(?i)'(?:[^']|'')*'|"(?:[^"]|"")*"|[a-z_]\w*|[(),;=\[\]\x60]`)
	insertValues        = regexp.MustCompile(`(?i)` + insertUser + `(?:\s+as\s+[a-z_]\w*)?\s*(?:\([^)]*\)\s*)?values\b\s*`)
	blockedWriteMarkers = []string{
		// Also keep the direct SET spelling when Go supplies the target table.
		"SET invite_status =",
		"set invite_status =",
		"InviteStatus = domain.InviteStatusBlocked",
		"InviteStatus: domain.InviteStatusBlocked",
		"InviteStatus = InviteStatusBlocked",
		"InviteStatus: InviteStatusBlocked",
	}
)

func TestBlockedState_HasNoProductWriterWithoutALiftPath(t *testing.T) {
	var (
		scanned int
		found   []string
	)
	for _, root := range scanRoots {
		err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() {
				return nil
			}
			name := info.Name()
			isGo := strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
			isSQL := strings.HasSuffix(name, ".sql")
			if !isGo && !isSQL {
				return nil
			}
			body, rerr := os.ReadFile(path)
			if rerr != nil {
				return rerr
			}
			scanned++
			if filepath.ToSlash(path) == registryDeliveryPath {
				for _, up := range []bool{true, false} {
					sections := migrations.RegistryDeliverySections(body, up)
					if len(sections) < 3 {
						return fmt.Errorf("нет секций объединённой миграции %s", path)
					}
					for _, section := range sections {
						rel := registryDeliveryPath + "#" + section.Name
						if marker := blockedWrite(string(section.Body)); marker != "" && blockedWriters[rel] == "" {
							found = append(found, rel+" → "+marker)
						}
					}
				}
				return nil
			}
			if marker := blockedWrite(string(body)); marker != "" {
				rel := filepath.ToSlash(path)
				if _, declared := blockedWriters[rel]; !declared {
					found = append(found, rel+" → "+marker)
				}
			}
			return nil
		})
		require.NoError(t, err, "обход %s", root)
	}

	// Перепись осмотренного — отдельное утверждение: «ноль находок» не должно
	// быть неотличимо от «ноль прочитанных файлов».
	require.Greater(t, scanned, 100,
		"гейт прочитал %d файлов — это не похоже на дерево iam; проверь scanRoots", scanned)

	require.Empty(t, found,
		"НЕОБЪЯВЛЕННЫЙ писатель состояния членства: %v\n\n"+
			"Самостоятельное восстановление пароля запрет НЕ снимает (осознанное решение —\n"+
			"см. internal/apps/kaname/api/humansession/recovery_complete.go). Значит у КАЖДОГО пути\n"+
			"записи обязан быть административный путь снятия, иначе заблокированный\n"+
			"оказывается заперт навсегда.\n\n"+
			"Форму бери с уже посаженной пары UserService.Block/Unblock\n"+
			"(services/iam/internal/apps/kaname/api/user/set_blocked.go): ДЕЙСТВИЕ с операцией,\n"+
			"а не поле маски; идемпотентно по состоянию, а не по переходу; событие в аудит;\n"+
			"ярус повышенной аутентификации. Затем впиши файл в blockedWriters вместе со\n"+
			"ссылкой на путь снятия — объявление и есть то, что этот гейт требует.", found)
}

// TestBlockedState_ReadersExistWhichIsWhyTheWriterMatters — число, а не память:
// у запрета есть читатели, решающие доступ, и это ровно то, что делает
// отсутствие писателя предметом, а не мелочью. Проба падает, если читатели
// исчезнут: тогда и весь этот гейт теряет предмет.
func TestBlockedState_ReadersExistWhichIsWhyTheWriterMatters(t *testing.T) {
	readers := 0
	scanned := 0
	for _, root := range scanRoots {
		err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() || !strings.HasSuffix(info.Name(), ".go") ||
				strings.HasSuffix(info.Name(), "_test.go") {
				return nil
			}
			body, rerr := os.ReadFile(path)
			if rerr != nil {
				return rerr
			}
			scanned++
			if strings.Contains(string(body), "InviteStatusBlocked") {
				readers++
			}
			return nil
		})
		require.NoError(t, err)
	}
	require.Greater(t, scanned, 100, "прочитано %d файлов — дерево не то", scanned)
	require.Greater(t, readers, 0,
		"у BLOCKED не осталось ни одного читателя — тогда состояние вообще ни на что не влияет, "+
			"и связку «запрет ↔ путь снятия» надо пересматривать целиком")
	t.Logf("BLOCKED: файлов-читателей=%d; объявленных писателей=%d (все с названным путём "+
		"снятия — см. гейт выше); осмотрено файлов=%d", readers, len(blockedWriters), scanned)
}

// TestBlockedState_GateSeesAnInjectedWriter — доказательство в ОБЕ стороны: гейт
// краснеет на настоящем писателе (в том числе на том, чьё значение приходит
// bind-параметром) и молчит на честном чтении. Без второй половины он ловил бы
// форму, а не существо, и первый же ложный срабат его отключил бы.
func TestBlockedState_GateSeesAnInjectedWriter(t *testing.T) {
	writers := map[string]string{
		"литерал в UPDATE": "	q := `UPDATE users SET invite_status = 'BLOCKED' WHERE id = $1`",
		// Регрессия на реальную слепую зону: значение приходит параметром, поэтому
		// ни один маркер по значению его не видит. Ровно так живой писатель
		// проходил мимо гейта, пока тот печатал «при нуле писателей».
		"подстановка имени таблицы": "UPDATE %s SET invite_status = $2 WHERE id = $1",
		"bind-параметр":             "	q := `UPDATE users SET invite_status = $2 WHERE id = $1`",
		"строчный SET":              "	q := `update users set invite_status = $2 where id = $1`",
		"литерал в INSERT":          "	q := `INSERT INTO users (id, invite_status) VALUES ($1, 'BLOCKED')`",
		"структура домена":          "	u.InviteStatus = domain.InviteStatusBlocked",
		"композитный литерал":       "	u := domain.User{InviteStatus: domain.InviteStatusBlocked}",
		"второе присваивание":       "UPDATE ONLY kaname.users AS u SET labels = coalesce((SELECT labels FROM users WHERE id = $1), '{}'), invite_status=$2 WHERE u.id=$1",
		"групповое присваивание":    `UPDATE users SET("invite_status", labels) = ($2, $3) WHERE id = $1`,
		"литерал не в конце INSERT": "INSERT INTO kaname.users (id, invite_status, labels) VALUES ($1, 'BLOCKED', $2)",
		"ON CONFLICT":          "INSERT INTO users (id, invite_status) VALUES ($1, 'ACTIVE') ON CONFLICT (id) DO UPDATE SET invite_status = $2",
		"вторая строка VALUES": "INSERT INTO users (id, invite_status) VALUES ($1, 'PENDING'), ($2, 'BLOCKED')",
	}
	for name, src := range writers {
		t.Run("находка/"+name, func(t *testing.T) {
			require.NotEmpty(t, blockedWrite(src),
				"гейт обязан увидеть запись состояния в форме %q", name)
		})
	}

	reads := map[string]string{
		"предикат через bind":    "	q := `SELECT id FROM users WHERE invite_status = ANY($1)`",
		"предикат-отрицание":     "	q := `UPDATE users SET labels = $2 WHERE invite_status <> 'PENDING'`",
		"сравнение с константой": "	if st == domain.InviteStatusBlocked { return errBlocked }",
		"switch по состоянию":    "	case domain.InviteStatusBlocked:",
		"предикат в JOIN":        "SELECT p.id FROM pending p JOIN ONLY kaname.users u ON p.id=u.id AND u.invite_status='BLOCKED'",
		"предикат в PL/pgSQL":    "IF u.invite_status='BLOCKED' THEN PERFORM observe(u.id); END IF;",
		"кортеж аттестации":      "IF (p.id, p.state) = (p_target, 'BLOCKED') THEN RETURN; END IF;",
		"предикат в UPDATE":      "UPDATE users SET labels = $2 WHERE invite_status = 'BLOCKED'",
		"список состояний":       "SELECT id FROM users WHERE invite_status IN ('ACTIVE','BLOCKED')",
		"предикат в ON CONFLICT": "INSERT INTO users (id, invite_status) VALUES ($1, 'ACTIVE') ON CONFLICT (id) DO UPDATE SET labels = $2 WHERE users.invite_status = 'BLOCKED'",
	}
	for name, src := range reads {
		t.Run("молчание/"+name, func(t *testing.T) {
			require.Empty(t, blockedWrite(src),
				"чтение состояния в форме %q находкой не является", name)
		})
	}

	const method = "func (w *userWriter) SetInviteStatus("
	repo, err := os.ReadFile("../../internal/repo/kaname/pg/user_repo.go")
	require.NoError(t, err)
	_, writer, ok := strings.Cut(string(repo), method)
	require.True(t, ok, "найти действующий писатель состояния")
	writer, _, _ = strings.Cut(writer, "\nfunc ")
	require.Equal(t, "UPDATE users SET invite_status", blockedWrite(writer))

	delivery, err := os.ReadFile(registryDeliveryPath)
	require.NoError(t, err)
	lift := migrations.RegistryDeliveryUpSection(delivery, unblockMigrationSection)
	require.Equal(t, "UPDATE users SET invite_status", blockedWrite(string(lift)))
}

func blockedWrite(src string) string {
	if !strings.Contains(strings.ToLower(src), "invite_status") &&
		!strings.Contains(src, "InviteStatusBlocked") &&
		!strings.Contains(src, "'BLOCKED'") {
		return ""
	}
	for _, pattern := range []*regexp.Regexp{updateUser, upsertUser} {
		for _, update := range pattern.FindAllStringIndex(src, -1) {
			if updatesInviteStatus(src[update[1]:]) {
				return "UPDATE users SET invite_status"
			}
		}
	}
	for _, insert := range insertValues.FindAllStringIndex(src, -1) {
		if insertsBlockedValue(src[insert[1]:]) {
			return "INSERT INTO users с состоянием BLOCKED"
		}
	}
	for _, marker := range blockedWriteMarkers {
		if strings.Contains(src, marker) {
			return marker
		}
	}
	return ""
}

// Разбирает цели присваиваний до предиката или конца UPDATE. Скобки могут
// обозначать список колонок либо выражение со своими запятыми и WHERE.
func updatesInviteStatus(set string) bool {
	depth := 0
	target := true
	inviteStatus := false
	for _, raw := range updateSetToken.FindAllString(set, -1) {
		switch strings.ToLower(raw) {
		case ";", "`":
			return false
		case "from", "where", "returning":
			if depth == 0 {
				return false
			}
		case "(", "[":
			depth++
		case ")", "]":
			if depth == 0 {
				return false
			}
			depth--
		case "=":
			if depth == 0 {
				if target && inviteStatus {
					return true
				}
				target = false
			}
		case ",":
			if depth == 0 {
				target = true
				inviteStatus = false
			}
		case "invite_status", `"invite_status"`:
			if target {
				inviteStatus = true
			}
		}
	}
	return false
}

func insertsBlockedValue(values string) bool {
	depth := 0
	for _, token := range updateSetToken.FindAllString(values, -1) {
		switch token {
		case "(":
			depth++
		case ")":
			if depth == 0 {
				return false
			}
			depth--
		case ";", "`":
			return false
		case "'BLOCKED'":
			if depth == 1 {
				return true
			}
		case ",":
			continue
		default:
			if depth == 0 {
				return false
			}
		}
	}
	return false
}
