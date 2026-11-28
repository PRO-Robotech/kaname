// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// outcome_class_test.go — накатчик САМ называет класс своего отказа, и называет
// его КОДОМ ВЫХОДА, а не прозой.
//
// ─────────────────────────────────────────────────────────────────────────────
// ЗАЧЕМ КОД, А НЕ ТЕКСТ
//
// Читатель исхода наката — не человек, а шаг конвейера: он обязан отличить
// «условие не создано» (базы нет, вердикта о дереве НЕТ НИ ОДНОГО) от «находка о
// дереве» (накат отвергнут по существу). До этой правки читатель узнавал класс
// ПОИСКОМ СЛОВ в выводе накатчика. Прежний отказ о незаданном хосте печатал
// строку подключения, в которой сохранялось `sslmode`. Сегодня этот отказ
// сообщает причину без строки подключения. Чтобы проверить независимость от
// текста, проба даёт этой причине и отказу транспорта одинаковый внешний текст.
//
// Предикат, ищущий в выводе то, что сам же в него и послал, НЕОПРОВЕРЖИМ — то
// есть не замер. Сторона ошибки тут худшая из двух: дефект, о котором накатчик
// прямо говорит «ожидание не сойдётся НИКОГДА», подавался как факт расписания.
//
// ─────────────────────────────────────────────────────────────────────────────
// ПОЧЕМУ СЛОВАРЬ ОДИН, А НЕ ДВА
//
// Класс «база недостижима» УЖЕ объявлен в дереве — им накатчик решает, имеет ли
// смысл ждать: `dbready.IsNotReady`. Тот же предикат отвечает и на вопрос шага
// конвейера, поэтому классификация зовёт ЕГО, а не свою редакцию: вторая
// редакция одного предмета разошлась бы с первой молча и разошлась бы там, где
// расхождение не видно — обе стороны отвечают «годно» на годном входе.
//
// ─────────────────────────────────────────────────────────────────────────────
// ЧЕМ ЭТИ ПРОБЫ ОТЛИЧАЮТСЯ ОТ ПРЕЖНИХ
//
// Причины производят сборка наката (`buildRunner`) и барьер готовности базы
// (`dbready.Wait`), которому подставлен отказ пинга. Внешний текст подменяется
// только поверх этой цепочки, чтобы сравнить два исхода при одинаковом выводе.
//
// Инъекция двусторонняя: у каждого класса есть законный близнец, отличающийся
// ОДНИМ фактом, и ни одна проба не зеленеет на классификаторе-постоянной —
// перепись ниже отказывает, если в наборе представлен не оба класса.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/corelib/dbready"
)

// pingerRefusingEveryTime — подставной пинг базы: отвечает одной и той же
// ошибкой на каждый вызов. Нужен затем, чтобы барьер готовности произвёл СВОЮ
// ошибку (с бюджетом ожидания внутри) без живой базы: настоящий Postgres здесь
// не поднимается — ни в этом дереве проб, ни на машине без контейнерного движка.
type pingerRefusingEveryTime struct{ err error }

func (p pingerRefusingEveryTime) PingContext(context.Context) error { return p.err }

// waitBudgetForProbes — ощутимо меньший бюджет, чем боевые две минуты: предмет
// пробы — класс ошибки, а не длительность ожидания.
var waitBudgetForProbes = dbready.Options{
	InitialInterval: time.Millisecond,
	MaxInterval:     time.Millisecond,
	MaxElapsed:      5 * time.Millisecond,
}

// failureFromReadinessBarrier — ошибка, произведённая БАРЬЕРОМ ГОТОВНОСТИ на
// заданном отказе пинга, обёрнутая так же, как её обёртывает открытие базы:
// через `%w`. Оборачивание здесь не украшение, а предмет — оно доказывает, что
// класс не теряется на глубине, а в поставке глубина ровно такая (открытие базы
// оборачивает барьер, барьер оборачивает последнюю причину).
func failureFromReadinessBarrier(t *testing.T, pingErr error) error {
	t.Helper()
	err := dbready.Wait(context.Background(), pingerRefusingEveryTime{err: pingErr}, waitBudgetForProbes)
	if err == nil {
		t.Fatalf("барьер готовности вернул nil на отказе пинга %v — производитель ошибки сломан, "+
			"и пробы ниже мерили бы не то, что называют", pingErr)
	}
	return fmt.Errorf("open db (driver=pgx): %w", err)
}

const outcomeProbePassword = "outcome-probe-secret"

// noHostFailure — отказ сборки наката с диагнозом, пригодным для журнала.
// Соединение не открывается: адрес без хоста отвергается до всякого ожидания.
func noHostFailure(t *testing.T, dsn string) error {
	t.Helper()
	_, err := buildRunner(&rootOptions{dialect: defaultDialect, dsn: dsn}, fstest.MapFS{})
	if err == nil {
		t.Fatal("сборка наката приняла адрес без хоста")
	}
	message := err.Error()
	if strings.Contains(message, outcomeProbePassword) || strings.Contains(message, "sslmode") {
		t.Fatal("отказ сборки раскрыл пароль или параметры строки подключения")
	}
	if !strings.Contains(message, "database address names no host") {
		t.Fatalf("сборка наката отказала по другой причине: %q", message)
	}
	return err
}

type displayedOutcomeError struct {
	cause   error
	display string
}

func (e displayedOutcomeError) Error() string { return e.display }
func (e displayedOutcomeError) Unwrap() error { return e.cause }

// TestExitCodeForNamesTheClassOfTheFailureAndNotTheEchoOfTheInput — несущая проба.
//
// Один текст с `sslmode` сопровождает два разных отказа. Требуемые коды
// различаются, поэтому классификация по тексту провалит хотя бы один случай.
func TestExitCodeForNamesTheClassOfTheFailureAndNotTheEchoOfTheInput(t *testing.T) {
	clearAddressEnv(t)
	const (
		noHostDSN     = "postgres://kaname:" + outcomeProbePassword + "@:5432/kaname"
		commonDisplay = "database connection check (sslmode configured)"
	)
	type outcomeCase struct {
		name string
		// err — ошибка настоящего пути продукта, а не сочинённая строка.
		err error
		// want — код выхода, которым накатчик обязан назвать класс.
		want             int
		wantDiagnostic   string
		useCommonDisplay bool
	}

	cases := []outcomeCase{
		{
			name:             "неверная посадка: адрес без хоста, sslmode задан",
			err:              noHostFailure(t, noHostDSN+"?sslmode=require"),
			want:             exitFinding,
			useCommonDisplay: true,
		},
		{
			name: "неверная посадка: адрес без хоста, sslmode опущен",
			err:  noHostFailure(t, noHostDSN),
			want: exitFinding,
		},
		{
			// База НЕДОСТИЖИМА: транспорт. Единственный класс, который ждать
			// осмысленно, — и единственный, дающий «условие не создано».
			name: "база недостижима: соединение не установилось за бюджет ожидания",
			err: failureFromReadinessBarrier(t, &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: errors.New("connect: connection refused"),
			}),
			want:             exitUnmet,
			useCommonDisplay: true,
		},
		{
			// ЗАКОННЫЙ БЛИЗНЕЦ ПРЕДЫДУЩЕГО: тот же барьер, тот же путь, один
			// изменённый факт — сервер ОТВЕТИЛ и назвал негодный пароль. Ждать
			// тут нечего, это дефект настройки. Сервер называет тип отказа.
			name: "сервер ответил: пароль негоден — ждать нечего",
			err: failureFromReadinessBarrier(t, &pgconn.PgError{
				Code:    "28P01",
				Message: "password authentication failed for user \"kaname\"",
			}),
			want:           exitFinding,
			wantDiagnostic: "password authentication failed",
		},
		{
			// Отказ, к базе не относящийся вовсе: назван неподдерживаемый диалект.
			name: "назван неподдерживаемый диалект — до базы дело не доходит",
			err: func() error {
				_, err := buildRunner(&rootOptions{dialect: "sqlite", dsn: "postgres://kaname@pg:5432/kaname"}, fstest.MapFS{})
				if err == nil {
					t.Fatal("сборка наката приняла неподдерживаемый диалект — производитель ошибки сломан")
				}
				return err
			}(),
			want: exitFinding,
		},
	}

	seen := map[int]int{}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.wantDiagnostic != "" && !strings.Contains(c.err.Error(), c.wantDiagnostic) {
				t.Fatalf("ожидалась причина %q, получено %q", c.wantDiagnostic, c.err.Error())
			}
			if got := exitCodeFor(c.err); got != c.want {
				t.Fatalf("exitCodeFor() = %d, want %d; сообщение: %q", got, c.want, c.err.Error())
			}
			if c.useCommonDisplay {
				err := displayedOutcomeError{cause: c.err, display: commonDisplay}
				if got := exitCodeFor(err); got != c.want {
					t.Fatalf("exitCodeFor() с общим текстом %q = %d, want %d", err, got, c.want)
				}
			}
		})
		seen[c.want]++
	}

	// ПЕРЕПИСЬ И ОТКАЗ НА ПУСТОМ ОБХОДЕ. Набор, потерявший один из двух классов,
	// зеленел бы на классификаторе-постоянной — то есть ровно на том дефекте,
	// который эти пробы заведены ловить.
	t.Logf("рассмотрено входов классификатора: %d (находок %d, несозданных условий %d)",
		len(cases), seen[exitFinding], seen[exitUnmet])
	if len(cases) == 0 {
		t.Fatal("ни одного входа не рассмотрено — доказательства нет, и это не зелёное")
	}
	if seen[exitFinding] == 0 || seen[exitUnmet] == 0 {
		t.Fatalf("набор не представляет оба класса (находок %d, несозданных условий %d) — "+
			"классификатор-постоянная прошёл бы такой набор", seen[exitFinding], seen[exitUnmet])
	}
}

// TestExitCodeForSuccessIsZero — положительный контроль: успех не классифицируется.
func TestExitCodeForSuccessIsZero(t *testing.T) {
	if got := exitCodeFor(nil); got != 0 {
		t.Fatalf("exitCodeFor(nil) = %d, want 0", got)
	}
}

// TestExitCodesOfTheTwoClassesDiffer — контроль ПОДСТАНОВКОЙ.
//
// Отношение «называет класс» выполнимо тождественно: приравняв константы, можно
// пройти каждую пробу выше, ничего не различая. Поэтому различие констант
// утверждается отдельно, и ни одна из них не равна нулю: нулём накатчик
// отвечает об УСПЕХЕ, и класс отказа, совпавший с ним, объявил бы накат
// выполненным.
func TestExitCodesOfTheTwoClassesDiffer(t *testing.T) {
	if exitFinding == exitUnmet {
		t.Fatalf("коды классов совпали (%d): различение объявлено и неисполнимо", exitFinding)
	}
	if exitFinding == 0 || exitUnmet == 0 {
		t.Fatalf("код отказа совпал с кодом успеха (находка %d, условие %d)", exitFinding, exitUnmet)
	}
}
