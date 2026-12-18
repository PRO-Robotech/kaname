// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// timing_probe_test.go — ИЗМЕРИТЕЛЬНАЯ проба Ф3-31: критерий Ф1-48 на полосе
// входа по классам стоимости ID-PW-1 PWV-03 и полосам «материала нет» (PWV-06)
// и «адреса нет».
//
// # Что меряется
//
// Полосы обращений к `Login.Execute` с неверным паролем, чередуясь по кругу
// (Ф1-48: чередование, а не блоками — иначе дрейф машины лёг бы на одну
// полосу), по каждому классу мира прогона:
//
//   - A-популяция — bcrypt со стоимостью популяции (PWV-12: `bcrypt.MinCost` в
//     переносе фикстур этого дерева; настоящую перепись источника несёт Ф2);
//   - A-потолок — bcrypt на потолке записи (14);
//   - B-ручка — argon2id параметрами ручки «что писать» (пол: 64 МиБ · 3 · 4);
//   - B-потолок — argon2id на потолке записи (128 МиБ · 10 · 8);
//   - B-ниже-пола — память вдвое ниже пола, прочее — пол (законный перенос);
//   - материала нет — личность без строки способа входа;
//   - адреса нет — адрес, не принадлежащий никому.
//
// Критерий Ф1-48 на КАЖДОЙ паре: |медиана₁ − медиана₂| ≤ max(IQR₁, IQR₂).
// Печатаются медианы, размахи, N обращений на полосу, T и N предела частоты и
// сам критерий по парам; отказов по частоте — ноль (Ф3-30).
//
// Второе утверждение (Ф3-31 «Тогда», заказ kaname#220 (а)): НИ ОДНА медиана
// не ниже потолка огибающей — медиана раньше потолка есть красное С ИМЕНЕМ
// полосы: либо ожидание полосы не настоящее (часы порта вместо монотонных,
// отсчёт не от ворот), либо числа калибровки выбраны неверно (Р17). Проверка
// стоит ДО критерия пар: на полосе, ушедшей раньше потолка, пары краснеют
// следствием, и виновник назывался бы через них, а не по имени.
//
// # Огибающая по потолку (решение kaname#188)
//
// Полоса получает НАСТОЯЩУЮ огибающую (`passwordverify.Envelope`),
// откалиброванную на классах мира прогона и на классе ручки — ровно так, как
// композиционный корень калибрует её по переписи хранилища и ручке «что
// писать» при старте. Проба печатает калибровку (класс → стоимость) и потолок:
// критерий выполняется не потому, что полосы одинаково дороги, а потому, что
// ни один исход не уходит раньше потолка. Стоимости здесь — свойство машины
// прогона, а не контракт: контракт — критерий.
//
// # Три исхода
//
// Зелёный — критерий выполнен на всех парах. Положительный близнец устойчив
// числом, а не жребием: полосы, огибающей уравненные, расходятся на
// остатке разрешения ожидания (до миллисекунды, timingWaitResolution), и при
// N=12 медианы двенадцати обращений на 21 паре выходили за размах на этом
// остатке в каждом шестом прогоне (kaname#223: 1 красный из 2). N объявлено
// так, чтобы доля ложного красного была не выше бюджета, — это держит
// детерминированная TestTimingCriterion_PositiveTwinHoldsAtTheDeclaredN. Красный — не выполнен хотя бы на
// одной: полоса названа. «Не выполнилось» — размах любой полосы выше потолка
// годности (timingFitnessCeiling — половина различия, которое вносит Ф1-49):
// стенд шумит сильнее, чем различимость, которую меряют, и вердикта нет ни в
// одну сторону (Ф1-50). Этот исход подаётся `t.Skip` с меткой
// timingNotPerformed, а не `t.Fatalf`: код выхода красного у него был бы тем
// же, что у отказа продукта. Вердикт ручного прогона читает прогонщик
// `.github/scripts/go-test-verdict.py` — 0 зелёный, 1 красный, 2 «не
// выполнилось» (kaname#861). Потолок, не лежащий строго ниже различия, —
// красное: это дефект пробы, а не шум стенда.
//
// # Инъекция Ф1-49 — способность критерия упасть (kaname#223)
//
// Ручка `KACHO_LOGIN_TIMING_INJECT=<имя полосы>` вносит в ОДНУ полосу задержку
// после огибающей — калиброванную стоимость класса ручки «что писать» (Ф1
// §4.1/§3.9: порядка стоимости проверки пароля, и не больше). С ручкой проба
// обязана покраснеть критерием пар С ИМЕНЕМ этой полосы; без неё — зелёная
// (положительный контроль). Потолок годности и N печатаются рядом с исходом
// инъекции: при них она краснела. Имя, которого среди полос нет, — «не
// выполнилось» словами, а не молча не внесённая инъекция. Та же способность
// упасть на синтетических выборках держится без машины и без ручки —
// `timing_probe_verdict_test.go`, на каждой отправке.
//
//	KACHO_LOGIN_TIMING=1 KACHO_LOGIN_TIMING_INJECT='адреса нет' go test ./internal/apps/kaname/api/humansession/ -run TestLogin_F3_31_RefusalTime -count=1 -json -timeout 60m > timing.json; python3 .github/scripts/go-test-verdict.py < timing.json
//
// # Почему ручной прогон
//
// Стоимость: каждое обращение держится до потолка огибающей (≈ 1–1,3 с на
// машине прогона); при N=40 на семь полос — 5–6 минут, и на общем ранере
// размах превышает потолок годности by construction. Прогон — ручкой, как у соседних измерительных приборов:
//
//	KACHO_LOGIN_TIMING=1 go test ./internal/apps/kaname/api/humansession/ -run TestLogin_F3_31 -count=1 -json -timeout 60m > timing.json; python3 .github/scripts/go-test-verdict.py < timing.json
//
// Печать замера (калибровка, медианы, пары) лежит в `timing.json` событиями
// вывода; вердикт — код прогонщика, а не `ok` голого `go test`.
package humansession_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/passwordverify"
	"github.com/PRO-Robotech/kaname/internal/testsupport/momentclock"
)

const (
	timingEnv = "KACHO_LOGIN_TIMING"
	// timingInjectEnv — ручка инъекции Ф1-49: имя полосы, в которую ПОСЛЕ
	// огибающей вносится задержка объявленной величины (Ф1 §4.1/§3.9 — порядка
	// стоимости проверки пароля классом ручки «что писать», и не больше).
	// Величина не выписана: это калиброванная стоимость класса ручки на машине
	// прогона. С ручкой проба обязана покраснеть С ИМЕНЕМ этой полосы; без неё —
	// положительный контроль.
	timingInjectEnv  = "KACHO_LOGIN_TIMING_INJECT"
	timingRunCommand = "KACHO_LOGIN_TIMING=1 go test ./internal/apps/kaname/api/humansession/ " +
		"-run TestLogin_F3_31 -count=1 -json -timeout 60m > timing.json; " +
		"python3 .github/scripts/go-test-verdict.py < timing.json"
	// timingLaneN — обращений на полосу; нижняя граница Ф1-48 — 10. Объявлено
	// выше границы — наименьшее из 12/24/30/36/40, при котором ложный красный
	// положительного близнеца на шуме разрешения ожидания не выше бюджета
	// (TestTimingCriterion_PositiveTwinHoldsAtTheDeclaredN): при 12 — 0,174,
	// при 36 — 0,00085 (у края бюджета), при 40 — 0,00035 (kaname#223).
	timingLaneN = 40
	// timingWaitResolution — разрешение ожидания огибающей на машине прогона:
	// простаивающий процесс Go ждёт таймер в epoll с таймаутом в целых
	// миллисекундах (runtime/netpoll_epoll.go), и выход из ожидания несёт
	// остаток до миллисекунды; замер таймера на машине прогона — квартили
	// пересыпа 0,36 / 0,70 / 0,96 мс. Это шум, на котором судит Ф1-48, и
	// модель шума проверки устойчивости положительного близнеца.
	timingWaitResolution = time.Millisecond
	// timingLaneCount — полос в живой пробе: пять классов мира прогона,
	// «материала нет», «адреса нет»; 21 пара. Проверка устойчивости меряет
	// ложный красный на этом числе полос, проба сверяет его со своими.
	timingLaneCount = 7
	// timingFalseRedBudget — бюджет ложного красного положительного близнеца
	// на прогон; timingFalseRedTrials — прогонов его проверки.
	timingFalseRedBudget = 0.001
	timingFalseRedTrials = 20000
)

type timingLane struct {
	name     string
	email    string
	password string
	samples  []time.Duration
	// inject — задержка инъекции Ф1-49, вносимая ПОСЛЕ огибающей внутри замера.
	inject time.Duration
}

func (l *timingLane) stats() (median, iqr time.Duration) {
	s := append([]time.Duration(nil), l.samples...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	q := func(p float64) time.Duration { return s[int(float64(len(s)-1)*p)] }
	return q(0.5), q(0.75) - q(0.25)
}

// timingRow — полоса с её медианой и размахом: вход критерия пар.
type timingRow struct {
	lane        *timingLane
	median, iqr time.Duration
}

// timingPairFailures — критерий Ф1-48 по каждой паре полос: нарушившие пары
// (с именами обеих полос) и строка печати на каждую пару.
func timingPairFailures(rows []timingRow) (failures, lines []string) {
	for i := range rows {
		for j := i + 1; j < len(rows); j++ {
			diff := rows[i].median - rows[j].median
			if diff < 0 {
				diff = -diff
			}
			bound := rows[i].iqr
			if rows[j].iqr > bound {
				bound = rows[j].iqr
			}
			verdict, sign := "ok", "≤"
			if diff > bound {
				verdict, sign = "КРАСНОЕ", ">"
				failures = append(failures, fmt.Sprintf("%s ↔ %s: |Δмедиан| %v > IQR %v",
					rows[i].lane.name, rows[j].lane.name, diff, bound))
			}
			lines = append(lines, fmt.Sprintf("пара %-36s ↔ %-36s |Δмедиан| %10v %s IQR %10v — %s",
				rows[i].lane.name, rows[j].lane.name, diff, sign, bound, verdict))
		}
	}
	return failures, lines
}

// timingNotPerformed — метка третьего исхода измерительной пробы. Исход подаётся
// `t.Skip` с этой меткой в начале текста, а не `t.Fatalf`: код выхода 1 у
// «стенд шумит» и у «продукт различим» одинаков, и читающий их не различил бы.
// Прогонщик вердикта (`.github/scripts/go-test-verdict.py`) читает метку и
// отдаёт код 2 — «не выполнилось», не зелёный (kaname#861).
const timingNotPerformed = "НЕ ВЫПОЛНИЛОСЬ"

// timingFitnessCeiling — потолок годности замера, ПРОИЗВОДНЫЙ от различия,
// которое вносит инъекция Ф1-49 на машине прогона: половина. Приёмка Ф1-50:
// «годен тот потолок, при котором Ф1-49 краснеет» — полоса с размахом у
// потолка поглощает различие не больше потолка, значит годный потолок строго
// ниже различия; половина оставляет медиане запас на собственный шум.
// Выписанного числа у потолка нет намеренно: стоимость класса — свойство
// машины, и число, верное на одной, на другой делало бы пробу слепой.
func timingFitnessCeiling(injected time.Duration) time.Duration { return injected / 2 }

// timingCeilingFault — судья потолка годности: потолок обязан быть конечным и
// строго ниже внесённого различия. Потолок не ниже различия — дефект ПРОБЫ, а
// не шум стенда: проверка размаха выродилась, и проба зелена при любом
// различии; поэтому вызывающий подаёт это красным.
func timingCeilingFault(ceiling, injected time.Duration) error {
	if injected <= 0 {
		return fmt.Errorf("потолок годности не из чего вывести: внесённое различие %v не откалибровано", injected)
	}
	if ceiling <= 0 || ceiling >= injected {
		return fmt.Errorf("потолок годности %v не ниже внесённого различия %v: полоса с размахом у потолка "+
			"поглотит различие, и проба зелена при любом (Ф1-50: годен тот потолок, при котором Ф1-49 краснеет)",
			ceiling, injected)
	}
	return nil
}

// timingUnfitLane — третий исход Ф1-50: первая полоса, чей размах выше
// потолка годности, с текстом, который начинается меткой timingNotPerformed.
func timingUnfitLane(rows []timingRow, ceiling time.Duration) (string, bool) {
	for _, r := range rows {
		if r.iqr > ceiling {
			return fmt.Sprintf("%s (Ф1-50): размах полосы %q %v выше потолка годности %v — стенд шумит "+
				"сильнее измеряемого, вердикта нет", timingNotPerformed, r.lane.name, r.iqr, ceiling), true
		}
	}
	return "", false
}

// timingInjectedLane — полоса, названная ручкой инъекции Ф1-49. Имя, которого
// среди полос нет, — отказ словами с перечнем законных: молча не внесённая
// инъекция дала бы зелёное, и оно прочиталось бы как «критерий слеп».
func timingInjectedLane(lanes []*timingLane, name string) (*timingLane, error) {
	names := make([]string, 0, len(lanes))
	for _, l := range lanes {
		if l.name == name {
			return l, nil
		}
		names = append(names, strconv.Quote(l.name))
	}
	return nil, fmt.Errorf("ручка %s называет полосу %q, а такой полосы нет; законные: %s",
		timingInjectEnv, name, strings.Join(names, ", "))
}

func argon2Verifier(t *testing.T, memory, iterations, parallelism uint32, password string) domain.LoginVerifier {
	t.Helper()
	h, err := passwordverify.NewHasher(passwordverify.Declared{Format: domain.PasswordHashFormatArgon2id,
		Params: map[domain.PasswordHashCostParam]uint32{
			domain.CostParamArgon2Memory: memory, domain.CostParamArgon2Iterations: iterations,
			domain.CostParamArgon2Parallelism: parallelism}})
	require.NoError(t, err)
	v, err := h.Hash(password)
	require.NoError(t, err)
	return v
}

// argon2Transferred — значение ниже пола записи, каким оно приходит ПЕРЕНОСОМ:
// хешер продукта его не пишет (отказ ниже пола), а проверяющий читает законно.
func argon2Transferred(t *testing.T, memory, iterations uint32, parallelism uint8, password string) domain.LoginVerifier {
	t.Helper()
	salt := []byte("0123456789abcdef")
	key := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, 32)
	phc := fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", memory, iterations, parallelism,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
	v, err := domain.NewLoginVerifier(phc)
	require.NoError(t, err)
	return v
}

func bcryptVerifier(t *testing.T, cost int, password string) domain.LoginVerifier {
	t.Helper()
	b, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	require.NoError(t, err)
	v, err := domain.NewLoginVerifier(string(b))
	require.NoError(t, err)
	return v
}

// TestLogin_F3_31_RefusalTimeIsIndistinguishableAcrossCostClasses — проба Ф1-48 на
// полосе входа: критерий на каждой паре полос, отказов по частоте — ноль.
func TestLogin_F3_31_RefusalTimeIsIndistinguishableAcrossCostClasses(t *testing.T) {
	if os.Getenv(timingEnv) == "" {
		t.Skipf("измерительная проба Ф3-31 идёт РУЧНЫМ прогоном: %s", timingRunCommand)
	}
	h := newHarness(t, nil)
	ctx := context.Background()
	// Предел частоты — выше числа обращений на полосу с запасом: проба не
	// должна получить ни одного отказа по частоте (Ф3-30).
	limitN, limitT := timingLaneN*10, 24*time.Hour

	people := []struct {
		lane, email string
		material    domain.LoginVerifier
	}{
		{"A-популяция bcrypt(cost=min)", "a-pop@example.invalid", bcryptVerifier(t, bcrypt.MinCost, "real-a-pop")},
		{"A-потолок bcrypt(cost=14)", "a-ceil@example.invalid", bcryptVerifier(t, 14, "real-a-ceil")},
		{"B-ручка argon2id(64MiB·3·4)", "b-knob@example.invalid", argon2Verifier(t, 65536, 3, 4, "real-b-knob")},
		{"B-потолок argon2id(128MiB·10·8)", "b-ceil@example.invalid", argon2Verifier(t, 131072, 10, 8, "real-b-ceil")},
		{"B-ниже-пола argon2id(32MiB·3·4)", "b-low@example.invalid", argon2Transferred(t, 32768, 3, 4, "real-b-low")},
	}
	var lanes []*timingLane
	for i, p := range people {
		u := h.person(t, fmt.Sprintf("usr-t%d", i), p.email, "placeholder", true)
		h.store.verifiers[u.ID] = p.material
		lanes = append(lanes, &timingLane{name: p.lane, email: p.email, password: "wrong-" + strconv.Itoa(i)})
	}
	// Огибающая — как в композиционном корне: перепись классов хранилища
	// (здесь она известна пробе) плюс класс ручки, каждый — калибровкой.
	envelope, err := passwordverify.NewEnvelope(h.verifier, passwordverify.NopEnvelopeObserver{}, passwordverify.WallClockCostMeter)
	require.NoError(t, err)
	population := []domain.PasswordCostClass{
		costClass(domain.PasswordHashFormatBcrypt, domain.CostParamBcryptCost, uint32(bcrypt.MinCost)),
		costClass(domain.PasswordHashFormatBcrypt, domain.CostParamBcryptCost, 14),
		argon2Class(65536, 3, 4), argon2Class(131072, 10, 8), argon2Class(32768, 3, 4),
		{Format: h.hasher.Declared().Format, Params: h.hasher.Declared().Params},
	}
	knobClass := population[len(population)-1]
	var knobCost time.Duration
	costs := make([]time.Duration, len(people))
	for i, class := range population {
		adm, err := envelope.Admit(ctx, class, passwordverify.EnvelopeTriggerStartup)
		require.NoError(t, err, "калибровка класса %s", class.Key())
		t.Logf("калибровка %-52s стоимость %10v · калибрована %v", class.Key(), adm.Cost, adm.Calibrated)
		if i < len(people) {
			costs[i] = adm.Cost
		}
		if class.Key() == knobClass.Key() {
			knobCost = adm.Cost
		}
	}
	ceiling, ok := envelope.Ceiling()
	require.True(t, ok)
	t.Logf("огибающая: потолок %v · класс-потолок %s (стоимость %v) · классов %d",
		envelope.Floor(), ceiling.Class.Key(), ceiling.Cost, len(envelope.Classes()))
	// Потолок годности — производный от различия инъекции Ф1-49 (стоимость
	// класса ручки), и он судится ДО замера: потолок не ниже различия делал бы
	// пробу зелёной при любом различии.
	fitness := timingFitnessCeiling(knobCost)
	if err := timingCeilingFault(fitness, knobCost); err != nil {
		t.Fatalf("Ф1-50: %v", err)
	}
	h.envelopePort = envelope
	require.NoError(t, rebuildLoginWithLimits(h, limitN, limitT))
	// Материала нет — личность без строки способа входа.
	noMat := h.person(t, "usr-nomat", "nomat@example.invalid", "placeholder", true)
	delete(h.store.verifiers, noMat.ID)
	lanes = append(lanes, &timingLane{name: "материала нет", email: "nomat@example.invalid", password: "wrong-nomat"})
	// Адреса нет.
	lanes = append(lanes, &timingLane{name: "адреса нет", email: "nobody@example.invalid", password: "wrong-nobody"})
	require.Len(t, lanes, timingLaneCount,
		"полос в пробе не столько, на скольких мерена устойчивость положительного близнеца (timingLaneCount)")

	// Инъекция Ф1-49 — по ручке, в одну названную полосу.
	injectName := os.Getenv(timingInjectEnv)
	if injectName != "" {
		l, err := timingInjectedLane(lanes, injectName)
		if err != nil {
			t.Skipf("%s: %v", timingNotPerformed, err)
		}
		require.Positive(t, knobCost, "стоимость класса ручки не откалибрована — величине инъекции не из чего взяться")
		l.inject = knobCost
		t.Logf("инъекция Ф1-49: полоса %q · задержка %v после огибающей (калиброванная стоимость класса ручки %s)",
			l.name, l.inject, knobClass.Key())
	}

	// PWV-03 checks the smallest measured difference as well as the
	// independently selectable F1-49 control. Use one extra observation
	// after a real delay on the same invocation, outside the primary sample.
	left, right, gap := closestTimingCosts(costs)
	require.Positive(t, gap, "PWV-03: no measurable separation between two classes")
	delay := gap / 2
	require.Positive(t, delay)
	control := &timingLane{name: "PWV-03 control", inject: delay}
	t.Logf("PWV-03 closest classes: %s vs %s, gap=%v, control=%v, source %d/%d in %v",
		lanes[left].name, lanes[right].name, gap, delay, len(lanes)*(timingLaneN+1), limitN*10, limitT)

	// Прогрев — по одному обращению на полосу, в замер не идёт.
	for _, l := range lanes {
		_, _ = h.login.Execute(ctx, humansession.LoginInput{Email: l.email, Password: l.password, Source: "203.0.113.31"})
	}
	// Чередование по кругу.
	for i := 0; i < timingLaneN; i++ {
		for _, l := range lanes {
			start := time.Now()
			_, err := h.login.Execute(ctx, humansession.LoginInput{Email: l.email, Password: l.password, Source: "203.0.113.31"})
			if l.inject > 0 {
				time.Sleep(l.inject) // Ф1-49: различие ПОСЛЕ огибающей — огибающая его не поглощает
			}
			l.samples = append(l.samples, time.Since(start))
			if injectName == "" && l == lanes[left] {
				time.Sleep(delay)
				control.samples = append(control.samples, time.Since(start))
			}
			require.ErrorIs(t, err, humansession.ErrAuthenticationFailed, "полоса %s: отказ обязан быть отказом входа, не частоты", l.name)
		}
	}
	require.Zero(t, h.obs.login[humansession.LoginOutcomeRateLimited], "Ф3-30: отказов по частоте ноль")

	t.Logf("предел частоты: N=%d за T=%v · обращений на полосу %d · потолок годности IQR %v · нижняя граница N — 10",
		limitN, limitT, timingLaneN, fitness)
	var rows []timingRow
	floor := envelope.Floor()
	var belowFloor []string
	for _, l := range lanes {
		m, q := l.stats()
		rows = append(rows, timingRow{l, m, q})
		t.Logf("полоса %-36s медиана %10v · IQR %10v · n=%d · потолок %v", l.name, m, q, len(l.samples), floor)
		if m < floor {
			belowFloor = append(belowFloor, fmt.Sprintf("%s: медиана %v раньше потолка %v", l.name, m, floor))
		}
	}
	if text, unfit := timingUnfitLane(rows, fitness); unfit {
		t.Skip(text)
	}
	require.Empty(t, belowFloor, "Ф3-31: медиана раньше потолка огибающей — исход ушёл до потолка (ожидание не настоящее либо числа калибровки выбраны неверно, Р17)")
	failures, lines := timingPairFailures(rows)
	for _, line := range lines {
		t.Logf("%s", line)
	}
	if injectName != "" {
		t.Logf("инъекция Ф1-49 при потолке годности IQR %v и N=%d: нарушивших пар %d — ждём красное С ИМЕНЕМ полосы %q",
			fitness, timingLaneN, len(failures), injectName)
	}
	require.Empty(t, failures, "Ф1-48 нарушен на парах полос: время отказа различает класс стоимости либо наличие материала")
	if injectName == "" {
		require.Len(t, control.samples, timingLaneN)
		median, iqr := control.stats()
		shifted := []timingRow{rows[right], {lane: control, median: median, iqr: iqr}}
		if reason, unfit := timingUnfitLane(shifted, timingFitnessCeiling(delay)); unfit {
			t.Fatal(reason)
		}
		rejected, report := timingPairFailures(shifted)
		t.Logf("PWV-03 control: %v", report)
		require.Len(t, rejected, 1, "PWV-03: control did not distinguish the injected delay")
	}
}

// costs contains one measured cost per stored class. The default issuance
// class may repeat a stored class, so it is excluded by the caller.
func closestTimingCosts(costs []time.Duration) (left, right int, gap time.Duration) {
	for i := range costs {
		for j := i + 1; j < len(costs); j++ {
			d := costs[j] - costs[i]
			if d < 0 {
				d = -d
			}
			if i == 0 && j == 1 || d < gap {
				left, right, gap = i, j, d
			}
		}
	}
	return left, right, gap
}

func TestClosestTimingCosts(t *testing.T) {
	left, right, gap := closestTimingCosts([]time.Duration{10, 90, 43, 41, 65})
	require.Equal(t, 2, left)
	require.Equal(t, 3, right)
	require.Equal(t, time.Duration(2), gap)
	_, _, gap = closestTimingCosts([]time.Duration{10, 10, 4})
	require.Zero(t, gap)
}

func costClass(format domain.PasswordHashFormat, param domain.PasswordHashCostParam, value uint32) domain.PasswordCostClass {
	return domain.PasswordCostClass{Format: format, Params: map[domain.PasswordHashCostParam]uint32{param: value}}
}

func argon2Class(memory, iterations, parallelism uint32) domain.PasswordCostClass {
	return domain.PasswordCostClass{Format: domain.PasswordHashFormatArgon2id,
		Params: map[domain.PasswordHashCostParam]uint32{
			domain.CostParamArgon2Memory: memory, domain.CostParamArgon2Iterations: iterations,
			domain.CostParamArgon2Parallelism: parallelism}}
}

// rebuildLoginWithLimits — тот же вход с другим пределом частоты: проба времени
// не должна упереться в предел (Ф3-30), а умолчание харнесса низкое намеренно.
func rebuildLoginWithLimits(h *harness, attempts int, window time.Duration) error {
	login, err := humansession.NewLoginUseCase(humansession.LoginDeps{
		CutoffClock: momentclock.Func(func() time.Time { return h.clock }),
		Store:       h.store, Users: fakeUsers{h.store}, Methods: fakeMethods{h.store}, Verifier: h.verifier,
		Hasher: h.hasher, TTL: ucTTL, Observer: h.obs, Now: func() time.Time { return h.clock },
		Logger: slog.New(slog.DiscardHandler), Envelope: h.envelopePort, TOTP: h.totp, Sets: h.verifier,
		Limits: humansession.Limits{AddressAttempts: attempts, AddressWindow: window, SourceAttempts: attempts * 10, SourceWindow: window},
	})
	if err != nil {
		return err
	}
	h.login = login
	return nil
}
