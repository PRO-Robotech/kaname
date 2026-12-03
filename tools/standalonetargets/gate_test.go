// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package standalonetargets_test

// gate_test.go — гейт доказывается инъекцией в ОБЕ стороны и объявляет объём
// осмотренного.
//
// Каждая инъекция меняет РОВНО ОДИН факт против своего положительного близнеца:
// иначе неизвестно, какой из двух дал красное, и вердикт недействителен, хотя
// выглядит как обычный зелёный.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/gitenv"

	"github.com/PRO-Robotech/kaname/tools/standalonetargets"
)

// waivers — цели, которых гейт не зовёт, и НАЗВАННАЯ причина у каждой.
//
// Предмет у всех один по форме: ресурс, которого у пробы нет BY CONSTRUCTION.
// Это не отсрочка — такая цель не станет проверяемой оттого, что кто-то ею
// займётся: её предпосылку создаёт стенд, а не код. Запись, которой больше
// нечего покрывать, — находка (сверка ведомости в обе стороны ниже).
var waivers = []standalonetargets.Waiver{
	{Target: "lint", Reason: "зовёт golangci-lint — его на машине пробы может не быть вовсе, и это «не выполнилось», а не находка"},
	{Target: "docker", Reason: "зовёт демон сборки образов; посадку клона он не проверяет — образ собирается от того же дерева"},
	{Target: "migrate-up", Reason: "требует живую базу: предпосылку создаёт стенд, а не дерево"},
	{Target: "migrate-down", Reason: "требует живую базу: предпосылку создаёт стенд, а не дерево"},
	{Target: "migrate-status", Reason: "требует живую базу: предпосылку создаёт стенд, а не дерево"},
}

// ЗДЕСЬ СТОЯЛА ЗАПИСЬ ПРО `proto-install-plugins` — снята вместе со своей целью.
//
// Причина записи была верна и осталась верной: цель тянула плагины генерации из
// сети. Снята не она, а ПРЕДМЕТ — сама цель, вместе с `proto-vendor`,
// `proto-lint` и `proto-gen` (kacho#2413). Все четыре обслуживали полирепо-модель,
// где контракты службы лежали в `services/iam/proto/` и вендорились из соседнего
// `../kacho-corelib`. В монорепо нет ни того, ни другого: отслеживаемых файлов в
// `services/iam/proto` ноль, а генерация идёт из корневого `proto/` плагинами
// `go run` из `go.mod`, то есть в `$PATH` вообще не заглядывает.
//
// Запись пришлось снять ТЕМ ЖЕ изменением, и это не аккуратность, а механизм:
// ведомость сверяется в обе стороны (`census.StaleWaiv` ниже), поэтому waiver,
// переживший свою цель, роняет прогон. Так и задумано — послабление живёт, пока у
// него есть предмет.

// ЗДЕСЬ СТОЯЛА ЗАПИСЬ ПРО `cla-check` — предмета у неё нет, и её причина была ЛОЖНА.
//
// Причина гласила: «фикстура — распакованный состав коммита ВНЕ всякого
// репозитория (AssertOutsideAnyRepository выше): истории у неё нет by
// construction». Обе половины неверны о ТОЙ ЖЕ функции, что стоит ниже:
// `AssertOutsideAnyRepository` требует, чтобы каталог не лежал ВНУТРИ чужого
// дерева, после чего фикстура сама делает `git init` и коммит. То есть история у
// неё ЕСТЬ — ровно один коммит, и он не история домена.
//
// Прощение при этом не работало ни дня: `cla-check` — тонкая обёртка над тем же
// `go test ./tools/clagate/`, который фикстура и так зовёт целью
// `test-standalone`. Запись прощала ИМЯ, а содержимое исполнялось соседним
// путём — и именно оттуда пришло красное: задача продукта kacho#2239 закрыла нерезолв
// области, и вместе с ним пропал побочный признак, по которому третий исход
// опознавался.
//
// Теперь третий исход опознаётся ПРЕДМЕТОМ (`clagate.Classify`), цель в фикстуре
// проходит, и запись снята: послабление живёт, пока у него есть предмет.

// TestStandaloneTargetsWorkInAStandaloneClone — боевой прогон: каждая цель,
// которую рецепт НЕ пометил `[монорепо]`, зовётся в самостоятельном клоне.
//
// Клон собирается из состава КОММИТА, а не рабочего каталога: арендатору едет
// то, что отслеживается деревом, и судить надо именно его.
func TestStandaloneTargetsWorkInAStandaloneClone(t *testing.T) {
	if testing.Short() {
		t.Skip("собирает клон и зовёт цели сборки — прогон интеграционного порядка")
	}
	// ПОВТОРНЫЙ ВХОД отсекается СЛОВАМИ, а не пропуском (задача #685). Уровень
	// объявляет раннер ниже; если он объявлен, а `-short` нет, — значит флаги
	// внешнего уровня всё-таки дошли до вложенного, и пойти дальше значило бы
	// собрать ещё один клон и снова позвать себя. Пропуск спрятал бы ровно этот
	// дефект в перепись «пропущено по флагам», поэтому здесь отказ.
	if lvl := os.Getenv(gateLevelVar); lvl != "" {
		t.Fatalf("ПОВТОРНЫЙ ВХОД: гейт позван внутри собственного клона (%s=%s) без -short — "+
			"флаги внешнего уровня дошли до вложенного; клон не собирается, цели не зовутся",
			gateLevelVar, lvl)
	}

	wd, err := os.Getwd()
	require.NoError(t, err)
	moduleRoot, err := standalonetargets.ModuleRootFrom(wd)
	require.NoError(t, err, "проверка НЕ ИСПОЛНЯЛАСЬ: корень модуля не установлен")

	raw, err := os.ReadFile(filepath.Join(moduleRoot, "Makefile"))
	require.NoError(t, err, "проверка НЕ ИСПОЛНЯЛАСЬ: рецепт модуля не прочитан")

	targets := standalonetargets.ParseTargets(raw)
	judged, census := standalonetargets.Judged(targets, waivers)

	clone := buildStandaloneClone(t, moduleRoot)
	census.Posture = clone
	moduleFiles := map[string][]byte{}
	for _, name := range []string{"go.mod", "go.sum"} {
		content, err := os.ReadFile(filepath.Join(clone, name))
		require.NoError(t, err)
		moduleFiles[name] = content
	}

	// Пустой обход — отказ, а не успех: «ноль находок» обязано быть отличимо от
	// «ноль прочитанного».
	require.NotEmpty(t, targets,
		"в рецепте не прочитано ни одной строки объявления цели — обход беспредметен, вердикта нет")
	require.NotEmpty(t, judged,
		"судить нечего: каждая цель либо помечена %s, либо прощена ведомостью — "+
			"перечень перестал обещать арендатору что-либо, и это решение, а не зелёное",
		"[монорепо]")

	// Ведомость сверяется в обе стороны: запись без предмета переживает свою цель
	// и достанется следующей, случайно совпавшей по имени.
	require.Empty(t, census.StaleWaiv,
		"записи ведомости, которым больше нечего прощать: %v — послабление живёт, пока у него есть предмет",
		census.StaleWaiv)

	// У каждого пакета коротких проб свои фикстуры. Пока один пакет ждёт
	// сборки или ввода-вывода, второй продолжает исполняться.
	findings, unmet, err := standalonetargets.RunTargetsWithCapture(clone, judged, makeCaptureRunner(t, "-short", "-p=2"))
	require.NoError(t, err, "проверка НЕ ИСПОЛНЯЛАСЬ")
	for name, before := range moduleFiles {
		after, err := os.ReadFile(filepath.Join(clone, name))
		require.NoError(t, err)
		require.Equal(t, before, after, "цели изменили зафиксированный файл %s", name)
	}

	// Перепись печатается ПОСЛЕ прогона и несёт ТРИ величины, а не две: без
	// третьей «судимых 14 · находок 0» читалось бы как вердикт о четырнадцати
	// целях там, где о трёх из них вердикта нет вовсе.
	census.Findings = len(findings)
	census.Unmet = len(unmet)
	t.Log(census.String())

	// Третий исход НАЗЫВАЕТСЯ ПОИМЁННО и в успех не зачитывается. Он не роняет
	// прогон: предпосылку такой цели создаёт машина, а не дерево, и красное
	// здесь говорило бы о поставке, а не о продукте.
	for _, u := range unmet {
		t.Logf("%s\n  посадка: %s", u, clone)
	}

	for _, f := range findings {
		t.Errorf("%s\n  посадка: %s", f, clone)
	}
}

// buildStandaloneClone — самостоятельная посадка модуля во временном каталоге.
//
// Отказ здесь — «проверка НЕ ИСПОЛНЯЛАСЬ», а не находка: гейт, не собравший
// клон, о целях не утверждает ничего и не вправе выглядеть успехом.
func buildStandaloneClone(t *testing.T, moduleRoot string) string {
	t.Helper()

	dir := t.TempDir()
	require.NoError(t, standalonetargets.AssertOutsideAnyRepository(dir),
		"проверка НЕ ИСПОЛНЯЛАСЬ: фикстуру негде собрать")

	// Путь модуля ОТНОСИТЕЛЬНО корня дерева: в монорепо это services/iam, у
	// арендатора — точка. Спрашивается у git, а не складывается из `..`: число
	// уровней верно ровно для одной посадки, а гейт обязан работать в обеих.
	top, err := gitenv.Command(moduleRoot, "rev-parse", "--show-toplevel").Output()
	require.NoError(t, err, "проверка НЕ ИСПОЛНЯЛАСЬ: дерево модуля не установлено")
	treeRoot := strings.TrimSpace(string(top))
	rel, err := filepath.Rel(treeRoot, moduleRoot)
	require.NoError(t, err, "проверка НЕ ИСПОЛНЯЛАСЬ: модуль не сводится под корень дерева")

	treeish := "HEAD"
	if rel != "." {
		treeish = "HEAD:" + filepath.ToSlash(rel)
	}

	// Выгрузка идёт ОТ КОРНЯ ДЕРЕВА, а не из каталога модуля, и это не стиль:
	// путь в `<tree-ish>:<путь>` git разрешает ОТНОСИТЕЛЬНО рабочего каталога,
	// поэтому та же строка, поданная из services/iam, ищет services/iam/services/iam
	// и выгружает НОЛЬ файлов — молча, кодом 0. Клон вышел бы пустым, а гейт
	// объявил бы «судить нечего» вместо вердикта о целях.
	tar := exec.Command("tar", "-x", "-C", dir)
	ar := gitenv.Command(treeRoot, "archive", "--format=tar", treeish)
	pipe, err := ar.StdoutPipe()
	require.NoError(t, err)
	tar.Stdin = pipe
	require.NoError(t, tar.Start())
	require.NoError(t, ar.Run(), "проверка НЕ ИСПОЛНЯЛАСЬ: состав коммита модуля не выгружен")
	require.NoError(t, tar.Wait(), "проверка НЕ ИСПОЛНЯЛАСЬ: состав коммита модуля не распакован")

	// Пустая выгрузка — отдельный исход, и назвать его надо ЗДЕСЬ. Обе команды
	// выше выходят кодом 0 на пустом дереве, поэтому без этой проверки гейт
	// поехал бы дальше и упал позже, назвав виновником невиновный шаг.
	entries, rerr := os.ReadDir(dir)
	require.NoError(t, rerr)
	require.NotEmptyf(t, entries,
		"проверка НЕ ИСПОЛНЯЛАСЬ: выгрузка состава коммита (%s из %s) дала ноль файлов", treeish, treeRoot)

	// Клон обязан быть репозиторием: цели спрашивают у git и корень дерева, и
	// состав коммита. Распакованный архив дал бы им «проверка не исполнялась» —
	// то есть гейт мерил бы отсутствие git, а не посадку.
	for _, args := range [][]string{
		{"init", "-q", "."},
		{"-c", "user.email=probe@example.invalid", "-c", "user.name=probe", "add", "-A"},
		{"-c", "user.email=probe@example.invalid", "-c", "user.name=probe", "commit", "-q", "-m", "самостоятельная посадка модуля"},
	} {
		out, err := gitenv.Command(dir, args...).CombinedOutput()
		require.NoErrorf(t, err, "проверка НЕ ИСПОЛНЯЛАСЬ: git %v в фикстуре: %s", args, out)
	}

	n, err := gitenv.Command(dir, "ls-files").Output()
	require.NoError(t, err)
	require.NotEmpty(t, strings.TrimSpace(string(n)),
		"проверка НЕ ИСПОЛНЯЛАСЬ: в собранном клоне ноль отслеживаемых файлов")

	return dir
}

// makeRunner — единственное место, где гейт трогает `make`. Отказ ЗАПУСКА
// («make не нашёлся») отделён от отказа ЦЕЛИ: первый — «проверка не
// исполнялась», второй — находка, и смешивать их значило бы отчитываться о
// продукте отсутствием инструмента.
func makeRunner(t *testing.T) func(dir, target string) (int, string, error) {
	t.Helper()
	return func(dir, target string) (int, string, error) {
		result, err := makeCaptureRunner(t)(dir, target)
		if result.Capture != nil {
			defer result.Capture.Close()
		}
		return result.Code, result.Output, err
	}
}

func makeCaptureRunner(t *testing.T, standaloneArgs ...string) func(dir, target string) (standalonetargets.TargetResult, error) {
	t.Helper()
	return func(dir, target string) (standalonetargets.TargetResult, error) {
		var root *os.Root
		code, output, err := makeRunnerOwned(t, &root, standaloneArgs...)(dir, target)
		return standalonetargets.TargetResult{Code: code, Output: output, Capture: root}, err
	}
}

func makeRunnerOwned(t *testing.T, captureRoot **os.Root, standaloneArgs ...string) func(dir, target string) (int, string, error) {
	t.Helper()
	return func(dir, target string) (int, string, error) {
		base := os.Getenv("STANDALONE_DIAGNOSTICS_DIR")
		if base == "" {
			base = os.TempDir()
		}
		if !filepath.IsAbs(base) {
			return 0, "", fmt.Errorf("capture должен быть абсолютным путём")
		}
		if err := os.MkdirAll(base, 0o700); err != nil {
			return 0, "", err
		}
		real, err := filepath.EvalSymlinks(base)
		if err != nil || real != base {
			return 0, "", fmt.Errorf("capture содержит ссылку")
		}
		rel, err := filepath.Rel(dir, base)
		if err != nil || rel == "." || (!strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && rel != "..") {
			return 0, "", fmt.Errorf("capture находится внутри удаляемой фикстуры")
		}
		capture, err := os.MkdirTemp(base, "target-")
		if err != nil {
			return 0, "", err
		}
		// Handle удерживает именно созданный invocation до первого действия child.
		owned, err := os.OpenRoot(capture)
		if err != nil {
			return 0, "", err
		}
		*captureRoot = owned
		path := filepath.Join(capture, "target.log")
		stream, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return 0, "", err
		}
		defer stream.Close()
		state := map[string]any{"version": 1, "kind": "runner", "target": target, "complete": false, "rc": nil}
		writeState := func() error {
			data, err := json.MarshalIndent(state, "", "  ")
			if err != nil {
				return err
			}
			tmp := filepath.Join(capture, "runner.json.tmp")
			if err := os.WriteFile(tmp, data, 0o600); err != nil {
				return err
			}
			return os.Rename(tmp, filepath.Join(capture, "runner.json"))
		}
		if err := writeState(); err != nil {
			return 0, "", err
		}
		argv := []string{target}
		// Аргументы вложенного прогона принадлежат только этой цели.
		if target == "test-standalone" && len(standaloneArgs) != 0 {
			argv = append(argv, "ARGS="+strings.Join(standaloneArgs, " "))
		}
		cmd := exec.Command("make", argv...)
		cmd.Dir = dir
		env := nestedEnv(gitenv.Env())
		for _, item := range env {
			key, _, _ := strings.Cut(item, "=")
			if key == "STANDALONE_DIAGNOSTICS_DIR" {
				continue
			}
			// Признак разнесения приборов читает только producer test-standalone.
			// Другие цели получают штатное окружение, включая страж профиля.
			if key == standaloneSeparateCallerProofEnv && target != "test-standalone" {
				continue
			}
			cmd.Env = append(cmd.Env, item)
		}
		// Сверяем рецепты на зависимостях коммита. Вложенная команда не
		// вправе менять go.mod между сборкой и проверкой отчётов.
		cmd.Env = append(cmd.Env, "GOFLAGS=-mod=readonly", "GOWORK=off", "STANDALONE_DIAGNOSTICS_DIR="+capture)
		// Оригинальная ревизия сохраняется отдельно от технического git commit клона.
		for _, pair := range [][2]string{{"COMMIT", "HEAD"}, {"TREE", "HEAD^{tree}"}} {
			if value, err := gitenv.Command(".", "rev-parse", pair[1]).Output(); err == nil {
				cmd.Env = append(cmd.Env, "STANDALONE_SOURCE_"+pair[0]+"="+strings.TrimSpace(string(value)))
			}
		}
		cmd.Stdout, cmd.Stderr = stream, stream
		start := time.Now()
		runErr := cmd.Run()
		if err := stream.Close(); err != nil {
			return 0, "", err
		}
		code := 0
		if runErr != nil {
			var ee *exec.ExitError
			if !errors.As(runErr, &ee) {
				return 0, "", runErr
			}
			code = ee.ExitCode()
		}
		state["complete"], state["rc"] = true, code
		if err := writeState(); err != nil {
			return 0, "", err
		}
		out, err := os.ReadFile(path)
		if err != nil {
			return 0, "", err
		}
		t.Logf("цель %s: %s, вывода %d байт; полный поток: %s", target, time.Since(start).Round(time.Millisecond), len(out), path)
		return code, string(out) + "\nполный вывод цели: " + path + "\n", nil
	}
}

// gateLevelVar — уровень вложенности гейта: раннер объявляет его вложенному
// `make`, гейт отказывает, если позван на объявленном уровне без `-short`.
//
// Приставки службы (`KANAME_`) у имени нет намеренно: её пространство — ручки
// конфигурации, и пробы профиля в клоне (`deploy/prod_profile_test.go`,
// `requireCleanEnv`) законно краснеют на любой посторонней `KANAME_*` в
// окружении. Так и нашлось — первым прогоном гейта с этой правкой.
const gateLevelVar = "STANDALONE_GATE_LEVEL"

// outerMakeVars — переменные, которыми внешний `make` передаёт вложенному свои
// флаги и переменные командной строки. `make test-standalone ARGS=-race` кладёт
// `ARGS` и в окружение рецепта, и в `MAKEFLAGS`; вложенный `make` в клоне читал
// оба и получал `-race` без `-short` — гейт входил в себя на каждом уровне
// (задача #685). Клон судится так, как его позвал бы арендатор: без флагов того,
// кто позвал гейт.
var outerMakeVars = []string{"ARGS", "MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES", gateLevelVar}

// nestedEnv — окружение вложенного уровня: без флагов внешнего `make` и с
// объявленным уровнем. Остальное окружение (PATH, GOPATH, кэш сборки) едет
// как есть — без него клон не соберётся.
func nestedEnv(base []string) []string {
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		name, _, _ := strings.Cut(kv, "=")
		if slices.Contains(outerMakeVars, name) {
			continue
		}
		out = append(out, kv)
	}
	level := 1
	if n, err := strconv.Atoi(os.Getenv(gateLevelVar)); err == nil && n > 0 {
		level = n + 1
	}
	return append(out, gateLevelVar+"="+strconv.Itoa(level))
}
