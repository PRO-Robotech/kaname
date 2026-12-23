// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package check_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/testsupport/execstub"
	"github.com/PRO-Robotech/kaname/internal/testsupport/platformtree"
)

const shardAccessBinding = "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
const shardPG = "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
const shardMigrations = "github.com/PRO-Robotech/kaname/internal/migrations"
const shardMigratorCLI = "github.com/PRO-Robotech/kaname/cmd/migrator"
const shardDeploy = "github.com/PRO-Robotech/kaname/deploy"
const shardSlowPattern = "^(TestFullBind_FB21_GroupAdditionChecksTheLastBindingPage|TestFullBind_FB31_SourceExpiryAfterHeldWriterClockDoesNotShortenGrant)$"
const shardMatrixSize = 19
const shardPGExpiryIndex = 6
const shardFB21Index = 17
const shardDeployIndex = 18

// Двойник исполняет контракт аргументов и событий; реальные БД и сроки он не судит.
const shardFakeGo = `#!/usr/bin/env python3
import json, os, pathlib, signal, sys
args = sys.argv[1:]
packages = pathlib.Path(os.environ["FAKE_PACKAGES"]).read_text().splitlines()
if args[0] == "list":
    if "-test" not in args:
        print("\n".join(packages))
        sys.exit(0)
    if "-tags=integration" not in args:
        sys.exit(96)
    for package in packages:
        deps = "github.com/PRO-Robotech/corelib/pgtest"
        if package == "example.test/container-transitive":
            deps = "example.test/stand-helper github.com/testcontainers/testcontainers-go/wait"
        if package == "example.test/container-lookalike":
            deps = "example.test/testcontainers github.com/testcontainers/testcontainers-go-fake"
        if package == "example.test/stand-helper":
            print(f"{package}::fixture::0::0::github.com/testcontainers/testcontainers-go")
            continue
        print(f"{package}::fixture::0::1::")
        if not (os.environ.get("FAKE_MISSING_TEST_BINARY") == "1" and package == "example.test/container-transitive"):
            print(f"{package}.test::main::0::0::{deps}")
    sys.exit(0)
if args[0] != "test":
    sys.exit(97)
with open(os.environ["FAKE_CALLS"], "a") as out:
    out.write(json.dumps(args) + "\n")
mode = "run" if "-run" in args else "skip" if "-skip" in args else "all"
if os.environ.get("FAKE_SIGNAL") == mode:
    os.kill(os.getppid(), signal.SIGTERM)
    sys.exit(0)
outcome = os.environ.get("FAKE_FIRST_OUTCOME" if mode == "all" else "FAKE_SECOND_OUTCOME", "")
if outcome == "unavailable":
    print("integration Postgres unavailable")
    sys.exit(1)
if outcome == "incomplete":
    print("{broken")
real_fail = os.environ.get("FAKE_FIRST_FAIL" if mode == "all" else "FAKE_SECOND_FAIL") == "1"
for package in (a for a in args if a in packages):
    if mode == "all" and os.environ.get("FAKE_DEFECT") == "all-missing-deploy" and package.endswith("/deploy"):
        continue
    def emit(action, name=None):
        identity = "example.test/foreign" if os.environ.get("FAKE_DEFECT") == "run-wrong-package" and mode == "run" else package
        event = {"Package": identity, "Action": action}
        if name:
            event["Test"] = name
        print(json.dumps(event))
    emit("start")
    if mode == "all" and os.environ.get("FAKE_DEFECT") == "all-repeat-deploy" and package.endswith("/deploy"):
        emit("pass")
        emit("start")
    names = ["TestComplement", "ExampleComplement", "FuzzComplement"]
    if os.environ.get("FAKE_FULL_MATRIX") == "1":
        names += ["TestFutureAfterSplit", "ExampleFutureAfterSplit", "FuzzFutureAfterSplit", "TestRoleRightsStayNamed_FutureAfterSplit", "TestGrantDelegation_FutureAfterSplit", "TestRegistrationMigrator_FutureAfterSplit", "TestSystemClass_FutureAfterSplit"]
    if mode == "run":
        names = args[args.index("-run") + 1][2:-2].split("|")
    defect = os.environ.get("FAKE_DEFECT", "")
    if defect == mode + "-empty":
        names = []
    if defect == "run-missing":
        names = names[:-1]
    if defect == "run-renamed":
        names[-1] = "TestRenamed"
    if defect == "skip-leak":
        names.append("TestFullBind_FB21_GroupAdditionChecksTheLastBindingPage")
    if defect == "skip-selected" and mode == "skip":
        names.append(args[args.index("-skip") + 1][2:-2].split("|")[0])
    if defect == "run-nonjson" and mode == "run":
        print("не-JSON после внешне успешного потока")
    for name in names:
        emit("run", name)
        skipped = defect == "run-skipped" or (defect == "run-one-skipped" and mode == "run" and name == names[-1])
        emit("fail" if real_fail else "skip" if skipped else "pass", name)
        if defect == "run-duplicate" and mode == "run" and name == names[-1]:
            emit("run", name)
            emit("pass", name)
    emit("fail" if real_fail else "pass")
rc = int(os.environ.get("FAKE_FIRST_RC", "0")) if mode == "all" else 0
sys.exit(1 if real_fail else rc)
`

type shardOutcome struct {
	rc       int
	calls    [][]string
	evidence string
	output   string
}

func runShardFixture(t *testing.T, script, shard string, plan, moveOwner bool, extra ...string) shardOutcome {
	t.Helper()
	box := t.TempDir()
	root := filepath.Join(box, "root")
	execstub.Write(t, filepath.Join(root, runIntegrationRel), script)
	wd, err := os.Getwd()
	require.NoError(t, err)
	module, err := platformtree.ModuleRootFrom(wd)
	require.NoError(t, err)
	for _, name := range []string{"classify-integration-outcome.sh", "go-test-verdict.py"} {
		body, readErr := os.ReadFile(filepath.Join(module, ".github/scripts", name))
		require.NoError(t, readErr)
		execstub.Write(t, filepath.Join(root, ".github/scripts", name), string(body))
	}
	packages := []string{shardAccessBinding}
	weights := "11 " + shardAccessBinding + "\n"
	packageWeight := 10
	if slices.Contains(extra, "FAKE_FULL_MATRIX=1") {
		packages = append(packages, shardPG, shardMigrations, shardMigratorCLI, shardDeploy)
		weights += "10 " + shardPG + "\n10 " + shardMigrations + "\n31 " + shardMigratorCLI + "\n"
		weights += "10 " + shardDeploy + "\n"
		// Этот вес отдаёт p5 дополнению PG, а p9 — части сроков PG до переносов.
		packageWeight = 1200
	}
	for i := 0; i < 10; i++ {
		p := fmt.Sprintf("example.test/p%d", i)
		packages = append(packages, p)
		weight := packageWeight
		if moveOwner && i == 0 {
			weight = 12
		}
		weights += fmt.Sprintf("%d %s\n", weight, p)
	}
	for _, option := range extra {
		if option == "FAKE_LONG_TAIL=1" {
			// Both matches precede more data than fits in a pipe.
			var tail strings.Builder
			for i := 0; i < 1000; i++ {
				p := fmt.Sprintf("zz.test/%sp%d", strings.Repeat("long-segment/", 12), i)
				packages = append(packages, p)
				fmt.Fprintf(&tail, "1 %s\n", p)
			}
			weights += tail.String()
		}
		if option == "FAKE_TEST_BINARY_INVENTORY=1" {
			packages = append(packages, "example.test/container-transitive", "example.test/container-lookalike", "example.test/stand-helper")
		}
		if strings.HasPrefix(option, "FAKE_MIGRATIONS_WEIGHT=") {
			weight, parseErr := strconv.Atoi(strings.TrimPrefix(option, "FAKE_MIGRATIONS_WEIGHT="))
			require.NoError(t, parseErr)
			require.Positive(t, weight)
			packages = append(packages, shardMigrations)
			weights += fmt.Sprintf("%d %s\n", weight, shardMigrations)
		}
	}
	if slices.Contains(extra, "FAKE_MEASURED_PACKAGES=1") {
		// Набор из CI 49948631616. Два пакета получают вес по умолчанию.
		data, err := os.ReadFile(filepath.Join(module, ".github/integration-shard-weights.txt"))
		require.NoError(t, err)
		weights = string(data)
		packages = []string{
			"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed",
			"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime",
		}
		for _, line := range strings.Split(weights, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && !strings.HasPrefix(fields[0], "#") {
				packages = append(packages, fields[1])
			}
		}
	}
	require.NoError(t, os.WriteFile(filepath.Join(root, ".github/integration-shard-weights.txt"), []byte(weights), 0o600))
	inventory := filepath.Join(box, "packages")
	require.NoError(t, os.WriteFile(inventory, []byte(strings.Join(packages, "\n")), 0o600))
	bin := filepath.Join(box, "bin")
	execstub.Write(t, filepath.Join(bin, "go"), shardFakeGo)
	traces := filepath.Join(box, "tmp")
	require.NoError(t, os.Mkdir(traces, 0o700))
	calls := filepath.Join(box, "calls")
	evidence := filepath.Join(box, "evidence")
	args := []string{"--default-signal=" + runIntegrationSignals, "bash", filepath.Join(root, runIntegrationRel)}
	if plan {
		args = append(args, "--plan")
	}
	ctx, cancel := context.WithTimeout(context.Background(), runIntegrationTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "env", args...) // #nosec G204 -- собственная песочница
	cmd.Env = append([]string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
		"TMPDIR=" + traces, "INTEGRATION_EVIDENCE_DIR=" + evidence, "FAKE_CALLS=" + calls,
		"FAKE_PACKAGES=" + inventory, "INTEGRATION_SHARD=" + shard}, extra...)
	out, err := cmd.CombinedOutput()
	require.NoError(t, ctx.Err(), "двойник завис: %s", out)
	o := shardOutcome{evidence: evidence, output: string(out)}
	if err != nil {
		var exitErr *exec.ExitError
		require.True(t, errors.As(err, &exitErr), "%v: %s", err, out)
		o.rc = exitErr.ExitCode()
	}
	body, err := os.ReadFile(calls)
	if !errors.Is(err, os.ErrNotExist) {
		require.NoError(t, err)
		for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
			var call []string
			require.NoError(t, json.Unmarshal([]byte(line), &call))
			o.calls = append(o.calls, call)
		}
	}
	left, err := os.ReadDir(traces)
	require.NoError(t, err)
	require.Empty(t, left, "общая ловушка обязана снять временный каталог")
	return o
}

func shardEvidence(t *testing.T, o shardOutcome, name string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(o.evidence, name))
	require.NoError(t, err)
	return string(body)
}

func requireShardPackageParallelism(t *testing.T, call []string) {
	t.Helper()
	require.GreaterOrEqual(t, len(call), 10)
	require.Equal(t, []string{"test", "-tags=integration", "-race", "-count=1", "-timeout", "25m", "-p"}, call[:7])
	require.Equal(t, "-json", call[8])
	packages := call[9:]
	if packages[0] == "-run" || packages[0] == "-skip" {
		require.Len(t, packages, 3)
		packages = packages[2:]
	}
	want := "1"
	if len(packages) == 1 {
		want = "2"
	}
	require.Equal(t, want, call[7], "параллелизм сборки для аргументов пакетов %v", packages)
}

func TestRunIntegrationShardsUseContainerTestBinaryDependencies(t *testing.T) {
	script := runIntegrationSource(t)
	const transitive = "example.test/container-transitive"
	const fixture = "FAKE_TEST_BINARY_INVENTORY=1"

	o := runShardFixture(t, script, fmt.Sprintf("0/%d", shardMatrixSize), true, false, "FAKE_FULL_MATRIX=1", fixture)
	require.Zero(t, o.rc, o.output)
	selected := strings.Fields(shardEvidence(t, o, "selected-packages.txt"))
	require.Contains(t, selected, transitive)
	require.NotContains(t, selected, "example.test/stand-helper")
	require.NotContains(t, selected, "example.test/container-lookalike")
	plan := shardEvidence(t, o, "execution-plan.tsv")
	require.Equal(t, 1, strings.Count(plan, "\t"+transitive+"\tall\t-\n"))

	o = runShardFixture(t, script, "", false, false, fixture)
	require.Zero(t, o.rc, o.output)
	require.Len(t, o.calls, 1)
	require.Contains(t, o.calls[0], transitive)
	require.NotContains(t, o.calls[0], "example.test/stand-helper")
	require.NotContains(t, o.calls[0], "example.test/container-lookalike")

	o = runShardFixture(t, script, "", false, false, fixture, "FAKE_MISSING_TEST_BINARY=1")
	require.Equal(t, 2, o.rc, o.output)
	require.Contains(t, o.output, "не подтверждён единственный тестовый бинарник пакета: "+transitive)
	require.Empty(t, o.calls)
}

func TestRunIntegrationShardsTwoSlowCasesCoverTheWholePlan(t *testing.T) {
	script := runIntegrationSource(t)
	seen := make(map[string]int)
	for shard := 0; shard < 5; shard++ {
		o := runShardFixture(t, script, fmt.Sprintf("%d/5", shard), false, false)
		require.Zero(t, o.rc, o.output)
		wantCalls := 1
		if shard < 2 {
			wantCalls = 2
		}
		require.Len(t, o.calls, wantCalls)
		for _, call := range o.calls {
			requireShardPackageParallelism(t, call)
			filtered := false
			for i, arg := range call {
				if arg == "-run" || arg == "-skip" {
					filtered = true
					require.Equal(t, shardSlowPattern, call[i+1])
					require.Equal(t, []string{shardAccessBinding}, call[i+2:])
					require.Equal(t, map[int]string{0: "-skip", 1: "-run"}[shard], arg)
				}
				if strings.HasPrefix(arg, "example.test/") || arg == shardAccessBinding {
					seen[arg]++
				}
			}
			if !filtered {
				require.NotContains(t, call, shardAccessBinding)
			}
		}
		if shard < 2 {
			require.Equal(t, "0\n", shardEvidence(t, o, "go-test-access-binding-exit-code.txt"))
			require.Contains(t, shardEvidence(t, o, "test.json"), "Test")
			_, err := os.Stat(filepath.Join(o.evidence, "go-test-exit-code.txt"))
			require.True(t, errors.Is(err, os.ErrNotExist), "агрегат не первичный код Go")
		}
	}
	require.Len(t, seen, 11)
	for p, count := range seen {
		want := 1
		if p == shardAccessBinding {
			want = 2
		}
		require.Equal(t, want, count, p)
	}
}

func TestRunIntegrationShardsRejectEmptyOrWrongNamedPart(t *testing.T) {
	for _, defect := range []string{"run-empty", "run-missing", "run-renamed", "run-skipped", "skip-empty", "skip-leak"} {
		t.Run(defect, func(t *testing.T) {
			shard := "1/5"
			if strings.HasPrefix(defect, "skip") {
				shard = "0/5"
			}
			o := runShardFixture(t, runIntegrationSource(t), shard, false, false, "FAKE_DEFECT="+defect)
			require.Equal(t, 2, o.rc, o.output)
			require.Contains(t, o.output, "не подтверждена именованными TOP")
		})
	}
}

func TestRunIntegrationShardsKeepActualCodesAndContinueAfterFailure(t *testing.T) {
	o := runShardFixture(t, runIntegrationSource(t), "1/5", false, false, "FAKE_FIRST_RC=37")
	require.Equal(t, 37, o.rc, o.output)
	require.Len(t, o.calls, 2)
	require.Equal(t, "37\n", shardEvidence(t, o, "go-test-packages-exit-code.txt"))
	require.Equal(t, "0\n", shardEvidence(t, o, "go-test-access-binding-exit-code.txt"))
	require.Equal(t, "37\n", shardEvidence(t, o, "runner-exit-code.txt"))
	for _, first := range []string{"unavailable", "incomplete"} {
		t.Run(first+" then real failure", func(t *testing.T) {
			firstRaw, firstResult := "1\n", 75
			if first == "incomplete" {
				firstRaw, firstResult = "0\n", 2
			}
			// Близнец подтверждает исход первой команды; один факт добавляет RED второй.
			control := runShardFixture(t, runIntegrationSource(t), "1/5", false, false, "FAKE_FIRST_OUTCOME="+first)
			require.Equal(t, firstResult, control.rc, control.output)
			o := runShardFixture(t, runIntegrationSource(t), "1/5", false, false,
				"FAKE_FIRST_OUTCOME="+first, "FAKE_SECOND_FAIL=1")
			require.Equal(t, 1, o.rc, o.output)
			require.Len(t, o.calls, 2)
			require.Equal(t, firstRaw, shardEvidence(t, o, "go-test-packages-exit-code.txt"))
			require.Equal(t, "1\n", shardEvidence(t, o, "go-test-access-binding-exit-code.txt"))
			require.Equal(t, "1\n", shardEvidence(t, o, "runner-exit-code.txt"))
			require.Contains(t, shardEvidence(t, o, "go-test-access-binding.json"), `"Action": "fail"`)
			// Перестановка команд не должна менять доказанный RED.
			reversed := runShardFixture(t, runIntegrationSource(t), "1/5", false, false,
				"FAKE_FIRST_FAIL=1", "FAKE_SECOND_OUTCOME="+first)
			require.Equal(t, 1, reversed.rc, reversed.output)
			require.Len(t, reversed.calls, 2)
			require.Equal(t, "1\n", shardEvidence(t, reversed, "go-test-packages-exit-code.txt"))
			require.Equal(t, firstRaw, shardEvidence(t, reversed, "go-test-access-binding-exit-code.txt"))
			require.Equal(t, "1\n", shardEvidence(t, reversed, "runner-exit-code.txt"))
			require.Contains(t, shardEvidence(t, reversed, "go-test-packages.json"), `"Action": "fail"`)
		})
	}
}

func TestRunIntegrationShardsPlanFallbackAndUnpartitionedMode(t *testing.T) {
	o := runShardFixture(t, runIntegrationSource(t), "0/5", true, true)
	require.Zero(t, o.rc, o.output)
	require.Empty(t, o.calls, "--plan не запускает go test")
	plan := shardEvidence(t, o, "execution-plan.tsv")
	require.Contains(t, plan, "1\t"+shardAccessBinding+"\tskip\t"+shardSlowPattern)
	require.Contains(t, plan, "0\t"+shardAccessBinding+"\trun\t"+shardSlowPattern)
	for _, shard := range []string{"", "0/1"} {
		o := runShardFixture(t, runIntegrationSource(t), shard, false, false)
		require.Zero(t, o.rc, o.output)
		require.Len(t, o.calls, 1)
		requireShardPackageParallelism(t, o.calls[0])
		require.NotContains(t, o.calls[0], "-run")
		require.NotContains(t, o.calls[0], "-skip")
		require.Contains(t, o.calls[0], shardAccessBinding)
	}
}

func TestRunIntegrationShardsSignalCannotBecomePass(t *testing.T) {
	for _, mode := range []string{"all", "run"} {
		o := runShardFixture(t, runIntegrationSource(t), "1/5", false, false, "FAKE_SIGNAL="+mode)
		require.Equal(t, 143, o.rc, o.output)
		wantCalls := 1
		if mode == "run" {
			wantCalls = 2
		}
		require.Len(t, o.calls, wantCalls)
	}
}

func TestRunIntegrationShardsPlanValidatorRejectsHolesDuplicatesAndForeignFilters(t *testing.T) {
	marker := "# Отдельный валидатор проверяет полноту, владельцев, фильтры и отсутствие дублей."
	for i, mutation := range []string{
		"rows.pop()",
		"rows.append(rows[0])",
		"rows.append((0, 'unknown', 'all', '-'))",
		"rows[1] = (rows[1][0], rows[1][1], 'run', pattern)",
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			script := runIntegrationSource(t)
			require.Contains(t, script, marker)
			script = strings.Replace(script, marker, mutation+"\n"+marker, 1)
			o := runShardFixture(t, script, "0/5", true, false)
			require.Equal(t, 2, o.rc, o.output)
			require.Empty(t, o.calls)
		})
	}
}

func TestRunIntegrationShardsMigrationsAreExclusiveWithoutLosingTail(t *testing.T) {
	// Малый и большой вес: изоляция не должна зависеть от позиции в сортировке.
	for _, weight := range []string{"1", "200"} {
		t.Run(weight, func(t *testing.T) {
			seen := make(map[string]int)
			for shard := 0; shard < 5; shard++ {
				o := runShardFixture(t, runIntegrationSource(t), fmt.Sprintf("%d/5", shard), false, false,
					"FAKE_MIGRATIONS_WEIGHT="+weight)
				require.Zero(t, o.rc, o.output)
				plan := strings.Split(strings.TrimSpace(shardEvidence(t, o, "execution-plan.tsv")), "\n")
				require.Len(t, plan, 13, "12 владельцев пакетов и одна дополнительная AB часть")
				isolated := 0
				for _, row := range plan {
					fields := strings.Split(row, "\t")
					require.Len(t, fields, 4)
					if fields[0] == "2" {
						require.Equal(t, []string{"2", shardMigrations, "all", "-"}, fields)
						isolated++
					}
				}
				require.Equal(t, 1, isolated)
				if shard == 1 {
					// В маленьком составе 805 с пары уже занимают получателя:
					// обычные пакеты уходят в другие части, но шард не пуст.
					require.Len(t, o.calls, 1)
					require.Contains(t, o.calls[0], "-run")
					require.Equal(t, shardAccessBinding, o.calls[0][len(o.calls[0])-1])
					owners := shardEvidence(t, o, "shard-plan.tsv")
					for _, row := range strings.Split(strings.TrimSpace(owners), "\n") {
						require.False(t, strings.HasPrefix(row, "1\t"), row)
					}
				}
				if shard == 2 {
					require.Len(t, o.calls, 1)
					require.Equal(t, shardMigrations, o.calls[0][len(o.calls[0])-1])
				}
				for _, call := range o.calls {
					requireShardPackageParallelism(t, call)
					for i, arg := range call {
						if arg == "-run" || arg == "-skip" {
							require.Equal(t, map[int]string{0: "-skip", 1: "-run"}[shard], arg)
							require.Equal(t, shardSlowPattern, call[i+1])
							require.Equal(t, []string{shardAccessBinding}, call[i+2:])
						}
						if arg == shardAccessBinding || arg == shardMigrations || strings.HasPrefix(arg, "example.test/") {
							seen[arg]++
						}
					}
				}
			}
			want := map[string]int{shardAccessBinding: 2, shardMigrations: 1}
			for i := 0; i < 10; i++ {
				want[fmt.Sprintf("example.test/p%d", i)] = 1
			}
			require.Equal(t, want, seen, "хвост перенесён, а не потерян или повторён")
		})
	}
}

func TestRunIntegrationShardsLongTailKeepsReservation(t *testing.T) {
	o := runShardFixture(t, runIntegrationSource(t), "1/5", true, false,
		"FAKE_MIGRATIONS_WEIGHT=1", "FAKE_LONG_TAIL=1")
	require.Zero(t, o.rc)
	plan := strings.Split(strings.TrimSpace(shardEvidence(t, o, "execution-plan.tsv")), "\n")
	require.Len(t, plan, 1013)
	var recipient []string
	for _, row := range plan {
		if strings.HasPrefix(row, "1\t") {
			recipient = append(recipient, row)
		}
	}
	require.Equal(t, 1, len(recipient), "the AB pair must retain its reserved weight")
	require.Equal(t, "1\t"+shardAccessBinding+"\trun\t"+shardSlowPattern, recipient[0])
}

func TestRunIntegrationShardsRejectMigrationsWrongOwnerAndExtraTail(t *testing.T) {
	marker := "# Отдельный валидатор проверяет полноту, владельцев, фильтры и отсутствие дублей."
	for _, mutation := range []struct {
		name string
		code string
		want string
	}{
		{"wrong-owner", "original = [(0 if p == migration else s, p) for s, p in original]\nrows = [(0 if p == migration else s, p, mode, regex) for s, p, mode, regex in rows]", "migrations должен занимать index 2"},
		{"extra-tail", "original = [(2 if p == 'example.test/p0' else s, p) for s, p in original]\nrows = [(2 if p == 'example.test/p0' else s, p, mode, regex) for s, p, mode, regex in rows]", "migrations должен занимать index 2"},
		{"missing-tail", "rows = [row for row in rows if row[1] != 'example.test/p0']", "неполное или повторное исполнение пакета"},
		{"empty-recipient", "rows = [row for row in rows if row[0] != 1]", "неполное или повторное исполнение пакета"},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			script := runIntegrationSource(t)
			require.Contains(t, script, marker)
			// Первые две инъекции сохраняют обычную полноту/согласованность
			// original и rows, но нарушают независимый контракт изоляции.
			script = strings.Replace(script, marker, mutation.code+"\n"+marker, 1)
			o := runShardFixture(t, script, "0/5", true, false, "FAKE_MIGRATIONS_WEIGHT=200")
			require.Equal(t, 2, o.rc, o.output)
			require.Contains(t, o.output, mutation.want)
			require.Empty(t, o.calls)
		})
	}
}

func TestRunIntegrationShardsMigrationsOtherTotalsKeepLPT(t *testing.T) {
	for _, total := range []int{1, 2, 3, 4, 6} {
		t.Run(strconv.Itoa(total), func(t *testing.T) {
			o := runShardFixture(t, runIntegrationSource(t), fmt.Sprintf("0/%d", total), true, false,
				"FAKE_MIGRATIONS_WEIGHT=200")
			require.Zero(t, o.rc, o.output)
			require.Empty(t, o.calls)
			// При другом N самый тяжёлый пакет по-прежнему начинает LPT на 0.
			plan := shardEvidence(t, o, "execution-plan.tsv")
			require.Contains(t, plan, "0\t"+shardMigrations+"\tall\t-\n")
			wantUnits := 13
			if total == 1 {
				wantUnits = 12
				require.NotContains(t, plan, "\trun\t")
				require.NotContains(t, plan, "\tskip\t")
			}
			require.Len(t, strings.Split(strings.TrimSpace(plan), "\n"), wantUnits)
		})
	}
}

// Каждый будущий неизвестный Test/Example/Fuzz обязан остаться только в дополнении.
func TestRunIntegrationShardsMatrixPartsCoverOwnersAndFutureCases(t *testing.T) {
	const fb21 = "TestFullBind_FB21_GroupAdditionChecksTheLastBindingPage"
	const clock = "TestFullBind_FB31_SourceExpiryAfterHeldWriterClockDoesNotShortenGrant"
	const plans = "TestRoleRights_S1P8_ActualGrantReadPlans"
	const creator = "TestServiceAccountCreator_SAC35_RaceCreateAgainstNewGrant"
	const futureCreator = "TestServiceAccountCreator_FutureAfterSplit"
	const unregistrationIndex = "TestUnregistrationLookupUsesIndexes"
	const migratorRoundTrip = "TestRegistrationMigrator_OriginalLineageDownUpRoundTrips"
	const migrationLineages = "TestRegistrationLineages_ProductMigratorReconcilesBothHistories"
	const systemClassFact = "TestSystemClass_RelationFactRefusesTheWildcardSubject"
	const futureSystemClass = "TestSystemClass_FutureAfterSplit"
	const metadataBackfill = "TestExternalMetadataRuntimeExecuteBackfillAndRollback"
	const reconcileMeasurements = "TestFullProtocolReconcileDeltaMeasurements"
	const subjectFilter = "TestSubjectFilterPlan"
	pgFB21 := []string{
		"TestExternalMetadataOwnerWriteCompletesAtomically",
		"TestFullServiceAccountStateWholeAttemptInjectedCommitOutcomes",
		"TestGrantLockOrderCensusPairsDoNotDeadlock",
		"TestGroupAdditionRetriesWithReservedFullPolicyCensus",
		"TestPublicServiceAccountEnableRequiresGrantForInstalledRegistrationWriter",
		"TestResourcePrivateRegisterActualEntry",
		subjectFilter,
	}
	const originalDeleteExpiry = "TestNativeDeleteExpiry10000_OriginalPrimaryConverges"
	resourceReservations := []string{
		"TestFullPolicyDiscoveryReservationOrdersWaitingWriter",
		"TestSignedOrdinaryUserLabelsRetryWithReservedFullPolicyCensus",
		"TestServiceAccountCreationRetriesWithReservedFullPolicyCensus",
	}
	seen := make(map[string]int)
	var execution string
	for shard := 0; shard < shardMatrixSize; shard++ {
		o := runShardFixture(t, runIntegrationSource(t), fmt.Sprintf("%d/%d", shard, shardMatrixSize), false, false, "FAKE_FULL_MATRIX=1")
		require.Zero(t, o.rc, o.output)
		plan := shardEvidence(t, o, "execution-plan.tsv")
		if shard == 0 {
			execution = plan
		}
		require.Equal(t, execution, plan, "все задания строят один полный план")
		rows := strings.Split(strings.TrimSpace(plan), "\n")
		require.Len(t, rows, 30, "15 владельцев и 15 дополнительных единиц")
		owners := make(map[string]int)
		for _, row := range strings.Split(strings.TrimSpace(shardEvidence(t, o, "shard-plan.tsv")), "\n") {
			fields := strings.Split(row, "\t")
			require.Len(t, fields, 3)
			require.NotEqual(t, strconv.Itoa(shardFB21Index), fields[0], "шард FB21 не получает владельцев пакетов")
			require.NotEqual(t, "7", fields[0], "дополнение PG не получает соседние пакеты")
			require.NotEqual(t, strconv.Itoa(shardPGExpiryIndex), fields[0], "шард сроков PG не получает соседние пакеты")
			if fields[0] == strconv.Itoa(shardDeployIndex) || fields[2] == shardDeploy {
				require.Equal(t, strconv.Itoa(shardDeployIndex), fields[0])
				require.Equal(t, shardDeploy, fields[2])
			}
			if fields[2] == "example.test/p9" {
				require.Equal(t, "9", fields[0], "p9 уходит в менее загруженный шард после переноса соседей дополнения PG")
			}
			owners[fields[2]]++
		}
		require.Len(t, owners, 15)
		for name, count := range owners {
			require.Equal(t, 1, count, name)
		}
		units := 0
		var pgExpiryFilter string
		for _, row := range rows {
			fields := strings.Split(row, "\t")
			require.Len(t, fields, 4)
			if fields[0] == strconv.Itoa(shardDeployIndex) || fields[1] == shardDeploy {
				require.Equal(t, []string{strconv.Itoa(shardDeployIndex), shardDeploy, "all", "-"}, fields)
			}
			if fields[0] == strconv.Itoa(shard) {
				units++
			}
			// Отпечатки фиксируют полный reviewed exact set, а не разрешают весь prefix.
			if fields[1] == shardAccessBinding && (fields[0] == "1" || fields[0] == "3") {
				require.Equal(t, "run", fields[2])
				wantCount, wantHash := 20, "93a97f5663c9340f106cd1ab3e546ff0ae457adf45cc4afbc6dce90dce096f61"
				if fields[0] == "3" {
					wantCount, wantHash = 68, "1f8ab33c56af7e39dada899b307cec36c9b90f9fb335a1e4e2fb2e9502f308db"
				}
				require.Len(t, strings.Split(fields[3][2:len(fields[3])-2], "|"), wantCount)
				require.Equal(t, wantHash, fmt.Sprintf("%x", sha256.Sum256([]byte(fields[3]))), "точный состав перенесённой части")
			}
			if fields[1] == shardAccessBinding && fields[0] == "4" {
				require.Equal(t, "skip", fields[2])
				require.Len(t, strings.Split(fields[3][2:len(fields[3])-2], "|"), 152)
				require.Equal(t, "6243f8f16d6e1c739a135b6d0b6ca3c04684ce001f52ea2d08637b4694edf3f8",
					fmt.Sprintf("%x", sha256.Sum256([]byte(fields[3]))), "точный состав исключений дополнения")
				require.Regexp(t, fields[3], fb21, "дополнение не повторяет FB21")
				require.Regexp(t, fields[3], plans, "дополнение не повторяет перенесённый TOP")
				require.Regexp(t, fields[3], clock, "дополнение не повторяет перенесённый TOP")
				require.Regexp(t, fields[3], creator, "дополнение не повторяет перенесённую пробу создателя")
				require.NotRegexp(t, fields[3], futureCreator, "новая проба создателя остаётся в дополнении")
				require.NotRegexp(t, fields[3], unregistrationIndex, "индексная проба остаётся в дополнении")
			}
			if fields[0] == "13" {
				require.Equal(t, []string{"13", shardAccessBinding, "run"}, fields[:3])
				require.Len(t, strings.Split(fields[3][2:len(fields[3])-2], "|"), 25)
				require.Equal(t, "067085bac9331fd6625ce6295e6a670374ac00e40e39cc63b2918426740b955a",
					fmt.Sprintf("%x", sha256.Sum256([]byte(fields[3]))), "точный набор FB31, S1P8 и 23 проб создателя")
			}
			if fields[0] == strconv.Itoa(shardFB21Index) && fields[1] != shardPG {
				require.Equal(t, []string{strconv.Itoa(shardFB21Index), shardAccessBinding, "run", "^(" + fb21 + ")$"}, fields)
			}
			if fields[1] == shardPG {
				switch fields[0] {
				case "1":
					require.Equal(t, []string{"1", shardPG, "run", "^(" + metadataBackfill + "|" + reconcileMeasurements + ")$"}, fields)
				case "5":
					require.Equal(t, "run", fields[2])
					for _, name := range resourceReservations {
						require.Regexp(t, fields[3], name)
					}
				case "7":
					require.Equal(t, "skip", fields[2])
					require.Equal(t, "1ec5ac8ff4ae70119dcc91b0d7baee49486de84e6063025c4bd1de7d81672a0f",
						fmt.Sprintf("%x", sha256.Sum256([]byte(fields[3]))), "дополнение исключает все точные части PG")
				case "11":
					require.Equal(t, "run", fields[2])
					require.Equal(t, "5ee63576acaa54333af71cc46c7c755b2b6e477488fc485b2582b7a10bd529c6",
						fmt.Sprintf("%x", sha256.Sum256([]byte(fields[3]))), "точный оставшийся хвост PG")
				case strconv.Itoa(shardFB21Index):
					require.Equal(t, []string{strconv.Itoa(shardFB21Index), shardPG, "run", "^(" + strings.Join(pgFB21, "|") + ")$"}, fields)
				}
			}
			if fields[0] == "2" || fields[0] == "12" || fields[0] == "16" || fields[1] == shardMigrations {
				require.Equal(t, shardMigrations, fields[1])
				want, ok := map[string]struct{ mode, hash string }{
					"1":  {"run", "410d26a0a78e8429693c0f1c70600cd80a68c85255771aaa1dacbc6272e3e6da"},
					"2":  {"run", "49c8e5d712fbbd635ccf63f240da4f8b6d7b3b65f66748636cedea20c0457ff3"},
					"12": {"skip", "5a32cfc98a7179b15b7dc2261fb65737e33822d98b7c132a5d4195c0e22c26ca"},
					"16": {"run", "f9a4af9b6089dbe6263b12448aaa7adbbc8eff98d6d58fadb9069014c6acd083"},
				}[fields[0]]
				require.True(t, ok, "миграции исполняются в шардах 1, 2, 12 и 16")
				require.Equal(t, want.mode, fields[2])
				require.Equal(t, want.hash, fmt.Sprintf("%x", sha256.Sum256([]byte(fields[3]))), "точный выбор проб миграций")
				if fields[0] == "1" || fields[0] == "12" {
					require.Regexp(t, fields[3], systemClassFact)
					require.NotRegexp(t, fields[3], futureSystemClass)
				}
			}
			if fields[0] == strconv.Itoa(shardPGExpiryIndex) {
				require.Equal(t, []string{strconv.Itoa(shardPGExpiryIndex), shardPG, "run"}, fields[:3])
				pgExpiryFilter = fields[3]
				require.Equal(t, "294cc937c6c061bd277927b9d39b7dd4a3d2b59ecac70a565fde9ddbbc6f2050",
					fmt.Sprintf("%x", sha256.Sum256([]byte(pgExpiryFilter))), "точный набор проб сроков PG")
			}
			if fields[0] == "15" {
				require.Equal(t, []string{"15", shardPG, "run"}, fields[:3])
				require.Len(t, strings.Split(fields[3][2:len(fields[3])-2], "|"), 111)
				require.Equal(t, "f7edc2e56f822397bd854043d9360a1e12952cdd1f731ed577fb1dd93bb040a0",
					fmt.Sprintf("%x", sha256.Sum256([]byte(fields[3]))), "точный выбор дополнительной части PG")
			}
			if fields[0] == "14" || fields[1] == shardMigratorCLI {
				require.Equal(t, shardMigratorCLI, fields[1])
				mode, ok := map[string]string{"10": "skip", "14": "run"}[fields[0]]
				require.True(t, ok, "cmd/migrator исполняется в шарде 10 и отдельном шарде 14")
				require.Equal(t, mode, fields[2])
				require.Equal(t, "cf82e7656194dedf30ad00293a0671b75c584d7764032702b0e4ba876a60b6d5",
					fmt.Sprintf("%x", sha256.Sum256([]byte(fields[3]))), "точный набор проб истории cmd/migrator")
			}
		}
		require.Positive(t, units, "непустота судится по исполнению")
		require.NotEmpty(t, o.calls)
		for _, call := range o.calls {
			requireShardPackageParallelism(t, call)
			for _, arg := range call {
				if arg == shardAccessBinding || arg == shardPG || arg == shardMigrations || arg == shardMigratorCLI || arg == shardDeploy || strings.HasPrefix(arg, "example.test/") {
					seen[arg]++
				}
			}
		}
		if shard == shardDeployIndex {
			require.Equal(t, [][]string{{"test", "-tags=integration", "-race", "-count=1", "-timeout", "25m", "-p", "2", "-json", shardDeploy}}, o.calls)
			require.Equal(t, shardDeploy+"\n", shardEvidence(t, o, "executed-packages.txt"))
			require.Equal(t, "0\n", shardEvidence(t, o, "go-test-packages-exit-code.txt"))
		} else if shard < 8 || shard >= 10 {
			raw := shardEvidence(t, o, fmt.Sprintf("go-test-partition-%d.json", shard))
			if shard == shardPGExpiryIndex {
				require.Len(t, o.calls, 1, "часть сроков PG исполняется одним вызовом")
				call := o.calls[0]
				require.Equal(t, []string{"-run", pgExpiryFilter, shardPG}, call[len(call)-3:])
			}
			if shard == 7 {
				require.Len(t, o.calls, 1, "дополнение PG исполняется одним вызовом")
				require.Equal(t, shardPG, o.calls[0][len(o.calls[0])-1])
			}
			if shard == shardFB21Index {
				require.Len(t, o.calls, 2, "FB21 и план фильтра PG исполняются отдельно")
				require.Contains(t, raw, fb21)
				require.Equal(t, "0\n", shardEvidence(t, o, fmt.Sprintf("go-test-partition-%d-exit-code.txt", shard)))
				require.Equal(t, shardPG, o.calls[1][len(o.calls[1])-1])
				pgRaw := shardEvidence(t, o, fmt.Sprintf("go-test-partition-%d-pg.json", shard))
				for _, name := range pgFB21 {
					require.Contains(t, pgRaw, name)
				}
				require.Equal(t, "0\n", shardEvidence(t, o, fmt.Sprintf("go-test-partition-%d-pg-exit-code.txt", shard)))
			} else {
				require.NotContains(t, raw, fb21)
			}
			if shard == 2 || shard == 12 || shard == 16 {
				require.Len(t, o.calls, 1, "в задании миграций один вызов")
				require.Equal(t, shardMigrations, o.calls[0][len(o.calls[0])-1])
				require.Equal(t, "0\n", shardEvidence(t, o, fmt.Sprintf("go-test-partition-%d-exit-code.txt", shard)))
				require.Contains(t, shardEvidence(t, o, "executed-packages.txt"), shardMigrations)
			}
			if shard == 3 {
				require.NotContains(t, raw, clock)
				require.NotContains(t, raw, plans)
			}
			if shard == 13 {
				require.Len(t, o.calls, 1, "в отдельном шарде AccessBinding один вызов")
				require.Contains(t, raw, clock)
				require.Contains(t, raw, plans)
				require.Contains(t, raw, creator)
			}
			if shard == 10 {
				require.NotContains(t, raw, migratorRoundTrip)
			}
			if shard == 14 {
				require.Len(t, o.calls, 1, "в отдельном шарде истории cmd/migrator один вызов")
				require.Contains(t, raw, migratorRoundTrip)
			}
			if shard == 1 {
				require.Len(t, o.calls, 3, "AccessBinding, история миграций и пробы PG имеют отдельные вызовы")
				require.Equal(t, shardAccessBinding, o.calls[0][len(o.calls[0])-1])
				require.Equal(t, shardMigrations, o.calls[1][len(o.calls[1])-1])
				require.Equal(t, shardPG, o.calls[2][len(o.calls[2])-1])
				require.NotContains(t, raw, migrationLineages)
				migrationRaw := shardEvidence(t, o, "go-test-partition-1-migrations.json")
				require.Contains(t, migrationRaw, migrationLineages)
				require.Contains(t, migrationRaw, systemClassFact)
				require.NotContains(t, migrationRaw, futureSystemClass)
				require.Equal(t, "0\n", shardEvidence(t, o, "go-test-partition-1-migrations-exit-code.txt"))
				pgRaw := shardEvidence(t, o, "go-test-partition-1-pg.json")
				require.Contains(t, pgRaw, metadataBackfill)
				require.Contains(t, pgRaw, reconcileMeasurements)
				require.Equal(t, "0\n", shardEvidence(t, o, "go-test-partition-1-pg-exit-code.txt"))
			}
			if shard == 15 {
				require.Len(t, o.calls, 1, "в дополнительном шарде PG один вызов")
				require.Equal(t, shardPG, o.calls[0][len(o.calls[0])-1])
				require.NotContains(t, raw, migrationLineages)
			}
			if shard == 11 {
				require.Contains(t, raw, "TestFullServiceAccountStateWholeAttemptInjectedBodyOutcomes")
				require.Contains(t, raw, "TestRoleActualUpdateFinalDecisionAfterLegacyWait")
				require.Contains(t, raw, originalDeleteExpiry)
				for _, moved := range []string{metadataBackfill, reconcileMeasurements, subjectFilter} {
					require.NotContains(t, raw, moved)
				}
			}
			for _, future := range []string{"TestFutureAfterSplit", "ExampleFutureAfterSplit", "FuzzFutureAfterSplit", "TestRoleRightsStayNamed_FutureAfterSplit", "TestGrantDelegation_FutureAfterSplit", "TestRegistrationMigrator_FutureAfterSplit", futureSystemClass} {
				if shard == 4 || shard == 7 || shard == 10 || shard == 12 {
					require.Contains(t, raw, future)
				} else {
					require.NotContains(t, raw, future)
				}
			}
		}
	}
	want := map[string]int{shardAccessBinding: 6, shardPG: 7, shardMigrations: 4, shardMigratorCLI: 2, shardDeploy: 1}
	for i := 0; i < 10; i++ {
		want[fmt.Sprintf("example.test/p%d", i)] = 1
	}
	require.Equal(t, want, seen)
	for _, pkg := range []string{shardAccessBinding, shardPG, shardMigrations, shardMigratorCLI} {
		var selectors []*regexp.Regexp
		var modes []string
		candidates := []string{"TestFutureAfterSplit", "ExampleFutureAfterSplit", "FuzzFutureAfterSplit", fb21 + "Future", plans, plans + "Future", futureCreator, unregistrationIndex, "TestRoleRightsStayNamed_FutureAfterSplit", "TestGrantDelegation_FutureAfterSplit", "TestRegistrationMigrator_FutureAfterSplit", futureSystemClass}
		for _, row := range strings.Split(strings.TrimSpace(execution), "\n") {
			fields := strings.Split(row, "\t")
			if fields[1] != pkg {
				continue
			}
			require.True(t, strings.HasPrefix(fields[3], "^(") && strings.HasSuffix(fields[3], ")$"))
			selectors = append(selectors, regexp.MustCompile(fields[3]))
			modes = append(modes, fields[2])
			if fields[2] == "run" {
				candidates = append(candidates, strings.Split(fields[3][2:len(fields[3])-2], "|")...)
			}
		}
		for _, name := range candidates {
			count := 0
			for i, selector := range selectors {
				matches := selector.MatchString(name)
				if modes[i] == "skip" {
					matches = !matches
				}
				if matches {
					count++
				}
			}
			require.Equal(t, 1, count, pkg+"::"+name)
		}
	}
}

func TestRunIntegrationShardsMatrixNamedPartsFailClosed(t *testing.T) {
	script := runIntegrationSource(t)
	// Двойники используют отдельные песочницы. Держим не больше двух
	// одновременно, включая их очистку.
	slots := make(chan struct{}, 2)
	for _, shard := range []int{0, 1, 2, 3, 5, shardPGExpiryIndex, 11, 13, 14, 15, 16, shardFB21Index} {
		for _, defect := range []string{"run-empty", "run-missing", "run-renamed", "run-skipped", "run-one-skipped", "run-duplicate", "run-nonjson", "run-wrong-package"} {
			t.Run(fmt.Sprintf("%d/%s", shard, defect), func(t *testing.T) {
				t.Parallel()
				slots <- struct{}{}
				t.Cleanup(func() { <-slots })
				o := runShardFixture(t, script, fmt.Sprintf("%d/%d", shard, shardMatrixSize), false, false,
					"FAKE_FULL_MATRIX=1", "FAKE_DEFECT="+defect)
				require.Equal(t, 2, o.rc, o.output)
			})
		}
	}
	for _, shard := range []int{4, 7, 10, 12} {
		o := runShardFixture(t, script, fmt.Sprintf("%d/%d", shard, shardMatrixSize), false, false,
			"FAKE_FULL_MATRIX=1", "FAKE_DEFECT=skip-selected")
		require.Equal(t, 2, o.rc, o.output)
	}
}

func TestRunIntegrationShardsMatrixPlanRejectsLostDuplicateAndForeignUnits(t *testing.T) {
	marker := "# Независимая проверка матрицы: владельцы и единицы исполнения различаются."
	for i, mutation := range []string{
		"rows.pop()",
		"rows.append(rows[0])",
		"owners.append(owners[0])",
		"owners[0] = (1, owners[0][1], owners[0][2])",
		"rows = [(2 if p == ab else s, p, mode, regex) for s, p, mode, regex in rows]",
		"rows[0] = (rows[0][0], rows[0][1], 'skip', '^(TestFutureAfterSplit)$')",
		"parts[12] = (migration, 'skip', '^(TestFutureAfterSplit)$', 900)\nrows = [(s, p, m, parts[12][2] if s == 12 else r) for s, p, m, r in rows]",
		"owners = [(12 if p == 'example.test/p0' else s, w, p) for s, w, p in owners]\nrows = [(12 if p == 'example.test/p0' else s, p, m, r) for s, p, m, r in rows]",
		"owners = [(6 if p == 'example.test/p0' else s, w, p) for s, w, p in owners]\nrows = [(6 if p == 'example.test/p0' else s, p, m, r) for s, p, m, r in rows]",
		"owners = [(7 if p == 'example.test/p0' else s, w, p) for s, w, p in owners]\nrows = [(7 if p == 'example.test/p0' else s, p, m, r) for s, p, m, r in rows]",
		"owners = [(13 if p == 'example.test/p0' else s, w, p) for s, w, p in owners]\nrows = [(13 if p == 'example.test/p0' else s, p, m, r) for s, p, m, r in rows]",
		"owners = [(14 if p == 'example.test/p0' else s, w, p) for s, w, p in owners]\nrows = [(14 if p == 'example.test/p0' else s, p, m, r) for s, p, m, r in rows]",
		"owners = [(15 if p == 'example.test/p0' else s, w, p) for s, w, p in owners]\nrows = [(15 if p == 'example.test/p0' else s, p, m, r) for s, p, m, r in rows]",
		"owners = [(17 if p == 'example.test/p0' else s, w, p) for s, w, p in owners]\nrows = [(17 if p == 'example.test/p0' else s, p, m, r) for s, p, m, r in rows]",
		"parts[17] = (ab, 'run', '^(TestFutureAfterSplit)$', 950)\nrows = [(s, p, m, parts[17][2] if s == 17 else r) for s, p, m, r in rows]",
		"owners = [(5 if p == deploy else s, w, p) for s, w, p in owners]\nrows = [(5 if p == deploy else s, p, m, r) for s, p, m, r in rows]",
		"owners = [(deploy_shard if p == 'example.test/p0' else s, w, p) for s, w, p in owners]\nrows = [(deploy_shard if p == 'example.test/p0' else s, p, m, r) for s, p, m, r in rows]",
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			script := runIntegrationSource(t)
			require.Contains(t, script, marker)
			script = strings.Replace(script, marker, mutation+"\n"+marker, 1)
			o := runShardFixture(t, script, fmt.Sprintf("0/%d", shardMatrixSize), true, false, "FAKE_FULL_MATRIX=1")
			require.Equal(t, 2, o.rc, o.output)
			require.Empty(t, o.calls)
		})
	}
}

func TestRunIntegrationShardsMeasuredWholePackages(t *testing.T) {
	const base = "github.com/PRO-Robotech/kaname/internal/"
	const api = base + "apps/kaname/api/"
	// Индексы с нуля в плане из 18 частей. Переносятся только эти целые пакеты и deploy.
	sources := map[string]string{
		api + "internal_iam":               "4",
		base + "authzguard":                "4",
		api + "readauthz":                  "4",
		base + "repo/kaname/pg/fga_outbox": "4",
		base + "subscriptionjournal":       "8",
		api + "registration":               "9",
		api + "cluster":                    "9",
		base + "observability/metrics":     "9",
		api + "humansession":               "10",
	}
	script := runIntegrationSource(t)
	old := runShardFixture(t, script, "0/18", true, false, "FAKE_MEASURED_PACKAGES=1")
	require.Zero(t, old.rc, old.output)
	current := runShardFixture(t, script, "18/19", false, false, "FAKE_MEASURED_PACKAGES=1")
	require.Zero(t, current.rc, current.output)
	plan := strings.Split(strings.TrimSpace(shardEvidence(t, old, "execution-plan.tsv")), "\n")
	moved := map[string]string{}
	expected := []string{shardDeploy}
	for i, row := range plan {
		fields := strings.Split(row, "\t")
		pkg := fields[1]
		if from, ok := sources[pkg]; ok {
			require.Equal(t, from, fields[0], pkg)
			moved[pkg] = fields[0]
			expected = append(expected, pkg)
		} else if pkg != shardDeploy {
			continue
		}
		require.Equal(t, []string{"all", "-"}, fields[2:])
		plan[i] = "18\t" + pkg + "\tall\t-"
	}
	require.Equal(t, sources, moved)
	require.Equal(t, strings.Join(plan, "\n")+"\n", shardEvidence(t, current, "execution-plan.tsv"))
	require.Len(t, current.calls, 1)
	require.Len(t, current.calls[0], 9+len(expected))
	require.Equal(t, []string{"test", "-tags=integration", "-race", "-count=1", "-timeout", "25m", "-p", "1", "-json"}, current.calls[0][:9])
	require.ElementsMatch(t, expected, current.calls[0][9:])
	require.Equal(t, strings.Join(current.calls[0][9:], "\n")+"\n", shardEvidence(t, current, "executed-packages.txt"))
	for _, defect := range []string{"all-missing-deploy", "all-repeat-deploy"} {
		t.Run(defect, func(t *testing.T) {
			broken := runShardFixture(t, script, "18/19", false, false, "FAKE_MEASURED_PACKAGES=1", "FAKE_DEFECT="+defect)
			require.Equal(t, 2, broken.rc, broken.output)
			require.Equal(t, "0\n", shardEvidence(t, broken, "go-test-packages-exit-code.txt"))
		})
	}
}

// Сравниваем старый и новый планы на одном отборе. У разделённого пакета
// все именованные тесты встречаются один раз и исключены из единственного
// дополнения. Оно же автоматически подхватит будущие тесты.
func TestRunIntegrationShardsHostedBudget(t *testing.T) {
	script := runIntegrationSource(t)
	const measured = "FAKE_MEASURED_PACKAGES=1"
	old := runShardFixture(t, script, "0/19", true, false, measured)
	require.Zero(t, old.rc, old.output)
	next := runShardFixture(t, script, "21/24", false, false, measured)
	require.Zero(t, next.rc, next.output)
	plan := func(o shardOutcome) []string {
		return strings.Split(strings.TrimSpace(shardEvidence(t, o, "execution-plan.tsv")), "\n")
	}
	var before, after, parts []string
	for _, line := range plan(old) {
		f := strings.Split(line, "\t")
		if f[2] == "all" {
			before = append(before, f[1])
		}
	}
	run, skip := map[string][]string{}, map[string][]string{}
	used := map[string]bool{}
	const internal = "github.com/PRO-Robotech/kaname/internal/"
	whole := map[string]string{
		internal + "testsupport/accesssnapshot":                      "5",
		internal + "scopesourcecensus":                               "14",
		internal + "subscriptionjournal":                             "10",
		internal + "service":                                         "3",
		internal + "apps/kaname/api/sa_keys":                         "4",
		internal + "apps/kaname/api/user_tokens":                     "10",
		internal + "apps/kaname/api/readauthz":                       "8",
		internal + "authzmap":                                        "18",
		internal + "apps/kaname/api/session_revocations":             "21",
		internal + "repo/cursorplan":                                 "8",
		internal + "apps/kaname/api/audit":                           "5",
		internal + "apps/kaname/api/bootstrap_token":                 "5",
		internal + "apps/kaname/api/cluster":                         "21",
		internal + "apps/kaname/api/access_binding/publicreadmodule": "3",
	}
	for _, line := range plan(next) {
		f := strings.Split(line, "\t")
		require.Len(t, f, 4)
		i, pkg, mode, rx := f[0], f[1], f[2], f[3]
		used[i] = true
		if expected, ok := whole[pkg]; ok {
			require.Equal(t, "all", mode, pkg)
			require.Equal(t, expected, i, pkg)
			delete(whole, pkg)
		}
		if mode == "all" {
			after = append(after, pkg)
			continue
		}
		parts = append(parts, line)
		require.True(t, strings.HasPrefix(rx, "^(") && strings.HasSuffix(rx, ")$"))
		names := strings.Split(rx[2:len(rx)-2], "|")
		switch mode {
		case "run":
			run[pkg] = append(run[pkg], names...)
		case "skip":
			require.NotContains(t, skip, pkg)
			skip[pkg] = names
		default:
			t.Fatal(line)
		}
	}
	const service = "github.com/PRO-Robotech/kaname/cmd/kaname"
	const verdict = shardPG + "/relverdict"
	require.Empty(t, whole, "пакеты не вошли в план")
	require.ElementsMatch(t, before, append(after, verdict, service))
	for i := range 24 {
		require.True(t, used[strconv.Itoa(i)], "пустое задание %d", i)
	}
	require.Len(t, run, 6)
	require.Len(t, skip, 6)
	for _, pkg := range []string{shardAccessBinding, shardPG, shardMigrations, shardMigratorCLI, verdict, service} {
		names := run[pkg]
		require.NotEmpty(t, names, pkg)
		slices.Sort(names)
		require.Equal(t, skip[pkg], names, pkg)
		require.Len(t, slices.Compact(names), len(names), pkg)
	}
	slices.Sort(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n") + "\n"))
	require.Equal(t, "687a994ea57b93c233fa42f9b4ab99a737e3c90f859432851349b8d19e6fe5f3", fmt.Sprintf("%x", sum))
	require.Len(t, next.calls, 3)
	for _, call := range next.calls {
		requireShardPackageParallelism(t, call)
	}
	require.Contains(t, next.calls[1], verdict)
	require.Contains(t, next.calls[2], service)
	for _, tc := range []struct{ shard, pkg, filter, part string }{
		{"4/24", internal + "apps/kaname/api/sa_keys", "-skip", shardAccessBinding},
		{"14/24", internal + "scopesourcecensus", "-run", shardMigratorCLI},
	} {
		o := runShardFixture(t, script, tc.shard, false, false, measured)
		require.Zero(t, o.rc, o.output)
		require.Len(t, o.calls, 2)
		for _, call := range o.calls {
			requireShardPackageParallelism(t, call)
		}
		require.Equal(t, []string{tc.pkg}, o.calls[0][9:])
		require.Equal(t, tc.filter, o.calls[1][9])
		require.Equal(t, tc.part, o.calls[1][len(o.calls[1])-1])
	}
	for _, shard := range []string{"17/24", "19/24", "20/24", "21/24", "22/24", "23/24"} {
		for _, defect := range []string{"run-missing", "run-duplicate", "run-one-skipped", "run-wrong-package"} {
			o := runShardFixture(t, script, shard, false, false, measured, "FAKE_DEFECT="+defect)
			require.Equal(t, 2, o.rc, "%s %s\n%s", shard, defect, o.output)
		}
	}
}
