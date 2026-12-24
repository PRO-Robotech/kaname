// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package deploy_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	ownWorkflow       = "e2e-newman.yml"
	operatorWorkflow  = "kaname-operator-e2e.yml"
	kindProductScript = "operator/test/kind/product.sh"
	operatorStand     = ".github/scripts/stand-operator.sh"
)

type raiseCensus struct {
	Files int
	Jobs  int
	Steps int
}

type pipelineStep struct {
	Run             string `yaml:"run"`
	If              string `yaml:"if"`
	ContinueOnError any    `yaml:"continue-on-error"`
}

type pipelineJob struct {
	Uses     string            `yaml:"uses"`
	Env      map[string]string `yaml:"env"`
	Steps    []pipelineStep    `yaml:"steps"`
	Strategy struct {
		FailFast *bool `yaml:"fail-fast"`
		Matrix   struct {
			Profile []string         `yaml:"profile"`
			Exclude []map[string]any `yaml:"exclude"`
			Include []map[string]any `yaml:"include"`
		} `yaml:"matrix"`
	} `yaml:"strategy"`
}

var (
	standChartCall = commandPattern(".github/scripts/stand-chart.sh")
	helmDeployCall = regexp.MustCompile(`^(?:command[[:space:]]+)?helm[[:space:]]+(install|upgrade|rollback|uninstall)([[:space:]]|$)`)
	dbCheckJob     = regexp.MustCompile(`\bjobs?(\.batch)?([[:space:]]+|/)([[:alnum:]-]+-)?db-check\b`)
	unmetOutcome   = regexp.MustCompile(`^75\)([[:space:]]|$)`)
)

func commandLines(run string) []string {
	var lines []string
	for _, line := range strings.Split(run, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines
}

func commandPattern(command string) *regexp.Regexp {
	return regexp.MustCompile(`^(?:(?:bash|sh) +)?(?:\./)?` + regexp.QuoteMeta(command) + `([[:space:]]|$)`)
}

func commandStepIndex(steps []pipelineStep, command string) int {
	pattern := commandPattern(strings.TrimPrefix(command, "./"))
	for i, step := range steps {
		for _, line := range commandLines(step.Run) {
			if pattern.MatchString(line) {
				return i
			}
		}
	}
	return -1
}

func requiredPipelineSteps(steps []pipelineStep, required []string) ([]string, int) {
	var findings []string
	previous := -1
	for _, command := range required {
		index := commandStepIndex(steps, command)
		if index <= previous {
			findings = append(findings, command+": ожидается обязательный шаг после предыдущей команды")
			continue
		}
		previous = index
		step := steps[index]
		if step.If != "" || (step.ContinueOnError != nil && step.ContinueOnError != false) {
			findings = append(findings, command+": шаг обязан выполняться в каждой ячейке и передавать отказ")
		}
	}
	return findings, previous
}

func operatorOwnSteps(steps []pipelineStep) []string {
	required := []string{
		operatorStand + " --self-test",
		"python3 tests/authz-fixtures/seed_login_lane.py --self-test",
		"python3 .github/scripts/stand-mailbox.py --self-test",
		"python3 tests/authz-fixtures/seed_ceremony.py --self-test",
		"python3 tests/authz-fixtures/seed_stored_value.py --self-test",
		"python3 .github/scripts/redact-newman-report.py --self-test",
		kindProductScript + " install",
		operatorStand + " assert",
		operatorStand + " seed-login-lane",
		operatorStand + " seed-ceremony",
		operatorStand + " seed-stored-value",
		"./scripts/run.sh",
	}
	findings, previous := requiredPipelineSteps(steps, required)
	install := commandStepIndex(steps, kindProductScript+" install")
	if install >= 0 && !slices.ContainsFunc(commandLines(steps[install].Run), unmetOutcome.MatchString) {
		findings = append(findings, kindProductScript+" install: не различает «условие не создано» (код 75)")
	}
	down := commandPattern(operatorStand + " down")
	deleteCluster := commandPattern("operator/test/kind/platform.sh delete")
	destroy := commandPattern(kindProductScript + " destroy")
	downFound, clusterCleanupFound := false, false
	for i, step := range steps {
		if i <= previous || (step.If != "always()" && step.If != "${{ always() }}") {
			continue
		}
		for _, line := range commandLines(step.Run) {
			downFound = downFound || down.MatchString(line)
			clusterCleanupFound = clusterCleanupFound || deleteCluster.MatchString(line) || destroy.MatchString(line)
		}
	}
	if !downFound {
		findings = append(findings, operatorStand+" down: ожидается безусловный снос после прогона")
	}
	if !clusterCleanupFound {
		findings = append(findings, "ожидается удаление Kind после прогона")
	}
	return findings
}

func operatorProfileSteps(job pipelineJob) []string {
	findings, _ := requiredPipelineSteps(job.Steps, []string{kindProductScript + " install", kindProductScript + " test"})
	matrix := job.Strategy.Matrix
	profiles := slices.Clone(matrix.Profile)
	slices.Sort(profiles)
	if !slices.Equal(profiles, []string{"cnpg", "cnpg-ha", "external", "external-csi"}) ||
		len(matrix.Include) > 0 || len(matrix.Exclude) > 0 {
		findings = append(findings, "матрица должна содержать cnpg, cnpg-ha, external и external-csi")
	}
	if job.Env["KANAME_KIND_PROFILE"] != "${{ matrix.profile }}" {
		findings = append(findings, "KANAME_KIND_PROFILE должен получать профиль из матрицы")
	}
	if job.Strategy.FailFast == nil || *job.Strategy.FailFast {
		findings = append(findings, "отказ одного профиля не должен отменять другие профили")
	}
	return findings
}

// Требования относятся к исполняемым шагам YAML; отдельная полоса рендера Helm
// и публикация OCI-чарта остаются доступны.
func auditOperatorRaise(workflows map[string]string) ([]string, raiseCensus, error) {
	var census raiseCensus
	var findings []string
	var ownFound, profilesFound, operatorCallerFound bool
	for name, body := range workflows {
		census.Files++
		var doc struct {
			Jobs map[string]pipelineJob `yaml:"jobs"`
		}
		if err := yaml.Unmarshal([]byte(body), &doc); err != nil {
			return nil, census, fmt.Errorf("%s: %w", name, err)
		}
		for job, spec := range doc.Jobs {
			census.Jobs++
			census.Steps += len(spec.Steps)
			at := name + "/" + job + ": "
			isOwn := name == ownWorkflow && job == "chart-own"
			isKindProduct := isOwn || spec.Env["KANAME_KIND_PROFILE"] != "" || spec.Env["KANAME_KIND_CLUSTER"] != ""
			if name == ownWorkflow && job == "operator-kind" {
				operatorCallerFound = spec.Uses == "./.github/workflows/"+operatorWorkflow
			}
			if name == operatorWorkflow && job == "kubernetes" {
				profilesFound = true
				for _, finding := range operatorProfileSteps(spec) {
					findings = append(findings, at+finding)
				}
			}
			if isOwn {
				ownFound = true
				for _, finding := range operatorOwnSteps(spec.Steps) {
					findings = append(findings, at+finding)
				}
			}
			for _, step := range spec.Steps {
				for _, line := range commandLines(step.Run) {
					switch {
					case standChartCall.MatchString(line):
						findings = append(findings, at+"вызов stand-chart.sh")
					case isKindProduct && helmDeployCall.MatchString(line):
						findings = append(findings, at+"установка или снятие релиза через Helm")
					case dbCheckJob.MatchString(line):
						findings = append(findings, at+"проверка базы как отдельный Job")
					}
				}
			}
		}
	}
	if !ownFound {
		findings = append(findings, ownWorkflow+": отсутствует задание chart-own")
	}
	if !profilesFound {
		findings = append(findings, operatorWorkflow+": отсутствует задание kubernetes")
	}
	if !operatorCallerFound {
		findings = append(findings, ownWorkflow+": отсутствует вызов "+operatorWorkflow+" из operator-kind")
	}
	return findings, census, nil
}

func readWorkflows(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || (!strings.HasSuffix(e.Name(), ".yml") && !strings.HasSuffix(e.Name(), ".yaml")) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- путь внутри дерева
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(raw)
	}
	return out
}

func TestOperatorRaiseIsHeldByAPipelineJob(t *testing.T) {
	root := serviceRoot(t)
	for _, script := range []string{kindProductScript, operatorStand} {
		if _, err := os.Stat(filepath.Join(root, script)); err != nil {
			t.Fatal(err)
		}
	}
	workflows := readWorkflows(t, filepath.Join(root, ".github", "workflows"))
	found, census, err := auditOperatorRaise(workflows)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("проверено процессов %d · заданий %d · шагов %d", census.Files, census.Jobs, census.Steps)
	if census.Steps == 0 {
		t.Fatal("обход шагов конвейера пуст")
	}
	if len(found) > 0 {
		t.Fatalf("нарушения сборки стенда kind:\n  %s", strings.Join(found, "\n  "))
	}
}
