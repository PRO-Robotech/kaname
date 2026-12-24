// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package deploy_test

import (
	"strings"
	"testing"
)

const operatorOwnWorkflow = `jobs:
  operator-kind:
    uses: ./.github/workflows/kaname-operator-e2e.yml
  chart-own:
    steps:
      - run: .github/scripts/stand-operator.sh --self-test
      - run: python3 tests/authz-fixtures/seed_login_lane.py --self-test
      - run: python3 .github/scripts/stand-mailbox.py --self-test
      - run: python3 tests/authz-fixtures/seed_ceremony.py --self-test
      - run: python3 tests/authz-fixtures/seed_stored_value.py --self-test
      - run: python3 .github/scripts/redact-newman-report.py --self-test
      - run: |
          rc=0
          operator/test/kind/product.sh install || rc=$?
          case "$rc" in
            0) echo ok ;;
            75) echo "::error::УСЛОВИЕ НЕ СОЗДАНО"; exit 1 ;;
            *) exit "$rc" ;;
          esac
      - run: .github/scripts/stand-operator.sh assert
      - run: .github/scripts/stand-operator.sh seed-login-lane
      - run: .github/scripts/stand-operator.sh seed-ceremony
      - run: .github/scripts/stand-operator.sh seed-stored-value
      - run: |
          # helm install kaname deploy/
          # .github/scripts/stand-chart.sh up
          cd tests/newman
          ./scripts/run.sh --service kaname-login-lane
      - if: always()
        run: |
          .github/scripts/stand-operator.sh down
          operator/test/kind/platform.sh delete "$KANAME_KIND_CLUSTER" "$KUBECONFIG"`

const kindProfilesWorkflow = `jobs:
  kubernetes:
    strategy:
      fail-fast: false
      matrix:
        profile: [cnpg, cnpg-ha, external, external-csi]
    env:
      KANAME_KIND_PROFILE: ${{ matrix.profile }}
    steps:
      - run: operator/test/kind/product.sh install
      - run: operator/test/kind/product.sh test`

func TestOperatorRaiseGateAcceptsTheRequiredSteps(t *testing.T) {
	workflows := map[string]string{
		ownWorkflow:      operatorOwnWorkflow,
		operatorWorkflow: kindProfilesWorkflow,
		"chart.yml":      "jobs:\n  render:\n    steps:\n      - run: helm template kaname deploy/\n",
	}
	found, census, err := auditOperatorRaise(workflows)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 0 || census.Files != 3 || census.Jobs != 4 || census.Steps != 16 {
		t.Fatalf("законные шаги: %+v, находки %v", census, found)
	}
}

func TestOperatorRaiseGateRejectsBypassedSteps(t *testing.T) {
	for _, defect := range []struct {
		name    string
		before  string
		after   string
		finding string
	}{
		{"self-test", "stand-operator.sh --self-test", "stand-operator.sh ignored", "--self-test"},
		{"missing install", "operator/test/kind/product.sh install", "# operator/test/kind/product.sh install", "product.sh install"},
		{"third outcome", "75)", "# 75)", "условие не создано"},
		{"missing assertion", "stand-operator.sh assert", "stand-operator.sh diagnostics", "stand-operator.sh assert"},
		{"skipped seed", "      - run: .github/scripts/stand-operator.sh seed-ceremony",
			"      - if: false\n        run: .github/scripts/stand-operator.sh seed-ceremony", "в каждой ячейке"},
		{"ignored Newman result", "      - run: |\n          # helm",
			"      - continue-on-error: true\n        run: |\n          # helm", "передавать отказ"},
		{"cleanup on success only", "if: always()", "if: success()", "безусловный снос"},
		{"missing deletion", "platform.sh delete", "platform.sh diagnose", "удаление Kind"},
		{"Helm deploy", "# helm install kaname deploy/", "helm install kaname deploy/", "через Helm"},
		{"legacy stand", "# .github/scripts/stand-chart.sh up", ".github/scripts/stand-chart.sh up", "вызов stand-chart.sh"},
		{"database Job", "# helm install kaname deploy/", "kubectl wait job/kaname-db-check", "отдельный Job"},
	} {
		t.Run(defect.name, func(t *testing.T) {
			body := strings.Replace(operatorOwnWorkflow, defect.before, defect.after, 1)
			if body == operatorOwnWorkflow {
				t.Fatal("подмена не изменила шаг")
			}
			found, _, err := auditOperatorRaise(map[string]string{ownWorkflow: body, operatorWorkflow: kindProfilesWorkflow})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(found, "\n"), defect.finding) {
				t.Fatalf("не найдено %q: %v", defect.finding, found)
			}
		})
	}
}

func TestOperatorRaiseGateRejectsPartialKindMatrix(t *testing.T) {
	for _, defect := range []struct {
		name    string
		before  string
		after   string
		finding string
	}{
		{"removed profile", ", external-csi", "", "матрица должна содержать"},
		{"excluded profile", "    env:", "        exclude: [{profile: external-csi}]\n    env:", "матрица должна содержать"},
		{"same profile for every cell", "${{ matrix.profile }}", "cnpg", "должен получать профиль"},
		{"skip product tests", "      - run: operator/test/kind/product.sh test",
			"      - if: matrix.profile == 'cnpg'\n        run: operator/test/kind/product.sh test", "в каждой ячейке"},
		{"cancel remaining cells", "fail-fast: false", "fail-fast: true", "не должен отменять"},
	} {
		t.Run(defect.name, func(t *testing.T) {
			body := strings.Replace(kindProfilesWorkflow, defect.before, defect.after, 1)
			if body == kindProfilesWorkflow {
				t.Fatal("подмена не изменила шаг")
			}
			found, _, err := auditOperatorRaise(map[string]string{ownWorkflow: operatorOwnWorkflow, operatorWorkflow: body})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(found, "\n"), defect.finding) {
				t.Fatalf("не найдено %q: %v", defect.finding, found)
			}
		})
	}
}

func TestOperatorRaiseGateRejectsEmptyWalk(t *testing.T) {
	found, census, err := auditOperatorRaise(nil)
	if err != nil {
		t.Fatal(err)
	}
	if census != (raiseCensus{}) || len(found) != 3 || !strings.Contains(strings.Join(found, "\n"), "отсутствует задание chart-own") {
		t.Fatalf("пустой обход: %+v, находки %v", census, found)
	}
}
