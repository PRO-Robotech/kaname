#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
test "$(git rev-parse HEAD)" = "${GITHUB_SHA:?}"
python3 -B -m unittest discover -s tests/newman/scripts -p operation_recovery_cases_test.py
verifier=.github/scripts/operation-recovery-cases.py
selection=$(python3 -B "$verifier" --select "$KANAME_OPERATION_RECOVERY_HALF")
mapfile -t selected <<< "$selection"
go test -tags=integration,operator_managed_up_pg -count=1 -p 2 -timeout=10m -json -run "${selected[0]}" "${selected[@]:1}" |
  python3 -B "$verifier" --verify "$KANAME_OPERATION_RECOVERY_HALF"
