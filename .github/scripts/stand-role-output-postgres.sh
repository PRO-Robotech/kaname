#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
umask 077
test "$(git rev-parse HEAD)" = "${GITHUB_SHA:?}"
python3 -B -m unittest discover -s tests/newman/scripts -p role_output_cases_test.py
pattern=$(python3 -B tests/newman/scripts/role_output_cases.py --pattern)
test -n "$pattern"
go test -count=1 -timeout=9m -json ./internal/repo/kaname/pg -run "$pattern" |
  python3 -B tests/newman/scripts/role_output_cases.py --expected-sha "$GITHUB_SHA" --checkout-sha "$(git rev-parse HEAD)"
