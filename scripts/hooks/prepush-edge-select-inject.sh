#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# Проверка отбора сверки с краем в настоящем pre-push. Клон поставщика и его
# origin локальны. Отсутствие операнда видно только при выбранной сверке.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export GIT_CONFIG_GLOBAL="$work/gitconfig" GIT_CONFIG_NOSYSTEM=1
cat > "$GIT_CONFIG_GLOBAL" <<CFG
[user]
    name = probe
    email = probe@example.invalid
[init]
    defaultBranch = main
[commit]
    gpgsign = false
[url "$work/platform.git"]
    insteadOf = https://github.com/PRO-Robotech/kacho.git
CFG

git init -q --bare "$work/platform.git"
git init -q "$work/seed"
git -C "$work/seed" commit -q --allow-empty -m 'пустой операнд'
git -C "$work/seed" push -q "$work/platform.git" HEAD:refs/heads/main
git clone -q https://github.com/PRO-Robotech/kacho.git "$work/kacho"

svc="$work/svc"
mkdir -p "$svc/scripts/hooks" "$svc/.github/scripts"
for script in pre-push prepush-rule.sh branch-rule.sh prepush-classify.sh prepush-edge.sh prepush-edge-select.py; do
    cp "$root/scripts/hooks/$script" "$svc/scripts/hooks/"
done
cp "$root/.github/ci-paths.json" "$svc/.github/"
cp "$root/.github/scripts/"{affected.py,go-test-verdict.py} "$svc/.github/scripts/"
printf 'module probe.invalid/edge\n\ngo 1.21\n' > "$svc/go.mod"
printf 'package edge\n\nimport "testing"\n\nfunc TestEdgeProbe(t *testing.T) {}\n' > "$svc/edge_test.go"
printf '.PHONY: vet audit-list-filter\nvet:\n\t@go vet ./...\naudit-list-filter:\n\t@echo ok\n' > "$svc/Makefile"
git -C "$svc" init -q
git -C "$svc" add -A
git -C "$svc" commit -qm '#7 фикстура опыта'
base="$(git -C "$svc" rev-parse HEAD)"
git -C "$svc" update-ref refs/remotes/origin/main "$base"
git -C "$svc" checkout -q -b 7

run_hook() {
    local old="$1" supplier="$2" tip arg
    tip="$(git -C "$svc" rev-parse HEAD)"
    arg="refs/heads/7 $tip refs/heads/7 $old"
    (cd "$svc" && KACHO_MONOREPO="$supplier" bash scripts/hooks/pre-push --kaname-prepush-in-memory-scope origin "" <<< "$arg")
}

assert_hook() {
    local label="$1" old="$2" expected="$3" supplier="${4-$work/kacho}" rc=0 output
    output="$(run_hook "$old" "$supplier" 2>&1)" || rc=$?
    if [ "$rc" -ne "$expected" ] ||
       { [ "$expected" -eq 0 ] && grep -q '^── сверка с краем:' <<< "$output"; } ||
       { [ "$expected" -eq 2 ] && ! grep -Eq '^без условия +: .*сверка с краем' <<< "$output"; }; then
        printf '%s: код %s, ожидался %s\n%s\n' "$label" "$rc" "$expected" "$output" >&2
        exit 1
    fi
    echo "ok — $label"
}

printf 'FROM scratch\n' > "$svc/Dockerfile"
git -C "$svc" add Dockerfile
git -C "$svc" commit -qm '#7 Изменить Dockerfile'
assert_hook 'правка Dockerfile не выбирает сверку' "$base" 0

git -C "$svc" checkout -q -B 7 "$base"
printf '[]\n' > "$svc/permission_catalog.json"
git -C "$svc" add permission_catalog.json
git -C "$svc" commit -qm '#7 Изменить каталог прав'
assert_hook 'правка каталога выбирает сверку' "$base" 2

prior="$(git -C "$svc" rev-parse HEAD)"
printf 'FROM scratch\n' > "$svc/Dockerfile"
git -C "$svc" add Dockerfile
git -C "$svc" commit -qm '#7 Изменить Dockerfile после каталога'
assert_hook 'последующая правка Dockerfile судит каталог по базе ветки' "$prior" 2

mv "$work/kacho" "$work/no-sibling-platform"
rm "$svc/scripts/hooks/prepush-edge-select.py"
assert_hook 'без клона платформы выбор не запускается' "$prior" 0 ''
