#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# prepush-budget-inject.sh — доказательство опытом, что хук отправки держит
# СВОЙ БЮДЖЕТ ПАМЯТИ: детектора гонок нет, параллелизм Go ограничен, а весь
# прогон идёт под потолком памяти, когда машина умеет его выставить.
#
# ─────────────────────────────────────────────────────────────────────────────
# ПРЕДМЕТ
#
# Хук исполняется на каждой отправке. После переноса во внешний кластер
# ограниченный lint включён (kaname#1050), а бюджет и отсутствие -race сохранены.
# Линтер здесь — записывающий дублёр: он доказывает только место вызова.
# Настоящие закреплённый бинарный файл/конфигурацию и отбор пакетов судит prepush-lint-inject.sh.
#
# Свойство держится не текстом шапки хука, а тем, ЧТО хук зовёт. Поэтому опыт
# гоняет НАСТОЯЩИЙ хук на синтетическом модуле, а в PATH кладёт записывающие
# переходники `go` и `systemd-run`: они фиксируют каждый вызов и передают его
# настоящему инструменту (переходник `systemd-run` исполняет команду после `--`
# сам, чтобы опыт не зависел от пользовательского systemd машины).
#
# ─────────────────────────────────────────────────────────────────────────────
# ОСИ
#
#  1. КОНТРОЛЬ С ПОТОЛКОМ. Отправка зелёного модуля проходит; каждый вызов
#     `go build|vet|test` идёт с параллелизмом 4 и ВНУТРИ потолка; `-race` нет
#     ни в одном `go test`; ограниченный lint зовётся внутри потолка; перечень
#     непроверенного называет детектор гонок, lint в нём отсутствует;
#     ровно ОДИН вызов `systemd-run` перезапускает хук, и опции области
#     именно у НЕГО несут `--user --scope`, `MemoryMax=10G` и `MemorySwapMax=0`
#     (пробный вызов `-- true` в зачёт не идёт — разбор у судьи потолка).
#  2. ЗАКОННЫЙ БЛИЗНЕЦ: ПОТОЛОК НЕДОСТУПЕН. `systemd-run` отказывает. Отправка
#     проходит тем же исходом, что контроль, а отсутствие потолка названо
#     строкой, а не умолчано.
#  3. ИНЪЕКЦИЯ: КРАСНАЯ ПРОБА ПОД ПОТОЛКОМ. Потолок — это повторный запуск хука
#     внутри области systemd; код возврата обязан пройти сквозь неё. Упавшая
#     проба роняет отправку, и красной названа группа проб.
#  4. ЗАКОННЫЙ БЛИЗНЕЦ: СВОЙ GOFLAGS У ОТПРАВЛЯЮЩЕГО. Отличается от контроля
#     одним фактом — снаружи выставлено `GOFLAGS=-p=32`. Отправка проходит, и
#     у каждого вызова go действует 4: хук ПЕРЕКРЫВАЕТ чужое `-p`, а не
#     становится перед ним. Предпосылка — внешнее значение дошло до хука (его
#     видит переходник `systemd-run`); не дошло — ось не исполнялась.
#  5. СУДЬИ НА СИНТЕТИКЕ. Судья `-p` и судья потолка — те же функции, что у
#     осей 1–4, — прогнаны на входах с заранее известным ответом: форма
#     дефекта обязана дать красное, законная форма записи — зелёное.
#
#  6. REDUCED=1: hostile GOFLAGS перекрыт у каждого тяжёлого вызова; все семь
#     групп и lint исполнены; упавшая проба сохраняет красный вердикт.
#  7. INTERNAL-ARG: зелёный/красный исходы, настоящий stdin стража, семь групп,
#     systemd не звался и журнал не заявляет выставленного потолка.
#     Это проверка поведения хука, а НЕ доказательство runtime caps.
#  8. INVALID: 0, 5, пустое, -1, строка дают код 2 до Go/lint/systemd.
#  9. Прямой вызов с одним доводом или без них сохраняет ввод и входит
#     в область systemd ровно один раз, включая запуск линтера.
#
# Контроль и близнецы гоняются со СНЯТЫМ внешним GOFLAGS, кроме оси 4: иначе
# окружение того, кто гоняет опыт, решало бы исход вместо хука.
#
# Исходы: 0 — все оси исполнены и сошлись; 1 — хотя бы одно утверждение не
# сошлось; 2 — предпосылка не создана либо объём исполненного разошёлся с
# объявленным (вердикта нет).
#
# Прогон: `bash scripts/hooks/prepush-budget-inject.sh` (или `--self-test`).
set -uo pipefail

case "${1:-}" in
    ""|--self-test) ;;
    *) echo "prepush-budget-inject: неизвестный довод «$1»" >&2; exit 2 ;;
esac

ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || {
    echo "prepush-budget-inject: НЕ ИСПОЛНЯЛОСЬ — это не рабочая копия git" >&2; exit 2; }
HOOK="$ROOT/scripts/hooks/pre-push"
CLASSIFY="$ROOT/scripts/hooks/prepush-classify.sh"
INSTALL="$ROOT/scripts/hooks/install.sh"
RUNNER="$ROOT/.github/scripts/go-test-verdict.py"
RULE_LIB="$ROOT/scripts/hooks/branch-rule.sh"
RULE_GUARD="$ROOT/scripts/hooks/prepush-rule.sh"
for f in "$HOOK" "$CLASSIFY" "$INSTALL" "$RUNNER" "$RULE_LIB" "$RULE_GUARD"; do
    [ -f "$f" ] || { echo "prepush-budget-inject: НЕ ИСПОЛНЯЛОСЬ — нет $f" >&2; exit 2; }
done

MARK='УСЛОВИЕ НЕ СОЗДАНО'
checks=0
failed=0
current_axis=0
orphan_checks=0
axis_seen=()
axis_short=()
unmet_reasons=()

note_check() {
    if [ "$current_axis" -gt 0 ]; then
        axis_seen[$current_axis]=$(( ${axis_seen[$current_axis]:-0} + 1 ))
    else
        orphan_checks=$((orphan_checks + 1))
    fi
}
ok()  { checks=$((checks + 1)); note_check; echo "  ok   — $1"; }
bad() { checks=$((checks + 1)); note_check; failed=$((failed + 1)); echo "  БЕДА — $1" >&2; }

# Ведомость осей — единственный источник перечня и числа утверждений КАЖДОЙ оси.
AXIS_NAME=(1 2 3 4 5 6 7 8 9)
AXIS_CHECKS=(9 4 3 2 15 10 14 15 4)
AXES_DECLARED=${#AXIS_CHECKS[@]}
axes_executed=0
expected_checks=0

axis_done() {
    local want="${AXIS_CHECKS[$1 - 1]}" seen="${axis_seen[$1]:-0}"
    axes_executed=$((axes_executed + 1))
    expected_checks=$((expected_checks + want))
    [ "$seen" -eq "$want" ] || \
        axis_short+=("ось ${AXIS_NAME[$1 - 1]}: объявлено $want, исполнено $seen")
}

axis_unmet() {
    unmet_reasons+=("ось ${AXIS_NAME[$1 - 1]}: $2")
    echo "  $MARK (не находка): ось ${AXIS_NAME[$1 - 1]} НЕ ИСПОЛНЯЛАСЬ — $2" >&2
}

missing=()
for tool in go make python3 gofmt; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
done
if [ "${#missing[@]}" -gt 0 ]; then
    echo "prepush-budget-inject: НЕ ИСПОЛНЯЛОСЬ — нет в PATH: ${missing[*]}" >&2
    exit 2
fi
REAL_GO="$(command -v go)"

work="$(mktemp -d)" || { echo "prepush-budget-inject: НЕ ИСПОЛНЯЛОСЬ — нет временного каталога" >&2; exit 2; }
trap 'rm -rf "$work"' EXIT

# КОРНЕВАЯ УЧЁТНАЯ ЗАПИСЬ ФИКСТУРЫ — СВОЯ. Хук первым зовёт страж правила ветки
# и коммита, а тот сверяет подпись с `git config --global user.*`: у конвейера
# её нет вовсе, у человека она своя. Поэтому глобальный файл настройки git
# подменяется файлом фикстуры, а коммит и ветка фикстуры идут по правилу —
# первая строка `#1 `, ветка `1`: предмет этого опыта не правило, и страж
# обязан его пропустить.
export GIT_CONFIG_GLOBAL="$work/gitconfig" GIT_CONFIG_NOSYSTEM=1
printf '[user]\n\tname = probe\n\temail = probe@example.invalid\n[commit]\n\tgpgsign = false\n[init]\n\tdefaultBranch = main\n' > "$GIT_CONFIG_GLOBAL"

# Временный каталог вне всякого репозитория — физическим путём (форма та же,
# что у хука и соседних проб: подъём по тексту пропустил бы символьную ссылку).
probe_dir="$(cd "$work" 2>/dev/null && pwd -P)"
[ -n "$probe_dir" ] || { echo "prepush-budget-inject: НЕ ИСПОЛНЯЛОСЬ — физический путь временного каталога не установлен" >&2; exit 2; }
while :; do
    if [ -e "$probe_dir/.git" ]; then
        echo "prepush-budget-inject: НЕ ИСПОЛНЯЛОСЬ — временный каталог внутри репозитория ($probe_dir/.git)" >&2
        exit 2
    fi
    parent="$(dirname "$probe_dir")"
    [ "$parent" != "$probe_dir" ] || break
    probe_dir="$parent"
done

# make_bin <каталог> <режим systemd-run: ok|fail> — записывающие переходники.
#
# `go` пишет строку на КАЖДЫЙ вызов: подкоманда, GOFLAGS, доводы и признак
# «внутри потолка» (его выставляет только переходник `systemd-run`). На
# `go env CGO_ENABLED` он отвечает «1»: иначе на машине без компилятора C
# прежний хук снял бы `-race` сам, и опыт зависел бы от машины, а не от хука.
# `golangci-lint` отвечает пином фикстуры и записывает место вызова.
make_bin() {
    local b="$1" mode="$2"
    mkdir -p "$b" || return 1
    cat > "$b/go" <<GO
#!/usr/bin/env bash
printf 'sub=%s scoped=%s goflags=[%s] args=[%s]\n' "\${1:-}" "\${BUDGET_PROBE_SCOPED:-0}" "\${GOFLAGS:-}" "\$*" >> "$b/go.log"
if [ "\${KANAME_PREPUSH_GO_PARALLEL+x}" = x ]; then
    printf '%s\n' "\${1:-}" >> "$b/hook-input-leaked.log"
fi
if [ "\${1:-}" = env ] && [ "\${2:-}" = CGO_ENABLED ] && [ "\$#" -eq 2 ]; then echo 1; exit 0; fi
exec "$REAL_GO" "\$@"
GO
    cat > "$b/golangci-lint" <<LINT
#!/usr/bin/env bash
case "\${1:-}" in
version) echo "golangci-lint has version 9.9.9 built with go" ;;
run) printf 'scoped=%s args=%s\n' "\${BUDGET_PROBE_SCOPED:-0}" "\$*" >> "$b/lint.log" ;;
*) exit 2 ;;
esac
LINT
    if [ "$mode" = ok ]; then
        cat > "$b/systemd-run" <<SR
#!/usr/bin/env bash
printf '%s\n' "\${GOFLAGS-}" >> "$b/outer-goflags.log"
( IFS=\$'\\037'; printf '%s\n' "\$*" ) >> "$b/systemd-run.log"
while [ "\$#" -gt 0 ] && [ "\$1" != "--" ]; do shift; done
[ "\$#" -gt 0 ] || exit 64
shift
# Повторный запуск в уже занятой области не должен приводить к рекурсии.
[ "\$1" = true ] || [ "\${BUDGET_PROBE_SCOPED:-0}" = 0 ] || exit 73
BUDGET_PROBE_SCOPED=1 exec "\$@"
SR
    else
        cat > "$b/systemd-run" <<SR
#!/usr/bin/env bash
printf '%s\n' "\${GOFLAGS-}" >> "$b/outer-goflags.log"
( IFS=\$'\\037'; printf '%s\n' "\$*" ) >> "$b/systemd-run.log"
echo "Failed to connect to bus: No medium found" >&2
exit 1
SR
    fi
    chmod +x "$b/go" "$b/golangci-lint" "$b/systemd-run"
    : > "$b/go.log"; : > "$b/systemd-run.log"; : > "$b/outer-goflags.log"
    : > "$b/lint.log"
}

# build_module <каталог> <тело пробы> — синтетический модуль с НАСТОЯЩИМ хуком.
build_module() {
    local d="$1" body="$2"
    mkdir -p "$d/.github/scripts" "$d/scripts/hooks" || return 1
    cp "$RUNNER" "$d/.github/scripts/go-test-verdict.py" || return 1
    cp "$HOOK" "$d/scripts/hooks/pre-push" || return 1
    cp "$CLASSIFY" "$d/scripts/hooks/prepush-classify.sh" || return 1
    # Хук первым зовёт страж правила ветки и коммита — без него он отказывает.
    cp "$RULE_LIB" "$d/scripts/hooks/branch-rule.sh" || return 1
    cp "$RULE_GUARD" "$d/scripts/hooks/prepush-rule.sh" || return 1
    mv "$d/scripts/hooks/prepush-rule.sh" "$d/scripts/hooks/prepush-rule.real.sh"
    cat > "$d/scripts/hooks/prepush-rule.sh" <<GUARD
#!/usr/bin/env bash
cat > "$d/.git/guard.stdin"
exec bash "$d/scripts/hooks/prepush-rule.real.sh" "\$@" < "$d/.git/guard.stdin"
GUARD
    chmod +x "$d/scripts/hooks/pre-push" "$d/scripts/hooks/prepush-classify.sh"
    printf 'module probe.invalid/budget\n\ngo 1.21\n' > "$d/go.mod"
    cat > "$d/budget_test.go" <<GO
package budget

import "testing"

func TestBudgetProbe(t *testing.T) {
$body
}
GO
    gofmt -w "$d/budget_test.go" || return 1
    cat > "$d/Makefile" <<MK
.PHONY: vet audit-list-filter
GOLANGCI_LINT_VERSION := v9.9.9
vet:
	@go vet ./...
audit-list-filter:
	@echo "ok"
MK
    git -C "$d" init -q .
    git -C "$d" add -A
    git -C "$d" commit -q -m "#1 фикстура опыта"
    git init --bare -q "$d.git"
    git -C "$d" remote add origin "$d.git"
    ( cd "$d" && bash "$INSTALL" install ) >/dev/null 2>&1
}

# push_case <имя> <режим systemd-run> <тело пробы> [<внешний GOFLAGS>] —
# выставляет d, b, out, rc. Без четвёртого довода GOFLAGS СНЯТ: окружение того,
# кто гоняет опыт, в фикстуру не протекает, и контроль отличается от близнеца
# ровно одним фактом — внешним GOFLAGS.
push_case() {
    d="$work/$1"; b="$work/$1.bin"
    unset KANAME_PREPUSH_GO_PARALLEL KANAME_SKIP_PREPUSH
    if [ "$#" -ge 4 ]; then export GOFLAGS="$4"; else unset GOFLAGS; fi
    if [ "$#" -ge 5 ]; then export KANAME_PREPUSH_GO_PARALLEL="$5"; fi
    make_bin "$b" "$2" || return 1
    build_module "$d" "$3" || return 1
    if [ "${6:-}" = internal ] || [ "${6:-}" = direct ] || [ "${6:-}" = short ] || [ "${6:-}" = empty ]; then
        local input
        input="$(printf 'refs/heads/1 %s refs/heads/1 %s' "$(git -C "$d" rev-parse HEAD)" 0000000000000000000000000000000000000000)"
        local -a hook_args=()
        case "$6" in
            internal) hook_args=(--kaname-prepush-in-memory-scope origin "$d.git") ;;
            direct) hook_args=(origin "$d.git") ;;
            short) hook_args=(origin) ;;
            empty) hook_args=() ;;
        esac
        out="$(cd "$d" && PATH="$b:$PATH" bash scripts/hooks/pre-push ${hook_args[@]+"${hook_args[@]}"} <<< "$input" 2>&1)"
    else
        out="$(PATH="$b:$PATH" git -C "$d" push origin HEAD:refs/heads/1 2>&1)"
    fi
    rc=$?
}

# go_heavy_lines <журнал> — вызовы go, которые компилируют или гоняют пробы.
go_heavy_lines() { grep -E '^sub=(build|vet|test) ' "$1"; }

# effective_p <строка журнала> — значение -p, которое ДЕЙСТВУЕТ у этого вызова.
#
# Порядок — тот, в каком его применяет сам go (`cmd/go/internal/base/goflags.go`,
# `SetFromGOFLAGS`): поля GOFLAGS по очереди, каждое следующее перекрывает
# прежнее; затем доводы командной строки, тоже по очереди. Проход ОДИН и по
# порядку: прежний судья сперва собирал все `-p=N`, а потом все `-p N`, и у
# `-p 4 -p=32` называл 4 при действующем 32.
#
# Законные формы. В GOFLAGS значение пишется только через `=` (иначе go
# отказывает сам): `-p=N`, `--p=N`, поле может стоять в кавычках. В доводах:
# `-p N`, `-p=N`, `--p N`, `--p=N`; после `-args` доводы принадлежат бинарю
# проб, а не go. Форма, которой судья не знает, даёт не 4 — то есть КРАСНОЕ с
# названным значением, а не молчание.
effective_p() {
    local line="$1" p="" goflags args tok
    goflags="$(printf '%s' "$line" | sed -n 's/.* goflags=\[\([^]]*\)\].*/\1/p')"
    args="$(printf '%s' "$line" | sed -n 's/.* args=\[\(.*\)\]$/\1/p')"
    for tok in $goflags; do
        case "$tok" in \'*\'|\"*\") tok="${tok:1:${#tok}-2}" ;; esac
        case "$tok" in -p=*) p="${tok#-p=}" ;; --p=*) p="${tok#--p=}" ;; esac
    done
    set -- $args
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -args|--args) break ;;
            -p|--p) [ "$#" -ge 2 ] && { p="$2"; shift; } ;;
            -p=*) p="${1#-p=}" ;;
            --p=*) p="${1#--p=}" ;;
        esac
        shift
    done
    printf '%s' "$p"
}

# ── СУДЬЯ ПОТОЛКА: ОДИН ВЫЗОВ, А НЕ ВЕСЬ ЖУРНАЛ ─────────────────────────────
#
# Переходник `systemd-run` пишет строку на каждый вызов, доводы — через \037.
# Хук зовёт его ДВАЖДЫ: пробный вызов `-- true` (выставима ли область вообще) и
# перезапуск самого себя. Потолок держит только ВТОРОЙ: прогон идёт в нём.
# Прежний судья искал четыре признака каждый по всему журналу — и засчитывал
# `MemorySwapMax=0` пробного вызова перезапуску, у которого его не было.
#
# Поэтому: перезапуск хука — вызов, у которого среди доводов ПОСЛЕ `--` есть
# путь `…/scripts/hooks/pre-push`; такой вызов обязан быть ровно один, и судится
# только он. Опции области — только ДО `--` (после — доводы хука). Свойство
# читается во всех формах, которые принимает systemd-run: `-p V`, `-pV`,
# `--property V`, `--property=V`; из двух значений одного свойства действует
# последнее. Форма, которой судья не знает, даёт отказ с названным вызовом, а
# не пропуск.
CAP_WANT='user=1 scope=1 MemoryMax=10G MemorySwapMax=0'

# restart_calls <журнал> — строки вызовов, перезапускающих хук.
restart_calls() {
    local line tok after hit
    local -a toks
    while IFS= read -r line; do
        IFS=$'\037' read -r -a toks <<< "$line"
        after=0; hit=0
        for tok in ${toks[@]+"${toks[@]}"}; do
            if [ "$after" -eq 0 ]; then [ "$tok" = -- ] && after=1; continue; fi
            case "$tok" in */scripts/hooks/pre-push|scripts/hooks/pre-push) hit=1 ;; esac
        done
        [ "$hit" -eq 1 ] && printf '%s\n' "$line"
    done < "$1"
    return 0
}

# scope_options <строка вызова> — действующие опции области ДО `--`.
scope_options() {
    local -a toks
    local i=0 n tok prop user=0 scope=0 mem="" swap=""
    IFS=$'\037' read -r -a toks <<< "$1"
    n=${#toks[@]}
    while [ "$i" -lt "$n" ]; do
        tok="${toks[$i]}"; prop=""
        case "$tok" in
            --) break ;;
            --user) user=1 ;;
            --system) user=0 ;;
            --scope) scope=1 ;;
            -p|--property) i=$((i + 1)); prop="${toks[$i]:-}" ;;
            --property=*) prop="${tok#--property=}" ;;
            -p?*) prop="${tok#-p}" ;;
        esac
        case "$prop" in
            MemoryMax=*) mem="${prop#MemoryMax=}" ;;
            MemorySwapMax=*) swap="${prop#MemorySwapMax=}" ;;
        esac
        i=$((i + 1))
    done
    printf 'user=%s scope=%s MemoryMax=%s MemorySwapMax=%s' "$user" "$scope" "$mem" "$swap"
}

# restart_verdict <журнал systemd-run> — «ok» либо причина отказа.
restart_verdict() {
    local calls n got
    calls="$(restart_calls "$1")"
    n="$(printf '%s' "$calls" | grep -c . || true)"
    if [ "$n" -ne 1 ]; then
        printf 'вызовов systemd-run, перезапускающих хук: %s, ожидался ровно один — журнал: %s' \
            "$n" "$(tr '\037' ' ' < "$1" | tr '\n' ';')"
        return 0
    fi
    got="$(scope_options "$calls")"
    if [ "$got" = "$CAP_WANT" ]; then printf 'ok'
    else printf 'у перезапуска хука опции области [%s], нужно [%s] — вызов: %s' \
        "$got" "$CAP_WANT" "$(printf '%s' "$calls" | tr '\037' ' ')"; fi
}

not_run_block() { printf '%s\n' "$1" | sed -n '/ЗДЕСЬ НЕ ГОНЯЛОСЬ/,/^$/p'; }

# ── ОСЬ 1: КОНТРОЛЬ С ПОТОЛКОМ ──────────────────────────────────────────────
echo "── ось 1: контроль — зелёный модуль, потолок доступен"
current_axis=1
if ! push_case control ok '	_ = t'; then
    axis_unmet 1 "фикстура не собрана"
else
    if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q 'зелёное — исполнено 7 из 7'; then ok "контроль: отправка зелёного модуля прошла, все семь групп исполнены"
    else bad "контроль: отправка отказана (код $rc), хотя модуль зелёный: $(printf '%s' "$out" | tail -5)"; fi

    heavy="$(go_heavy_lines "$b/go.log")"
    n_heavy="$(printf '%s' "$heavy" | grep -c . || true)"
    if [ "$n_heavy" -gt 0 ]; then ok "вызовов go build|vet|test записано: $n_heavy (журнал не пуст)"
    else bad "ни одного вызова go build|vet|test не записано — судить параллелизм не по чему"; fi

    wide=0; unscoped=0
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        [ "$(effective_p "$line")" = 4 ] || wide=$((wide + 1))
        case "$line" in *" scoped=1 "*) ;; *) unscoped=$((unscoped + 1)) ;; esac
    done <<< "$heavy"
    if [ "$n_heavy" -gt 0 ] && [ "$wide" -eq 0 ]; then ok "каждый вызов идёт с параллелизмом 4"
    else bad "вызовов с параллелизмом не 4: $wide из $n_heavy"; fi
    if [ "$n_heavy" -gt 0 ] && [ "$unscoped" -eq 0 ]; then ok "каждый вызов идёт ВНУТРИ потолка памяти"
    else bad "вызовов вне потолка: $unscoped из $n_heavy"; fi

    n_test="$(grep -c '^sub=test ' "$b/go.log" || true)"
    n_race="$(grep '^sub=test ' "$b/go.log" | grep -c -- '-race' || true)"
    if [ "$n_test" -gt 0 ] && [ "$n_race" -eq 0 ]; then ok "go test звался $n_test раз, с -race — ни разу"
    else bad "go test: вызовов $n_test, из них с -race $n_race — детектор гонок гоняется локально"; fi

    if grep -q '^scoped=1 args=run ' "$b/lint.log"; then ok "bounded lint вызван внутри потолка"
    else bad "bounded lint внутри потолка не вызван"; fi
    # Положительный контроль: прямой вызов добавляет запись того же производителя.
    before_lint="$(wc -l < "$b/lint.log")"
    PATH="$b:$PATH" golangci-lint run >/dev/null 2>&1
    after_lint="$(wc -l < "$b/lint.log")"
    if [ "$after_lint" -gt "$before_lint" ]; then ok "положительный контроль: прямой lint добавил запись"
    else bad "прямой lint не добавил запись — журнал непригоден"; fi

    block="$(not_run_block "$out")"
    if printf '%s' "$block" | grep -q -- '-race' && ! printf '%s' "$block" | grep -q 'golangci-lint'; then
        ok "перечень непроверенного называет детектор гонок, lint снят"
    else
        bad "перечень непроверенного неверен: $block"
    fi

    verdict="$(restart_verdict "$b/systemd-run.log")"
    if [ "$verdict" = ok ]; then ok "хук перезапущен в области systemd с MemoryMax=10G и MemorySwapMax=0"
    else bad "$verdict"; fi
    axis_done 1
fi

# ── ОСЬ 2: ЗАКОННЫЙ БЛИЗНЕЦ — ПОТОЛОК НЕДОСТУПЕН ────────────────────────────
echo "── ось 2: законный близнец — systemd-run отказывает"
current_axis=2
if ! push_case nocap fail '	_ = t'; then
    axis_unmet 2 "фикстура не собрана"
else
    if [ "$rc" -eq 0 ]; then ok "без потолка отправка проходит тем же исходом, что контроль"
    else bad "без потолка отправка отказана (код $rc): $(printf '%s' "$out" | tail -5)"; fi
    if printf '%s' "$out" | grep -q 'потолок памяти не выставлен'; then ok "отсутствие потолка названо строкой"
    else bad "отсутствие потолка не названо"; fi
    heavy="$(go_heavy_lines "$b/go.log")"
    n_heavy="$(printf '%s' "$heavy" | grep -c . || true)"
    wide=0
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        [ "$(effective_p "$line")" = 4 ] || wide=$((wide + 1))
    done <<< "$heavy"
    if [ "$n_heavy" -gt 0 ] && [ "$wide" -eq 0 ]; then ok "без потолка параллелизм всё равно 4 ($n_heavy вызовов)"
    else bad "без потолка вызовов с параллелизмом не 4: $wide из $n_heavy"; fi
    if grep -q '^scoped=0 args=run ' "$b/lint.log"; then ok "без потолка bounded lint всё равно вызван"
    else bad "без потолка bounded lint не вызван"; fi
    axis_done 2
fi

# ── ОСЬ 3: ИНЪЕКЦИЯ — КРАСНАЯ ПРОБА ПОД ПОТОЛКОМ ────────────────────────────
echo "── ось 3: инъекция — упавшая проба внутри области systemd"
current_axis=3
if ! push_case red ok '	t.Errorf("проба упала внутри потолка")'; then
    axis_unmet 3 "фикстура не собрана"
else
    if [ "$rc" -ne 0 ]; then ok "упавшая проба роняет отправку (код $rc)"
    else bad "упавшая проба под потолком: отправка ПРОШЛА — область проглотила код"; fi
    if printf '%s' "$out" | grep -q 'красные.*пробы'; then ok "красной названа группа проб"
    else bad "отказ пришёл не от группы проб: $(printf '%s' "$out" | tail -5)"; fi
    verdict="$(restart_verdict "$b/systemd-run.log")"
    if [ "$verdict" = ok ]; then ok "красный прогон шёл внутри области systemd"
    else bad "красный прогон шёл мимо области systemd: $verdict"; fi
    axis_done 3
fi

# ── ОСЬ 4: ЗАКОННЫЙ БЛИЗНЕЦ — ВНЕШНИЙ GOFLAGS=-p=32 ─────────────────────────
echo "── ось 4: законный близнец — у отправляющего свой GOFLAGS=-p=32"
current_axis=4
if ! push_case outer ok '	_ = t' '-p=32'; then
    axis_unmet 4 "фикстура не собрана"
elif [ "$(head -n 1 "$b/outer-goflags.log")" != "-p=32" ]; then
    # Предпосылка: внешнее значение ДОШЛО до хука. Иначе близнец не отличается
    # от контроля, и его зелёное ничего не доказывает.
    axis_unmet 4 "внешний GOFLAGS не дошёл до хука: $(head -n 1 "$b/outer-goflags.log")"
else
    if [ "$rc" -eq 0 ]; then ok "с внешним GOFLAGS=-p=32 отправка зелёного модуля прошла"
    else bad "с внешним GOFLAGS=-p=32 отправка отказана (код $rc): $(printf '%s' "$out" | tail -5)"; fi
    heavy="$(go_heavy_lines "$b/go.log")"
    n_heavy="$(printf '%s' "$heavy" | grep -c . || true)"
    wide=0
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        [ "$(effective_p "$line")" = 4 ] || wide=$((wide + 1))
    done <<< "$heavy"
    if [ "$n_heavy" -gt 0 ] && [ "$wide" -eq 0 ]; then ok "внешний -p=32 перекрыт: параллелизм 4 у всех $n_heavy вызовов"
    else bad "внешний -p=32 не перекрыт: вызовов с параллелизмом не 4 — $wide из $n_heavy"; fi
    axis_done 4
fi

# ── ОСЬ 5: СУДЬИ ОПЫТА НА СИНТЕТИКЕ ─────────────────────────────────────────
#
# Судьи осей 1–4 — распознаватели, и слепой распознаватель молчит так же, как
# зелёный. Поэтому каждый проверен здесь на входе, где ответ известен заранее:
# на форме дефекта, который он обязан поймать, и на законном близнеце, который
# он обязан пропустить. Судьи — ТЕ ЖЕ функции, что у осей 1–4, не копии.
echo "── ось 5: судьи опыта на синтетике — дефект пойман, близнец пропущен"
current_axis=5

# p_case <ожидание> <GOFLAGS> <доводы go> <что за случай>
p_case() {
    local got
    got="$(effective_p "sub=test scoped=1 goflags=[$2] args=[$3]")"
    if [ "$got" = "$1" ]; then ok "судья -p: $4 → $got"
    else bad "судья -p: $4 — ожидалось $1, судья назвал «$got» (GOFLAGS=[$2] доводы=[$3])"; fi
}
p_case 4  '-p=4'           'test ./...'                'значение GOFLAGS'
p_case 4  '-p=32 -p=4'     'test ./...'                'в GOFLAGS действует последнее'
p_case 32 '-p=4 -p=32'     'test ./...'                '-p=4 ПЕРЕД чужим -p=32 не перекрывает его'
p_case 32 '-p=4'           'test -p 32 ./...'          'довод перекрывает GOFLAGS'
p_case 32 ''               'test -p 4 -p=32 ./...'     'из доводов действует последний, в любой форме'
p_case 32 ''               'test --p=32 ./...'         'форма --p=N в доводах'
p_case 32 ''               'test --p 32 ./...'         'форма --p N в доводах'
p_case 32 '--p=32'         'test ./...'                'форма --p=N в GOFLAGS'
p_case 32 "-p=4 '-p=32'"   'test ./...'                'поле GOFLAGS в кавычках'
p_case 32 '-p=32'          'test ./... -args -p 4'     'после -args — доводы бинаря проб, не go'

# cap_case <ожидание: ok|отказ> <что за случай> <вызов>... — вызов записан
# доводами через пробел; журнал собирается в той же форме, что пишет переходник.
cap_case() {
    local want="$1" what="$2" log got
    shift 2
    log="$work/synthetic-cap.$checks.log"
    : > "$log"
    for call in "$@"; do printf '%s\n' "$call" | tr ' ' '\037' >> "$log"; done
    got="$(restart_verdict "$log")"
    if { [ "$want" = ok ] && [ "$got" = ok ]; } || { [ "$want" != ok ] && [ "$got" != ok ]; }; then
        if [ "$got" = ok ]; then ok "судья потолка: $what → ok"
        else ok "судья потолка: $what → отказ"; fi
    else
        bad "судья потолка: $what — ожидалось «$want», судья назвал «$got»"
    fi
}
H=/x/scripts/hooks/pre-push
TRIAL='--user --scope --quiet -p MemoryMax=10G -p MemorySwapMax=0 -- true'
cap_case ok    'контроль: пробный вызов и перезапуск с обоими потолками' \
    "$TRIAL" "--user --scope --quiet -p MemoryMax=10G -p MemorySwapMax=0 -- bash $H --kaname-prepush-in-memory-scope"
cap_case ok    'законный близнец: формы --property= и -pЗНАЧЕНИЕ' \
    "$TRIAL" "--user --scope --property=MemorySwapMax=0 -pMemoryMax=10G -- bash $H --kaname-prepush-in-memory-scope"
cap_case отказ 'у перезапуска нет MemorySwapMax=0, у пробного вызова он есть' \
    "$TRIAL" "--user --scope --quiet -p MemoryMax=10G -- bash $H --kaname-prepush-in-memory-scope"
cap_case отказ 'последнее MemoryMax перезапуска — infinity' \
    "$TRIAL" "--user --scope -p MemoryMax=10G -p MemorySwapMax=0 -p MemoryMax=infinity -- bash $H --kaname-prepush-in-memory-scope"
cap_case отказ 'потолки стоят ПОСЛЕ --: это доводы хука, а не области' \
    "$TRIAL" "--user --scope -- bash $H --kaname-prepush-in-memory-scope -p MemoryMax=10G -p MemorySwapMax=0"
axis_done 5

# Оси 6–8 гоняют настоящий хук; internal-arg здесь не доказывает caps ядра.
reduced_checks() {
    local expected_rc="$1" heavy line wide=0 n
    if { [ "$expected_rc" = green ] && [ "$rc" -eq 0 ]; } || { [ "$expected_rc" = red ] && [ "$rc" -ne 0 ]; }; then
        ok "reduced $expected_rc: нужный исход $rc"
    else bad "reduced $expected_rc: неожиданный исход $rc"; fi
    heavy="$(go_heavy_lines "$b/go.log")"
    n="$(printf '%s' "$heavy" | grep -c . || true)"
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        [ "$(effective_p "$line")" = 1 ] || wide=$((wide + 1))
    done <<< "$heavy"
    if [ "$n" -gt 0 ] && [ "$wide" -eq 0 ] && [ ! -s "$b/hook-input-leaked.log" ]; then
        ok "reduced: каждый build/vet/test получил -p=1, ввод хука не унаследован"
    else bad "reduced: журнал $n, неверный -p у $wide вызовов либо унаследован ввод хука"; fi
    if grep -q 'args=run ' "$b/lint.log"; then ok "reduced: lint исполнен"
    else bad "reduced: lint не исполнен"; fi
    if printf '%s' "$out" | grep -q 'исполнено групп проверок: 7'; then ok "reduced: исполнены все семь групп"
    else bad "reduced: нет переписи семи групп"; fi
    if [ "$expected_rc" = green ]; then
        if printf '%s' "$out" | grep -q 'зелёное — исполнено 7 из 7'; then ok "reduced: итог семи групп зелёный"
        else bad "reduced: нет зелёного итога семи групп"; fi
    else
        if printf '%s' "$out" | grep -q 'красные.*пробы'; then ok "reduced: красной названа группа проб"
        else bad "reduced: отказ не от группы проб"; fi
    fi
}

current_axis=6
echo "── ось 6: reduced=1 перекрывает hostile GOFLAGS, зелёный и красный"
for color in green red; do
    body='_ = t'; [ "$color" = green ] || body='t.Errorf("reduced red probe")'
    if push_case "reduced-$color" ok "$body" '-p=32' 1; then
        reduced_checks "$color"
    else axis_unmet 6 "фикстура $color не собрана"; fi
done
axis_done 6

current_axis=7
echo "── ось 7: internal-arg сохраняет проверки, caps здесь НЕ доказываются"
for color in green red; do
    body='_ = t'; [ "$color" = green ] || body='t.Errorf("internal red probe")'
    if push_case "internal-$color" ok "$body" '-p=32' 1 internal; then
        reduced_checks "$color"
        if [ ! -s "$b/systemd-run.log" ] && [ -s "$d/.git/guard.stdin" ]; then
            ok "internal: systemd не звался, настоящий непустой stdin дошёл до стража"
        else bad "internal: systemd звался либо вход стража пуст"; fi
        if printf '%s' "$out" | grep -q 'хук не выставлял и не проверял потолок памяти' && ! printf '%s' "$out" | grep -q 'MemoryMax=10G'; then
            ok "internal: память названа честно, 10G не заявлены"
        else bad "internal: неверное описание потолка"; fi
    else axis_unmet 7 "фикстура $color не собрана"; fi
done
axis_done 7

current_axis=8
echo "── ось 8: неверный knob отказывает до Go, lint и systemd"
invalid_index=0
for value in 0 5 '' -1 string; do
    invalid_index=$((invalid_index + 1))
    if push_case "invalid-$invalid_index" ok '_ = t' '-p=32' "$value" direct; then
        if [ "$rc" -eq 2 ]; then ok "invalid [$value]: код 2"
        else bad "invalid [$value]: ожидался код 2, получен $rc"; fi
        if [ ! -s "$b/go.log" ] && [ ! -s "$b/lint.log" ] && [ ! -s "$b/systemd-run.log" ]; then
            ok "invalid [$value]: Go, lint, systemd не звались"
        else bad "invalid [$value]: остались следы запрещённого вызова"; fi
        if ! printf '%s' "$out" | grep -q 'зелёное — исполнено'; then ok "invalid [$value]: зелёного итога нет"
        else bad "invalid [$value]: ложный зелёный итог"; fi
    else axis_unmet 8 "invalid [$value]: фикстура не собрана"; fi
done
axis_done 8
unset KANAME_PREPUSH_GO_PARALLEL

current_axis=9
echo "── ось 9: прямой вызов с одним доводом и без доводов входит в область ровно раз"
for form in short empty; do
    if push_case "scope-$form" ok '_ = t' '' 1 "$form"; then
        if [ "$rc" -eq 0 ] && grep -q '^scoped=1 args=run ' "$b/lint.log" && [ -s "$d/.git/guard.stdin" ]; then
            ok "$form: страж получил ввод, семь групп прошли в области"
        else bad "$form: код $rc, страж или lint не исполнился в области"; fi
        if [ "$(restart_verdict "$b/systemd-run.log")" = ok ]; then
            ok "$form: ровно один перезапуск"
        else bad "$form: ожидался один перезапуск"; fi
    else axis_unmet 9 "фикстура $form не собрана"; fi
done
axis_done 9

echo
echo "=== prepush-budget-inject: перепись ==="
echo "осей объявлено        : $AXES_DECLARED"
echo "осей ИСПОЛНЕНО        : $axes_executed"
echo "условие не создано    : ${#unmet_reasons[@]}  (в зачёт прохода НЕ идёт)"
for r in ${unmet_reasons[@]+"${unmet_reasons[@]}"}; do echo "  предпосылка не создана: $r"; done
echo "утверждений объявлено : $expected_checks  (по ведомости ИСПОЛНЕННЫХ осей)"
echo "утверждений исполнено : $checks"
echo "из них не сошлось     : $failed"
echo "утверждений вне осей  : $orphan_checks"
for m in ${axis_short[@]+"${axis_short[@]}"}; do echo "  объём разошёлся     : $m"; done

if [ "$checks" -eq 0 ]; then
    echo "БЕСПРЕДМЕТНО: не исполнено ни одного утверждения — это не зелёное." >&2; exit 2
fi
if [ "$failed" -gt 0 ]; then
    echo "ОТКАЗ: хук отправки не держит свой бюджет памяти." >&2; exit 1
fi
if [ "${#unmet_reasons[@]}" -gt 0 ] || [ "$axes_executed" -ne "$AXES_DECLARED" ] \
    || [ "${#axis_short[@]}" -gt 0 ] || [ "$orphan_checks" -gt 0 ] || [ "$checks" -ne "$expected_checks" ]; then
    echo "НЕ ИСПОЛНЯЛОСЬ: объём исполненного разошёлся с ведомостью — вердикта нет." >&2; exit 2
fi
echo "ЗЕЛЁНОЕ: детектора гонок нет, bounded lint вызван, параллелизм Go — default 4 / reduced 1; internal-arg caps ядра не доказывает."
