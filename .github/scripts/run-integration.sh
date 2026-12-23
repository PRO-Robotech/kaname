#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# run-integration.sh — контейнерные пробы службы (testcontainers + Postgres).
#
# ОТБОР ВЫВОДИТСЯ ПРИЗНАКОМ, А НЕ ВЫПИСАН ОБРАЗЦОМ ПУТИ.
#
# Здесь стоял образец, повторявший раскладку монорепо:
# `/internal/(repo|clients|reconciler|subscriptionjournal)`. Он отбирал 9
# пакетов, тогда как пробы на базе поднимают 29, — то есть 20 пакетов не
# исполнялись НИ В ОДНОМ задании: под `-short` они пропускают себя сами, а
# контейнерное задание до них не доходило. Красное такого пакета не видел никто;
# в одном из них (`internal/moduleseedparity`) оно и лежало.
#
# Признак — тестовый бинарник пакета зависит от `corelib/pgtest` либо
# `testcontainers-go`. `go list -test -tags=integration` видит и прямой импорт,
# и поднимающий базу помощник в зависимости от кода пакета или пробы (kaname#1048).
# Сборки вспомогательных пакетов без собственных проб не исполняются.
#
# Перепись печатает ОБЕ величины — «с пробами на базе N · отобрано M» — и
# отказывает при N ≠ M. Одно число скрывало бы ровно тот случай, ради которого
# отбор переписан: сузившийся отбор выглядел бы как поредевшее дерево.
#
# Замер 2026-09-16 на стволе: пакетов всего 153, с пробами на базе 29, прежним
# образцом отбиралось 9. Задача kaname#19 называла 21 пакет вне отбора на
# ревизии 5303cebd; на сегодняшнем стволе их 20, и оба предиката — её
# статический обход и этот разбор импортов — дают ОДИН И ТОТ ЖЕ набор.
#
# Приёмка MRW-1 (S1 п. 10, kaname#106) требует, чтобы `internal/moduleseedparity`
# (держатель атрибуции посева) и `internal/migrations` (прецеденты отката с
# повторным накатом) исполнялись контейнерным заданием. Оба пакета попадают через
# `corelib/pgtest` в зависимостях их тестовых бинарников.
#
# «НЕЧЕГО ЗАПУСКАТЬ» И «НЕ СМОГ СПРОСИТЬ» — РАЗНЫЕ ИСХОДЫ, и различать их
# обязательно. Форма `go list … | grep … || true` покрывает ОБА одним нулём:
# отбор получает пустой список, печатает «нечего запускать» и выходит успехом —
# задание зелёное, проб исполнено ноль. Поэтому код `go list` читается ОТДЕЛЬНО
# от кода `grep`, у которого «ничего не нашлось» — законный исход (код 1).
#
# ГРАНИЦА ЭТОГО СТРАЖА НАЗВАНА, ПОТОМУ ЧТО ОНА УЖЕ МЕНЯЛАСЬ ПОД ЗАМЕРОМ. Здесь
# стояло «сломанная сборка роняет `go list`» — и это неправда: инъекция пакетом
# с синтаксической ошибкой дала код 0, чистый stderr и пакет в выводе. `go list`
# роняется на МОДУЛЬНОМ уровне (битый `go.mod`, нерезолвимый шаблон), а тела
# пакетов он не разбирает. Проверено обеими сторонами:
#
#   пакет с `var x = `            → код 0, пакет перечислен   (страж молчит)
#   зависимость не скачивается    → код 0, пакет перечислен   (страж молчит)
#   `go.mod` не разбирается       → код 1                     (страж срабатывает)
#
# Значит несобирающийся код ловит НЕ этот страж, а два других места, и оба
# блокирующие: задание сборки (`go build ./...`) и сам `go test`, который на
# несобравшемся пакете отдаёт ненулевой код без признака третьего исхода, то
# есть уходит в красное. Страж здесь закрывает свой, узкий класс — и написано
# ровно это, а не то, что звучало бы внушительнее.
#
# Вызовы с несколькими пакетами используют `-p 1`: под `-race` и при состязании
# за Docker одновременные контейнерные пробы могут давать ложные отказы.
# Одно точное имя пакета допускает `-p 2` для сборки его зависимостей.
# Каждый такой вызов по-прежнему запускает один тестовый бинарник, а шард
# дожидается завершения вызова перед следующим.
#
# `-tags=integration` СЕГОДНЯ НЕ ИМЕЕТ ПРЕДМЕТА, и это сказано числом, а не
# обещанием: файлов под `//go:build integration` в дереве НОЛЬ —
#
#   git grep -l '//go:build.*integration' -- '*_test.go' | wc -l   → 0
#
# Здесь стояло «`-tags=integration` ОБЯЗАТЕЛЕН», и утверждение было ложным:
# обязательным флаг называть нельзя там, где обязывать нечего. Флаг оставлен
# потому, что его снятие сделало бы появление такого файла МОЛЧАЛИВЫМ выпадением
# из прогона — тем же классом, который эта правка и закрывает. Появится файл под
# тегом — предикат выше перестанет давать ноль, и абзац обязан быть переписан
# тем же изменением.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# DB_MARKERS распознаёт отдельные пути импорта и вложенные пакеты.
DB_MARKERS='(^| )(github[.]com/PRO-Robotech/corelib/pgtest(/[^ ]+)?|github[.]com/testcontainers/testcontainers-go(/[^ ]+)?)( |$)'
TIMEOUT="${INTEGRATION_TIMEOUT:-25m}"

cd "$ROOT" || exit 2

# Только CI включает сохранение событий; обычный локальный вызов остаётся прежним.
evidence="${INTEGRATION_EVIDENCE_DIR:-}"
if [ -n "$evidence" ]; then
    mkdir -p -- "$evidence" || exit 2
    python3 - "$evidence" <<'PYENV'
import json, os, pathlib, sys
keys = ("GITHUB_SHA", "INTEGRATION_TIMEOUT", "INTEGRATION_SHARD", "PLATFORM_TREE",
        "TESTCONTAINERS_RYUK_DISABLED", "TESTCONTAINERS_HOST_OVERRIDE", "KANAME_REQUIRE_INTEGRATION",
        "KACHO_DERIVE_PARENT_COST", "KACHO_PERMANENT_PROJECT_COST", "KACHO_MATRIX_VOLUME",
        "KACHO_SCALEGRID_FULL", "KACHO_STRENGTH_FULL", "KACHO_STRENGTH_WRITE", "KACHO_RECOVERY_TIMING")
# Отсутствующая ручка сохраняется как null: условие нельзя выводить из имени задания.
pathlib.Path(sys.argv[1], "environment.json").write_text(
    json.dumps({key: os.environ.get(key) for key in keys}, indent=2, sort_keys=True) + "\n")
PYENV
    [ "$?" -eq 0 ] || exit 2
fi

# ШАРД: `INTEGRATION_SHARD=<k>/<N>`, k от 0 — ровно `strategy.job-index` и
# `strategy.job-total` задания, то есть число шардов берётся у самой матрицы и
# разойтись с ней не может. `--plan` печатает раскладку всех N шардов и выходит,
# не исполняя проб (`INTEGRATION_SHARD=0/4 run-integration.sh --plan`).
# DEFAULT_WEIGHT — вес пакета, которого ведомость весов не знает (секунды).
DEFAULT_WEIGHT=10
# Два дорогих TOP делятся одним взаимодополняющим фильтром (kaname#1034).
partition_package='github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding'
partition_pattern='^(TestFullBind_FB21_GroupAdditionChecksTheLastBindingPage|TestFullBind_FB31_SourceExpiryAfterHeldWriterClockDoesNotShortenGrant)$'
partition_mode=''
plan_only=0
case "${1:-}" in
    "") ;;
    --plan) plan_only=1 ;;
    *) echo "аргумент не предусмотрен: $1 (знаю только --plan)" >&2; exit 2 ;;
esac
shard_index=""
shard_total=""
if [ -n "${INTEGRATION_SHARD:-}" ]; then
    if ! [[ "$INTEGRATION_SHARD" =~ ^(0|[1-9][0-9]*)/([1-9][0-9]*)$ ]]; then
        echo "INTEGRATION_SHARD=$INTEGRATION_SHARD не в форме <k>/<N> (k от 0) — это отказ" >&2
        exit 2
    fi
    shard_index="${BASH_REMATCH[1]}"
    shard_total="${BASH_REMATCH[2]}"
    if [ "$shard_index" -ge "$shard_total" ]; then
        echo "INTEGRATION_SHARD=$INTEGRATION_SHARD: номер шарда вне 0..$((shard_total - 1)) — это отказ" >&2
        exit 2
    fi
elif [ "$plan_only" -eq 1 ]; then
    echo "--plan без INTEGRATION_SHARD: число шардов не названо — это отказ" >&2
    exit 2
fi

# ВРЕМЕННЫЕ ФАЙЛЫ ЖИВУТ В ОДНОМ КАТАЛОГЕ, И ЛОВУШКА СНЯТИЯ — ОДНА (kaname#671).
#
# Здесь стояли три ловушки `EXIT`, по одной на временный файл, и каждая
# следующая ЗАМЕНЯЛА предыдущую: `trap` не дописывает, а переставляет. Ловушка
# журнала забыла файл ошибок разбора импортов, и он оставался во временном
# каталоге на каждом прогоне, дошедшем до `go test`. Перечень снимаемого,
# который надо повторять при каждой новой ловушке, — ровно та форма, что
# устаревает молча; поэтому снимается КАТАЛОГ, а новый файл заводится в нём и
# в снятие попадает сам.
#
# Прерывание переводится в выход с кодом 128+номер сигнала: без своей ловушки
# SIGINT, пришедший процессу во время трубы, bash переживает, если `go test` сам
# от него не умер, — и прерванный прогон уходил в классификатор и мог выйти
# ЗЕЛЁНЫМ. Выход из ловушки сигнала исполняет ловушку `EXIT`, то есть снятие.
#
# Держится пробой `internal/check/run_integration_cleanup_unix_test.go`: она
# исполняет этот сценарий по каждому пути выхода, с прерыванием и без, и
# требует пустого `TMPDIR` после.
work="$(mktemp -d)" || exit 2
trap 'rm -rf -- "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# ПОТОКИ РАЗВЕДЕНЫ. При `2>&1` диагностика `go list` попадает в тот же поток, что
# и имена пакетов, и строка ошибки становится «пакетом»: отбор считал бы её в
# перепись, а `grep` мог бы на ней и совпасть.
list_err="$work/list.err"
list_rc=0
all="$(go list -tags=integration ./... 2>"$list_err")" || list_rc=$?
if [ "$list_rc" -ne 0 ]; then
    echo "go list по пакетам сорвался — состав пакетов НЕ ИЗМЕРЕН." >&2
    echo "Это отказ, а не «нечего запускать»: пустой список здесь означал бы" >&2
    echo "зелёное задание с нулём выполненных проб." >&2
    tail -20 "$list_err" >&2
    exit 2
fi
if [ -z "$all" ]; then
    echo "не найдено НИ ОДНОГО пакета — обход пуст, это отказ" >&2
    exit 2
fi

total="$(printf '%s\n' "$all" | wc -l)"

# Строки ForTest — промежуточные компиляции. Go сообщает полные зависимости
# в строке <пакет>.test; исходная строка подтверждает наличие тестовых файлов.
imports="$work/test-deps.txt"
imports_err="$work/imports.err"
if ! go list -f '{{if not .ForTest}}{{.ImportPath}}::{{.Name}}::{{len .TestGoFiles}}::{{len .XTestGoFiles}}::{{join .Deps " "}}{{end}}' \
    -test -tags=integration ./... >"$imports" 2>"$imports_err"; then
    echo "go list по импортам проб сорвался — признак НЕ ИЗМЕРЕН." >&2
    echo "Это отказ, а не «нечего запускать»: пустой отбор здесь означал бы" >&2
    echo "зелёное задание с нулём выполненных проб." >&2
    tail -20 "$imports_err" >&2
    exit 2
fi

raised="$(awk -F'::' -v markers="$DB_MARKERS" '
    NF == 0 { next }
    NF != 5 || $1 == "" || $2 == "" || $3 !~ /^[0-9]+$/ || $4 !~ /^[0-9]+$/ {
        print "не разобрана строка зависимостей тестового бинарника: " $1 > "/dev/stderr"
        failed = 1
        next
    }
    $3 + $4 > 0 { owners[$1] = 1 }
    $2 == "main" && $1 ~ /[.]test$/ {
        owner = substr($1, 1, length($1) - 5)
        binaries[owner]++
        if ($5 ~ markers) uses_db[owner] = 1
    }
    END {
        for (owner in owners) {
            if (binaries[owner] != 1) {
                print "не подтверждён единственный тестовый бинарник пакета: " owner > "/dev/stderr"
                failed = 1
            } else if (owner in uses_db) {
                print owner
            }
        }
        if (failed) exit 2
    }
' "$imports" | LC_ALL=C sort)" || exit 2
if [ -z "$raised" ]; then
    echo "пакетов с пробами на базе не найдено — обход пуст, это отказ" >&2
    echo "(осмотрено пакетов: $total). Ноль здесь означал бы либо исчезнувший" >&2
    echo "предмет, либо распознаватель, переставший знать признак." >&2
    exit 2
fi
pkgs="$raised"
if [ -n "$evidence" ]; then
    printf '%s\n' "$pkgs" > "$evidence/selected-packages.txt" || exit 2
fi
with_db="$(printf '%s\n' "$raised" | wc -l)"
selected="$(printf '%s\n' "$pkgs" | wc -l)"

echo "=== ОТБОР ==="
echo "осмотрено пакетов     : $total"
echo "с пробами на базе     : $with_db  (зависимости тестового бинарника: corelib/pgtest или testcontainers-go)"
echo "отобрано              : $selected"
if [ "$with_db" -ne "$selected" ]; then
    echo "ОТБОР УЖЕ ПРИЗНАКА: с пробами на базе $with_db, отобрано $selected." >&2
    echo "Разница — пакеты, чьи пробы не исполняет НИ ОДНО задание: под -short они" >&2
    echo "пропускают себя сами, а сюда не доходят. Их красное не видит никто." >&2
    exit 2
fi
echo ""

# РАСКЛАДКА ПО ШАРДАМ (kaname#840). Тестовые бинарники пакетов исполняются
# по одному, поэтому срок задания — СУММА времён пакетов: замер 2026-10-15 —
# 1549 с на прогоне 38766280699 и 2133 с без четырёх недошедших пакетов на
# 38781486845 (тот же состав из 36 пакетов, другой пул исполнителей), и второй
# снят пределом задания без единого FAIL. Предел поднимать — значит отложить ту
# же отсечку до следующего роста; поэтому сумма делится между машинами.
#
# Раскладка ДЕТЕРМИНИРОВАНА и выводится из того же отбора на каждом шарде:
# пакеты по убыванию замеренного веса (`.github/integration-shard-weights.txt`),
# каждый — в наименее загруженный шард. При пяти частях migrations занимает
# index 2 отдельно: CI 44200178509 завершил этот пакет за 1443.775 с, но хвост
# его шарда не поместился в прежние 30 минут. Остальные пакеты делятся между
# четырьмя другими частями. Без migrations и при другом N прежний LPT сохранён.
# Каждый шард строит ПОЛНЫЙ план и
# проверяет его: каждый отобранный пакет имеет ровно одного владельца,
# каждый шард имеет единицу исполнения (обычный пакет либо точную AB-пару). Иначе код 2 — выпавший пакет был бы ровно тем молчаливым выпадением,
# против которого переписан отбор.
#
# Без `INTEGRATION_SHARD` прогон — весь отбор, как прежде (локально и в пробах).
# Матрица CI использует только известные тяжёлые TOP и точные дополнения.
# Неизвестные будущие Test/Example/Fuzz остаются в дополнениях; перечня всего дерева нет.
partition_units_file=""
if [ "$shard_total" = 18 ] || [ "$shard_total" = 19 ] || [ "$shard_total" = 24 ]; then
    printf '%s\n' "$pkgs" > "$work/selected-packages.txt" || exit 2
    python3 - "$work/selected-packages.txt" "$ROOT/.github/integration-shard-weights.txt" "$work/shard-plan.tsv" "$work/execution-plan.tsv" "$DEFAULT_WEIGHT" "$shard_total" <<'PYMATRIX' || exit 2
import collections, pathlib, re, sys
selected_file, weights_file, owner_file, execution_file = map(pathlib.Path, sys.argv[1:5])
default_weight = int(sys.argv[5])
selected = selected_file.read_text().splitlines()
ab = "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
pg = "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
migration = "github.com/PRO-Robotech/kaname/internal/migrations"
migrator_cli = "github.com/PRO-Robotech/kaname/cmd/migrator"
deploy = "github.com/PRO-Robotech/kaname/deploy"
total = int(sys.argv[6])
# Оставляем исходную раскладку LPT неизменной до переноса измеренных частей.
shards = range(min(total, 19))
migration_shards = (2, 12, 16)
ab_named_rights_shard = 1
ab_clock_plans_and_creator_shard = 13
migrator_cli_tail_shard, migrator_cli_history_shard = 10, 14
pg_expiry_shard = 6
pg_remainder_shard = 7
pg_long_tail_shard = 11
pg_additional_shard = 15
ab_fb21_shard = 17
deploy_shard = 18
dedicated_shards = (*migration_shards, ab_named_rights_shard, ab_clock_plans_and_creator_shard,
                    migrator_cli_history_shard, pg_additional_shard, ab_fb21_shard, deploy_shard)
if len(selected) != len(set(selected)) or not {ab, pg, migration, migrator_cli} <= set(selected):
    raise SystemExit("матрица требует неповторный отбор с AB, PG, migrations и cmd/migrator")
weights = {}
for line in weights_file.read_text().splitlines():
    if not line.strip() or line.lstrip().startswith("#"):
        continue
    fields = line.split()
    if len(fields) != 2 or not fields[0].isdigit() or fields[1] in weights or fields[1] not in selected:
        raise SystemExit("некорректная или беспредметная строка весов")
    weights[fields[1]] = int(fields[0])
ab_core = [
    "TestFullBindListener_CoverageRequiresScopedCreate",
    "TestFullBind_FB01_CoverageNeedsSeparateCreateBinding",
    "TestFullBind_FB02_OneMissingVerbPreventsWholeGrant",
    "TestFullBind_FB03_CoverageUsesTheUnionOfActiveRoles",
    "TestFullBind_FB04_BindNamesTheGrantedRole",
    "TestFullBind_FB05_BindBelongsToTheActingSubject",
    "TestFullBind_FB06_BindKeepsTheAccountAnchor",
    "TestFullBind_FB07_CoverageKeepsTheProjectAnchor",
    "TestFullBind_FB08_EveryNamedTargetNeedsCoverage",
    "TestFullBind_FB09_CurrentObjectsDoNotCoverTheWholeScope",
    "TestFullBind_FB10_ResourceNamesAreAuthorityCoordinates",
    "TestFullBind_FB11_LabelImplicationCoversTheProposedRule",
    "TestFullBind_FB12_FiniteVerbsDoNotCoverTheSymbolicWildcard",
    "TestFullBind_FB13_ChildrenEffectCannotDisappearFromCoverage",
    "TestFullBind_FB14_CreatorIdentityIsNotRenamedToRecipient",
    "TestFullBind_FB15_CreateUnusedRoleRequiresDefinitionCoverage",
    "TestFullBind_FB16_UpdateUnusedRoleRequiresDefinitionCoverage",
    "TestFullBind_FB17_UsedAccountRoleNeedsEveryBindingScopeOnly",
    "TestFullBind_FB18_BindDoesNotAuthorizeUncoveredRoleRules",
    "TestFullBind_FB19_MetadataDoesNotRequireRulesCoverage",
    "TestFullBind_FB20_RulesUpdateChecksActualResourceVersion",
    "TestFullBind_FB22_ForeignAndMissingMemberHaveTheSameReferenceRefusal",
    "TestFullBind_FB23_DelegatedAxesWithoutUseCoverage",
    "TestFullBind_FB24_DelegationRechecksSavedCreator",
    "TestFullBind_FB25a_DelegationCreatePreservesActorGate",
    "TestFullBind_FB25b_DelegationUpdatePreservesActorGate",
    "TestFullBind_FB25c_DelegationUpdatePreservesSavedCreatorGate",
    "TestFullBind_FB26_GrantAndSourceRevokeSerialize",
    "TestFullBind_FB27_RoleExpansionAndNewScopeBindingSerialize",
    "TestFullBind_FB28_GroupAdditionAndBindingSerialize",
    "TestFullBind_FB29_BackendOutageIsUnavailableAndCannotGrant",
    "TestFullBind_FB30_UnknownCustomImplicationNeedsCoverageOrKnownBind",
    "TestFullBind_FB32_BindRuleNeedsFiniteRoleIDsNotLabels",
    "TestFullBind_FB33a_OrdinaryAuthorityWithdrawalKeepsOldBindings",
    "TestFullBind_FB33b_CreatorWithdrawalKeepsDelegatedBindingsUntilExplicitRevoke",
    "TestFullBind_FB34_AllDirectSARecipientsAreAtomicAndCreatorSpecific",
    "TestFullBind_GroupAdditionPreparedCommandPreservesRepeatedEffects",
    "TestFullBind_GroupAdditionPreparedCommandRefusesForeignBeforeRowLockRelease",
]
pg_heavy = [
    "TestBindingWithdrawalLastPageRollbackAndHeldFold",
    "TestInviteDecisionWaitsBeforeFinalClock",
    "TestBindingExpiryChildPreflightLastPageCancellation",
    "TestClusterAdminFinalDecisionExpiryAfterActualMutationWait",
    "TestBindingStageLegacyLatePageAndMovedSourceRestageAtomically",
    "TestFullProtocolCheckerForeignPopulationMeasurements",
    "TestBindingWithdrawalRestagesActualLastPageAndCancellationIsAtomic",
    "TestGrantDelegationStagedRevokeLastPageAtomicRollback",
    "TestFullProtocolPublicThroughputMeasurements",
    "TestGrantDelegationNativeUpdateLateExpiryAfterRowWait",
    # CI 46433342976: шард 6 PASS 695,9 с, три пробы на шарде 8 PASS 178,21 с.
    "TestSignedExternalMirrorWithdrawalIsAtomicAndSubtractive",
    "TestFullResourceUnregisterSubtractsRegistrySurvivorClaims",
    "TestNamedBindingCoordinateGuardMigrationRoundTrip",
    # В CI 46468128217 дополнение PG исчерпало 25 минут. Эти пробы прошли
    # за 381,96 с по артефакту 15402304974. Шард 6 прошёл тот же шаг за 947,1 с.
    "TestServiceAccountMetadataMigrationRoundTrip",
    "TestRoleSelectorMoveSequenceMigrationRoundTrip",
    "TestIntegration_AWI_ActivateInviteWithoutAWayInIsRefused",
    "TestGen1ResourceUnregisterSubtractsRegistrySurvivorClaims",
    "TestResourceFirstRegistrationProtectedPrepareOnly",
    "TestRoleOwnAccessLabelUpdateAppliesRulesAndSelfCarrier",
    "TestResourceParticipantActualRegisterUpdateUnregister",
    "TestResourcePublicRunDeferredCommitAbort",
    "TestSelectorTypeMembership_GinServesContainmentNotScalarAny",
    "TestFullServiceAccountEnableRejectsRetainedBindingFact",
    "TestRolesPage_CostBelongsToThePageNotToThePopulation",
    "TestResourceParticipantActualMutationRollbackAndCancellation",
    "TestRoleGen1EnrolledAtomicCreateUpdate",
    "TestServiceAccountCreationEnrolledPublicOperation",
    "TestRoleOwnAccessLabelUpdateRevokesOnlyLostMaterializedFacts",
    "TestPreparedRoleSequencePreservesMetadataMaskEmptyMaskAndStaleCAS",
    "TestRoleOwnAccessLabelUpdateRevokesSecondaryFacts",
    "TestUserChildRuntimeRateUsesPostgresRollingWindowAndIsolatesParents",
    "TestRoleGen1EnrolledMethodTierGrantAtFinalClock",
    "TestRoleMutationHeldFocalGrantsThroughActualUpdate",
    "TestRoleGen1EnrolledWriterPublicCreateUpdate",
    "TestRoleMutationPreparationCancellationReleasesLease",
    "TestChildParentCloseRuntimeCurrentVersionReplayAndChildOrdering",
    "TestChildParentCloseRuntimeConcurrentChildSerializes",
    "TestResourcePublicRunSameSAAccountIsolation",
    "TestRoleAccessLabelProtectedApplyThroughActualCreateAndUpdate",
    "TestRoleSelectorMoveUpdatePreservesActiveNestedProjectNoCopy",
    "TestReconcileForward_07_DoesNotQueueBehindInFlightFullPass",
    "TestFullProjectCreatePublicHeldGrant",
    # В CI 46659710437 эти две пробы заняли 59,44 с в дополнении PG.
    "TestRolePrelockMigrationGooseDownRefusesActiveFullWithoutChanges",
    "TestRolePrelockMigrationGooseRoundTripRestoresExactPreviousContract",
    # Эти два прогона Goose не успели начаться в том же дополнении PG.
    "TestSevenCRUDMigrationGooseDownRefusesActiveFullWithoutChanges",
    "TestSevenCRUDMigrationGooseRoundTripRestoresExactPreviousContract",
    # CI 47064292663: дополнение PG заняло 1413,721 с, включая 32,21 с
    # на проверку резерва. Шард 6 прошёл за 959,776 с. Все три TOP идут в нём.
    "TestFullPolicyDiscoveryReservationOrdersWaitingWriter",
    "TestSignedOrdinaryUserLabelsRetryWithReservedFullPolicyCensus",
    "TestServiceAccountCreationRetriesWithReservedFullPolicyCensus",
]
pg_expiry = [
    "TestBindingMetadataMutationPreflightWait",
    "TestNativeMutationMaterializedTierAndVerbSources",
    "TestBindingStageActualEntryPointsCoverLastPageAndStrict",
    "TestModuleWithdrawalCompletesUnderTenantRolesAtScale",
    "TestGrantDelegationStagedRevokeIncludesPendingLastPage",
    "TestSevenCRUDGrantExpiresDuringActualParentAndJournalWaitBeforeFinalClock",
    "TestFullMetadataSameKeyUncommittedInsertExpiresBeforeRename",
    "TestGrantDelegationCreateMutationPreflightWait",
    "TestInviteDecisionWholeAttemptRollbackAndCancellation",
    "TestLiveAdministrativeAlternativeHolderAfterLedgerPage",
    "TestLiveAdministrativeRoleUpdateReferenceObjectTier",
    "TestBindingStageExpiryAndWitnessAfterEveryLegacyLockWait",
    "TestLiveAdministrativeLateNativeFactPageAndClosedWriter",
    "TestBindingCapturedGroupWholeAttemptBudgetAndActualSQLFamilies",
    "TestPolicyCarrierPublicCreateWholeAttemptOutcomes",
    "TestOAuthIssuanceOverlappingUserDeletion",
    "TestNativeDeleteBatchPreservesRowwisePolicyMetadataAndBoundsDeleteWork",
    "TestIntegration_ActiveProducerWithoutAWayInIsRefused",
    "TestDelegatedBindingDecisionCreatorExpiryAfterActualGDWait",
    "TestBindingCreateRecipientPreflightWait",
    "TestInviteDecisionTypedOwnerAndServiceAccountOptional",
    "TestIntegration_R914_MembersOfGroupsIsBoundedAndNamesTheTruncation",
    "TestGrantDelegationOrdinaryCreateRechecksLiveAuthorityInsideParticipant",
    "TestSevenCRUDPrivateCommandCannotCommitOmittedPartialReplayedOrWrongEffects",
    "TestFullMetadataRenameWaitExpiresBeforeOldAuthorityDecision",
    "TestInstallationSeedProductionEntriesPreparedStrict",
    "TestInviteDecisionAdmissionIdentityRace",
    "TestInviteDecisionFullContractPublicDoors",
    "TestBindingWithdrawalExpiryAfterActualFoldWaitAndLiveTwin",
    "TestBindingMirrorLocalityFullCurrentRetainedAndDeleted",
    "TestFullSevenCRUDAccountDeletePublic",
    "TestFullSevenCRUDAccountDeletePreservesForeignPending",
    "TestGroup_RequireMemberOfGroupAccount_HoldsTheRowUntilCommit",
    "TestProjectCreatePublicEditorGrantExpiresAfterActualPreclockWait",
    # CI 46407945865, шард 8: следующие 95 TOP прошли за 196.74 с.
    "TestABSubjectExists_ConcurrentDeleteVsCreate_NoDangling",
    "TestAccessLabelBindingPrepareRequiresPrepaidBudgetAndPrivateSQL",
    "TestAccessLabelGenerationPrepareSignedOwnerCensus",
    "TestAccountListLabelFilterBeforePagination",
    "TestAuditOrdinaryFastPathRejectsMissingOrForgedAuthorityWitness",
    "TestAuditOrdinaryWriterNeverAcquiresLateAuthorityFence",
    "TestAuditReconcileEntryCannotReplaceLostSignedWitness",
    "TestBasicLane_CutoffThatCannotBeReadIsNotAGrant",
    "TestBasicLane_RevokeAllCutoffRefusesASecretIssuedNoLaterThanIt",
    "TestBindingCapturedGroupActualReadLimitFailsClosed",
    "TestBindingCreatePreflightPreservesSubjectOrder",
    "TestBindingGen1MetadataEnrolledReadOnlyPreparation",
    "TestBindingGen1ProtectedUpdateKeepsReconcileAckAvailableDuringSequenceWait",
    "TestBindingMirrorCrossAccountPolicyBeforeBindingEpoch",
    "TestBindingMirrorLocalityAbsentOwnerFailsBeforeEntry",
    "TestBindingMirrorLocalityClosureRejectsTriggerAndPrivateHelperTamper",
    "TestBindingMirrorLocalityPreparedApplyRejectsForgedImages",
    "TestBindingMirrorLocalityUnsignedRRRemainsDeniedAfterBarrier",
    "TestBindingPublicActualCreateMetadataUpdateRevokeDelete",
    "TestBindingPublicRevokeRechecksOwnerBeforeCAS",
    "TestBindingStageCancellationRollsBackAlreadyAppliedBatch",
    "TestBindingStageEpochFirstBlocksLegacyMutationUntilAtomicCommit",
    "TestBindingStageExpiredCarrierIsNotRematerialized",
    "TestBindingStageForeignSelectorAppendInvalidatesLocalScope",
    "TestBindingStageIndependentAccountsDoNotUpgradeGlobalEpoch",
    "TestBindingStageLegacyRowEpochInversionRetriesWholeTransaction",
    "TestBindingStageSnapshotHasNoBusinessLocksBeforeCoordinator",
    "TestBindingWithdrawalIndependentAccountsWhileFoldLocked",
    "TestCatalogActivePublicationRequiresActiveHeadEvenWhenModelIsUnchanged",
    "TestCatalogApplierAndModuleRolesApplierMeetOnTheModuleRowWhenRolesAreUpdated",
    "TestCatalogCommitClosesBeforeQueuedOrdinaryWriterAndRollbackPreservesProfile",
    "TestCatalogFullContractSurvivesIndependentRPCContext",
    "TestCatalogPublicationBootstrapArchivesInstalledPartWithoutChangingItsEdition",
    "TestCatalogPublicationBootstrapOwnsFirstJournalAndCommitsActiveBaseline",
    "TestCeremonyWriterTransactionsOpenOnTheNamedLevel",
    "TestClusterAdminFinalDecisionMachineActorFreshness",
    "TestClusterAdminFinalDecisionOutboxCoordinateAfterNewerProducer",
    "TestClusterAdminFinalDecisionWholeBodyRetryAndExhaustion",
    "TestClusterAdminGrantRequiresExactHeldSource",
    "TestClusterAdminParticipantActualUCPreparedAndStrict",
    "TestClusterAdminParticipantActualUCRollbackAndCancel",
    "TestClusterAdminParticipantWaitsBeforeMutationAndCancels",
    "TestConstraintLivenessGateInjection",
    "TestDelegationPolicyGroupSourcePhantomRestagesBeforeMutation",
    "TestEnrolledGen1BindingProtectedCreateAllocatesAfterSubjectQueueLock",
    "TestEnrolledGen1BindingProtectedCreateAllowsReconcileACKDuringApplyHold",
    "TestForwardAllocationReceiptReadinessAndPrivateACL",
    "TestFullBackgroundGroupEventRetiresOnlyExistingGroup",
    "TestFullBindingCreateObjectLabelsRequireFinalScopedApply",
    "TestFullSevenCRUDProjectDeleteNonemptyPublic",
    "TestFullSevenCRUDProjectDeletePublic",
    "TestFullSevenCRUDRoleDeleteSystemPublic",
    "TestFullSevenCRUDServiceAccountCreatePublic",
    "TestFullSevenCRUDServiceAccountDeleteOAuthRestrictPublic",
    "TestFullSevenCRUDServiceAccountDeletePublic",
    "TestFullWriterContractReadinessRequiresActualStatementAndRowGuards",
    "TestGrantAuthoringActualCreateUpdateProjectionAndRollback",
    "TestGrantDelegationOwnershipReclassificationBeforeMutation",
    "TestGrantDelegationParticipantCreateUpdateAndRollback",
    "TestGrantDelegationStagedRevokeNativeBackendError",
    "TestGroupAdditionPreparedCommandNonceCustody",
    "TestGroupAdditionPreparedCommandReadinessABIAndACL",
    "TestGroupAdditionPreparedCommandWaitsBeforeFinalClock",
    "TestGroupCreationGrantFullDecisionUsesTypedIssuer",
    "TestGroupCreationPrivateCommandKeepsGrantAndEffectsAtomic",
    "TestGroupGen1MetadataScopedCarrierAndPhysicalParents",
    "TestGroupMembershipPhysicalBudgetAndAccountIndependence",
    "TestGroupNativeBoundaryActualAdditionAndTypedRecipient",
    "TestGroupNativeBoundaryPendingAdditionalCarrierAfterPage",
    "TestGroupObjectParticipantExpiryAfterFenceWait",
    "TestGroupObjectParticipantRecipientScopesAndBudgetBoundary",
    "TestHarnessComposesTheModelTheCompositionRootWouldInstall",
    "TestHumanAdmissionRegistrationLateFailureRollsBackWholeOutcome",
    "TestHumanSessionWriter_LoginMethodReadsOnTheTransactionsOwnConnection",
    "TestIdentityLifecycleActualWorkersPreparedAndStrict",
    "TestIdentityRemoveFromAccountActualWorkersPreparedAndStrict",
    "TestInitialAccessLabelApplyRequiresActivePublication",
    "TestInitialClusterAccessLabelApplyGen1ExactAndRevocable",
    "TestInstallationEntryPreservesInvokerIdentityReadACL",
    "TestInstallationOrphanSweepPreparedStrict",
    "TestInviteDecisionProspectiveIdentityAndOrdinaryMissingSubject",
    "TestInviteFiniteDeadlineRenewalRejectsStandingSources",
    "TestLINE_A_1_21_FamilyRevocationReachesEveryPresentationSurface",
    "TestMetadataAccessLabelFrontierUsesSignedPhysicalSources",
    "TestPublicationActivationWatermarkSerializesOwnersAndPreservesManualClose",
    "TestPublicationCatalogBindingRefusesPostJournalDrift",
    "TestResourceObjectCommitsGenerationOnlyOutput",
    "TestResourceObjectWorkerRetiresExistingGroupGeneration",
    "TestRevisionStepHoldsTheModuleRowCompatiblyWhileTheApplierWaitsOnTheModuleRow",
    "TestRoleAccessLabelNativeSourceUsesExactSignedReceiptAndSourceGeneration",
    "TestRoleAccessLabelOwnerCensusIgnoresDeclaredOmissions",
    "TestRoleProjectionCheckpointPlannedCompareRestagesBeforeGlobal",
    "TestRoleProjectionCheckpointSQLComponentConcurrentAuthoredMismatchChargesSnapshot",
    "TestUserDelete_ConcurrentAddSubjectN_NoDangling",
    "TestWithoutRevisionTheModuleRowStaysFreeWhileTheApplierWaitsOnTheModuleRow",
    # В CI 46659710437 cutover занял 154,50 с, два прогона Goose — 63,85 с.
    "TestResourcePublicCutoverUpgradesActiveFullRegistryPredecessor",
    "TestResourcePublicCutoverUpgradesExisting1200",
    "TestServiceAccountStateMigrationGooseDownRefusesFullWithoutChanges",
    "TestServiceAccountStateMigrationGooseDownUpRestoresExact24",
]
# CI 44529872540, шард 8: дополнение PG прервано общим пределом 25m.
# Шесть завершённых проб ниже заняли 302.31 с вместе; прерванная проба
# запускается в этой же отдельной части, чтобы получить собственный исход.
# Новые и остальные имена по-прежнему исполняются в дополнении PG.
pg_long_tail = [
    # В CI 46836316185 проба занимала 118,64 с в шарде 6. Часть PG в шарде 12 прошла за 986,03 с.
    "TestNativeDeleteExpiry10000_OriginalPrimaryConverges",
    "TestFullServiceAccountStateExpiryAfterRealRowAndCutoffWaits",
    "TestFullServiceAccountStateWholeAttemptInjectedBodyOutcomes",
    "TestLoginVerifierContainmentGateInjection",
    "TestReconcileColdBatch_SecondLedgerFailureRollsBackWholeCallerTx",
    "TestReconcileForward_10_FanOutLatencyProfileAtTreeSizes",
    "TestRoleActualUpdateFinalDecisionAfterLegacyWait",
    "TestRoleMutationForeignRecipientAccountBoundary",
    # Ранее достигнутый хвост шарда 8: 20 TOP PASS за 270.11 с в CI 46333586723.
    "TestClusterFullPreparedSequenceWaitPrecedesFinalClockForLiveAndExpiredActor",
    "TestEnrolledPersonalBootstrapGrantThroughInviteActivation",
    "TestEnrolledPersonalBootstrapGrantThroughRegistration",
    "TestFullMetadataLabelChangeRequiresGrantForNewHolders",
    "TestFullProjectCreatePublicInitialAccessLabels",
    "TestGroupMetadataReadinessRejectsChangedRoutinesAndPartialFacades",
    "TestLoginVerifierInvitePreflightApprovalInjection",
    "TestMembershipCreateRequiresGrantForNewHolder",
    "TestMetadataAccessLabelsActualServiceAccountUpdate",
    "TestNativeDeleteSecurityOriginalPrivilegesBeforeReservation",
    "TestParentPrelockMigrationGooseDownRefusesActiveFullWithoutChanges",
    "TestParentPrelockMigrationGooseRoundTripRestoresExactPreviousContract",
    "TestPreparedMetadataSequenceRejectsMissingReplayedForeignAndCrossFamilyEffects",
    "TestPreparedSequenceIndexedEffectsRejectCorruptionWithoutHashAuthority",
    "TestProjectCreateGen1SignedPublicInitialAccessLabels",
    "TestReconcileForward_02_ConcurrentThroughput_NoSerializationDeadlock",
    "TestReconcileForward_AllocationPreservesPublicEffects",
    "TestResourceCaptureIndexMaterializationMatchesFrozenReference",
    "TestStagedMetadataLabelChangeRequiresGrantForNewHolders",
]
# CI 46885152292: отдельные PG-пробы заняли 287,65 с и 172,89 с.
# Шарды 2 и 18 оставляли запас в четырёх прогонах, в отличие от шарда 12.
pg_rebalanced_to_named_rights = [
    "TestExternalMetadataRuntimeExecuteBackfillAndRollback",
    "TestFullProtocolReconcileDeltaMeasurements",
]
# CI 47064292663: шард 18 прошёл за 1191 с. Локальная проба резерва группы заняла 31,42 с.
# CI 50372233424: пять проб из дополнения заняли 217,05 с.
# Проба с холодным запуском PostgreSQL остаётся в дополнении.
pg_rebalanced_to_fb21 = [
    "TestExternalMetadataOwnerWriteCompletesAtomically",
    "TestFullServiceAccountStateWholeAttemptInjectedCommitOutcomes",
    "TestGrantLockOrderCensusPairsDoNotDeadlock",
    "TestGroupAdditionRetriesWithReservedFullPolicyCensus",
    "TestPublicServiceAccountEnableRequiresGrantForInstalledRegistrationWriter",
    "TestResourcePrivateRegisterActualEntry",
    "TestSubjectFilterPlan",
]
# CI 46407945865, шард 8: 100 TOP PASS за 1017.97 с из 1500.15 с до таймаута.
pg_additional = [
    "TestAccessKeyRegistrationSignedEnrollmentProfiles",
    "TestAccessLabelAuthoringCatalogUpgradeClosesOldIdentity",
    "TestAccessLabelCreateImagesMigrationRestoresSignedClosure",
    "TestAccessLabelGenerationFinishRemainsOwnerOnly",
    "TestAccessLabelGenerationPreparePrivateACLAndUnsignedDenial",
    "TestAccessLabelObjectGenerationCaptureRemainsOwnerOnly",
    "TestAccessLabelRolePreparationMigrationKeepsPrivateClosure",
    "TestAccessLabelRoleProjectionDownPreservesRowsAndEmptyRoundTrip",
    "TestAccessLabelRoleProjectionPrivateAfterRuntimeRegrant",
    "TestAccessLabelRoleSequenceMigrationRestoresSignedClosure",
    "TestAccessLabelRoleSequencePreservesOrdinaryCreateAndMetadataCommit",
    "TestAccessLabelSelectorCanonicalMigrationRoundTrip",
    "TestAccessLabelStorageMigrationRoundTripKeepsAuthorityClosure",
    "TestAccessLabelStorageRejectsRawChangesInEveryProfile",
    "TestAccountCreationEnrolledPublicOperation",
    "TestAuditBootstrapLocksDoNotProveInstallationAdmission",
    "TestBindingCommandBatchActualParityAndRefusal",
    "TestBindingCreateMissingTypedRecipientDenied",
    "TestBindingGen1MetadataEnrolledGrantDecision",
    "TestBindingGen1MetadataGuardMigrationRoundTripACL",
    "TestBindingMetadataRequiresHeldTargetUpdateMethod",
    "TestBindingMirrorLocalityFullRegistrationInvalidatesPreparedFootprint",
    "TestBindingMirrorLocalityRetainedWritesCheckAdmissionAndInvalidateRoot",
    "TestBindingMirrorPolicyEpochWaitPrecedesFinalClock",
    "TestBindingMirrorPreparedProgramRequiresCompleteOrderedConsumption",
    "TestBindingProtectedUpdateIndependentOldHolderAtFinalClock",
    "TestBindingProtectedUpdateRejectsIncompleteOldBeforeReservation",
    "TestBindingStageOneSlotAndSaturatedPoolCompleteOrCancelWithoutLeaks",
    "TestCapturedProducerActualNonemptyPublicationD1AndRestage",
    "TestCatalogPublicationExtendsActiveCatalogAndRejectsStalePlan",
    "TestCatalogPublicationRechecksExpiryAfterCatalogWait",
    "TestCatalogPublicationRechecksOperatorAfterAuthorityWait",
    "TestClientTokenOwnLane_RevokeAllCutoffRefusesAKeyIssuedNoLaterThanIt",
    "TestClusterAdminFinalDecisionSeesCompatSourceChangeAfterWait",
    "TestDelegatedBindingDecisionActualCreateAxesAndTypedAdmission",
    "TestDelegatedBindingDecisionCapturedIDCannotFollowReplacement",
    "TestDelegatedBindingDecisionPublicCreatePhantomRestagesRevoke",
    "TestDelegationPolicyActualCreateProtectsNativeReadThroughCommit",
    "TestEnrolledGen1BindingProtectedCreateAuthorizationDoesNotAllocate",
    "TestEnrolledGen1BindingProtectedCreateRechecksAfterWait",
    "TestEnrolledGen1BindingProtectedCreateSeparatesApplyAndTransfer",
    "TestEnrolledGen1BindingProtectedCreateUsesExactNativeScope",
    "TestEnrolledGen1BindingProtectedUpdateNativeScopeRetainsThenRevokesOnCommit",
    "TestEnrolledGen1BindingUpdateDeleteDrainsPendingGeneration",
    "TestEveryNameCheckConstraintHasADecidedLane",
    "TestForwardAllocationReceiptCannotCommitUnappliedOrReplay",
    "TestForwardAllocationReceiptGooseRoundTrip",
    "TestForwardAllocationReceiptOriginalPrivilegesAndSignedBoundary",
    "TestFreshInviteGrantThroughMembershipCreate",
    "TestFullAccountCreateProtectedApplyAndGrant",
    "TestFullAccountCreateRequiresGrantForNewHolders",
    "TestFullBindingMetadataLabelGrant",
    "TestFullBindingProtectedCreateUsesExactNativeScope",
    "TestFullBindingProtectedUpdateNativeScopeRetainsThenRevokesOnCommit",
    "TestFullBindingProtectedUpdateRetainsThenRevokesOnCommit",
    "TestFullScopeDeleteWitnessesPendingBindingGeneration",
    "TestFullSevenCRUDAccountCreatePublic",
    "TestFullSevenCRUDProjectCreatePublic",
    "TestFullSevenCRUDRoleDeletePublic",
    "TestGrantDelegationExecuteInstallationParticipantHistory",
    "TestGrantDelegationParticipantRejectsMalformedStaleAndClosedBundle",
    "TestGrantDelegationStagedRevokeDoesNotRequireCreatorAuthority",
    "TestGrantDelegationStagedRevokeMembershipPhantomRestages",
    "TestGrantDelegationStagedRevokeNativeExpiryAfterFoldWait",
    "TestGrantDelegationStagedRevokeNativeExpiryAfterLegacyWait",
    "TestGrantDelegationStagedRevokeOneSlotCompleteOrCancel",
    "TestGroupAdditionPreparedCommandDatabaseNegatives",
    "TestGroupAdditionPreparedCommandGooseRoundTrip",
    "TestGroupCreationDowngradeRequiresExplicitOwnerDeactivation",
    "TestGroupCreationEnrolledPublicOperation",
    "TestGroupCreationGen1SignedGrantAndEffects",
    "TestGroupGen1MetadataDowngradeKeepsRawGuard",
    "TestGroupGen1MetadataGuardAndEnrolledHandler",
    "TestGroupGen1ProtectedMetadataApplyGrantAndImmediateRevoke",
    "TestGroupLifecycleParticipantActualCRUDAndObjectEndpoints",
    "TestHumanAdmissionActualRegistrationVerificationEmailAndRecovery",
    "TestHumanAdmissionCeremonyChainRejectsBypasses",
    "TestHumanAdmissionWholeAttemptCommitRetry",
    "TestInitialAccessLabelApplyIssuesExactAndRevocableOwnerGrant",
    "TestInitialClusterAccessLabelApplyFULLExactAndRevocable",
    "TestInstallationCatalogModuleSeedRolePreparedStrict",
    "TestInviteDecisionAdditionalBindingRequiresGrantForItsOwnObject",
    "TestInviteDecisionGroupAndServiceAccountEditorSources",
    "TestInviteDecisionOptionalOldAuthorityAndCarrierVersion",
    "TestInviteDecisionPostWaitSourceWithdrawal",
    "TestInviteDecisionPublicDoorsPreparedAndStrict",
    "TestInviteDecisionSelfAndNewMembershipDoNotSupplyOldAuthority",
    "TestInviteDecisionTrustedPhaseMismatchStaleClosedAndForeignRepo",
    "TestInviteDecisionTrustedPhaseRestagesAfterActivation",
    "TestInviteFiniteDeadlineRenewalKeepsHeldArtifacts",
    "TestKN664_20_AccountRemovalRacesProjectCreation",
    "TestKN664_36_46_47_RevokedBindingDoesNotHoldThePerson",
    "TestKN664_40_PersonRemovalRacesAccountCreation",
    "TestKN664_41_PersonRemovalRacesAnInvitation",
    "TestLoginMethodRepo_CostClassPrefixRoundTripsThroughTheParser",
    "TestModuleCatalogApplyCostAgainstTenantRoles",
    "TestPreparedRoleAccessLabelSourceSnapshotsUseSignedWriter",
    "TestResourceObjectAbsentExternalGeneration",
    "TestSelectorMoveRulesSQLPreservesUnselectedPaths",
    "TestStagedAccountCreateProtectedApplyAndGrant",
    # Эти пробы не успели начаться в CI 46659710437. Измерили их в отдельном прогоне хвоста PG.
    "TestAuthorityLifecycleMigrationRollbackRequiresAbsentHandoff",
    "TestBindingStageFullSharedProgramMatchesActualMultiEmitterAndTTL",
    "TestSevenCRUDReadinessRejectsEveryRemovedTriggerAndPrivateGrant",
    "TestUserMetadataGen1SignedOperations",
    "TestUserMetadataSignedProtectedOperationCommit",
    "TestUserTokenIssueRPCEnrolledFullWriterCommitsAndRefusesFallback",
    "TestUserTokenIssueRPCEnrolledGen1",
    "TestUserUnblockClosedEnrollment",
    "TestUserUnblockFullSignedEffectSQL",
    "TestUserUnblockGen1Preparation",
    "TestUserUnblockOwnerApplySources",
]
# Переносим только завершённые TOP из c39 part5 / artifact14396800440.
# Первичный go-test-partition-4.json SHA256:
# 641b52e2d050be7562039d954f6805383c6f29cdeb4f4510c40e25d506bb60e9.
# Это точные20 RoleRightsStayNamed и63 GrantDelegation, не prefix selectors:
# будущие имена этих семейств остаются в дополнении.
ab_named_rights = [
    "TestRoleRightsStayNamed_AddMemberAndNewScopeGrantSerialize",
    "TestRoleRightsStayNamed_ESC01_DeleteOnProjectGivesNoGrantAuthority",
    "TestRoleRightsStayNamed_ESC02_DeleteOnAccountGivesNothingBeyondDeletion",
    "TestRoleRightsStayNamed_ESC03_ProjectTierIsNotDerivedFromDeletion",
    "TestRoleRightsStayNamed_ESC04_DeletionOnALeafOpensNoChange",
    "TestRoleRightsStayNamed_ESC05_DeletionStaysDeletion",
    "TestRoleRightsStayNamed_ESC06_WhoMayDeleteAgreesWithCheck",
    "TestRoleRightsStayNamed_ESC10_RulesEditNeedsGrantAuthorityOnItsScope",
    "TestRoleRightsStayNamed_ESC11_NoActiveBindingsNoGrantAuthorityAsked",
    "TestRoleRightsStayNamed_ESC12_NonRulesEditNeedsNoGrantAuthority",
    "TestRoleRightsStayNamed_ESC13_GrantAuthorityOnEveryScope",
    "TestRoleRightsStayNamed_ESC14_RelationStoreOutageRefusesTheEdit",
    "TestRoleRightsStayNamed_ESC20_AddMemberNeedsGrantAuthorityOnTheGroupScope",
    "TestRoleRightsStayNamed_ESC21_GroupWithoutBindingsNeedsNoGrantAuthority",
    "TestRoleRightsStayNamed_ESC22_GrantAuthorityOnEveryGroupScope",
    "TestRoleRightsStayNamed_ESC23_MemberOnlyFromTheGroupAccount",
    "TestRoleRightsStayNamed_ESC24_RemoveMemberNeedsNoGrantAuthority",
    "TestRoleRightsStayNamed_ESC25_RelationStoreOutageRefusesTheAdd",
    "TestRoleRightsStayNamed_ESC30_PriorDeleteTierConvergesWithoutRevocation",
    "TestRoleRightsStayNamed_RulesEditAndNewScopeGrantSerialize"
]
ab_delegations = [
    "TestGrantDelegation_CE01_GrantAuthorityWithoutVDeleteCannotRevokeOrDelete",
    "TestGrantDelegation_CE02_VDeleteQuestionOutageIsUnavailable",
    "TestGrantDelegation_CE03_DelegatePathStaysOutOfExpandAccessAndListByRole",
    "TestGrantDelegation_CE05_EverySubjectOfAMultiSubjectGrantIsChecked",
    "TestGrantDelegation_CE06_DelegatorAuthorityOutageIsUnavailable",
    "TestGrantDelegation_CE09_GrantWriteRechecksTheCapturedDelegation",
    "TestGrantDelegation_CE09_GrantWriteWaitsForAnUncommittedRevoke",
    "TestGrantDelegation_CE10_DelayedProjectionKeepsThePositiveControl",
    "TestGrantDelegation_CE10_DelegationRevokeRemovesEmittedFacts",
    "TestGrantDelegation_CE13_AccountDeleteOutcomeIsUnchangedByADelegation",
    "TestGrantDelegation_CE15_ListCarriesTheDelegationReference",
    "TestGrantDelegation_CE16_DeleteAuditCarriesTheDelegationReference",
    "TestGrantDelegation_D4_GroupHoldingTheDelegateIsRefused",
    "TestGrantDelegation_DoD9_DelegationReadsGoByIndex",
    "TestGrantDelegation_GD01_AccountOwnerCreatesADelegation",
    "TestGrantDelegation_GD02_AccountAdminCreatesADelegation",
    "TestGrantDelegation_GD03_NoGrantAuthorityNoDelegation",
    "TestGrantDelegation_GD04_RequestFormIsCheckedSynchronously",
    "TestGrantDelegation_GD05_FormBeforeAuthorityCompositionAfter",
    "TestGrantDelegation_GD06_RolesAndTypesOfOneModuleNotIAM",
    "TestGrantDelegation_GD07_OneActiveDelegationPerAccountAndDelegate",
    "TestGrantDelegation_GD10_DelegateGrantsAModuleRoleOnAModuleObject",
    "TestGrantDelegation_GD11_GrantBeyondTheDelegationIsRefused",
    "TestGrantDelegation_GD12_TargetTypeAxis",
    "TestGrantDelegation_GD13_DelegateGrantsToAnonymous",
    "TestGrantDelegation_GD14_GrantOnSeveralObjects",
    "TestGrantDelegation_GD15_DelegationGivesNoDataAccess",
    "TestGrantDelegation_GD16_PersonAndGroupOnlyFromTheDelegationAccount",
    "TestGrantDelegation_GD20_DelegatorLostAuthorityDelegateNoLongerGrants",
    "TestGrantDelegation_GD21_DelegateDoesNotDelegateFurther",
    "TestGrantDelegation_GD22_DelegateDoesNotUpdateAGrant",
    "TestGrantDelegation_GD25_DelegateDoesNotTouchProjectsGroupsRolesAccounts",
    "TestGrantDelegation_GD26_DelegationGivesNoModelRelations",
    "TestGrantDelegation_GD30_DelegateRevokesOnlyWhatItsDelegationGranted",
    "TestGrantDelegation_GD31_DelegateCleansUpAfterDelegatorLostAuthority",
    "TestGrantDelegation_GD32_ListenerDoorPassesRevokeAndDeleteButNotUpdate",
    "TestGrantDelegation_GD40_RevokingTheDelegationRevokesWhatItGranted",
    "TestGrantDelegation_GD41_DeletionProtectionDoesNotStopDelegationRevoke",
    "TestGrantDelegation_GD42_DelegateCannotGrantAfterRevoke",
    "TestGrantDelegation_GD43_RepeatedRevokeAndRevokeOfTheAbsent",
    "TestGrantDelegation_GD44_WhoMayRevoke",
    "TestGrantDelegation_GD45_DelegateAccountCannotBeDeletedWhileDelegationActive",
    "TestGrantDelegation_GD45_DeleteFKBackstopRejectsLateDelegation",
    "TestGrantDelegation_GD45_DeleteRacingAnInsertNamesTheDelegation",
    "TestGrantDelegation_GD45_KeyRefusesADelegationToAMissingAccountWithItsText",
    "TestGrantDelegation_GD50_ConcurrentCreatesOfOnePair",
    "TestGrantDelegation_GD51_GrantDuringDelegationRevoke",
    "TestGrantDelegation_GD60_Get",
    "TestGrantDelegation_GD61_ListByAccount",
    "TestGrantDelegation_GD62_GrantCarriesTheDelegationReference",
    "TestGrantDelegation_GD70_EveryStepIsAudited",
    "TestGrantDelegation_GDU01_SingleAxisEffectiveAccess",
    "TestGrantDelegation_GDU02_AllAxesAtomic",
    "TestGrantDelegation_GDU05_SetsBoundsAndNoop",
    # CI 47042098511 и 47053457148: шард 1 завершил GDU07 за 159,05/160,71 с
    # и оборвался на GDU08. Прежняя часть шарда 4 прошла за 1194,737/737,122 с.
    # В CI 46995335200 GDU08 прошёл за 45,91 с.
    "TestGrantDelegation_GDU07_MaskIdentityAndAliases",
    "TestGrantDelegation_GDU08_ActorAuthorityFirst",
    "TestGrantDelegation_GDU09_PublicDoorAndInvalidID",
    "TestGrantDelegation_GDU10_OriginalCreatorRechecked",
    "TestGrantDelegation_GDU11_RevokedAndExpiredBindings",
    "TestGrantDelegation_GDU12_FailureAtomicity",
    "TestGrantDelegation_GDU13_ConcurrentSameAxis",
    "TestGrantDelegation_GDU14_ConcurrentDisjointAndIdentical",
    "TestGrantDelegation_GDU15_GrantAndRevokeOrdering",
    "TestGrantDelegation_GDU16_AuditExactlyOnceOnExpansion",
    "TestGrantDelegation_GDU17_ReplacementWithExplicitGap",
    # CI 46407945865, шард 1: три TOP заняли 358.50 с до таймаута.
    "TestGrantDelegation_GDU03_NarrowingRejected",
    "TestGrantDelegation_GDU04_EmptySelectedAxisRejected",
    "TestGrantDelegation_GDU06_WholeFinalComposition",
]
ab_fb21 = ["TestFullBind_FB21_GroupAdditionChecksTheLastBindingPage"]
ab_clock_plans_and_creator = [
    "TestFullBind_FB31_SourceExpiryAfterHeldWriterClockDoesNotShortenGrant",
    "TestRoleRights_S1P8_ActualGrantReadPlans",
    # Эти 23 TOP прошли за 399.72 с в шарде 5 CI 46394664118 (artifact 15367778650).
    # Дополнение исчерпало 25m на TestUnregistrationLookupUsesIndexes.
    # Шард 14 завершился за 640 с от отбора до выгрузки. Переносим эту группу
    # целиком точными именами, чтобы дать индексной пробе запас в дополнении.
    "TestServiceAccountCreator_DoD8_MaterializationAndTeardownGoByIndex",
    "TestServiceAccountCreator_SAC01_OwnerGrantsTheCreatorRoleToAModuleAccount",
    "TestServiceAccountCreator_SAC02_OnlyAServiceAccountOnlyAnAccountOnlyWhole",
    "TestServiceAccountCreator_SAC03_NoGrantAuthorityNoGrant",
    "TestServiceAccountCreator_SAC10_CreatorCreatesAnAccountWhereHeHoldsTheRole",
    "TestServiceAccountCreator_SAC11_CreatesOnlyWhereHeHoldsTheRole",
    "TestServiceAccountCreator_SAC12_CreatorManagesHisAccountTheWholeCycle",
    "TestServiceAccountCreator_SAC13_ForeignAccountsAreOutOfReach",
    "TestServiceAccountCreator_SAC14_TwoCreatorsDoNotManageEachOthersAccounts",
    "TestServiceAccountCreator_SAC14d_OneGrantTwoSubjectsEachManagesOnlyHisOwn",
    "TestServiceAccountCreator_SAC15_CreatorsListShowsOnlyHisAccounts",
    "TestServiceAccountCreator_SAC16_AccountAdministratorDisposesOfCreatorsAccounts",
    "TestServiceAccountCreator_SAC20_CreatorDoesNotTouchProjectsGroupsRoles",
    "TestServiceAccountCreator_SAC21_CensusCreatorHoldsExactlyOneAccountRight",
    "TestServiceAccountCreator_SAC22_CreationRightGivesNoGrantAuthority",
    "TestServiceAccountCreator_SAC30_RevokeTakesCreationAndManagementKeepsAccountAndKey",
    "TestServiceAccountCreator_SAC31_RegrantReturnsManagementOfEarlierAccounts",
    "TestServiceAccountCreator_SAC32_SecondLiveGrantHoldsCreationAndManagement",
    "TestServiceAccountCreator_SAC33_DeleteAndExpiryTakeCreationAndManagement",
    "TestServiceAccountCreator_SAC34_RaceCreateAgainstRevoke",
    "TestServiceAccountCreator_SAC35_RaceCreateAgainstNewGrant",
    "TestServiceAccountCreator_SAC40_TenantRoleNamesNoCreateAndNoCreatorSelector",
    "TestServiceAccountCreator_SAC41_CreatorRoleIsVisibleWhole",
]
# kaname#1153, CI 45315596389, шард 3, artifact 14886752537, checkout 17f2f8f8:
# 55 самых долгих завершившихся TOP заняли 809.36 с из 1500.09 с до таймаута.
# На зелёном прогоне 45282288758, artifact 14872085787, те же TOP заняли
# 605.22 с, остальные — 624.05 с. Резервы 850/900 с — плановые.
migration_heavy = [
    # CI 46407945865, шард 13: 12 TOP PASS за 307.13 с переносятся в шард 3.
    "TestBAT1_19_LawfulSecretRowInsertsAndUnlawfulOnesAreRefusedByTheDatabase",
    "TestBAT1_24_DuplicateSecretHashIsRefusedAsABackstop",
    "TestHumanSessionSchema_KN_SER_06_TheBaseAcceptsTheForcedExitAndStillRefusesForeignWords",
    "TestIntegration_AWI06_UnblockWithoutAWayInIsNotCommitted",
    "TestIntegration_AWI07_RemovingThePersonIsCommitted",
    "TestIntegration_AddressVerificationIsBoundToTheValue",
    "TestIntegration_ClientAuthMethodVocabularyIsClosed",
    "TestIntegration_ClientSecretVerifierLeavesPlannerStatistics",
    "TestIntegration_KeyHandleCommentNamesBothGenerations",
    "TestIntegration_LoginMethodBelongsToAPersonAndLeavesWithHim",
    "TestIntegration_SecondMembershipOfAPersonWhoNeverLoggedInStaysPending",
    "TestIntegration_ThePendingMembershipPredicateCanSeeAViolation",
    "TestAccessBindingPairInSet_ConcurrentPairMoveAndRowRemovalKeepThePairInTheSet",
    "TestAccessBindingPairInSet_InsertWithAForeignPairIsRefusedAtCommit",
    "TestAccessBindingPairInSet_PairMovesOnlyInsideTheSet",
    "TestAccessBindingPairInSet_PairRowIsNotRemoved",
    "TestAccessBindingPairInSet_WritePathCostIsMeasured",
    "TestAccessBindingSubjectSet_BindingWithoutSetIsRefusedAtCommit",
    "TestAccessBindingSubjectSet_ConcurrentRemovalsLeaveOneRow",
    "TestAccessBindingSubjectSet_LastSetRowIsNotRemoved",
    "TestAccessBindingSubjectSet_RemovingTheBindingCascades",
    "TestAccessBindingTargetForm_HeadRefusesTheFormOutsideTheContract",
    "TestClusterAnchor_AdminKeepsAccessAcrossTheRename",
    "TestClusterAnchor_InterruptedRenameIsNotHalfDone",
    "TestClusterAnchor_OutsiderStaysDeniedAcrossTheRename",
    "TestClusterAnchor_RelationsMoveWithTheAnchorAndAreCounted",
    "TestClusterAnchor_ResidueIsZeroAfterTheRename",
    "TestClusterAnchor_RestoreGivesTheAdminAccessBack",
    "TestCredentialCeilingAnchor_CarrierIsNamedTheSameEverywhere",
    "TestCredentialCeilingAnchor_TablesAndChargersExist",
    "TestIntegration_AttachingALoginMethodWritesNothingToThePerson",
    "TestIntegration_ContractNamesOnlyLiveSchemaMachinery",
    "TestIntegration_EveryProducedNotifyChannelIsNamedByAConsumer",
    "TestIntegration_IamChainNeverBringsBackTheSubscriptionCursorTable",
    "TestIntegration_IamDropsAreMeasured",
    "TestIntegration_LINE_A_1_28_IssuanceRacingRevocationLeavesNoLiveToken",
    "TestIntegration_LoginMethodRollbackDoesNotRaceItsWriter",
    "TestIntegration_MirrorLeavingRefusesWhileAMirrorOrLegacyRowLies",
    "TestIntegration_ProducedChannelWithoutAConsumerIsFound",
    "TestIntegration_RefreshTokenRotationIsOneStatement",
    "TestIntegration_RoleCompositionIsObservableThroughTheRoleRow",
    "TestIntegration_RoleOwnerModuleLivenessKeyHoldsBothDirections",
    "TestIntegration_RoleSubtableEmissionWouldStormOnEveryBoot",
    "TestIntegration_StandFormRowGetsInByTheProductPathAfterTransfer",
    "TestIntegration_TheGuardAgainstOrphanedGrantsIsTheSubjectRef",
    "TestIntegration_UnknownDottedTypeIsRefusedByTheSchemaNotMeasuredQuietly",
    "TestLimitDropRefusal_EmptyTableIsNotRefused",
    "TestLimitDropRefusal_NamesTheExportProcedureBeforeDestruction",
    "TestObjectProjectBindingDown_ConcurrentWriter",
    "TestRegistrationCatalogFence_DifferentTypesAndInvalidSecondCall",
    "TestRegistrationCatalogFence_DownUpAndFullXid",
    "TestRegistrationCatalogFence_PhysicalWrites",
    "TestRegistrationCatalogFence_RawEdgeAllCatalogRows",
    "TestRegistrationCatalogFence_SavepointsAndReuse",
    "TestRegistrationCatalogWitness_EveryMintPhysicallyFences",
    "TestRegistrationCatalogWitness_IdentityAndCardinality",
    "TestRegistrationCatalogWitness_MetadataCannotGrantAuthority",
    "TestRegistrationCatalogWitness_RejectsWrongKeyAndTruncate",
    "TestRegistrationRawUpdateVersusFirstBinding",
    "TestRegistrationRepeatableRead_CatalogGateHasNoSemanticEffects",
    "TestRegistrationRepeatableRead_EdgeAfterBinding",
    "TestRegistrationRepeatableRead_FirstBindingAfterEdge",
    "TestRegistrationRepeatableRead_MovedRawEdgeUpdate",
    "TestReview983_RawEdgeVersusFirstBinding",
]
migration_additional = [
    # CI 46407945865, шард 13: 38 TOP PASS за 1078.70 с до таймаута.
    "TestAccessBindingPairInSet_MigrationJudgesLyingRows",
    "TestAccessLabelOrdinaryRuleLayoutKeepsTypedApplySeparate",
    "TestBAT1_19_ServiceAccountKindsHoldTheirShape",
    "TestBAT1_20_UpdatesThatBreakTheSecretShapeAreRefused",
    "TestBindingGenerationDeletionDownPreservesOutstandingWitness",
    "TestCredRcl29_CeilingDefaultsInTheTreeAreTheRevisedOnes",
    "TestCredRcl29_TheRevisedCeilingIsTheOneThatChargingUses",
    "TestCredentialCeilingSeed_APrincipalWithoutCredentialsStartsAtZero",
    "TestHumanSessionSchema_KN_SER_07_DomainListAndTheBaseAgreeBothWays",
    "TestIntegration_AWI01_ActiveWithoutAWayInIsNotCommitted",
    "TestIntegration_AWI04_LastPasswordOfActiveCannotBeRemoved",
    "TestIntegration_AWI05_OpenPathCannotBeClosedWithoutAFirstPassword",
    "TestIntegration_AccessTokenFormsAreClosed",
    "TestIntegration_AccessTokenOutlivesItsRemovedFamily",
    "TestIntegration_AuthorizationCodeContextCannotDivergeFromItsFamily",
    "TestIntegration_AuthorizationCodeRedemptionIsOneStatement",
    "TestIntegration_AuthorizationCodeVocabulariesAreClosed",
    "TestIntegration_ChildOfARevokedFamilyIsRefusedByItsLiveKey",
    "TestIntegration_ClientSecretVerifierTakesThePasswordProducersValue",
    "TestIntegration_ClientWithoutSecretIsLegalAndItsStampAgrees",
    "TestIntegration_CodeIsNeverIssuedToAClientWithoutAMethod",
    "TestIntegration_ConsentTableLeavesTheSchema",
    "TestIntegration_ConsentWithdrawnLeavesTheRevocationVocabulary",
    "TestIntegration_EveryClientDeclaresHowItAuthenticates",
    "TestIntegration_GlobalUniquenessHoldsAfterMigration",
    "TestIntegration_IssuedContextSurvivesAnUpdateOfItsFamily",
    "TestIntegration_LINE_A_1_28_AccessTokenIsIssuedIntoALiveFamilyOnly",
    "TestIntegration_LoginMethodIsARowNotAColumn",
    "TestIntegration_LoginMethodIsKeyedByPersonID",
    "TestIntegration_LoginMethodIsUniquePerPersonAndKind",
    "TestIntegration_LoginMethodRefusesAnEmptyMaterial",
    "TestIntegration_MirrorKeepsMembershipsItDidNotCreate",
    "TestIntegration_RevocationVocabularyAgreesWithTheDomain",
    "TestIntegration_SecondMembershipOfAPersonWhoLoggedInIsNotLeftPending",
    "TestIntegration_SecretVerifierLivesOnlyOnASecretClient",
    "TestIntegration_TheIdentityScopeChainNamesExactlyTheAccountsOfItsMemberships",
    "TestRoleRightsStayNamed_ESC32_ForeignAccountGroupMemberSurvivesTheRollForward",
    "TestTokenFamilySchema_KN_FRV_07_TheBaseAcceptsTheVocabularyAndRefusesTheRest",
]
# CI 46643812721, артефакт 15489091282: шард 3 за 1334.85 с прошёл
# 57 TOP и исчерпал 25 минут на истории регистрации. Две завершённые пробы
# ниже заняли 138.75 с. Шард 16 завершил часть PG за 631.792 с и получает
# эти три TOP отдельным вызовом с прежним пределом на пакет.
migration_history = [
    "TestA197_06_ExistingWindowsAreCarriedOverWithoutReset",
    "TestMRW18_DeliveryStillJoiningTheRetiredGroupGetsANamedRefusal",
    "TestRegistrationLineages_ProductMigratorReconcilesBothHistories",
]
# CI 49430950143: дополнение migrations в шарде 13 исчерпало предел пакета.
# Эти 13 проб прошли за 412.55 с. Переносим их в уже запущенную часть
# migrations шарда 2 и исключаем из дополнения. Пределы прежние.
migration_system_class = [
    "TestSystemClass_CE21_MoveFollowsARenamedClusterAnchor",
    "TestSystemClass_ClassReadsOnlyCheckRoundTrips",
    "TestSystemClass_DownLiftsTheWildcardChecksBeforeTheWildcardReturns",
    "TestSystemClass_EmittedTuplesRefuseTheWildcardSubject",
    "TestSystemClass_JournalProjectionAdmitsAClassOnlyOnReads",
    "TestSystemClass_JournalProjectionRefusesTheWildcardSubject",
    "TestSystemClass_RelationFactAdmitsAClassOnlyOnReads",
    "TestSystemClass_RelationFactRefusesTheWildcardSubject",
    "TestSystemClass_SC40_SystemGrantMovedToAuthenticated",
    "TestSystemClass_SC42_PublicRepositoryUnchangedAcrossTheMove",
    "TestSystemClass_SC43_WildcardSubjectIsGone",
    "TestSystemClass_SC44_MoveMigrationIsRepeatable",
    "TestSystemClass_SD8291_OldWriterUnpublishAfterMove",
]
migrator_cli_history = [
    "TestRegistrationMigrator_AccountWriterHistoryIsIrreversible",
    "TestRegistrationMigrator_ChangedValidatorStillRefusesReconciliation",
    "TestRegistrationMigrator_CreatorDataCannotBeDiscarded",
    "TestRegistrationMigrator_DefaultRepeatableReadRefusesBeforeAnyDown",
    "TestRegistrationMigrator_OriginFlagsAreBoundToOriginalDefinitions",
    "TestRegistrationMigrator_OriginalLineageDownUpRoundTrips",
    "TestRegistrationMigrator_PhasedUpStillRefusesUnconsumedLimit",
    "TestRegistrationMigrator_PreservesExistingWriterPolicy",
    "TestRegistrationMigrator_RepeatableReadRefusesBeforeHistoricalDown",
    "TestRegistrationMigrator_RollbackWaitsForWriterThenJudgesCommittedPolicy",
    "TestRegistrationMigrator_UnknownOriginRefusesBeforeAnyDown",
    "TestRegistrationMigrator_UnrelatedPlainRoleSurvivesCreatorDown",
]
def pattern(names):
    if not names or len(names) != len(set(names)) or any(re.fullmatch(r"Test[A-Za-z0-9_]+", n) is None for n in names):
        raise SystemExit("непустые точные имена TOP обязательны")
    return "^(" + "|".join(sorted(names)) + ")$"
pg_parts = (pg_heavy, pg_expiry, pg_long_tail, pg_additional, pg_rebalanced_to_named_rights, pg_rebalanced_to_fb21)
for groups in (
    (ab_core, ab_named_rights, ab_fb21, ab_delegations, ab_clock_plans_and_creator),
    pg_parts,
    (migration_heavy, migration_additional, migration_history, migration_system_class),
):
    union = [name for group in groups for name in group]
    if len(union) != len(set(union)):
        raise SystemExit("части пересекаются по TOP")
ab_union = pattern(ab_core + ab_named_rights + ab_fb21 + ab_delegations + ab_clock_plans_and_creator)
ab_named_rights_filter = pattern(ab_named_rights)
ab_fb21_filter = pattern(ab_fb21)
ab_clock_plans_and_creator_filter = pattern(ab_clock_plans_and_creator)
pg_expiry_filter = pattern(pg_expiry)
pg_additional_filter = pattern(pg_additional)
pg_union = pattern([name for group in pg_parts for name in group])
migration_filter = pattern(migration_heavy)
migration_additional_filter = pattern(migration_additional)
migration_history_filter = pattern(migration_history + migration_system_class)
migration_union = pattern(migration_heavy + migration_additional + migration_history + migration_system_class)
migrator_cli_history_filter = pattern(migrator_cli_history)
# Плановые резервы LPT ниже не являются временем успешного прогона частей.
# c39: AB core1139.09 с завершился RED; FB21 package819.668 с PASS.
# Переносимые20 TOP PASS =258.75 с,63 TOP PASS =622.72 с.
# FB31 package325.426 с PASS; отдельный S1P8 =183.33 с.
# kaname#1043, CI 46333586723: делегирование прошло за 845.27 с, FB31 за 365.10 с.
# S1P8 оборван на посеве через 289.56 с. FB31 и S1P8 выделены в шард 14.
# В том же CI целое задание 11 исчерпало 30 минут внутри cmd/migrator.
# Его пробы истории прошли 661.76 с до прерывания, оставшиеся пробы прошли за
# 281.01 с. Историю выносим отдельно, прежний вес оставляем для раскладки
# остальных пакетов в дополнении. 1200 с для истории — плановый резерв.
# Дополнение: прежний PASS prefix472.71 + tail139 PASS509.75 =982.46 с.
# Tail150 на R4 завершился139 PASS/11 FAIL: успешная цена11 пока неизвестна.
# Предел 25m общий для частей, резервы оставляют запас для обычных пакетов.
# CI 46407945865: PG heavy PASS 1128.91 с, expiry PASS 861.66 с,
# long_tail PASS 402.74 с до переноса. Резервы учитывают новый состав
# и оставляют запас для задания с обычными пакетами.
# CI 46433342976, шард 2, артефакт 15389149494. FB21 прошёл за 948.12 с.
# Из 21 выбранной пробы AB успели пройти 15 до отмены задания на отметке 30 мин.
parts = {
    0: (ab, "run", pattern(ab_core), 1200),
    ab_named_rights_shard: (ab, "run", ab_named_rights_filter, 950),
    2: (migration, "run", migration_filter, 1220),
    3: (ab, "run", pattern(ab_delegations), 1300),
    4: (ab, "skip", ab_union, 1150),
    5: (pg, "run", pattern(pg_heavy), 1300),
    pg_expiry_shard: (pg, "run", pg_expiry_filter, 1250),
    pg_remainder_shard: (pg, "skip", pg_union, 1200),
    migrator_cli_tail_shard: (migrator_cli, "skip", migrator_cli_history_filter, 300),
    pg_long_tail_shard: (pg, "run", pattern(pg_long_tail), 1205),
    12: (migration, "skip", migration_union, 900),
    ab_clock_plans_and_creator_shard: (ab, "run", ab_clock_plans_and_creator_filter, 1300),
    migrator_cli_history_shard: (migrator_cli, "run", migrator_cli_history_filter, 1200),
    pg_additional_shard: (pg, "run", pg_additional_filter, 1020),
    16: (migration, "run", migration_additional_filter, 1080),
    ab_fb21_shard: (ab, "run", ab_fb21_filter, 950),
}
loads = {index: 0 for index in shards}
for index, (_, _, _, reserve) in parts.items():
    loads[index] = reserve
# CI 46836316185: PG прошёл за 1131 с, история миграций оборвалась на 30-й минуте.
# В шарде именованных прав весь шаг занял 1009 с; успешная история ранее прошла за 404 с.
loads[ab_named_rights_shard] += 450
# Ведомость владельцев сохраняет исторический вес пакета; для специальных
# частей LPT использует только резервы выше, а не повторно этот полный вес.
owners = [
    (0, weights.get(ab, default_weight), ab),
    (5, weights.get(pg, default_weight), pg),
    (2, weights.get(migration, default_weight), migration),
    (migrator_cli_tail_shard, weights.get(migrator_cli, default_weight), migrator_cli),
]
partitioned = {ab, pg, migration, migrator_cli}
for package in sorted(set(selected) - partitioned, key=lambda p: (-weights.get(p, default_weight), p)):
    if package not in weights:
        print(f"вес не замерен, взят по умолчанию {default_weight} с: {package}", file=sys.stderr)
    index = min((i for i in shards if i not in dedicated_shards), key=lambda i: (loads[i], i))
    weight = weights.get(package, default_weight)
    owners.append((index, weight, package))
    loads[index] += weight
# CI 46947665044: обычные пакеты заняли 254 с до дополнения PG. Оно
# прошло 1958 TOP без отказов, пока задание не прервал общий предел.
# Шарды 1 и 12 уже запускают обычные пакеты. Переносим только соседей
# дополнения после LPT, сохраняя владельцев остальных пакетов.
# В двух попытках шард сроков PG исчерпал общий предел после обычных пакетов.
# Переносим их в шарды 1 и 10 после перераспределения соседей дополнения PG.
for donor, recipients in ((pg_remainder_shard, (0, pg_long_tail_shard)), (pg_expiry_shard, (0, 9))):
    for position, (index, weight, package) in enumerate(owners):
        if index != donor or package in partitioned:
            continue
        recipient = min(recipients, key=lambda i: (loads[i], i))
        owners[position] = (recipient, weight, package)
        loads[donor] -= weight
        loads[recipient] += weight
# CI 49790638623: шард 5 исчерпал 30 минут на AccessBinding после deploy.
# CI 49803658845: шард 6 исчерпал 30 минут на PG после deploy (298.805 с).
# CI 49948631616, артефакт 17071095554. В шарде 5 четыре обычных
# пакета заняли 275 с без сборки, затем дополнение AccessBinding заняло
# 1280 с. Задание отменилось на 30-й минуте. Шарды 9–11 заняли 1703, 1608
# и 1739 с, шард 19 с deploy — 348 с. Перенос после LPT сохраняет
# прежний план для 18 шардов и все фильтры разделённых пакетов.
internal = "github.com/PRO-Robotech/kaname/internal/"
api = internal + "apps/kaname/api/"
deploy_group = {deploy}
owner_moves = {(9, deploy): 5}
if deploy_shard in shards:
    for source, packages in (
        (4, (api + "internal_iam", internal + "authzguard", api + "readauthz", internal + "repo/kaname/pg/fga_outbox")),
        (8, (internal + "subscriptionjournal",)),
        (9, (api + "registration", api + "cluster", internal + "observability/metrics")),
        (10, (api + "humansession",)),
    ):
        for package in packages:
            owner_moves[source, package] = deploy_shard
for position, (index, weight, package) in enumerate(owners):
    recipient = owner_moves.get((index, package))
    if deploy_shard in shards and package == deploy:
        recipient = deploy_shard
    if recipient is None:
        continue
    if recipient == deploy_shard:
        deploy_group.add(package)
    owners[position] = (recipient, weight, package)
    loads[index] -= weight
    loads[recipient] += weight
rows = [(index, package, "all", "-") for index, _, package in owners if package not in partitioned]
rows += [(index, package, mode, regex) for index, (package, mode, regex, _) in parts.items()]
migration_history_unit = (ab_named_rights_shard, migration, "run", migration_history_filter)
pg_named_rights_unit = (ab_named_rights_shard, pg, "run", pattern(pg_rebalanced_to_named_rights))
pg_fb21_unit = (ab_fb21_shard, pg, "run", pattern(pg_rebalanced_to_fb21))
rows.extend((migration_history_unit, pg_named_rights_unit, pg_fb21_unit))
# Переносим измеренный вес PG после раскладки, чтобы сохранить владельцев
# обычных пакетов.
for index, weight in ((ab_named_rights_shard, 288), (ab_fb21_shard, 173)):
    loads[index] += weight
    loads[pg_long_tail_shard] -= weight
loads[ab_fb21_shard] += 218
loads[pg_remainder_shard] -= 218
# Независимая проверка матрицы: владельцы и единицы исполнения различаются.
if collections.Counter(package for _, _, package in owners) != collections.Counter(selected):
    raise SystemExit("потерян или повторён владелец пакета")
owner_shards = {package: index for index, _, package in owners}
if {package: owner_shards[package] for package in partitioned} != {
    ab: 0, pg: 5, migration: 2, migrator_cli: migrator_cli_tail_shard,
}:
    raise SystemExit("неверный исходный владелец разделённого пакета")
if any(index not in shards for index, _, _ in owners):
    raise SystemExit("неизвестный шард владельца")
expected = [(index, package, "all", "-") for index, _, package in owners if package not in partitioned]
expected += [(index, package, mode, regex) for index, (package, mode, regex, _) in parts.items()]
expected.extend((migration_history_unit, pg_named_rights_unit, pg_fb21_unit))
if collections.Counter(rows) != collections.Counter(expected) or len(rows) != len(selected) + 15:
    raise SystemExit("потеря, повтор или чужой фильтр единицы исполнения")
if deploy_shard in shards:
    actual = [row for row in rows if row[0] == deploy_shard or row[1] in deploy_group]
    required = [(deploy_shard, package, "all", "-") for package in deploy_group]
    if collections.Counter(actual) != collections.Counter(required):
        raise SystemExit("шард deploy требует точный набор целых пакетов")
migration_units = [row for row in rows if row[0] in migration_shards or row[1] == migration]
if collections.Counter(migration_units) != collections.Counter([
    (2, migration, "run", migration_filter),
    (12, migration, "skip", migration_union),
    (16, migration, "run", migration_additional_filter),
    migration_history_unit,
]):
    raise SystemExit("migrations требует три точные части и их дополнение")
if [row for row in rows if row[0] == pg_additional_shard] != [
    (pg_additional_shard, pg, "run", pg_additional_filter),
]:
    raise SystemExit("дополнительный шард PG требует точную часть PG")
if [row for row in rows if row[0] == pg_expiry_shard] != [
    (pg_expiry_shard, pg, "run", pg_expiry_filter),
]:
    raise SystemExit("шард сроков PG выполняет только свою точную часть PG")
if [row for row in rows if row[0] == pg_remainder_shard] != [
    (pg_remainder_shard, pg, "skip", pg_union),
]:
    raise SystemExit("шард дополнения PG выполняет только полный хвост PG")
if [row for row in rows if row[0] == ab_named_rights_shard] != [
    (ab_named_rights_shard, ab, "run", ab_named_rights_filter),
    migration_history_unit,
    pg_named_rights_unit,
]:
    raise SystemExit("шард именованных прав требует точные части AccessBinding, миграций и PG")
if [row for row in rows if row[0] == ab_clock_plans_and_creator_shard] != [
    (ab_clock_plans_and_creator_shard, ab, "run", ab_clock_plans_and_creator_filter),
]:
    raise SystemExit("FB31, S1P8 и пробы ServiceAccountCreator требуют отдельный шард с точным выбором")
if [row for row in rows if row[0] == ab_fb21_shard] != [
    (ab_fb21_shard, ab, "run", ab_fb21_filter),
    pg_fb21_unit,
]:
    raise SystemExit("шард FB21 требует точные части AccessBinding и PG")
migrator_cli_units = [row for row in rows if row[0] == migrator_cli_history_shard or row[1] == migrator_cli]
if collections.Counter(migrator_cli_units) != collections.Counter([
    (migrator_cli_tail_shard, migrator_cli, "skip", migrator_cli_history_filter),
    (migrator_cli_history_shard, migrator_cli, "run", migrator_cli_history_filter),
]):
    raise SystemExit("cmd/migrator требует точный выбор истории и его дополнение")
if any(not any(index == i for index, _, _, _ in rows) for i in shards):
    raise SystemExit("пустой шард исполнения")
# kaname#1047. Замеры 50483228740 и 50493555310, индексы с нуля.
# Сначала проверяем исходный план. Переносим только полные пакеты и точные
# имена уже измеренных тестов. У каждого пакета остаётся одно дополнение
# для всех будущих тестов. Пределы Go и задания не меняются.
if total == 24:
    shards = range(total)
    loads.update(dict.fromkeys(range(19, total), 0))
    named = {(i, p): set(rx[2:-2].split("|")) for i, p, mode, rx in rows if mode == "run"}
    tails = {p: i for i, p, mode, _ in rows if mode == "skip"}
    original = {p: set(rx[2:-2].split("|")) for _, p, mode, rx in rows if mode == "skip"}

    def move(source, dest, pkg, seconds, names=None):
        origin = named.get((source, pkg))
        if names is None:
            names = sorted(origin or [])
        pattern(names)
        if source == tails[pkg]:
            if original[pkg].intersection(names):
                raise SystemExit("проба уже имеет именованного владельца")
        elif origin is None or not origin.issuperset(names):
            raise SystemExit("перенос отсутствующего теста")
        else:
            origin.difference_update(names)
            if not origin:
                del named[source, pkg]
        group = named.setdefault((dest, pkg), set())
        if group.intersection(names):
            raise SystemExit("повторный перенос теста")
        group.update(names)
        loads[source] -= seconds
        loads[dest] += seconds

    # Во втором задании остаются только миграции. Раньше три пакета подряд
    # исчерпывали 30 минут. Объединяем вызовы одного пакета у получателя.
    move(1, 13, ab, 216)
    move(1, 19, pg, 184)
    move(17, 19, pg, 351)
    move(16, 2, migration, 257, [
        "TestAccessBindingPairInSet_MigrationJudgesLyingRows",
        "TestCredRcl29_TheRevisedCeilingIsTheOneThatChargingUses",
        "TestIntegration_AccessTokenFormsAreClosed",
        "TestIntegration_AuthorizationCodeRedemptionIsOneStatement",
        "TestIntegration_IssuedContextSurvivesAnUpdateOfItsFamily",
        "TestTokenFamilySchema_KN_FRV_07_TheBaseAcceptsTheVocabularyAndRefusesTheRest",
    ])
    # В прогоне 50567795310 индексы 0 и 1 заняли 1385 и 1370 с.
    # На 22 и 23 добавляем только вызовы уже назначенных пакетов.
    move(0, 22, ab, 110, [
        "TestFullBind_FB05_BindBelongsToTheActingSubject",
        "TestFullBind_FB15_CreateUnusedRoleRequiresDefinitionCoverage",
    ])
    move(12, 23, migration, 96, [
        "TestStockSystemAccountClusterFact",
    ])
    move(4, 3, ab, 264, [
        "TestAccountDelete_RevokingOwnershipRemovesDerivedAdmin_OnTheForm",
        "TestClassGrantsOnContainers_SC78_ModuleWithKeyRefusesAClassGrantOnAnUndeclaredType",
        "TestFreshRoleCutoverRefusalPreservesExistingCanonicalBinding",
        "TestPermanentProject_PB24_OtherProjectInTheChainIsRefused",
        "TestSystemRoleIDs_SRCI01b_WithoutTheMigrationExactlyTheTwoAreMalformed",
        "TestSystemRoleIDs_SRCI03_RoleIsReadByTheNewID",
        "TestURG28_TwoParallelUnregistrationsOfOneTarget",
        "TestUnregisterDescendantsVsObjectPass_ConcurrentNoDeadlock",
        "TestUnregistrationLookupUsesIndexes",
    ])
    move(5, 19, pg, 155, [
        "TestBindingExpiryChildPreflightLastPageCancellation",
        "TestBindingWithdrawalLastPageRollbackAndHeldFold",
    ])
    move(6, 19, pg, 193, [
        "TestBindingMetadataMutationPreflightWait",
        "TestResourcePublicCutoverUpgradesActiveFullRegistryPredecessor",
        "TestResourcePublicCutoverUpgradesExisting1200",
    ])
    move(15, 19, pg, 125, [
        "TestAccessLabelStorageMigrationRoundTripKeepsAuthorityClosure",
        "TestInviteFiniteDeadlineRenewalKeepsHeldArtifacts",
    ])
    # В прогоне 50747335812 индекс 7 занял 1346 с, индекс 15 занял 986 с.
    # Для kaname#1061 учитываем 55 с сверх общей подготовки PostgreSQL с -race.
    # В старом весе остатка их ещё нет. Сохраняем один запуск пакета.
    move(pg_remainder_shard, pg_additional_shard, pg, 0, [
        "TestAccountSuspensionAndRemoval",
        "TestAccountSuspensionCommands",
        "TestAccountSuspensionConcurrentRetryAndRollback",
        "TestAccountSuspensionDecisionsOnPrimary",
        "TestAccountSuspensionEarlierOperations",
        "TestAccountSuspensionFullControl",
        "TestAccountSuspensionIsolatesSignedWriters",
        "TestAccountSuspensionMigrations",
        "TestAccountSuspensionOperatorAuthority",
        "TestAccountSuspensionOperatorSeatPrivileges",
        "TestAccountSuspensionOperatorWaitsForRevoke",
        "TestAccountSuspensionResourceRegistration",
        "TestAccountSuspensionStatus",
        "TestAccountSuspensionStorage",
        "TestAccountSuspensionTransitionOverlapsOperation",
        "TestAccountSuspensionVisiblePages",
    ])
    loads[pg_additional_shard] += 55
    # В том же прогоне проверки регистрации заняли 39,47 и 2,79 с.
    # Оба сценария теперь проверяют приостановку через обработчики Kaname.
    move(pg_remainder_shard, pg_additional_shard, pg, 42, [
        "TestIORIRegistrationPrimaryLifecycle",
        "TestModuleRegistrationListRequiresCurrentWriterAndLiveScope",
    ])
    move(7, 20, pg, 455, [
        "Test865_06_RaceOfTwoRevisionsEndsOnTheNewer",
        "Test865_31_RaceOfTwoContentsUnderOneRevision",
        "TestBindingAuthorizationModeCannotMutateAndMutationCannotOmitSelectedEffects",
        "TestBindingStageFullZeroCoordinateCaptureKeepsExactNoEffects",
        "TestBindingStageLocalSnapshotWaitsForConflictingWriter",
        "TestEnrolledPersonalBootstrapRejectsCatalogViewerDrift",
        "TestEnrolledSAKeyIssueRequiresExactHeldApplyAccessLabel",
        "TestEnrolledSAKeyIssueRequiresHeldGrantForForeignRegistry",
        "TestFullMetadataConcurrentMatchingCarrierRechecksAfterWait",
        "TestFullMetadataLocalRenameAndDescriptionCommitBesideForeignInsert",
        "TestFullProjectCreatePublicClusterHeldGrant",
        "TestFullProjectProtectedUpdateRechecksApplyAfterWait",
        "TestFullResetSecondFactorCustody",
        "TestFullServiceAccountEnableRejectsUnexplainedStandingFact",
        "TestFullServiceAccountEnableRequiresAuthorityForActiveGrantDelegation",
        "TestFullServiceAccountEnableRequiresGrantForHeldBinding",
        "TestFullServiceAccountEnableRequiresGrantForRegisteredOwner",
        "TestFullServiceAccountStateRestagesCommittedConcurrentChanges",
        "TestGen1ResourceUnregisterCascadeChainsRoleReceipts",
        "TestGen1ResourceUnregisterConsumesOrderedRoleReceipt",
        "TestGen1UnregisterRoleWithdrawalReceipt",
        "TestGrantDelegationRevokeRetriesWithReservedFullPolicyCensus",
        "TestGroupProtectedMetadataCommitsExactOutputsThroughAPI",
        "TestIamExt_Migrations_6_1_RoundTripDownUp",
        "TestIntegration_AWI_06_UnblockWithoutAWayInIsRefused",
        "TestInviteDecisionFullDuplicateProjectGrantCannotRenewPendingInvite",
        "TestLedgerCoordinate_ConcurrentForwardAndFullPassKeepTheOtherCoordinate",
        "TestLoginVerifierCustodyApprovalInjection",
        "TestLoginVerifierInvitePreflightApprovedLock",
        "TestMRW01_CleanInstallSeedsTheGroupAndItsGrant",
        "TestMRW03_GrantSeededUnderThePreviousAnchorIsAdoptedNotRefused",
        "TestMRW04_OwnGroupIsSeededBeforeTheDeliveredJoin",
        "TestMRW05_StandaloneInstallSeedsTheGroupWithoutDelivery",
        "TestMRW14_RoleGrantIsAdoptedByItsNaturalKey",
        "TestMRW19_MissingGrantIsSeededByTheApplier",
        "TestMRW20_GroupRecipientSubjectCarriesTheMembershipSigil",
        "TestMRW23_MissingGroupIsSeededByTheApplier",
        "TestMetadataOwnerRetentionCertificateFromHeldSources",
        "TestModuleSeedExecutionPublishedCatalogProjection",
        "TestNativeDeleteSecurityIncompleteCommandsCannotCommit",
        "TestOrphanMirrorSweepProtectedStartupNeedsOwnerRepair",
        "TestOwnInteractiveClientSecretIsStrongAndUnreserved",
        "TestPersonalBootstrapDecisionBoundToTransaction",
        "TestPolicyCarrierDeferredFullSetBudget",
        "TestProjectCreateGen1SignedPublicHeldGrant",
        "TestReconcileCompatibilityEntryAcquiresAdmissionAndFailsClosed",
        "TestReconcileNativeDelete_PublicExpiry",
        "TestReconcileRegistryRemovalGen1UsesExactActiveClaims",
        "TestResetSecondFactorOwnerEffect",
        "TestResetSecondFactorOwnerPreflight",
        "TestResourceParticipantCommandViewRequiresEntry",
        "TestResourcePublicEntryCutoverActualCases",
        "TestResourcePublicRunInstallationRevokedWhileWaiting",
        "TestResourcePublicRunMemberStatementDoesNotAuthorizeForeignRow",
        "TestResourcePublicRunOneConnectionCancellationAndObjectRoutes",
        "TestResourceRetainedScopeRequiresPreparedOrExactStagedGlobal",
        "TestRoleActorLoginFiniteGrantsAndRoleRoutes",
        "TestRoleCreateHeldAccountAncestorGrant",
        "TestRoleFullInitialOwnAccessLabelsRequireExactApply",
        "TestRoleGen1InitialOwnAccessLabelsRequireExactApply",
        "TestRoleSelectorMoveActiveNoCopyMemberWitness",
        "TestRoleSelectorMoveBindingNewKeepsRecipientsAndRejectsChangedCensus",
        "TestRoleSelectorMovePendingSourcesAreBoundToDecision",
        "TestRoleSelectorMoveUpdateCommitsPendingNoCopy",
        "TestRoleSelectorMoveUpdatePreservesActiveNoCopy",
        "TestRoleSelectorMoveUpdatePreservesActiveSelectedPairs",
        "TestRoleWithdrawalCostAgainstModuleRoles",
        "TestServiceAccountCreationEnrolledCreator",
        "TestSevenCRUDAccountCreateBothIDOriginsHaveCompleteOwnerImage",
        "TestSignedFullReconcilePairWaitsForAdmissionAndCommits",
        "TestSignedRegistryObjectRemovalOnly",
        "TestSysRoleSel_04_Idempotent_SelfHeal",
        "TestUserChildRuntimeCapacityLastSlotSerializesAndIsolatesParents",
        "TestUserChildRuntimeModuleReplacementRejectsHumanAndStaleUnregister",
        "TestUserChildRuntimeParentAvailabilityUniformRefusal",
        "TestUserChildRuntimeParentUnregisterCascadePrewaitAndReceiptRetention",
        "TestUserChildRuntimeRunnerFullCommitReplayAndUniformRefusal",
        "TestUserUnblockGen1SignedEffectSQL",
    ])
    # 50538930264, номера с нуля. На 3 и 13 ушло 1434 и 1528 с,
    # на 19 — 1576 с. На FB21 в этих замерах ушло 555–863 с.
    # Переносим целые тесты без второго запуска пакета на одном раннере.
    move(3, 22, ab, 471, [
        "TestGrantDelegation_GDU03_NarrowingRejected",
        "TestGrantDelegation_GDU04_EmptySelectedAxisRejected",
        "TestGrantDelegation_GDU08_ActorAuthorityFirst",
        "TestGrantDelegation_GD30_DelegateRevokesOnlyWhatItsDelegationGranted",
        "TestGrantDelegation_GDU06_WholeFinalComposition",
        "TestGrantDelegation_GDU07_MaskIdentityAndAliases",
    ])
    move(13, 22, ab, 360, [
        "TestFullBind_FB31_SourceExpiryAfterHeldWriterClockDoesNotShortenGrant",
    ])
    move(19, 20, pg, 362, [
        "TestFullProtocolReconcileDeltaMeasurements",
        "TestGrantLockOrderCensusPairsDoNotDeadlock",
    ])
    move(19, 11, pg, 170, ["TestSubjectFilterPlan"])
    # В прогоне 50549997108 индекс 1 занял 1398 с, индекс 16 — 929 с.
    # Тест обычного правила (123 с) оставляем на 16. На 1 переносим три других.
    move(16, 1, migration, 150, [
        "TestBindingGenerationDeletionDownPreservesOutstandingWitness",
        "TestIntegration_LINE_A_1_28_AccessTokenIsIssuedIntoALiveFamilyOnly",
        "TestIntegration_AWI01_ActiveWithoutAWayInIsNotCommitted",
    ])
    # kaname#1047. Прогон 50558660442, индексы с нуля. На 2, 6 и 14 ушло
    # 1413, 1374 и 1373 с. Десять новых проб миграций заняли локально
    # не меньше 223 с. Собираем их с тяжёлыми пробами схемы и мигратора.
    move(2, 23, migration, 205, [
        "TestAccessBindingPairInSet_InsertWithAForeignPairIsRefusedAtCommit",
        "TestIntegration_IamDropsAreMeasured",
        "TestAccessBindingPairInSet_WritePathCostIsMeasured",
        "TestAccessBindingPairInSet_ConcurrentPairMoveAndRowRemovalKeepThePairInTheSet",
        "TestAccessBindingPairInSet_PairMovesOnlyInsideTheSet",
    ])
    move(12, 23, migration, 335, [
        "TestAccountID33_StringFormMigrationRefusesLoudlyOnAViolator",
        "TestAccountID33_StringFormMigrationRefusesLoudlyOnAFoldedViolator",
        "TestAccountID33_StringFormMigrationWidensTheRegistryAndInstallsTheKey",
        "TestAccountID33_RollbackProtectsEvenDeletedClientIDs",
        "TestAccountIDOrder6a_AccountCreatedDuringTheRolloutIsHeldByTheKey",
        "TestAccountIDStringFormInTheSchemaAgreesWithTheRecognizer",
        "TestAccountHandleFoldInTheSchemaAgreesWithTheRecognizer",
        "TestIORIRegistrationAuthorityMigrationRoundTrip",
        "TestIORIRegistrationAuthorityMigrationPreservesHistoryOnDown",
        "TestIORIRegistrationAuthorityMigrationDownWaitsForScopeWriter",
    ])
    # kaname#1248, замер 50715651583. Три новые проверки заняли по 36 с на
    # индексе 12 (1367 с). У каждого получателя уже есть вызов миграций.
    move(12, 1, migration, 36, ["TestOperationInstances_CommitRollbackAndReuse"])
    move(12, 16, migration, 36, ["TestOperationInstances_HistoryGrantRollback"])
    move(12, 23, migration, 36, ["TestOperationInstances_SessionScopeRollback"])
    move(14, 23, migrator_cli, 300, [
        "TestRegistrationMigrator_OriginFlagsAreBoundToOriginalDefinitions",
    ])
    move(6, 19, pg, 168, [
        "TestModuleWithdrawalCompletesUnderTenantRolesAtScale",
        "TestInviteDecisionWholeAttemptRollbackAndCancellation",
        "TestNativeMutationMaterializedTierAndVerbSources",
    ])
    # В 50595123670 индекс 13 занял 1373 с. Две пробы гонок заняли
    # 104 с. На 17 они идут в том же вызове access_binding, что и FB21.
    move(13, 17, ab, 104, [
        "TestServiceAccountCreator_SAC34_RaceCreateAgainstRevoke",
        "TestServiceAccountCreator_SAC35_RaceCreateAgainstNewGrant",
    ])
    # kaname#1061, прогон 50909454906. Индексы 11 и 16 заняли 1389 и 1429 с.
    # На индексах 3, 4, 20 и 22 запас в двух последних прогонах был меньше
    # 80 с. Переносим целые тесты в уже запланированные вызовы тех же пакетов.
    move(11, 6, pg, 171, [
        "TestEnrolledPersonalBootstrapGrantThroughInviteActivation",
        "TestRoleActualUpdateFinalDecisionAfterLegacyWait",
    ])
    move(20, 6, pg, 38, [
        "TestIntegration_AWI_06_UnblockWithoutAWayInIsRefused",
    ])
    move(16, 2, migration, 125, [
        "TestAccessLabelOrdinaryRuleLayoutKeepsTypedApplySeparate",
    ])
    move(16, 1, migration, 74, [
        "TestIntegration_SecretVerifierLivesOnlyOnASecretClient",
        "TestIntegration_ClientSecretVerifierTakesThePasswordProducersValue",
    ])
    move(3, 17, ab, 79, [
        "TestGrantDelegation_GDU05_SetsBoundsAndNoop",
        "TestGrantDelegation_GD16_PersonAndGroupOnlyFromTheDelegationAccount",
    ])
    move(4, 17, ab, 54, [
        "TestCreateAuthority_IsTheParentWriteTier_NotAPerObjectVerb",
        "TestPermanentProject_PB25_DeclaredTypeWithoutChainProjectIsRefused",
    ])
    move(22, 17, ab, 55, [
        "TestGrantDelegation_GDU08_ActorAuthorityFirst",
    ])
    # kaname#1061, CI 50946613815. Шарды № 3, 6 и 16 заняли 1530, 1532
    # и 1407 с. Выбранные тесты заняли 235,74, 277,62 и 158,54 с.
    # Шарды № 2, 12 и 20 заняли 1040, 797 и 904 с и уже запускают эти пакеты.
    move(2, 1, migration, 199, [
        "TestAccessBindingPairInSet_PairRowIsNotRemoved",
        "TestAccessLabelOrdinaryRuleLayoutKeepsTypedApplySeparate",
        "TestIntegration_TheGuardAgainstOrphanedGrantsIsTheSubjectRef",
    ])
    # В повторе 50950846508 № 2 занял 1171 с, № 17 — 966 с.
    move(2, 16, migration, 37, ["TestAccessBindingTargetForm_HeadRefusesTheFormOutsideTheContract"])
    # В повторе 50950846508 № 12 занял 1215 с. Оставляем ему одну
    # пробу, а три остальные переносим в существующий вызов PG № 20.
    move(5, 11, pg, 71, ["TestInviteDecisionWaitsBeforeFinalClock"])
    move(5, 19, pg, 206, [
        "TestRoleSelectorMoveSequenceMigrationRoundTrip",
        "TestServiceAccountMetadataMigrationRoundTrip",
        "TestSignedExternalMirrorWithdrawalIsAtomicAndSubtractive",
    ])
    # В 50747335812 № 20 занял 1222 с. Переносим только две PG-пробы
    # в этот вызов, третью получает уже запланированный вызов № 6.
    move(15, 19, pg, 105, [
        "TestBindingGen1MetadataGuardMigrationRoundTripACL",
        "TestGroupGen1MetadataDowngradeKeepsRawGuard",
    ])
    move(15, 5, pg, 54, ["TestGroupCreationDowngradeRequiresExplicitOwnerDeactivation"])
    # В повторе 50950846508 на № 1 и № 7 ушло 1351 и 1414 с.
    # Эти три теста прошли за 66,34, 73,49 и 38,67 с на своих шардах.
    move(0, 13, ab, 66, ["TestFullBind_FB06_BindKeepsTheAccountAnchor"])
    move(6, 15, pg, 73, ["TestRoleActualUpdateFinalDecisionAfterLegacyWait"])
    move(6, 20, pg, 39, ["TestIntegration_ActiveProducerWithoutAWayInIsRefused"])
    # kaname#1061, CI 50966581327. № 7 занял 1344 с, № 20 — 1456 с.
    # Измеренные 37,11, 100,24 и 77,36 с идут в уже запланированные вызовы PG.
    move(19, 11, pg, 100, ["TestBindingWithdrawalLastPageRollbackAndHeldFold"])
    move(19, 20, pg, 77, ["TestModuleWithdrawalCompletesUnderTenantRolesAtScale"])
    move(6, 20, pg, 37, ["TestBindingStageActualEntryPointsCoverLastPageAndStrict"])
    # В CI 50966581327 № 2 занял 1518 с. Пробы миграций по 72,33 и
    # 72,41 с получает № 24 (851 с). Его пробу на 66,39 с принимает № 17
    # (959 с). Ещё одна проба на 38,65 с возвращается на № 3 (926 с).
    move(1, 23, migration, 145, [
        "TestA197_06_ExistingWindowsAreCarriedOverWithoutReset",
        "TestMRW18_DeliveryStillJoiningTheRetiredGroupGetsANamedRefusal",
    ])
    move(23, 16, migration, 66, ["TestIORIRegistrationAuthorityMigrationPreservesHistoryOnDown"])
    move(1, 2, migration, 39, ["TestIntegration_TheGuardAgainstOrphanedGrantsIsTheSubjectRef"])
    # В двух полных запусках CI 50991411507 № 4 занял 1476 и 1442 с.
    # Четыре пробы AccessBinding (153 и 142 с) переходят в уже
    # существующие вызовы того же пакета на № 1, № 14 и № 23.
    move(3, 0, ab, 34, ["TestFreshRoleCutoverRefusalPreservesExistingCanonicalBinding"])
    move(3, 13, ab, 72, [
        "TestGrantDelegation_GDU02_AllAxesAtomic",
        "TestGrantDelegation_GDU15_GrantAndRevokeOrdering",
    ])
    move(3, 22, ab, 48, ["TestUnregistrationLookupUsesIndexes"])
    # В обеих попытках CI 51010231236 на № 11 ушло 1492 и 1503 с.
    # Пробу на 62 и 66 с получает существующая группа истории в № 15.
    move(10, 14, migrator_cli, 66, ["TestIORIHistoryBootstrapResumesAsDatabaseOwner"])
    # В этих пакетах дополнение остаётся у исходного владельца. Точные
    # имена на новом исполнителе также проходят обязательную сверку RUN/PASS.
    for pkg, seconds, names in [
        (pg + "/relverdict", 385, [
            "TestR7_1_10_ForeignBindingsDoNotEnterVerdictCost",
            "TestExpand_CostDoesNotBelongToOtherTenantsMemberships",
            "TestList_CostDoesNotBelongToOtherTenantsMemberships",
            "TestSubjects_CostDoesNotBelongToOtherTenantsMemberships",
            "TestVerdict_CostDoesNotBelongToOtherTenantsMemberships",
        ]),
        ("github.com/PRO-Robotech/kaname/cmd/kaname", 330, ["TestFullExternalAccessLabelCatalog"]),
    ]:
        if pkg not in owner_shards or pkg in partitioned:
            raise SystemExit("нет единственного исходного пакета " + pkg)
        partitioned.add(pkg)
        original[pkg] = set()
        tails[pkg] = owner_shards[pkg]
        move(tails[pkg], 21, pkg, seconds, names)
    # Разгружаем cmd/kaname, длинную часть PG и поставку. Для каждого
    # обычного пакета переносим владельца и единственный вызов вместе.
    whole = dict.fromkeys({
        "github.com/PRO-Robotech/kaname/tools/authzformbench",
        internal + "repo/kaname/pg/parentedge",
        internal + "moduleroleparity",
    }, 20)
    whole[api + "listvisibility"] = 8
    whole[api + "user"] = 8
    # На 21 в том же прогоне ушло 1388 с. Переносим три пакета целиком.
    # Индекс 15 занял 1338 с в 50604540028. Переносим 48 с на индекс 5,
    # где уже запускаются целые пакеты и не нужен дополнительный вызов Go.
    whole[internal + "testsupport/accesssnapshot"] = 5
    whole[internal + "moduleseedparity"] = 21
    whole[pg + "/resource_mirror"] = 21
    whole[api + "internal_iam"] = 9
    # CI 50946613815: в задании № 10 (1393 с) пакет занял 180,65 с.
    # Задание № 4 заняло 746 с и уже запускает обычные пакеты.
    whole[api + "access_binding/publicreadmodule"] = 3
    # В 50747335812 subscriptionjournal занял 159 с из 1222 с задания № 20.
    # Задание № 11 заняло 1104 с, в повторе 50950846508 — 897 с.
    whole[internal + "subscriptionjournal"] = 10
    # В 50629195544 задание 12 заняло 1351 с. Оба пакета вместе стоили
    # 86 с в 50618908679, а получатель (№ 6) занял 909 и 906 с.
    whole[api + "audit"] = 5
    whole[api + "bootstrap_token"] = 5
    # На № 16 в 50618908679 ушло 1307 с. Переносим cluster целиком
    # на № 22 (806 с), где уже есть запуск неразделённых пакетов.
    whole[api + "cluster"] = 21
    whole[internal + "authzguard"] = 18
    # В CI 50966581327 № 21 занял 1335 с. Для получателей PG
    # освобождаем время переносом целых пакетов в № 4 и № 9.
    whole[internal + "service"] = 3
    whole[internal + "repo/cursorplan"] = 8
    # В CI 50979628640 № 9 занял 1651 с. Пять пакетов заняли 375 с.
    # № 5 и № 15 получают по одному пакету перед имеющейся частью.
    # Остальные включаем в групповые вызовы № 11, № 19 и № 22.
    whole[api + "sa_keys"] = 4
    whole[internal + "scopesourcecensus"] = 14
    whole[api + "user_tokens"] = 10
    whole[internal + "authzmap"] = 18
    whole[api + "session_revocations"] = 21
    # Во второй попытке 51010231236 № 19 занял 1354 с. Пакет на 40 с
    # переходит в групповой вызов № 9 (1059 и 1011 с в двух попытках).
    whole[api + "readauthz"] = 8
    for k, (i, weight, pkg) in enumerate(owners):
        if pkg in whole:
            dest = whole[pkg]
            owners[k] = (dest, weight, pkg)
            loads[i] -= weight
            loads[dest] += weight
    rows = [(i, p, "all", "-") for i, _, p in owners if p not in partitioned]
    for pkg, tail in tails.items():
        union = []
        for (i, p), names in sorted(named.items()):
            if p == pkg:
                rows.append((i, p, "run", pattern(names)))
                union.extend(names)
        # pattern отклоняет дубли и пустой набор. Любое старое имя должно
        # по-прежнему исполняться явно, без ухода в дополнение.
        if not original[pkg].issubset(union):
            raise SystemExit("потерян именованный тест")
        rows.append((tail, pkg, "skip", pattern(union)))
    if ({i for i, _, _, _ in rows} != set(shards) or
            len({(i, p) for i, p, _, _ in rows}) != len(rows) or
            collections.Counter(p for _, p, mode, _ in rows if mode == "all") !=
            collections.Counter(set(selected) - partitioned) or
            len(rows) != len(selected) + 19):
        raise SystemExit("нарушена полнота плана из 24 заданий")

owner_file.write_text("".join(f"{i}\t{weight}\t{package}\n" for i, weight, package in owners))
execution_file.write_text("".join("\t".join(map(str, row)) + "\n" for row in rows))
for index in shards:
    print(f"шард {index}: плановый вес {loads[index]} с; неизвестный хвост не принят", file=sys.stderr)
PYMATRIX
    execution_plan="$work/execution-plan.tsv"
    if [ -n "$evidence" ]; then
        cp "$work/shard-plan.tsv" "$evidence/shard-plan.tsv" || exit 2
        cp "$execution_plan" "$evidence/execution-plan.tsv" || exit 2
    fi
    if [ "$plan_only" -eq 1 ]; then
        cat "$execution_plan"
        exit 0
    fi
    pkgs="$(awk -F'\t' -v s="$shard_index" '$1 == s && $3 == "all" {print $2}' "$execution_plan")"
    partition_units_file="$work/partition-units.tsv"
    awk -F'\t' -v s="$shard_index" '$1 == s && $3 != "all"' "$execution_plan" > "$partition_units_file"
elif [ -n "$shard_total" ]; then
    weights="$ROOT/.github/integration-shard-weights.txt"
    if [ ! -r "$weights" ]; then
        echo "ведомость весов $weights не прочитана — раскладка не из чего, это отказ" >&2
        exit 2
    fi
    # Дополнительная единица исполнения, а не второй владелец пакета:
    # CI 44200178509, attempt 1, job integrationshard index 1/5,
    # artifact 14382386840, checkout fd426c480:
    # точная AB-пара завершилась PASS за 804.140 с (округление вверх).
    partition_tail_weight=0
    # grep -q закрывает канал при первом совпадении. При pipefail сигнал
    # SIGPIPE у printf мог отменить резерв только на части исполнителей.
    if [ "$shard_total" -eq 5 ] && grep -Fxq "github.com/PRO-Robotech/kaname/internal/migrations" <<< "$pkgs" &&
        grep -Fxq "$partition_package" <<< "$pkgs"; then
        partition_tail_weight=805
    fi
    plan_err="$work/plan.err"
    plan_rc=0
    plan="$(printf '%s\n' "$pkgs" | awk -v n="$shard_total" -v wf="$weights" -v dflt="$DEFAULT_WEIGHT" -v tail_weight="$partition_tail_weight" '
        BEGIN {
            while ((getline line < wf) > 0) {
                if (line ~ /^[[:space:]]*(#|$)/) continue
                if (split(line, f, " ") != 2 || f[1] !~ /^[0-9]+$/) {
                    print "строка ведомости весов не разобрана: " line > "/dev/stderr"; bad = 1; continue
                }
                if (f[2] in w) { print "пакет дважды в ведомости весов: " f[2] > "/dev/stderr"; bad = 1 }
                w[f[2]] = f[1] + 0
            }
            close(wf)
        }
        NF { p[++np] = $1; sel[$1] = 1 }
        END {
            for (k in w) if (!(k in sel)) { print "в ведомости весов пакет, которого отбор не дал (запись без предмета): " k > "/dev/stderr"; bad = 1 }
            if (bad) exit 3
            for (i = 1; i <= np; i++) {
                if (p[i] in w) pw[i] = w[p[i]]
                else { pw[i] = dflt; print "вес не замерен, взят по умолчанию " dflt " с: " p[i] > "/dev/stderr" }
            }
            # Порядок: вес по убыванию, при равенстве — путь по возрастанию.
            for (i = 2; i <= np; i++) {
                ki = p[i]; kw = pw[i]; j = i - 1
                while (j >= 1 && (pw[j] < kw || (pw[j] == kw && p[j] > ki))) { p[j+1] = p[j]; pw[j+1] = pw[j]; j-- }
                p[j+1] = ki; pw[j+1] = kw
            }
            for (s = 0; s < n; s++) load[s] = 0
            migration = "github.com/PRO-Robotech/kaname/internal/migrations"
            isolate_migrations = n == 5 && (migration in sel)
            # Получатель пары уже занят её измеренным временем.
            if (tail_weight > 0) load[1] = tail_weight
            for (i = 1; i <= np; i++) {
                best = 0
                if (isolate_migrations && p[i] == migration) best = 2
                else for (s = 1; s < n; s++)
                    if ((!isolate_migrations || s != 2) && load[s] < load[best]) best = s
                load[best] += pw[i]
                print best "\t" pw[i] "\t" p[i]
            }
        }' 2>"$plan_err")" || plan_rc=$?
    cat "$plan_err" >&2
    if [ "$plan_rc" -ne 0 ]; then
        echo "раскладка по шардам НЕ ПОСТРОЕНА (код $plan_rc) — это отказ" >&2
        exit 2
    fi

    # Проверка владельцев отдельно от построения: каждый пакет ровно один раз.
    # Получатель зарезервированной пары может не иметь обычных пакетов;
    # непустоту всех единиц исполнения ниже независимо проверяет PYPLAN.
    planned="$(printf '%s\n' "$plan" | awk -F'\t' 'NF' | wc -l)"
    distinct="$(printf '%s\n' "$plan" | awk -F'\t' 'NF {print $3}' | sort -u | wc -l)"
    missing="$(comm -23 <(printf '%s\n' "$pkgs" | sort -u) <(printf '%s\n' "$plan" | awk -F'\t' 'NF {print $3}' | sort -u))"
    if [ "$planned" -ne "$selected" ] || [ "$distinct" -ne "$selected" ] || [ -n "$missing" ]; then
        echo "РАСКЛАДКА НЕПОЛНА: отобрано $selected, в плане строк $planned, различных $distinct." >&2
        # shellcheck disable=SC2086
        [ -n "$missing" ] && printf 'вне плана: %s\n' $missing >&2
        exit 2
    fi

    echo "=== РАСКЛАДКА ПО ШАРДАМ ($shard_total) ==="
    for ((s = 0; s < shard_total; s++)); do
        n_s="$(printf '%s\n' "$plan" | awk -F'\t' -v s="$s" '$1 == s' | wc -l)"
        sum_s="$(printf '%s\n' "$plan" | awk -F'\t' -v s="$s" '$1 == s {t += $2} END {print t + 0}')"
        mark=""
        [ "$s" = "$shard_index" ] && mark="  ← этот"
        echo "шард $s: пакетов $n_s · замеренный вес $sum_s с$mark"
        if [ "$s" -eq 1 ] && [ "$partition_tail_weight" -gt 0 ]; then
            echo "  дополнительно зарезервировано $partition_tail_weight с на точную AB-пару"
        fi
        if [ "$n_s" -eq 0 ] && ! { [ "$s" -eq 1 ] && [ "$partition_tail_weight" -gt 0 ]; }; then
            echo "шард $s пуст: шардов больше, чем пакетов, — это отказ" >&2
            exit 2
        fi
    done
    echo "в плане пакетов       : $planned из $selected, каждый ровно в одном шарде"
    if [ -n "$evidence" ]; then
        printf '%s\n' "$plan" > "$evidence/shard-plan.tsv" || exit 2
    fi
    # Владельцы остаются пакетными; зарезервированная пара может быть единственной
    # единицей получателя. Непустоту исполнения независимо проверяет PYPLAN.
    # Получатель — index 1: CI 44180113004, шард 2 SUCCESS за 10m22s;
    # минимальный старый вес шарда 5 скрывал фактические 25m53s.
    execution_plan="$work/execution-plan.tsv"
    printf '%s\n' "$plan" > "$work/shard-plan.tsv" || exit 2
    python3 - "$work/shard-plan.tsv" "$execution_plan" "$partition_package" "$partition_pattern" "$shard_total" <<'PYPLAN' || exit 2
import pathlib, sys
source, target, package, pattern, total = sys.argv[1:]
total = int(total)
migration = "github.com/PRO-Robotech/kaname/internal/migrations"
original = [(int(s), p) for s, _, p in
            (line.split("\t") for line in pathlib.Path(source).read_text().splitlines())]
owner = next((s for s, p in original if p == package), None)
recipient = None
if owner is not None and total > 1:
    recipient = 1 if owner != 1 else next(s for s in range(total) if s != owner)
rows = [(s, p, "skip" if p == package and recipient is not None else "all",
         pattern if p == package and recipient is not None else "-") for s, p in original]
if recipient is not None:
    rows.append((recipient, package, "run", pattern))
# Отдельный валидатор проверяет полноту, владельцев, фильтры и отсутствие дублей.
expected = {p: s for s, p in original}
if total == 5 and migration in expected:
    if package in expected and (expected[package] != 0 or recipient != 1):
        raise SystemExit("AB: ожидались owner 0 и recipient 1")
    if expected[migration] != 2 or any(s == 2 and p != migration for s, p in original):
        raise SystemExit("migrations должен занимать index 2 без других пакетов")
for p, owner_index in expected.items():
    actual = [(s, mode, regex) for s, pkg, mode, regex in rows if pkg == p]
    wanted = [(owner_index, "all", "-")]
    if p == package and recipient is not None:
        wanted = [(owner_index, "skip", pattern), (recipient, "run", pattern)]
    if sorted(actual) != sorted(wanted):
        raise SystemExit("неполное или повторное исполнение пакета: " + p)
if any(p not in expected or not 0 <= s < total for s, p, _, _ in rows):
    raise SystemExit("неизвестный пакет или шард в плане исполнения")
if any(not any(s == index for s, _, _, _ in rows) for index in range(total)):
    raise SystemExit("пустой шард исполнения")
pathlib.Path(target).write_text("".join("\t".join(map(str, row)) + "\n" for row in rows))
PYPLAN
    if [ -n "$evidence" ]; then
        cp "$execution_plan" "$evidence/execution-plan.tsv" || exit 2
    fi
    if [ "$plan_only" -eq 1 ]; then
        cat "$execution_plan"
        exit 0
    fi
    pkgs="$(awk -F'\t' -v s="$shard_index" '$1 == s && $3 == "all" {print $2}' "$execution_plan")"
    partition_mode="$(awk -F'\t' -v s="$shard_index" '$1 == s && $3 != "all" {print $3}' "$execution_plan")"
    echo "исполняется в шарде $shard_index: $(printf '%s\n' "$pkgs" | wc -l)"
    echo ""
fi

if [ -n "$evidence" ]; then
    { [ -z "$pkgs" ] || printf '%s\n' "$pkgs"; [ -z "$partition_mode" ] || printf '%s\n' "$partition_package"; [ -z "$partition_units_file" ] || awk -F'\t' '{print $2}' "$partition_units_file"; } > "$evidence/executed-packages.txt" || exit 2
    # Последовательная склейка команд; их первичные коды лежат отдельно.
    : > "$evidence/test.json" || exit 2
    : > "$evidence/go-test.log" || exit 2
fi

# Один вызов получает собственные сырой поток, текст и первичный код Go.
# Обычный непартиционированный прогон сохраняет прежние имена свидетельств.
run_tests() {
    local packages="$1" mode="$2" label="$3" pattern="${4:-$partition_pattern}" part_package="${5:-$partition_package}"
    local raw log rc out decode_rc verdict_rc package_parallel=1
    local destination="${evidence:-$work}" filter=()
    # Проверяем весь список как одно имя из go list, с компонентами пути.
    # Шаблон `...` может раскрыться в несколько пакетов.
    if [[ "$packages" =~ ^[[:alnum:]_][[:alnum:]_.~+-]*(/[[:alnum:]_][[:alnum:]_.~+-]*)+$ &&
          "$packages" != *...* ]]; then
        package_parallel=2
    fi
    command_red=0
    [ -z "$mode" ] || filter=("-$mode" "$pattern")
    raw="$destination/$label.json"
    log="$destination/$label.log"
    if [ -n "$evidence" ] || [ -n "$partition_mode" ] || [ -n "$partition_units_file" ]; then
        rc=0
        # При set -u Bash 3.2 считает пустой массив необъявленным.
        # shellcheck disable=SC2086
        go test -tags=integration -race -count=1 -timeout "$TIMEOUT" -p "$package_parallel" -json ${filter[@]+"${filter[@]}"} $packages > "$raw" 2>&1 || rc=$?
        printf '%s\n' "$rc" > "$destination/$label-exit-code.txt" || return 2
        decode_rc=0
        python3 - "$raw" "$log" "$mode" "$part_package" "$pattern" "$packages" <<'PYDECODE' || decode_rc=$?
import collections, json, pathlib, re, sys
raw, log, mode, package, pattern, packages = sys.argv[1:]
package_events = collections.defaultdict(list)
bad = False
tops = collections.defaultdict(list)
with pathlib.Path(raw).open() as source, pathlib.Path(log).open("w") as target:
    for line in source:
        try:
            event = json.loads(line)
        except ValueError:
            target.write(line)
            # Обычная диагностика Go законна; оборванный JSON — потерянное событие.
            if mode or line.lstrip().startswith("{"):
                bad = True
            continue
        if not isinstance(event, dict):
            bad = True
            continue
        text = event.get("Output")
        if isinstance(text, str):
            target.write(text)
        if mode and event.get("Package") != package:
            bad = True
        name = event.get("Test", "")
        action = event.get("Action")
        if not name and action in ("start", "pass", "fail", "skip"):
            package_events[event.get("Package")].append(action)
        if mode and event.get("Package") == package and name and "/" not in name:
            if action in ("run", "pass", "fail", "skip"):
                tops[name].append(action)
# В общем вызове отсутствие пакета целиком не видно из его тестовых событий.
# Каждый аргумент должен дать ровно одну законченную пару на уровне пакета.
if not mode and package_events != {p: ["start", "pass"] for p in packages.split()}:
    print("поток не подтверждает состав запуска целых пакетов", file=sys.stderr)
    bad = True
if mode:
    # Package PASS без исполненного именованного TOP не свидетельствует о части.
    if mode == "run":
        required = pattern[2:-2].split("|")
        if any(tops[name] != ["run", "pass"] for name in required):
            bad = True
    elif not any(actions == ["run", "pass"] for actions in tops.values()):
        bad = True
    if any(actions not in (["run", "pass"], ["run", "skip"]) for actions in tops.values()):
        bad = True
    if any(bool(re.fullmatch(pattern, name)) != (mode == "run") for name in tops):
        bad = True
    if bad:
        print("часть пакета не подтверждена именованными TOP", file=sys.stderr)
sys.exit(2 if bad else 0)
PYDECODE
        if [ -n "$evidence" ]; then
            cat "$raw" >> "$evidence/test.json" || return 2
            cat "$log" >> "$evidence/go-test.log" || return 2
        fi
        verdict_rc=0
        python3 "$ROOT/.github/scripts/go-test-verdict.py" < "$raw" || verdict_rc=$?
        out=0
        "$ROOT/.github/scripts/classify-integration-outcome.sh" "$rc" "$log" || out=$?
        # Настоящий отказ старше неполного свидетельства и отказа окружения.
        if [ "$out" -ne 0 ]; then
            [ "$out" -eq 75 ] || command_red=1
            return "$out"
        fi
        if [ "$verdict_rc" -eq 1 ]; then
            command_red=1
            return 1
        fi
        [ "$decode_rc" -eq 0 ] || return "$decode_rc"
        return "$verdict_rc"
    else
        log="$work/go-test.log"
        # shellcheck disable=SC2086
        go test -tags=integration -race -count=1 -timeout "$TIMEOUT" -p "$package_parallel" $packages 2>&1 | tee "$log"
        rc="${PIPESTATUS[0]}"
        out=0
        "$ROOT/.github/scripts/classify-integration-outcome.sh" "$rc" "$log" || out=$?
        if [ "$out" -ne 0 ] && [ "$out" -ne 75 ]; then
            command_red=1
        fi
        return "$out"
    fi
}

# Первый отказ не отменяет вторую запланированную команду. Сигнал по-прежнему
# завершает весь сценарий общей ловушкой, поэтому прерывание не даёт PASS.
result=0
result_red=0
if [ -n "$pkgs" ]; then
    run_tests "$pkgs" "" go-test-packages || result=$?
    result_red="$command_red"
fi
if [ -n "$partition_mode" ]; then
    part_rc=0
    run_tests "$partition_package" "$partition_mode" go-test-access-binding || part_rc=$?
    # Код 2 бывает и настоящим отказом Go, и неполным свидетельством:
    # приоритет определяется происхождением, а первичные коды не переписываются.
    if [ "$result" -eq 0 ] || { [ "$result_red" -eq 0 ] && [ "$command_red" -eq 1 ]; }; then
        result="$part_rc"
    fi
fi
if [ -n "$partition_units_file" ]; then
    part=0
    while IFS=$'\t' read -r index package mode regex; do
        part_rc=0
        label="go-test-partition-$index"
        if [ "$part" -gt 0 ]; then
            label="$label-${package##*/}"
        fi
        run_tests "$package" "$mode" "$label" "$regex" "$package" || part_rc=$?
        part=$((part + 1))
        if [ "$result" -eq 0 ] || { [ "$result_red" -eq 0 ] && [ "$command_red" -eq 1 ]; }; then
            result="$part_rc"
            result_red="$command_red"
        fi
    done < "$partition_units_file"
fi
if [ -n "$evidence" ]; then
    printf '%s\n' "$result" > "$evidence/runner-exit-code.txt" || exit 2
    # Обратная совместимость только там, где действительно был один вызов Go.
    if [ -z "$partition_mode" ] && [ -z "$partition_units_file" ]; then
        cp "$evidence/go-test-packages-exit-code.txt" "$evidence/go-test-exit-code.txt" || exit 2
    fi
fi
exit "$result"
