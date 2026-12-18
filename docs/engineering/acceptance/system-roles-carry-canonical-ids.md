<!--
Copyright (c) PRO-Robotech
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Приёмка: системные роли адресуются идентификатором канонической формы

- **Статус:** DRAFT, проект редакции 4 после вердикта на редакцию 3. Запрет #1 для новых
  условий снимается вердиктом `acceptance-reviewer` на отпечаток этой редакции и его
  внешним событием.
- **Статическая форма:** DRAFT. Слово вписано автором и вердиктом не является. Действующее
  одобрение выводится из записи ревью по отпечатку редакции и из внешнего события, на которое
  запись ссылается (`change-graph.md` §3). После ревью слово DRAFT не правится
- **История ревью:** только дописывается строками вида «дата · круг · вердикт · SHA-256
  редакции · путь записи». Прежние строки не правятся и не удаляются. Записи кладутся в
  `docs/specs/reviews/system-roles-carry-canonical-ids/<sha256>.yaml`
  - 2026-10-29 · круг 1 · CHANGES_REQUESTED · `09399b37d61a2384e469df2e6ff859d25973230cabf839cad5a10449f32f3dcf` ·
    `docs/specs/reviews/system-roles-carry-canonical-ids/09399b37d61a2384e469df2e6ff859d25973230cabf839cad5a10449f32f3dcf.yaml`
  - 2026-10-29 · круг 2 · APPROVED · `27295473fda44228a6fc8426db12bacbbcc6c9a436e151a59e738ecf50375877` ·
    `docs/specs/reviews/system-roles-carry-canonical-ids/27295473fda44228a6fc8426db12bacbbcc6c9a436e151a59e738ecf50375877.yaml`
- **Правка ПОСЛЕ вердикта (2026-10-29, редакция 3).** Основание — возврат посадки: «Дано»
  SRCI-05 редакции 2 объявляло выдачи, которых глагол в заданной форме не принимает (`B2` с
  целью-перечнем), и ожидание, которого продукт не даёт (Ч1 по кластерной выдаче). Что
  правлено: «Дано» SRCI-05 — формы выдач, которые глагол принимает на `092bee4fb`, с таблицей
  ворот и основанием каждого ожидания по коду; `B3` (SRCI-07б) и `B5` (SRCI-12) — та же цель,
  что у новой `B2`; §5, §5а — писатели; §8 — Д6 (находка вне предмета). Прочие сценарии, DoD,
  §0–§3 и §7 не менялись
- **Правка ПОСЛЕ вердикта (2026-12-16, проект редакции 4).** Основа — редакция 3,
  SHA-256 `ab4986a47477a426badfa2dcb0f223218dea4b77d83ab481819dd1ce36ff2130`. Для #1181
  выбран режим чистой установки. Новая редакция уточняет порядок наката, наблюдаемое
  поведение после первого запуска, отказ в откате и доказательства по сценариям. Вердикт
  и внешнее событие редакции 3 относятся к её отпечатку. Редакция 4 требует собственного
  вердикта и события полномочия. Предикат §6.1 для общей поставки #1181 уточнён в
  этой редакции. Проверяются точная база, весь новый пакет миграций и актуальные
  независимые поставки. Это изменение входит в текст для одобрения на его точном
  отпечатке. Открытые решения указаны в §8.
- **Дата:** 2026-10-29
- **Задача:** `PRO-Robotech/kaname#543`. Потребитель результата — край kacho: правило строгой
  формы id по домену-владельцу (`PRO-Robotech/kacho#2976`, закрыта) пока не может включиться
  для типа `iam_role`, потому что две роли kaname в форму не укладываются
- **Ревизия измерения:** kaname `092bee4fb` (`origin/main`, база ветки `543`); kacho
  `41d7edad9b` (`origin/main`); соседняя ветка `origin/1052` — `1025bbabc`. Каждое число ниже
  снято на этих ревизиях командой рядом. «Дано» показано писателем с координатой (§5).
  Один прогон сюда входит: контроль фикстуры SRCI-05 (проба ветки `543`
  `TestSystemRoleIDs_SRCI05Fixture_SeedIsWhatTheVerbMakes`) на голове `3ca34095c`, внешний
  кластер. Код продукта на ней — `092bee4fb`: ветка правит только пробы
  (`git diff --stat 092bee4fb 3ca34095c -- . ':!*_test.go' ':!docs'` → 4 файла, все в
  `tests/`)
- **Тип изменения.** Новая миграция данных переводит два идентификатора посеянных ролей до
  первого запуска. Канонические значения закреплены константами домена. Посев проверяется
  без исключения для прежней длины идентификатора. Поля и RPC остаются в пределах
  действующего контракта, а режимы отказов указаны по входам в SRCI-04.
- **Сервис:** `kaname`

> **Как в этом документе назван прежний идентификатор.** Литерал прежнего id здесь не
> выписан ни разу: документ сам входит в дерево, по которому считается предикат §6 S1 п.6.
> Прежний id роли называется «прежний id admin» / «прежний id viewer» — это значения, которые
> вставка ролей `kacho-system.admin` и `kacho-system.viewer` пишет в `0001_initial.sql`
> (строки 3785 и 3787 @`092bee4fb`). Шаблон поиска — `rol0\{9\}sys` (BRE), он находит литерал,
> не содержа его.

---

## §0. Перепись производителей — до сценариев

### 0.1. Сколько ролей посеяно не в форме и где

```sh
grep -n "INSERT INTO kaname.roles" internal/migrations/0001_initial.sql | wc -l
# → 48 вставок ролей
grep -n "INSERT INTO kaname.roles" internal/migrations/0001_initial.sql \
  | grep -o "VALUES ('rol[0-9a-z]*'" | awk '{print $2}' | tr -d "('" \
  | grep -vcE '^rol[0-9abcdefghjkmnpqrstvwxyz]{17}$'
# → 2 (admin: 20 знаков, в теле буква вне алфавита; viewer: 21 знак)
grep -ln "INSERT INTO kaname.roles" internal/migrations/2026*.sql | wc -l
# → 0: позже роли миграциями не сеются
```

Форма судится функцией фундамента `ids.HasKnownPrefix` (`corelib@v1.15.0`, `ids/ids.go:489`):
длина 20, префикс из каталога (`rol` в нём есть, `ids.go:245`), тело — 17 знаков алфавита
`0123456789abcdefghjkmnpqrstvwxyz` (`ids.go:22`). Остальные 46 посеянных id ей удовлетворяют
(та же команда без `-v` → 46).

### 0.2. Где сегодня живёт литерал прежних id

```sh
git ls-files | xargs grep -l 'rol0\{9\}sys' | wc -l                       # kaname → 32
git ls-files | xargs grep -l 'rol0\{9\}sys' | awk '{ if ($0~/\.sql$/) c="sql";
  else if ($0~/_test\.go$/) c="go-test"; else if ($0~/\.go$/) c="go-prod"; else c="doc";
  n[c]++ } END {for (k in n) print k, n[k]}'
# → sql 3 · go-prod 1 · go-test 24 · doc 4
git -C ../kacho grep -l 'rol0\{9\}sys' origin/main | wc -l                 # kacho → 0
```

- `sql 3` — применённые миграции `0001_initial.sql`,
  `20260905040500_system_roles_drop_the_read_action.sql`,
  `20260913143007_system_role_names_leave_the_platform_brand.sql`. Править их нельзя (ban #5),
  поэтому литерал в них **остаётся навсегда** — это опровергает посылку «литерал в дереве — 0»
  в её буквальной форме (§8, Д1);
- `go-prod 1` — `internal/domain/constants_extended.go:49,65` (`SystemAdminRoleID`,
  `SystemViewerRoleID`); закрытый перечень `internal/domain/seeded_ids.go:35-39` несёт
  `SystemViewerRoleID` именем константы, не литералом;
- `doc 4` — приёмки `catalog-consequence-reaches-role-readers.md`,
  `roles-come-as-data-not-migrations.md`, `seed-identity-names-its-own-service.md`,
  `system-role-segments-resolve.md` (§7).

Ветка соседней задачи `origin/1052` (`kaname#1052`, ведёт другая сессия) несёт литерал в
**44** файлах (`git grep -l 'rol0\{9\}sys' origin/1052 | wc -l`): сверх ствола — 12, среди
них резерв идентификаторов аккаунта `internal/domain/account_id_form.go:69` (прежний id viewer
как строка, которая id аккаунта стать не может). Это пересечение — §8, Д4.

### 0.3. Кто ссылается на роль по id

```sh
grep -n 'REFERENCES kaname.roles' internal/migrations/*.sql | wc -l       # → 12 внешних ключей
grep -n 'REFERENCES kaname.roles' internal/migrations/*.sql | grep -c 'ON UPDATE'   # → 0
# (ON UPDATE CASCADE в схеме есть — у ключей семейств токенов, — но ни у одного ключа на роль)
cat internal/migrations/*.sql | awk '/^CREATE TABLE/{t=$3}
  /^[[:space:]]+role_ids?[[:space:]]/{print t}' | sort -u
# → access_bindings, access_binding_target_members, grant_delegations, role_grant_orphan,
#   role_rule_ref, role_rule_selectors, role_selector_prune, role_selector_verbs_pending,
#   role_verb  (9 таблиц с колонкой role_id / role_ids)
```

Сверх колонок `role_id` id роли может стоять в тексте: объект отношения (`relation_fact`,
`access_binding_emitted_tuples.object`), полезная нагрузка очередей и журналов
(`fga_outbox`, `subject_change_outbox`, `audit_outbox`, …). Перечень таких колонок здесь
**не выписывается**: он вторая редакция схемы и устарел бы молча. Держатель §4 SRCI-06 обходит
схему целиком и колонок не перечисляет.

### 0.4. Кто в коде судит роль по её id

```sh
git grep -n 'SystemAdminRoleID\|SystemViewerRoleID' -- 'internal/**/*.go' ':!*_test.go'
# → constants_extended.go:49,65 (объявление); role_cluster_admin.go:54 (исключение
#   «область кластера + все объекты» для суперпользователя); seeded_ids.go:38 (перечень)
```

- `internal/domain/role_cluster_admin.go:54` — `IsClusterAdminRole` узнаёт суперпользователя
  по закреплённому id; зовётся из `internal/apps/kaname/api/access_binding/helpers.go:380`
  (отказ `INVALID_ARGUMENT "GLOBAL scope requires names or labels selector for
  non-cluster-admin roles"`);
- `internal/apps/kaname/shared/ids.go:59` — `ValidateResourceID` принимает длину не 20 только для
  литерала закрытого перечня; отказ `INVALID_ARGUMENT "invalid role id '<id>'"`;
- `internal/apps/kaname/api/role/get.go:119` — `NOT_FOUND "Role <id> not found"`;
- `internal/apps/kaname/api/access_binding/structural_gates.go:70` — синхронный отказ
  `FAILED_PRECONDITION "Role <id> not found"` при выдаче на несуществующую роль
  (`create.go:296` зовёт его до чеканки операции);
- посев выдач модуля резолвит роль **по имени**, не по id
  (`internal/repo/kaname/pg/module_seed_writer.go:454-466`, `WHERE name = $1 AND is_system AND
  live`), а повтор держит естественный ключ (там же, шапка `grant`).

### 0.5. Гейты, которые изменение обязано пережить

| гейт | координата | что судит сегодня |
|---|---|---|
| `TestSeededResourceIDsPassTheServiceOwnFormCheck` | `internal/check/seeded_id_form_test.go:263` | литерал `id` в однострочной вставке миграции проходит `ValidateResourceID`; ведомость пуста (`:99`) |
| `TestSeededIDExceptionsHaveASubject` | `internal/check/seeded_id_exception_subject_test.go` | запись закрытого перечня посеяна миграцией И отвергается чеканной формой |
| `TestNoMigrationMovesGrantsBetweenRoles` | `internal/migrations/grant_removal_trace_test.go:95` | ни одна миграция не присваивает `role_id` выдаче |
| `TestMigrationRemovingGrantsLeavesATrace` | там же, `:55` | миграция, удаляющая выдачи, оставляет след; храповик |
| `TestNewMigrationCitesAnApprovedAcceptance` | `internal/check/migration_cites_approved_acceptance_test.go` | новая миграция цитирует приёмку с действующим одобрением |
| гейт монотонности номеров | `internal/check/migration_version_monotonic_test.go` | номер новой миграции выше применённых |

Оба гейта формы читают **текст** миграций. Вставки в `0001_initial.sql` остаются с прежними
id навсегда, поэтому «гейт зелёный без исключений» требует, чтобы гейт судил id, который
корпус миграций оставляет **в силе**, а не текст вставки, позже переименованной (§6 S1 п.3).

### 0.6. Старший номер и порядок миграций общей поставки

Историческое измерение на ветках §0, до появления файла #543 в составе поставки.

```sh
for b in $(git for-each-ref --format='%(refname:short)' refs/remotes/origin refs/heads); do
  git ls-tree --name-only $b internal/migrations/ | grep -E '/[0-9]+.*\.sql$' | sort | tail -1 \
  | sed "s|^|$b |"; done | sort -k2 | tail -3
# → origin/1052 …/20261028180000_account_id_is_a_client_string.sql
#   1065        …/20261028210500_relation_fact_remembers_its_removal.sql
ls internal/migrations/*.sql | tail -1      # ствол → 20261026090000_…
```

Для §6.1 сохранить SHA актуальной базы `main`, SHA и дерево фактической поставки
и полный актуальный снимок refs перед слиянием. Сверить снимок с живыми ветками
и открытыми PR, включая головы независимо готовящихся поставок. В записи идут
класс, ref, точный SHA коммита и основание класса, разделённые табуляцией.
Классы `base`, `independent`, `same-pr` и `archive` означают базу, независимую поставку,
опубликованную копию #1181 и объявленный исторический ref без отдельной поставки
соответственно. Для `same-pr` и `archive` прилагается основание. При неполном снимке,
неустановленном классе или смене базы проверка повторяется на актуальных данных.

Прогоны гейта `TestNewMigrationOutranksEveryAppliedOne`
и проверки ниже сохраняются вместе. Имена, добавленные относительно ствола,
гейт рассматривает как новый набор
(`internal/check/migration_version_monotonic.go`). Для #1181 разница точной базы
с деревом поставки должна дать ровно два исполняемых SQL-файла. В числовом порядке
это миграции #543, затем #76. Номера нового набора уникальны. Каждый номер
выше максимума применённых в базе и отдельно поставляемых миграций из
независимых живых refs.

По каждому заявленному ref сверяются номера нового набора. Совпадение номера при
другом пути или Git blob является коллизией во всех классах. Допустимая копия
из того же PR или объявленного архива совпадает и по пути, и по blob. Такой
экземпляр учитывается как копия пакета. В независимой поставке даже точное
совпадение входит в её максимум. Остальные миграции и все коллизии архивного
ref видны в переписи.

Для команды `BASE_SHA` и `RELEASE_SHA` содержат точные SHA коммитов, а `REFS_SNAPSHOT`
указывает на файл полного снимка. Локальный прогон со снимком доступных refs
показывает пределы этих данных. Для зачёта требуется полный актуальный снимок.

```sh
python3 - "$BASE_SHA" "$RELEASE_SHA" "$REFS_SNAPSHOT" <<'PYTHON'
import os
from pathlib import Path
import re
import subprocess
import sys

def git(*args):
    return subprocess.check_output(["git", *args])

def commit(name):
    return git("rev-parse", f"{name}^{{commit}}").decode().strip()

numbered_sql = re.compile(r"internal/migrations/([0-9]+)_[^/]+\.sql$")

def migrations(revision):
    result = {}
    for entry in git("ls-tree", "-r", "-z", revision, "--", "internal/migrations/").split(b"\0"):
        if not entry:
            continue
        metadata, raw_path = entry.split(b"\t", 1)
        _, kind, oid = metadata.split()
        path = os.fsdecode(raw_path)
        match = numbered_sql.fullmatch(path)
        if kind == b"blob" and match:
            result[path] = (int(match[1]), oid.decode())
    return result

base, release = (commit(value) for value in sys.argv[1:3])
print(f"base {base} release {release} tree {git('rev-parse', release + '^{tree}').decode().strip()}")
subprocess.run(["git", "merge-base", "--is-ancestor", base, release], check=True)

applied = migrations(base)
delivered = migrations(release)
if not applied or any(delivered.get(path) != record for path, record in applied.items()):
    sys.exit("release has an absent or changed applied migration")

package = sorted((version, path, oid) for path, (version, oid) in delivered.items() if path not in applied)
expected = [
    "internal/migrations/20261214090000_system_roles_carry_canonical_ids.sql",
    "internal/migrations/20261214100000_role_composition_reaches_the_journal.sql",
]
if [path for _, path, _ in package] != expected or len({v for v, _, _ in package}) != 2:
    sys.exit(f"unexpected delivery migrations or order: {package}")
package_by_version = {version: (path, oid) for version, path, oid in package}
for version, path, oid in package:
    print(f"added {version} {path} {oid}")

snapshot = {}
for line in Path(sys.argv[3]).read_text(encoding="utf-8").splitlines():
    group, ref, revision, reason = line.split("\t", 3)
    if ref in snapshot or not reason.strip() or group not in {"base", "independent", "same-pr", "archive"}:
        sys.exit(f"invalid ref classification: {ref}")
    if commit(revision) != revision or group == "base" and revision != base:
        sys.exit(f"incorrect exact ref commit: {ref}")
    snapshot[ref] = (group, revision, reason)

available = git("for-each-ref", "--format=%(objectname) %(refname)",
                "refs/heads", "refs/remotes/origin").decode().splitlines()
for line in available:
    revision, ref = line.split(maxsplit=1)
    if ref not in snapshot or snapshot[ref][1] != revision:
        sys.exit(f"ref missing or changed: {ref}")
if snapshot.get("refs/remotes/origin/main", ())[:2] != ("base", base):
    sys.exit("origin/main missing from exact base census")

floor = {(version, path, oid, "main") for path, (version, oid) in applied.items()}
collisions = []
for ref, (group, revision, reason) in sorted(snapshot.items()):
    records = migrations(revision)
    print(f"ref {group} {ref} {revision} {len(records)} {reason}")
    for path, (version, oid) in records.items():
        expected_record = package_by_version.get(version)
        if expected_record is not None:
            if expected_record != (path, oid):
                collisions.append((version, ref, path, oid))
            elif group in {"same-pr", "archive"}:
                print(f"package copy {version} {ref} {path} {oid}")
        elif group in {"same-pr", "archive"} and applied.get(path) != (version, oid):
            print(f"other ref migration {version} {ref} {path} {oid}")
        if group == "independent":
            floor.add((version, path, oid, ref))

if collisions:
    sys.exit(f"migration number collision: {sorted(collisions)}")
highest = max(record[0] for record in floor)
for version, path, oid, ref in sorted(floor):
    if version == highest:
        print(f"applied/independent maximum {version} {ref} {path} {oid}")
if package[0][0] <= highest:
    sys.exit(f"lowest package version {package[0][0]} does not exceed {highest}")
print(f"both package versions exceed {highest}")
PYTHON
```

### 0.7. Лента изменений ресурсов (подписка) — кто в неё пишет и что из неё отдаётся

```sh
grep -n 'CREATE TRIGGER roles_resource_journal\|CREATE TRIGGER access_bindings_resource_journal' \
  internal/migrations/20260914090000_resource_journal_serves_the_subscription.sql
# → 325, 327, 330 (roles: вставка, правка, снятие); 333, 335, 338 (access_bindings: то же)
grep -n "v_json->>'id'\|jsonb_build_object('id'" \
  internal/migrations/20260914090000_resource_journal_serves_the_subscription.sql
# → строка ленты несёт id СВОЕЙ строки (resource_id) и нагрузку {id}; id роли в строке
#   выдачи лента не несёт
grep -n 'StateNotProduced\|changeDeleted:' internal/subscriptionjournal/journal.go
# → 176 (DELETED → SubscriptionEvent_DELETED), 227 (состояние не производится ни по одному виду)
```

- **Производитель событий** — триггеры ленты `kaname.resource_journal` на `kaname.roles` и
  `kaname.access_bindings` (`…_resource_journal_serves_the_subscription.sql:325-339`): вставка
  строки → `CREATED`, правка, меняющая строку (`WHEN (OLD.* IS DISTINCT FROM NEW.*)`) → `UPDATED`,
  снятие → `DELETED`; `resource_id` — id самой строки. Срабатывают by construction в транзакции
  любого оператора, включая миграцию; подтаблицы роли событий не эмитят (`journal.go`, шапка,
  решение `#73`).
- **Что отдаётся подписчику** — сервер потока фундамента читает ровно эти строки
  (`subscriptionjournal.Journal()`, `journal.go:144-180`: вид, id, изменение, позиция
  `sequence_no`); состояние предмета лента не производит (`StateNotProduced`, `journal.go:223`):
  подписчик по событию **перечитывает** предмет по `resource_id`, а на `DELETED` убирает его у
  себя (`subscription.md` sub-refetch-not-apply, sub-state-unavailable).
- **Следствие для этого изменения.** Смена идентификаторов посеянных ролей наблюдаема по
  событиям ленты. Новый ID объявляется, прежний снимается. Лента также хранит уже выданные
  ID, по которым судится «id выдан однажды» (`20261002120000_account_ids_are_issued_once.sql:145`).
  Сохранность истории и чтение с прежнего курсора проверяет SRCI-12. Порядок запуска и
  граница выдач заданы в §1 и Р4.

---

## §1. Обзор

Две системные роли — суперпользователь `system.admin` и наблюдатель `system.viewer` — посеяны
идентификаторами вне формы фундамента. Новая миграция назначает им канонические ID. Все
остальные поля этих строк сохраняются. Вставки применённых миграций остаются источником
прежних ID для наката и проверок.

Для #1181 база создаётся заново. Предшествующее состояние получают применением цепочки до
миграции смены ID. Обе исходные роли живы, системны и принадлежат кластеру. Полномочия имеют
состояние `uninitialized`, режим писателя — `compatibility`. Миграция проходит до первого
запуска службы и активации полномочий. На предшественнике отсутствуют живые ссылки продукта
на прежние ID. Шесть сохранённых ключей эпох и записи истории подчиняются SRCI-06 и SRCI-12.

Пользовательские выдачи создаются после запуска штатным API с каноническими ID. Применение
миграции к активированной базе и попытка `Down` должны завершаться явным отказом с
сохранением состояния. Повторная установка начинается с новой базы. Поведение действующих
RPC после установки проверяют сценарии §4.

## §2. Что НЕ входит

- **Строгая форма id `iam_role` на крае kacho** — следующая задача в kacho (её заведут после
  посадки этой). Здесь — только то, что каждый id роли, который отдаёт kaname, ей уже
  удовлетворяет;
- **имя, правила, права, описание, область и `createdAt` системных ролей** — не меняются
  (их предмет — `system-role-segments-resolve.md`, `seed-identity-names-its-own-service.md`);
- **остальные 46 посеянных ролей** и роли, создаваемые глаголом (`ids.NewID(domain.PrefixRole)`,
  `internal/apps/kaname/api/role/create.go:181`) — уже в форме (§0.1);
- **дефисная форма id** (`rol-…`) — не выбирается: решение диспетчера — форма `ids.NewID`,
  а `ids.HasKnownPrefix` судит именно её;
- **обновление работающей базы и перенос её выдач** находятся вне выбранного режима
  установки. Прежние ID после установки дают отказы SRCI-04. Отказы миграции при попытке
  обработать несовместимое состояние проверяются отдельно в SRCI-10 и SRCI-11;
- **роли модулей как данные** — предмет `roles-come-as-data-not-migrations.md`; системные роли
  модулю не принадлежат, гейт «миграция не пишет роль модуля» их не касается
  (`internal/check/migration_not_a_writer_of_module_role.go`, шапка, п.3);
- **резерв идентификаторов аккаунта** из `kaname#1052` — его предмет; здесь названо только
  пересечение (§8, Д4).

## §3. Решения, на которые опирается приёмка

- **Р1.** В новой базе идентификаторы двух системных ролей переводятся в каноническую
  форму одной миграцией перед активацией полномочий. После запуска те же формы выдач
  принимаются API с новыми ID. Чтение ролей, переход посева и поведение выдач проверяют
  SRCI-03 и SRCI-05.
- **Р2 (тело `kaname#543`).** Применённые миграции остаются неизменными. Отказы на прежние
  ID задаёт SRCI-04. Контракт чистой установки и отказ `Down` задают §1 и SRCI-10.
- **Р3 (ban #15 в этой задаче).** Смена ID — однократное действие миграции над посевом
  продукта. Набор RPC и их способность изменять идентификаторы сохраняются.
- **Р4.** Миграция дописывает события о двух ролях в действующую ленту. Существующие строки
  сохраняются. У каждой роли новый ID появляется как `CREATED` и получает `UPDATED`,
  затем прежний ID получает `DELETED`. Подписчик перечитывает предмет по `resource_id`,
  а на `DELETED` снимает прежний предмет у себя (`subscription.md` sub-refetch-not-apply
  и sub-state-unavailable). Выдачи на эти две роли создаются после запуска. Лента и
  очереди изменений субъектов наблюдаются отдельно в SRCI-12 и SRCI-07.
- **Р5 (диспетчер, исход Д4, дословно):** «вариант (а): резерв прежнего id viewer из #1052
  остаётся, одно исключение в DoD п.6».

Допущения, снятые без ответа и помеченные как допущения, — §8.

---

## §4. Сценарии — стадия S1 (миграция, константы, проверка формы)

Стадия одна. Миграция, канонические константы и проверка формы входят в одну поставку.
Пробы на предшественнике и после запуска названы отдельно, чтобы форма старого посева
проверялась без запуска службы поверх канонического кода.

### Сценарий 01: посеянные id ролей — канонической формы

**ID:** SRCI-01

**Given** пустая база, к которой применены все миграции дерева
**When** клиент с правом чтения ролей вызывает `GET /iam/v1/roles` и пролистывает все страницы
(`pageSize=1000`, затем `pageToken`, пока `nextPageToken` не пуст)
**Then** у каждой роли ответа `ids.HasKnownPrefix(id)` истинно; ролей с ложным — **0**; число
прочитанных ролей печатается и не меньше 48
**And** у роли `name="system.admin"` `id` равен `domain.SystemAdminRoleID`, у
`name="system.viewer"` — `domain.SystemViewerRoleID`

**Близнец SRCI-01б.** В отдельной фикстуре строится предшественник из §1. Цепочка
заканчивается непосредственно перед #543. Обе миграции пакета, #543 и следующая за
ней #76, ещё не применены. Без запуска службы обработчик `List` постранично читает все
роли с тем же размером страницы. Проверяются исчерпание курсора, версия миграций
и число прочитанных ролей (не менее 48). Ровно у двух ролей, `system.admin` и
`system.viewer`, результат `ids.HasKnownPrefix` ложен.

Изменение только от #543 проверяется на срезах SRCI-05 и SRCI-06 до её применения
и сразу после неё, до #76. Основной обход SRCI-01 проверяет всю цепочку, включая #76.

### Сценарий 02: значения констант

**ID:** SRCI-02

**Given** пакет `internal/domain`
**When** проба зовёт `ids.HasKnownPrefix` на `domain.SystemAdminRoleID` и
`domain.SystemViewerRoleID`
**Then** обе — `true`; значения различны и не совпадают ни с одним из 46 прочих посеянных id
ролей (§0.1)

**Близнец SRCI-02б.** `ids.HasKnownPrefix` на прежних id → `false` для обоих. Прежние id проба
берёт **разбором** вставки `0001_initial.sql` по имени роли, а не литералом в своём тексте
(предикат §6 S1 п.6).

### Сценарий 03: роль читается по новому id

**ID:** SRCI-03

**Given** база SRCI-01 после запуска и вызывающий с правом читать эти системные роли.
Эталонные авторские правила обеих ролей прочитаны по именам из `kaname.roles.rules` отдельно
поднятого чистого предшественника из §1. Снято содержимое правил, оставленное всеми
предшествующими миграциями.
**When** клиент вызывает `GET /iam/v1/roles/{domain.SystemAdminRoleID}` и
`GET /iam/v1/roles/{domain.SystemViewerRoleID}`.
**Then** оба ответа — HTTP 200. В каждом `id` равен запрошенному, `name` соответствует
`system.admin` или `system.viewer`, `isSystem` истинен. Для каждой роли правила из `Get.rules`
отдельно совпадают по содержанию с её авторским посевом с учётом штатного представления
правил в API. Сверка выявляет недостающие, изменённые и лишние правила.
**And** для каждого из двух ID `InternalIAMService.GetRoleCompiled` на внутреннем
слушателе возвращает тот же `roleId`. Для второй сверки ожидаемые разрешения вычисляются
из эталонных правил соответствующей роли по штатному компилятору F5. Непустой набор
`permissions` сравнивается с этой проекцией якорей и именованных ресурсов без учёта
порядка. Отчёт показывает потерянные и лишние разрешения отдельно от сверки `Get.rules`.

### Сценарий 04: прежние id не адресуют ничего

**ID:** SRCI-04

**Given** база SRCI-01 после запуска. Для выдачи вызывающий `K` — кластерный администратор,
заведённый путём `kaname.restore_cluster_admin('user', K)` через роль `admin` с
`domain.ClusterAdminRoleID`, вне двух ролей этого изменения. Адрес `K` подтверждён, у него
есть живая человеческая сессия уровня 2. Получатель `U3` подготовлен без выдач.

**When** клиент с правом чтения вызывает `GET /iam/v1/roles/<прежний id admin>`.
**Then** HTTP 404, `code` = `NOT_FOUND`, `message` = `Role <прежний id admin> not found`.

**When** тот же клиент вызывает `GET /iam/v1/roles/<прежний id viewer>`.
**Then** HTTP 400, `code` = `INVALID_ARGUMENT`, `message` = `invalid role id '<прежний id viewer>'`.

**When** `K` отправляет подписанный публичный `POST /iam/v1/accessBindings` в FULL с телом
`{"subjectType":"user","subjectId":"<U3>","roleId":"<прежний id admin>","scopeType":"iam.cluster","scopeId":"cluster_root","target":{"allInScope":{}}}`.
**Then** HTTP 403, `code` = `PERMISSION_DENIED`, `message` = `permission denied`.
Ответ не несёт `Operation`. Счётчик строк `kaname.operations` в изолированной фикстуре после
отказа совпадает со счётчиком перед запросом. Проверка полного вызова собирает оба
свидетельства — ответ края и отдельный срез БД.

**When** тот же запрос и вызывающий поданы напрямую на структурную проверку создания выдачи
в отдельной Go-пробе.
**Then** gRPC-код `FAILED_PRECONDITION`, `message` = `Role <прежний id admin> not found`.
`Operation` отсутствует, счётчик `kaname.operations` сохраняется. Этот вход проверяет
структурный отказ. Подписанный публичный вызов проверяется строкой FULL выше.

В запросе присутствует обязательная цель `target`. Живая сессия уровня 2 и положительный
близнец SRCI-08 подтверждают, что предметом отказа служит прежний ID роли. Близнец SRCI-03
проверяет успешное публичное чтение с новыми ID. Ни один из отказов этого сценария не несёт
`field_violations`.

### Сценарий 05: чистый накат сохраняет посев, а новые выдачи работают

**ID:** SRCI-05

**Given** чистый предшественник из §1. До наката снят срез строк двух исходных ролей.
**When** применяется миграция смены ID, до первого запуска службы.
**Then** версия миграции зафиксирована. Обе роли находятся по каноническим ID.
Сериализованные строки ролей после исключения поля `id` совпадают со срезом до наката.
Сюда входят имя, системный признак, правила, область, время создания и остальные поля.

**Given** служба запущена на этой базе, полномочия активированы штатным путём и стартовый
пересчёт проекций системных ролей завершён. Пользователи `U0`–`U4` имеют подтверждённые
адреса. В аккаунте `A1` владельца `U0` есть проект `P1` и зарегистрированный объект `O1`
типа `vpc.network`. У его зеркала тип модели `vpc_network`, канонический ID и правильные
родительские области. В группе `G1` аккаунта `A1` состоит `U2`. Владелец `U0` не субъект
проверок Ч1–Ч5. До трёх новых выдач проверка не наблюдает искомых прав ни в одной из Ч1–Ч5.
**When** `K` создаёт штатным `Create` три выдачи с целью `{"allInScope":{}}`.

| Выдача | Субъект | Роль | Область |
| --- | --- | --- | --- |
| B1 | `user:U1` | `domain.SystemAdminRoleID` | `iam.account`, `A1` |
| B2 | `group:G1#member` | `domain.SystemViewerRoleID` | `iam.account`, `A1` |
| B6 | `user:U4` | `domain.SystemAdminRoleID` | `iam.cluster`, `cluster_root` |

**Then** каждая операция имеет ID, доходит до `done=true` без `error` и сообщает ID своей
выдачи. `GetAccessBinding` по этим ID возвращает созданные выдачи с указанными субъектами,
областями, целями и каноническими `roleId`. `ListByRole` по `domain.SystemAdminRoleID`
находит B1 и B6. Для B6 предмет проверки — успешное создание кластерной выдачи и чтение
её `roleId`. Исторический результат права по B6 хранится в Д6 (§8).

**And** после материализации B1 и B2 подтверждаются все пять исходов через
`AuthorizeService.Check` от проверенного модуля на внутреннем входе. Проба ждёт
наблюдаемого результата материализации, а затем проверяет отказные близнецы на том же
состоянии. Положительные Ч1 и Ч2 подтверждают, что нужные факты уже построены.

| # | Субъект | Объект | Действие | Требуемое отношение | Ожидание |
| --- | --- | --- | --- | --- | --- |
| Ч1 | `user:U1` | `vpc_network`, `O1` | `vpc.networks.update` | `editor` | Разрешено по B1 |
| Ч2 | `user:U2` | `vpc_network`, `O1` | `vpc.networks.get` | `viewer` | Разрешено по B2 через членство |
| Ч3 | `user:U2` | `vpc_network`, `O1` | `vpc.networks.update` | `editor` | Отказ для того же члена группы |
| Ч4 | `user:U3` | `vpc_network`, `O1` | `vpc.networks.get` | `viewer` | Отказ пользователю без выдачи |
| Ч5 | `user:U3` | `vpc_network`, `O1` | `vpc.networks.update` | `editor` | Отказ пользователю без выдачи |

Форма B2 с `allInScope` сохраняет вывод редакции 3. Цель-перечень для отдельного объекта
проваливала структурную проверку покрытия типа на ревизии измерения
(`structural_gates.go` и `access_binding_target.go`, контроль @`3ca34095c`). Критерий
проверяет принимаемую API форму после первого запуска.

### Сценарий 06: прежние id остаются только в истории и защищённых ключах

**ID:** SRCI-06

**Given** чистый предшественник из §1. Прежние ID прочитаны у двух посеянных ролей и
сверены с исходным посевом. Для каждого прежнего ID существуют три записи в
`kaname.authority_policy_epoch` с ключами `role:<id>`, `carriers:role:<id>` и
`carrier_latch:role:<id>`. Сняты их `generation` и `revision` и срез старых строк ленты.

**When** проба обходит по каталогу PostgreSQL все отношения схемы `kaname`, которые хранят
строки, включая обычные таблицы, физические секции и материализованные представления.
Физическая строка читается ровно один раз, с учётом наследования и секционирования.
Для каждого отношения и каждого из двух прежних и двух новых ID проба перечисляет
совпадения по строке и полю, включая поля в массивах, ключи и значения во вложенных
документах. Она различает равенство и вхождение в часть значения и учитывает кратность.
Отчёт содержит перечень отношений, число прочитанных строк, исходные и итоговые числа
совпадений и дельты. Пустой обход и отсутствие ожидаемых исходных совпадений являются
ошибкой фикстуры.
**Then** до `Up` по каждому прежнему ID присутствуют одна роль и три ключа эпох. Все
дополнительные совпадения с прежними ID принадлежат сохранённым на этот момент строкам
ленты. По каждому каноническому ID во всех отношениях, включая ленту, число совпадений
равно нулю.

**When** на том же предшественнике применён `Up` и до запуска и активации снят второй
срез.
**Then** для каждой роли выполняется полный перечень допустимых совпадений и дельт.

| Отношение | Прежний ID | Канонический ID |
|---|---|---|
| `kaname.roles` | Одна исходная строка с этим `id` исчезла, итоговое число совпадений ноль | Появилась ровно одна строка. Единственное совпадение в ней — точное значение `id`. Остальные поля исходной строки совпадают |
| `kaname.authority_policy_epoch` | Сохранились ровно три исходные строки по точному значению поля `key`. Число совпадений прежнего ID в ключах не изменилось | Появились ровно три строки с ключами `role:<id>`, `carriers:role:<id>` и `carrier_latch:role:<id>` соответствующей роли. В каждой строке одно вхождение нового ID, только внутри `key` |
| `kaname.resource_journal` | Строки среза до `Up` сохранены целиком, со всеми позициями. Добавилось ровно одно событие `iam_role/DELETED` для этой роли с двумя точными совпадениями, только в `resource_id` и `payload.id` | Добавились ровно два события для этой роли, `iam_role/CREATED` и `iam_role/UPDATED`. В каждом два точных совпадения, только в `resource_id` и `payload.id` |
| Каждое прочее отношение и каждое поле вне перечисленных вхождений | Ноль | Ноль |

У каждой из шести прежних записей эпох сохранены значение `key` и `generation`,
а `revision` не уменьшилась. Для каждой из шести новых записей фиксируются значения
`generation` и `revision`. Защищённые ключи эпох остаются рабочими метаданными
полномочий. История ресурсов хранится отдельно в ленте. Оба прежних ID дают отказы
на входах SRCI-04. В полном отчёте совпадений сверх таблицы нет, в том числе в других
полях строк, из которых получены ожидаемые совпадения.

**Контроль детектора.** Именованная Go-проба повторно проверяет правила обхода на
отдельной копии данных снимка с добавленным обычным значением, содержащим канонический
ID в поле вне перечня. Подходящий пример — вложенная строка описания в строке из
прочего отношения. Один контрольный набор содержит такое вхождение, второй имеет
те же ожидаемые строки ролей, эпох и ленты, но нейтральное описание. Детектор сообщает
ровно одно лишнее совпадение с именем отношения и поля в первом наборе и проходит на
втором. Для чистого наката нужен самостоятельный зелёный результат полного обхода
реальной схемы.

### Сценарий 07: миграция не добавляет изменений выдач и субъектов

**ID:** SRCI-07

**Given** чистый предшественник из §1. Сняты полные срезы `kaname.access_bindings`,
`kaname.fga_outbox`, `kaname.subject_change_outbox` и `kaname.audit_outbox`. Стартовый
`head_id` получен от настоящего `InternalIAMService.PollSubjectChanges`, связанного с
репозиторием этой базы. В этом чистом отрицательном сценарии начальная позиция пустой
очереди может быть нулевой.
**When** применён `Up` до первого запуска и опрос повторён с сохранённым курсором.
**Then** обработчик возвращает пустой набор изменений и ту же позицию в этой изолированной
фикстуре. Все четыре среза совпадают до и после. События изменения ролей проверяет
отдельная лента в SRCI-12.

**Близнец SRCI-07б.** Отдельную чистую фикстуру накатывают, запускают и активируют.
В ней используют тот же штатный обработчик `PollSubjectChanges` с реальным репозиторием
новой базы. У обработчика получают свежий базовый `head_id` уже после подготовки
фикстуры. Непосредственно перед B3 повторный опрос с этой позиции возвращает пустой
набор изменений и тот же `head_id`.
**When** `K` создаёт через штатный API B3 для `user:U3` на `domain.SystemViewerRoleID`
в аккаунте `A1` с целью `{"allInScope":{}}` и операция завершается успешно.
**Then** тот же обработчик с сохранённого базового курсора возвращает `binding_upsert`
о `U3`. Тип субъекта — `user`, позиция изменения больше исходной, и `head_id` продвинулся.
Этот положительный контроль показывает действующий путь доставки изменений субъекта.

### Сценарий 08: исключение суперпользователя следует за новым id

**ID:** SRCI-08

**Given** база SRCI-01; вызывающий `K` и пользователь `U3` — те же, что в SRCI-04 (кластерный
администратор объявленным путём, роль вне предмета; живая сессия уровня «2» под
`required_acr_min = "2"`)
**When** `K` вызывает `POST /iam/v1/accessBindings` с телом `{"subjectType":"user",
"subjectId":"<U3>", "roleId":"<domain.SystemAdminRoleID>", "scopeType":"iam.cluster",
"scopeId":"cluster_root", "target":{"allInScope":{}}}` — цель «все объекты области» явным
выбором `allInScope`, как у держателя ствола (`system_class_s2_integration_test.go:382`)
**Then** ответ — `Operation`; полл `OperationService.Get(id)` до `done=true` — без `error`;
`GET /iam/v1/accessBindings/{id из ответа операции}` отдаёт `roleId` нового id

**Близнец SRCI-08б.** Тот же запрос — с той же целью `{"allInScope":{}}` — с
`roleId = domain.SystemViewerRoleID` (системная роль с
правилом-якорем `*`/`*`, но не суперпользователь) → HTTP 400, `code` = `INVALID_ARGUMENT`,
`message` = `GLOBAL scope requires names or labels selector for non-cluster-admin roles`;
операция не чеканится. Отличие — один факт: роль. Близнец заодно утверждает, что новый id
наблюдателя суперпользователем не признаётся.

### Сценарий 09: снят в редакции 2

**ID:** SRCI-09 — **снят**, номер не переиспользуется.

Редакция 1 проверяла отсутствие новых выдач при повторном старте. По измерению §0 и
историческому разбору редакции 3 манифестный посев не создаёт выдач на эти две роли.
Отсутствие выдач на прежние ID и появление штатных новых выдач проверяют SRCI-05,
SRCI-06 и SRCI-07.

### Сценарий 10: откат явно отказывает и сохраняет состояние

**ID:** SRCI-10

**Общий снимок отказов SRCI-10 и SRCI-11.** Снимок берётся в согласованной транзакции
чтения. Он включает перечень всех хранимых отношений схемы `kaname` по каталогу
PostgreSQL, количество и полное сериализованное мультимножество строк каждой таблицы
и каждого материализованного представления. Физические строки наследников и секций
читаются один раз. Включаются пустые таблицы, выдачи, история, эпохи, операции, служебные
строки и очереди. Отдельно снимаются текущая применённая версия Goose и все строки
`public.goose_db_version`. Сравнение по отношению и полным строкам учитывает дубликаты,
проверяет изменения, добавления и удаления. Прогоны изолируются от фоновых записей.
Подготовка фикстуры завершается до снимка, за исключением явно наблюдаемой фиксации
писателя в SRCI-11б.

**Given** чистый предшественник из §1.
**When** применяется `Up`, проверяется версия наката в Goose, снимается полный снимок
и до активации выполняется `Down`.
**Then** `Down` возвращает SQLSTATE `55000` с сообщением
`system role ID cutover is irreversible; use a fresh installation`. Версия остаётся
версией наката, все строки реестра версий и полный снимок схемы совпадают до и после.
**And** после штатной активации полномочий снимается новый полный снимок. Повторный
`Down` даёт тот же точный отказ. Версия, реестр и строки всей схемы сохраняются
относительно снимка непосредственно перед этой второй попыткой.

**Близнец SRCI-10б.** В отдельной чистой фикстуре после наката, запуска и активации `K`
создаёт через штатный API выдачу B4 пользователю `U3` на `domain.SystemAdminRoleID`
для `iam.cluster`, `cluster_root`, с целью `{"allInScope":{}}`. Операция должна завершиться
успешно и вернуть непустой ID реально существующей выдачи. До `Down` отдельный контроль
сохраняет ID, полный ответ `GetAccessBinding`, полную существующую строку
`kaname.access_bindings` и сверяет канонический `roleId` в API и БД. Также снимается общий
снимок отказа. Попытка отката даёт `55000` с тем же точным сообщением. После отказа
выдача по тому же ID читается в API и БД, полные значения B4 и канонический `roleId`
сохраняются. Полный снимок, применённая версия и реестр Goose также совпадают. Оба
контроля обязательны.

### Сценарий 11: несовместимый предшественник получает отказ без изменений

**ID:** SRCI-11

**Given** отдельный предшественник со штатно активированными полномочиями. После активации
снят полный снимок схемы, применённой версии и реестра Goose по правилу SRCI-10.
**When** применяется `Up` миграции смены ID.
**Then** SQLSTATE `55000` и сообщение `system role ID cutover requires a fresh installation`.
Снимки до и после равны по всем отношениям и реестру Goose. Обе прежние роли остались
по прежним ID. Роли с каноническими ID не появились.

**Близнец SRCI-11б — существующая ссылка на прежний ID.** Предложенный критерий до решения
владельца — подтвердить отказ на ссылке, зафиксированной конкурирующей транзакцией.
На другом чистом предшественнике полномочия ещё не активированы. В изолированной
фикстуре поддерживаемый писатель создаёт допустимую запись, которую миграция явно
проверяет. Фиксируется полный снимок перед попыткой `Up` и отдельно точная дельта
строк от одной транзакции писателя. `Up` запускается через Goose и ждёт завершения
писателя. Причину ожидания подтверждает наблюдение блокировки PostgreSQL. После
фиксации писателя в пределах действующего `lock_timeout` миграция возвращает
SQLSTATE `55000` и сообщение `system role ID cutover found existing references; use a fresh installation`.
Полный снимок после отказа совпадает со снимком до попытки с учётом только подтверждённой
дельты самого писателя. Независимо проверяются сохранность записи писателя, прежней
версии и реестра Goose, обеих прежних ролей и отсутствие обеих канонических ролей.

Если владелец выберет в Д7 проверку уже зафиксированной ссылки, её создают до исходного
снимка. Тогда два полных снимка сравниваются непосредственно, с теми же независимыми
утверждениями о ссылке, версиях и ролях. Для обоих вариантов нужны точные SQLSTATE
и сообщение. Истечение `lock_timeout` фиксируется отдельным исходом. Конкурентное
доказательство остаётся заявленным и открытым до решения Д7 (§8).

### Сценарий 12: подписчик получает смену id с сохранённого курсора

**ID:** SRCI-12

**Given** чистый предшественник из §1. Снят непустой срез ленты `subscriptionjournal.Table`
с позициями по `S0` включительно. Подписчик получает текущий конец через реальный сервер
подписки Kaname с отображением `subscriptionjournal.Journal()` и сохраняет курсор на `S0`.
В изолированной пробе предикат видимости допускает четыре проверяемых ID.
**When** применяется `Up`, после чего подписчик возобновляет чтение с сохранённого
курсора, до первого запуска и активации полномочий.
**Then** срез строк по `S0` включительно сохранён по значениям и позициям. За `S0` в ленте
ровно шесть новых событий вида `iam_role`, и сервер отдаёт их в том же порядке с
возрастающими позициями. Сначала для `system.admin` приходят `CREATED` и `UPDATED` с
новым ID и `DELETED` с прежним ID. Затем те же три события приходят для `system.viewer`.
Последняя переданная позиция совпадает с последней позицией этих строк в ленте.
Указанная последовательность шести записей описывает наблюдаемый результат этого
`Up` в данной фикстуре. Порядок доставки подписчикам в общем случае определяется
действующим контрактом подписки.
**And** после запуска повторное чтение с нового ID возвращает соответствующую роль
по SRCI-03, прежние ID дают соответствующие отказы SRCI-04. Для доказательства нужны
проверка чтения журнала и результаты проверок API на той же ревизии. Пообъектная политика
доступа подписчика относится к отдельному контракту сужения доставки.

**Близнец SRCI-12б.** В предшественнике есть остальные посеянные роли. Срез новых строк
ленты содержит только шесть названных событий. О прочих ролях и о выдачах в этом срезе
событий ноль. Проверка полного среза журнала обязательна: тестовый предикат видимости
из основного сценария сам по себе не обнаружит лишние строки, которые поток ему скрыл.

---

## §5. Дано → писатель

| Условие | Писатель или наблюдатель | Координата |
|---|---|---|
| Изолированный чистый предшественник и полный посев | `pgtest.NewEmptyDB` с `goose.UpTo` до предшественника смены ID. Для полного посева применяется вся цепочка | `internal/migrations/system_roles_canonical_cutover_integration_test.go`, `systemRoleCutoverPredecessorDB`. Исторический близнец восстанавливается в `internal/apps/kaname/api/access_binding/system_role_ids_world_integration_test.go` |
| Исходные и канонические ID | Исходные ID читаются из посеянных строк по имени роли либо выводятся из исходного посева и исторического переименования. Канонические берутся из доменных констант | `internal/migrations/0001_initial.sql`, `20260913143007_system_role_names_leave_the_platform_brand.sql`, `internal/domain/constants_extended.go` |
| Активированный предшественник и штатный запуск после наката | `StageFullAuthorityBundle`, `ActivateFullAuthorityBundle` и `ValidateFullAuthorityBundle`. Селекторы, глаголы и сегменты ролей досеваются в порядке старта | `openFullSystemRoleCutover` в тесте миграции. Порядок досева в `cmd/kaname/serve.go` и `wireSRCIWorld` |
| Вызывающий `K` и получатели | `kaname.restore_cluster_admin('user', K)`, подтверждение адреса, нормальная сессия уровня 2 | `wireSRCIWorld` и `system_class_s2_integration_test.go`. Подписанный запрос проходит через собственный фронт службы |
| `U0`–`U4`, `A1`, `P1`, `G1` и `O1` | Имеющиеся писатели пользователей, аккаунта, проекта и группы, запись членства, зарегистрированное зеркало объекта | `testhelpers_assignable_test.go` и `system_class_world_integration_test.go`, мир П1 |
| B1, B2, B3, B4 и B6 | После запуска `CreateAccessBinding` с `allInScope`, ожидание завершения операции и чтение созданной выдачи. Права B1 и B2 читаются после материализации | `internal/apps/kaname/api/access_binding/handler.go`, `create.go`, `GetAccessBinding`, `ListByRole` и сценарии SRCI-05, -07б, -08, -10б |
| Ч1–Ч5 | Реконсайлер разворачивает правило-подстановку на области аккаунта. Проверенный модуль вызывает `AuthorizeService.Check`. Сохраняются идентичности пользователя, группы, объекта и отношения из таблицы SRCI-05 | `internal/repo/kaname/pg/reconcile_adapter.go`, `rule_fingerprint.go` и проверка мира П1 в `system_class_world_integration_test.go` |
| Строки схемы и шесть прежних ключей эпох | Полный обход хранимых отношений по каталогу PostgreSQL. Ключи и поколения сравниваются раздельно, лента читается по `subscriptionjournal.Table` | SRCI-06. Посев эпох — `20261114000000_policy_source_epochs.sql`. Ограничения эпох — `authority_policy_epoch_monotonic_v2` |
| Курсор изменений субъектов и курсор ленты | `InternalIAMService.PollSubjectChanges` через настоящий репозиторий. Для ленты используется `CURRENT_END` и последующий запрос с полученной позицией | `internal/apps/kaname/api/internal_iam/handler.go` и `internal/subscriptionjournal/journal.go`. Обе проверки входят в пробу чистого наката |
| Полный снимок при отказах и обычная выдача B4 | Каталог хранимых отношений, полные мультимножества строк, текущая версия и реестр Goose. Штатные `CreateAccessBinding` и `GetAccessBinding`, завершение операции и отдельное чтение строки B4 | SRCI-10, SRCI-10б и SRCI-11. Реестр версий — `public.goose_db_version` |
| Ссылка на прежний ID для отказа `Up` | Зафиксированная запись из числа явно проверяемых миграцией. Для конкурентного варианта замок и завершение писателя наблюдаются в PostgreSQL | `20261214090000_system_roles_carry_canonical_ids.sql`, проверка существующих ссылок. Вариант доказательства — Д7 (§8) |

Прежние ID в новых проверках берутся из исходного посева. Критерий исходников в §6.6 сохраняет
свой отдельный смысл.

---

## §5а. Сценарий → производитель и проверка

| ID | Производитель результата | Проверка для итоговой ревизии |
|---|---|---|
| SRCI-01 | Канонический посев после всей цепочки и постраничное чтение ролей. Предшественник даёт близнеца 01б | Go, `TestSystemRoleIDs_SRCI01_SeededRoleIDsAreCanonical` и `TestSystemRoleIDs_SRCI01b_WithoutTheMigrationExactlyTheTwoAreMalformed` |
| SRCI-02 | Константы домена и `ids.HasKnownPrefix`. Прежние ID читаются из исходного посева | Go, `TestSystemRoleIDs_SRCI02_ConstantsAreCanonical` с близнецом 02б |
| SRCI-03 | `role.Get`, отдельно прочитанный авторский посев предшественника, `GetRoleCompiled` и компилятор F5 над эталонными правилами | Go, `TestSystemRoleIDs_SRCI03_RoleIsReadByTheNewID` с отдельной проверкой равенства `Get.rules` авторскому посеву и равенства `GetRoleCompiled.permissions` ожидаемой проекции F5 у каждой роли. Newman `IAM-ROL-GET-SRCI03-NEW-ID-OK` подтверждает публичное чтение |
| SRCI-04 | Форма и поиск роли на чтении. Подписанный FULL судит право выдачи, структурный вход проверяет присутствие роли перед созданием операции | Go, `TestSystemRoleIDs_SRCI04_OldIDsAddressNothing`. Newman `IAM-ROL-GET-SRCI04-OLD-ID-REFUSED` и прямое измерение отсутствия операции для полного вызова |
| SRCI-05 | Чистый накат, производители проекций при старте, штатное создание и чтение B1/B2/B6, `AuthorizeService.Check` | `TestSystemRolesCanonicalCutover/fresh_installation/SRCI-05` сверяет поля авторского посева. `TestFreshRoleCutoverCanonicalGrantJudgments/SRCI-05` проверяет три штатные выдачи, `ListByRole` и Ч1–Ч5 |
| SRCI-06 | Миграция, автоматическое создание новых эпох, защищённые прежние ключи и история ленты | Именованная Go-проверка полного до-/послеобхода с допустимыми вхождениями и дельтами на отношение, роль и поле. Отдельный именованный контроль обнаруживает лишнее вхождение нового ID |
| SRCI-07 | Реальные очереди, штатный опрос изменений и писатель B3 | `TestSystemRolesCanonicalCutover/fresh_installation/SRCI-07_NoSubjectChangesOnCutover` фиксирует срезы выдач и очередей, пустые изменения и тот же `head_id`. `TestSystemRoleIDs_SRCI07b_CreatePublishesSubjectChange` фиксирует пустой базовый опрос непосредственно перед B3 и `binding_upsert` после неё |
| SRCI-08 | `IsClusterAdminRole` и ворота кластерной выдачи используют канонические ID | Go, `TestSystemRoleIDs_SRCI08_SuperuserExceptionFollowsTheNewID`, и Newman `IAM-ROL-AB-SRCI08-SUPERUSER-NEW-ID`. Обе проверки включают близнеца 08б |
| SRCI-10 | Явный отказ `Down`, версия Goose и сохранность всей схемы | `TestSystemRolesCanonicalCutover/fresh_installation/SRCI-10/before_activation` и `TestSystemRolesCanonicalCutover/fresh_installation/SRCI-10/after_activation` проверяют точный отказ и полные снимки своей фазы, включая реестр Goose. `TestFreshRoleCutoverRefusalPreservesExistingCanonicalBinding/SRCI-10b` проверяет обычное создание и отдельный контроль B4 в API и БД, а также равенство полного снимка той же попытки `Down` |
| SRCI-11 | Проверка фазы полномочий, явные проверки ссылок и блокировки транзакции миграции | `TestSystemRolesCanonicalCutover/active_predecessor_refuses_without_changes/SRCI-11` проверяет отказ активного предшественника с полным снимком. `TestSystemRolesCanonicalCutover/SRCI-11b` проверяет ссылку по выбранному в Д7 варианту, с отдельным исходом, полными снимками и учётом подтверждённой дельты писателя в конкурентном варианте |
| SRCI-12 | `kaname.resource_journal`, три события на роль и сервер `subscriptionjournal.Journal()` | `TestSystemRolesCanonicalCutover/fresh_installation/SRCI-12_ReplaysCanonicalRoleChanges` фиксирует возобновление с сохранённого курсора и шесть событий. `TestSystemRolesCanonicalCutover/fresh_installation/SRCI-12b_NoUnrelatedJournalEvents` фиксирует полный срез ленты и отсутствие посторонних записей. Повторные чтения заверяются результатами SRCI-03 и SRCI-04 |

Таблица задаёт обязательные имена групп итогового прогона. Для SRCI-05, SRCI-10
и SRCI-11 указаны обязательные дочерние группы в контейнерах `TestSystemRolesCanonicalCutover`,
`TestFreshRoleCutoverCanonicalGrantJudgments` и
`TestFreshRoleCutoverRefusalPreservesExistingCanonicalBinding`. Имеющиеся результаты
этих контейнеров без событий дочерних групп относятся к диагностике. Номер
SRCI-09 остаётся снятым.

---

## §6. DoD — стадия S1

1. **Миграция — новым файлом** `internal/migrations/<номер>_<имя>.sql`; применённые файлы
   не изменены: `git diff --stat origin/main -- internal/migrations/0001_initial.sql
   internal/migrations/20260905040500_*.sql internal/migrations/20260913143007_*.sql` пуст.
   Точная база `main` и дерево общей поставки #1181 дают ровно две новые миграции.
   У них разные номера, и числовой порядок наката — #543, затем #76. Оба номера
   выше максимума применённых миграций базы и отдельно поставляемых миграций из
   независимых живых refs. Прогон §0.6 прилагает полный актуальный снимок refs
   на момент слияния и проверяет каждый ref на коллизии номеров нового набора.
   Копия файла пакета в том же PR или объявленном архиве учитывается по совпадению
   пути и blob. Другой путь или blob с тем же номером остаётся коллизией.
   Гейт монотонности зелёный. Миграция цитирует
   путь этой приёмки; `TestNewMigrationCitesAnApprovedAcceptance` зелёный на одобренном
   отпечатке.
2. **Форма:** SRCI-01, SRCI-01б, SRCI-02, SRCI-02б зелёные; `ids.HasKnownPrefix` истинно на
   обоих новых id.
3. **Гейт формы посева без исключений:** `TestSeededResourceIDsPassTheServiceOwnFormCheck`
   зелёный, ведомость `seededIDLedger` пуста, закрытый перечень `domain.SeededResourceIDs()`
   пуст либо снят вместе со своей ветвью в `ValidateResourceID` и гейтом предмета (исход
   выбирает замысел — §8, Д3); гейт судит id, который корпус оставляет в силе. Способность
   упасть доказана инъекцией: новая миграция, сеющая роль id вне формы, — красный; та же
   вставка с последующей миграцией, переводящей id в форму, — зелёный.
4. **Переносов выдачи между ролями нет:** `TestNoMigrationMovesGrantsBetweenRoles` и
   `TestMigrationRemovingGrantsLeavesATrace` зелёные **без** новой записи прощения и без
   изменения храповика `GrantRemovalRatchet`.
5. **Поведение и трассировка.** Сценарии SRCI-01–08 и SRCI-10–12 подтверждаются в составе
   одной окончательной ревизии поставки. SRCI-03–08 и SRCI-10–12 требуют прогона
   интеграционных Go-проверок на настоящем PostgreSQL. Для SRCI-03, SRCI-04 и SRCI-08
   прилагаются также результаты Newman на собственном публичном фронте в режиме FULL.
   В Newman присутствуют как минимум положительный кейс SRCI-03 и отрицательный
   кейс SRCI-04, а также пара SRCI-08/08б. Классы — `testing-newman.md#qa-classes-per-method`.
   Для отказов указывается точная тройка HTTP-статус, `code` и `message`. Отдельно
   указывается результат измерения операции для полного отказа SRCI-04 и структурного
   входа. `field_violations` в этих отказах отсутствуют.

   Трассировка Go содержит именованную функцию `TestSystemRoleIDs_SRCI<NN>_<Суть>` или
   поимённый дочерний тест с `SRCI-<NN>` в составе интеграционной функции. Для близнеца
   допускается утверждение в той же именованной пробе либо отдельный именованный дочерний
   тест. Результат связывает с каждым ID имена исполненных проверок, наблюдаемые свойства,
   исходы и коды выхода. Пропуски и результаты на иных деревьях учитываются отдельно.
   Для SRCI-05, SRCI-07, SRCI-10, SRCI-11 и SRCI-12 обязательны точные имена групп
   из §5а. Сюда входят обе пробы 05, обе фазы 10, отказ на активном предшественнике
   11 и близнецы 07б, 10б, 11б и 12б. Для каждой группы прилагаются её собственные
   события `RUN` и `PASS`, результаты конкретных утверждений и успешный код выхода
   соответствующего прогона пакета. PASS контейнера без поимённых событий этих групп
   учитывается как диагностический результат. Для SRCI-03 прилагаются два раздельных
   сравнения по каждой роли. Для SRCI-06 прилагаются поимённые результаты обхода и
   контроля детектора. Для каждой пробы SRCI-10 и SRCI-11 прилагаются исходы отказа
   и равенство соответствующих полных снимков.
   Считаются ровно 11 ID, перечисленных в §5а. Стабильная перепись по
   `git grep -ho 'SRCI-\?[0-9]\{2\}' -- '*_test.go' tests/newman | tr -d - | sort -u`
   дополняет поимённые события исполнения. SRCI-09 отсутствует среди действующих проб.

   Основание прогона указывает SHA головы выпуска и дерево, SHA фактического checkout,
   вид PostgreSQL-окружения и ссылки на попытки и артефакты. Синтетическая merge-ревизия
   PR годится при подтверждённом совпадении её дерева с итоговым деревом выпуска.
   Доказательства с промежуточного дерева остаются диагностикой. Для #1181 допускается
   прогон на GitHub-hosted runners с Docker и настоящим PostgreSQL в Testcontainers
   при соблюдении требований к доказательствам и итоговой ревизии (Д8).
6. **Литерал в дереве Kaname** (для #1181 — Д9, резерв `kaname#1052` по Р5 остаётся единственным исключением):
   - вне миграций в kaname на голове посадки —
     `git ls-files | xargs grep -l 'rol0\{9\}sys' | grep -v '^internal/migrations/.*\.sql$' |
     grep -vxFf <(git diff -G'rol0{9}sys' --name-only <база #1052> <голова #1052>) | wc -l`
     → **0**. Единственное исключение — файлы, в которые литерал внесла сама ветка `#1052`
     (резерв строки, которая не может стать id аккаунта, и его пробы и тексты); перечень
     выводится диффом ветки, а не выписывается (`-G` у git — расширенная форма выражения, отсюда
     `{9}` без обратных косых; на `origin/1052` @`1025bbabc` от `git merge-base origin/1052
     origin/main` — **12** файлов, из них в `internal/migrations/` — 0). Пока `#1052` не влита,
     исключение пусто и тот же конвейер без `grep -vxFf` → **0**;
   - в миграциях — `git ls-files -- 'internal/migrations/*.sql' | xargs grep -l 'rol0\{9\}sys' |
     wc -l` → **4** (три применённые + новая).
7. **Соседние приёмки** (§7): сценарий `KAN-SEED-1-13` объявлен заменённым этим документом в
   самом `seed-identity-names-its-own-service.md` строкой «правка после вердикта»; литерал в
   четырёх приёмках §0.2 заменён именем константы; гейт
   `TestAcceptanceEditedAfterItsVerdictSaysSo` зелёный.
8. **Комментарии, объявляющие прежние id неизменяемыми** (`constants_extended.go:51-64`,
   `seeded_ids.go:19-25`), сняты либо переписаны: после изменения они ложны.

Предикат «готово». Пункты 1–8 выполнены для одного закоммиченного дерева, полный хук
отправки завершён без отказов, для SRCI-11б представлено конкурентное доказательство по Д7.
Для #1181 применяются условия Д8 и Д9. В действующей записи ревью
и внешнем событии назван SHA-256 именно этой редакции. Для §6.6 сверяется свой отчёт о
литералах и его применимость к выпуску.

---

## §7. Отношение к соседним приёмкам

| документ | отпечаток (`sha256sum` @`092bee4fb`) | что здесь учтено | дублирования нет, потому что |
|---|---|---|---|
| `system-role-segments-resolve.md` | `3570293a3600d486dedf8863a867e54092ab5e1bc96c3cac863e6a15526d3a51` | литерал viewer — в его замерах (строки 219, 351, 424, 1672, 1888) как координата роли | его предмет — правила ролей; правила не меняются (§2) |
| `roles-come-as-data-not-migrations.md` | `33c87a6b93b3c00b845cbc2a427390a7f5e4d28e4756275f39cb0cf95e2c07d8` | рукописные id названы вне набора деривации (строки 87, 603-604, 1210) | его предмет — роли модулей; системные роли модулю не принадлежат |
| `seed-identity-names-its-own-service.md` | `7e4523566c2edddeb9b702801f07fa7076567f8dcd7d9badf1f756fb2464ed6d` | `KAN-SEED-1-13` «идентификаторы ролей не сдвинулись ни на символ» утверждает прежние литералы дословно — **противоречит** этой приёмке и заменяется ею | его предмет — имена; сценарий о неизменности id становится ложным и объявляется заменённым (DoD п.7). Файл сейчас правит `kaname#1065` (§0) — правка этой задачи в нём идёт **после** посадки `#1065` |
| `catalog-consequence-reaches-role-readers.md` | `ecbd1d40870bb2ee4941c8d9cbdd70f94e6a7ecdae617796c4b65aec2f6b87ff` | литерал — в выводе замеров (строки 300, 406-409, 2070) | предмет — последствия каталога |

Ни одна из трёх первых не имеет записи ревью в `docs/specs/reviews/` дерева kaname
(`ls docs/specs/reviews | grep -E 'system-role-segments|roles-come-as-data|seed-identity'` → 0
строк): статическое слово APPROVED в их шапке — наследство монорепо, действующим одобрением по
отпечатку оно не является. Опора этой приёмки на них — только на факты дерева, перемеренные выше.

---

## §8. Допущения и открытые вопросы

- **Д1 — область поиска литералов.** Три применённые миграции содержат прежние ID, а новая
  миграция адресует исходный посев. Пункт 6 DoD считает ровно четыре файла SQL и отдельно
  проверяет всё дерево поставки вне миграций с единственным решением Р5. Проверка
  исходников отличается по предмету от проверки строк базы в SRCI-06.
- **Д2 — данные чистого наката и сохранённая история.** Живые ссылки на прежний ID не
  переводятся из рабочей базы. На чистом предшественнике у очередей и выдач сохраняется
  состояние, подтверждённое SRCI-07. SRCI-06 разрешает прежние ID в уже записанной
  истории ленты, двух ожидаемых событиях `DELETED` и значениях `key` шести защищённых
  записей эпох. Старые ключи создаёт `20261114000000_policy_source_epochs.sql`. Триггеры
  `authority_policy_epoch_monotonic_v2` и `authority_policy_epoch_no_truncate_v2` держат
  неизменность ключа и поколения, монотонность ревизии и запрет удаления. Для новых ID
  создаются собственные ключи. Эти записи — метаданные полномочий. Они не дают адресовать
  прежнюю роль по API. Обход всей схемы выявляет остальные вхождения явно.
- **Д3 — судьба механизма «посеянного вопреки длине».** После изменения перечень пуст. Исход
  (снять перечень, его ветвь в `ValidateResourceID` и гейт предмета — либо оставить пустым под
  гейтом) — решение замысла, не приёмки; наблюдаемое одно и то же (SRCI-04 viewer). Рекомендация
  — снять: пустой механизм послабления без предмета — та же слепая зона, от которой его
  самоистечение и стерегло.
- **Д4 — пересечение с `kaname#1052`. Закрыт решением диспетчера (Р5):** вариант (а) — резерв
  прежнего id viewer из `#1052` остаётся (прежний id выдан наружу через `List`, и другому
  ресурсу он выдан быть не должен); одно исключение в DoD п.6, выводимое диффом ветки `#1052`.
  Порядок посадки не важен: `#1052` садится раньше — исключение непусто; позже — пусто.
  Сверх исключения — **допущение**: новые id обеих ролей имеют форму генератора с префиксом
  `rol`; отвергает ли их распознаватель id аккаунта из `#1052` формой, а не резервом, — предмет
  `#1052` (его проба посева против резерва, AID-39). Кто садится вторым, гоняет эту пробу на
  сведённой голове; красная — заказ к этой приёмке, а не молчаливая правка резерва.
- **Д5 — порядок чистой выкатки.** Миграция запускается перед первым запуском службы и
  активацией полномочий. Повторная установка начинается с новой базы с полной цепочкой.
  Поддерживаемая процедура установки сохраняет единую версию миграций и приложения.
  Границы отказов проверяются в SRCI-10 и SRCI-11.
- **Д6 — кластерная выдача роли администратора облака принимается, но прав не даёт.** Это
  находка вне предмета; задачу заводит диспетчер, здесь её не чинят. На `092bee4fb` глагол
  принимает `system.admin` на кластере с целью «все объекты» (исключение `helpers.go:380`),
  операция завершается без ошибки, а прав выдача не даёт:
  - у роли есть правила, а для роли с правилами построитель кортежей выдачи выпускает лишь
    указатель выдачи на родителя (`tuples.go:87-93`);
  - на кластере реконсайлер правило-подстановку не разворачивает намеренно
    (`rule_fingerprint.go:216-224`, `reconcile_adapter.go:405`);
  - отношение администратора облака на кластере пишут другие пути: служба кластера
    (`cluster/helpers.go:77`), посев первого администратора и восстановление объявленным путём.

  Записанное намерение обратное: `docs/engineering/architecture/explicit-rbac-model.md:187-189`
  («этот binding эмитирует то самое cluster-relation») и шапка `role_cluster_admin.go:49`.
  Измерено контролем фикстуры @`3ca34095c`: выдача формы `B6` глаголом — без ошибки, фактов
  отношения о субъекте 0, Check `update` на объекте — отказ.

  В данной приёмке по B6 и SRCI-08 проверяются создание кластерной выдачи и чтение её
  `roleId`. Пять ожидаемых решений SRCI-05 относятся к B1, B2 и пользователю без выдачи.
  Историческая находка по праву от B6 сохраняет отдельный предмет.

- **Д7 — открытое решение о доказательстве SRCI-11б.** Предложенная проверка сохраняет
  конкурирующего писателя и наблюдение его блокировки, с фиксацией ссылки в пределах
  `lock_timeout`. Если владелец подтверждает, что параллельные писатели исключены
  порядком установки, он отдельно решает, достаточно ли проверять отказ на уже
  зафиксированной допустимой ссылке. В обоих вариантах обязательны точные SQLSTATE
  и сообщение отказа, сохранность среза и отдельный отказ на активированном
  предшественнике. До решения конкурентное доказательство остаётся заявленным и открытым.
- **Д8 — место прогона §6.5 для #1181.** Для прогона используются GitHub-hosted runners
  с Docker. По каждому заданию проверяются тип раннера в журнале подготовки задания,
  идентификатор запуска, номер попытки и SHA проверяемого дерева.
  В редакции 3 требовался внешний кластер с `heavy-slot.sh`. Для #1181 сохраняются
  проверки на настоящем PostgreSQL в Testcontainers, прогоны Newman на собственном
  публичном фронте в режиме FULL и привязка всех результатов к итоговому дереву.
- **Д9 — область поиска литералов §6.6 для #1181.** Проверяется только дерево Kaname.
  Отчёт фиксирует ревизию, команды и результаты обеих проверок §6.6. Нулевой результат
  в kacho из §0.2 относится к исторической ревизии `41d7edad9b`. Повторять этот замер
  для приёмки #1181 не требуется.

## §8а. Условия к замыслу (не к приёмке)

Условия реализации, без которых «Тогда» не держится, но которые наблюдаемого поведения не
добавляют (`flow-acceleration.md` fa-b2). Здесь они названы, решаются — в замысле.

- **У1 — границы отказов (SRCI-11).** Миграция пользуется штатным протоколом
  `authority_protocol_drain()` и блокировками для проверки ссылок. Для предлагаемой
  конкурентной пробы писатель фиксирует поддерживаемую ссылку в допустимом окне ожидания.
  `pg_blocking_pids` подтверждает связь ожидания с этим писателем. Истечение лимита и
  отказ по существующей ссылке фиксируются как различные исходы.
- **У2 — события ролей (SRCI-12).** Изменение первичного ключа роли даёт `UPDATED` под
  новым ID. Миграция дополнительно записывает `CREATED` под новым ID и `DELETED` под
  прежним ID. Полный срез после прежнего курсора и повторное чтение с него служат
  отдельными проверками записи и доставки.
- **У3 — исход механизма «посеянного вопреки длине»** — Д3.

---

## §9. Признаки маршрута (для диспетчера)

proto — нет · схема БД — да (миграция данных без изменения схемы предмета) ·
публичное поведение — да (чтение ролей и отказы SRCI-03/-04) · поверхность безопасности —
да (исключение суперпользователя по ID и форма идентификатора, SRCI-04/-08) · поток
изменений — да (ровно шесть событий ролей по SRCI-12, снимки выдач и очередей по SRCI-07).
