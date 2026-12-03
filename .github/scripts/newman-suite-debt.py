#!/usr/bin/env python3

# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""ДОЛГ СКВОЗНОГО НАБОРА, НАЗВАННЫЙ ЧИСЛОМ: что на автономном стенде НЕ гоняется.

ПРЕДМЕТ. Автономный стенд поднимает службу посадкой `own` и её базу без края
платформы и её сервисов. Сквозной набор при этом
адресуется почти целиком к КРАЮ, и край — не транспорт: он производит проверяемые
свойства. Значит прогон здесь покрывает НЕ ВСЁ, и разница обязана быть напечатана
ЧИСЛОМ по каждой позиции — иначе зелёный шаг читается шире сделанного, а это брак
независимо от того, сколько сделано.

ВЕЛИЧИН ДВЕ, И ОНИ О РАЗНОМ. АДРЕСАЦИЯ выводится из самой коллекции — по
переменным адреса, которые её шаги действительно используют. РЕШЕНИЕ О
ПРОИЗВОДИТЕЛЕ выводом не берётся: оно ОБЪЯВЛЕНО ведомостью с доводом по каждой
позиции, и перепись его читает, а не производит.

ПОЧЕМУ ЭТО НЕ ОТКАЗ ОТ ПРЕЖНЕГО РЕШЕНИЯ, А ЕГО УТОЧНЕНИЕ. Здесь стояло «разрез
ВЫВОДИТСЯ, а не объявляется вторым списком», и довод — «выписанный перечень
разошёлся бы с деревом молча: новая коллекция в него просто не попала бы» — верен
для АДРЕСАЦИИ и остаётся в силе: она по-прежнему выводится. Неверен он оказался
для ПРОИЗВОДИТЕЛЯ, и вот чем.

Ярлык, выведенный из адреса, НЕОПРОВЕРЖИМ как утверждение о производителе:
переадресация коллекции меняет адрес И ярлык одним движением, поэтому ярлык не
может оказаться неверным ни при каком состоянии дерева. Генератор приписывает
`{{baseUrl}}` каждому шагу автоматически, значит ярлык края получает BY
CONSTRUCTION всякая коллекция, чьи шаги не переадресованы, — включая те, все
утверждения которых производит сама служба. На день разреза #24 таких было 40
из 41, и разрез, читавший ПРОДУКТ, а не адрес, дал по тем же 40: A 18 · B 9 ·
C 8 · D 5. Для восемнадцати выведенный ярлык был ложен.

Довод «перечень разошёлся бы молча» снят МЕХАНИЗМОМ, а не обещанием: ведомость
сверяется с деревом В ОБЕ СТОРОНЫ — коллекция без записи роняет перепись, запись
без коллекции роняет её же. Новая коллекция в ведомость не «не попадёт» — она
уронит прогон, пока решение о ней не записано.

ПЕЧАТАЮТСЯ ОБЕ ВЕЛИЧИНЫ ПО КАЖДОЙ ПОЗИЦИИ, и расхождение между ними видно, а не
сглажено: адресация говорит, куда коллекция стучится, ведомость — чей
производитель отвечает на её утверждения.

ПЕЧАТАЮТСЯ ОБЕ ВЕЛИЧИНЫ. «Гоняется здесь N» без «не гоняется M» скрывает ровно тот
случай, ради которого перепись и делается.

НЕПОСЕЯННОСТЬ — ТРИ СОСТОЯНИЯ, А НЕ ОДНО, И ОНИ ЛОМАЮТСЯ ПО-РАЗНОМУ. Прежний
предикат спрашивал одно («значение в шаблоне ПУСТО») и потому не видел двух
других: ключа с правдоподобным литералом ЧУЖОГО стенда (`userNOBId`, `userAAAId`,
`projectB1Id` несут непустые `usr…`/`prj…`) и ключа, которого в шаблоне НЕТ вовсе
(`iamRegistryTokenBaseUrl`, `jwtHumanCeremony*`). Оба выглядели покрытыми, и мера
работы переезда занижалась: коллекция читалась переводимой одним адресом, а на
стенде падала на пустоте. Состояния печатаются ОТДЕЛЬНО — своей переписью и рядом
с каждым названным ключом, — потому что чинятся они разным, а пустой ключ падает
ГРОМКО (страж набора утверждает его по имени до первого запроса), тогда как
литерал чужого стенда доезжает до службы и возвращается 403/404, то есть ПОХОЖИМ
НА ДЕФЕКТ ПРОДУКТА.

КАТЕГОРИЯ ВЕДОМОСТИ СВЕРЯЕТСЯ С ТРЕБОВАНИЕМ ЦЕРЕМОНИИ. Запись A у коллекции,
читающей предъявителя церемонии, объявляет её переводимой машинным посевом —
возможность, неисполнимую by construction. Сверка идёт в ОДНУ сторону: обратное
(«B не требует церемонии») находкой не объявляется, потому что у B бывает и другое
препятствие — недостижимый внешний поставщик.

«ГОНЯЕТСЯ» ЧИТАЕТСЯ ИЗ ОБЪЯВЛЕНИЯ КОНВЕЙЕРА, А НЕ ВЫВОДИТСЯ ИЗ ОТСУТСТВИЯ
ПРЕПЯТСТВИЙ. Прежняя редакция печатала «гоняется здесь: 1», не читая конвейер
ВОВСЕ: снятие шага прогона из `.github/workflows/e2e-newman.yml` величину не
меняло. То есть она утверждала «гоняется», а измеряла «ничто не мешает гонять» —
две разные вещи, и расходятся они именно в том случае, ради которого перепись
делается. Теперь у коллекции два независимых условия, и оба названы по каждой
позиции: препятствия по дереву И шаг конвейера, который её гоняет.

Объявление читается РАЗОБРАННЫМ (`yaml.safe_load`), а не подстрокой: имя
коллекции встречается в комментариях объявления десятки раз, и проверка по
подстроке считала бы собственное объяснение. Тело шага `run:` тоже читается
разобранным — как программа bash: прогон засчитывается команде прогонщика, а флаг
`--service` в комментарии тела, в строковом литерале и в данных heredoc прогоном
не является (`shell_commands`, `runner_stems`).

У КАЖДОЙ КОЛЛЕКЦИИ ЕСТЬ ПРОИЗВОДИТЕЛЬ В КОНВЕЙЕРЕ: шаг, который её гоняет, либо
ДЕРЖАТЕЛЬ — третье поле записи ведомости, задача, которая её прогонит. Прежде
запись несла категорию и довод, и «не гоняется» было концом записи: причина
печаталась, а кто снимет препятствие, не было записано нигде. Замер на `d22123ba`:
коллекций 47, гоняют шаги 17, у тридцати остальных держателя не было ни одного.
Сверка идёт В ОБЕ СТОРОНЫ: негоняемая коллекция без держателя роняет перепись, и
держатель у коллекции, которую шаг уже гоняет, роняет её же — запись пережила
свой предмет и истекает вместе с препятствием, а не остаётся ведомостью прощения.
Форма держателя закрыта (`HOLDER_RE`): адрес задачи и то, что она сделает.

ДЕРЖАТЕЛЬ ЖИВ (kaname#468). Закрытая задача записи не снимет, а форма этого не
видит: Ф5-24 держала закрытая kacho#1269, Ф5-12 — закрытая kaname#475. Состояние
каждого держателя спрашивается у трекера (`gh`, обёртка подставляемая), закрытый —
находка с именами записей, трекер не ответил — код 75, «не выполнилось».

ПОЛОСА, НАЗВАННАЯ ДЕРЖАТЕЛЕМ, СВЕРЯЕТСЯ С МОДУЛЕМ КЕЙСОВ (kaname#361). Держатель
вправе назвать полосы своей коллекции, и такое имя — утверждение о модуле:
полоса `<СЕМЕЙСТВО>-<номер>` стоит там приставкой значения `id=` кейса. Держатель
продолжал называть полосу IBT-12 после того, как её сняли вместе с зеркалом набора
ключей, и перепись этого не видела. Судится только семейство, которое модуль ведёт
сам; прочитанное, названное и судимое печатается числом (`reconcile_holder_lanes`).

ПОЗИЦИЯ ПРИЁМКИ — ВТОРАЯ ЕДИНИЦА ДОЛГА, И ОНА МЕЛЬЧЕ КОЛЛЕКЦИИ (kaname#449).
Ведомость производителя судит коллекцию, а приёмка объявляет сквозным отдельный
СЦЕНАРИЙ заголовком с перечнем уровней, где `E` — прогон на стенде, а `K` — прогон
снаружи через край платформы; оба сквозные (`THROUGH_LEVELS`). Законных форм
заголовка три, и каждая выведена обходом каталога приёмок: `**ID: <ID>** · I + E —
…`, `**<ID> — <заголовок>** · E + I` (уровни в конце строки) и `**<ID> (I).**`
(`SCENARIO_FORMS`). Прежде читалась одна первая, и позиция второй формы без кейса
давала код 0 (опыт J4 по kaname#449); прочитанное печатается числом ПО КАЖДОЙ
форме, а строка с перечнем, не разобранная ни одной, — находка незнакомой формы.
Такой сценарий без кейса ни в одной коллекции не виден ведомости коллекций вовсе:
ни одна коллекция не пропала, и перепись зеленела, пока DoD приёмки называл
позицию, которую никто не гоняет. Поэтому позиции уровня E ВЫВОДЯТСЯ из приёмок
(`docs/engineering/acceptance/*.md`) разбором заголовков сценариев, и каждая либо
НЕСЁТСЯ модулем кейсов (идентификатор стоит в строковом литерале модуля
`tests/newman/cases/<коллекция>.py`; комментарий не в счёт), либо записана в
`SCENARIO_DEBT` с доводом и держателем в закрытой форме `HOLDER_RE`, либо записана
в `SCENARIO_HOME` — её кейс лежит в наборе другого репозитория, и гоняет его шаг
конвейера там (координаты закрытой формы `HOME_CASE_RE`, `HOME_STEP_RE`; дерева
дома рядом нет, и перепись говорит, что его не сверяла). Сверка — в обе стороны:
позиция без кейса и без записи роняет перепись; запись, чью позицию уже несёт
модуль, запись без позиции уровня E и позиция, записанная и долгом, и домом,
роняют её же.

ИСХОДЫ:
    0  — перепись напечатана (долг — не отказ: он именно объявляется);
    1  — перепись беспредметна: коллекций либо шаблона окружения нет, разбор дал
         ноль. «Ноль находок» здесь означало бы «ноль прочитанного»;
   75  — УСЛОВИЕ НЕ СОЗДАНО: объявлений конвейера не прочитано ни одного либо нет
         разборщика YAML. Величина «гоняется» тогда не измерена, и печатать ноль
         значило бы выдать несозданное условие за вердикт.

САМОПРОВЕРКА — `--self-test`: синтетическое дерево, где коллекция БЕЗ препятствий
обязана попасть в «гоняется», с препятствием — в «не гоняется», а пустой обход
обязан дать отказ.
"""

from __future__ import annotations

import argparse
import ast
import json
import pathlib
import re
import subprocess
from collections.abc import Callable
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]

RC_UNMET = 75

VAR_RE = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}")
GET_RE = re.compile(r"pm\.environment\.get\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]")
CFG_RE = re.compile(r"pm\.environment\.get\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*BaseUrl)['\"]")

# Переменные адреса КРАЯ ПЛАТФОРМЫ. Их производитель — чужой стенд; наведение их
# на собственный фронт службы запрещено гейтом набора, и запрет верен: те же
# кейсы, тот же зелёный отчёт, проверено РАЗНОЕ.
EDGE_VARS = frozenset({"baseUrl", "internalBaseUrl", "externalBaseUrl"})
# Переменные адреса СОБСТВЕННЫХ HTTP-поверхностей службы — те, что автономный
# стенд производит сам: два REST-фронта и слушатель полосы входа паролем (Ф3,
# kacho#1269; поднимается посадкой `own` — стенд чарта, задание `chart-own`,
# посев `seed_login_lane.py`). Ярлык поверхности у трёх
# один — он контракт с посевом стенда (`--minted-surface`), а не описание порта.
OWN_VARS = frozenset({"ownRestBaseUrl", "ownInternalRestBaseUrl", "loginLaneBaseUrl"})
# Поверхности, которые служба поднимает, но чей ОТВЕТ зависит от недостижимого
# соседа: публикатор набора ключей и полоса docker-токена. Адрес публичного
# эндпоинта поставщика здесь больше не стоит: его читал только оракул сверки
# зеркала набора ключей, снятого вместе с зеркалом (kaname#361).
NEIGHBOUR_VARS = frozenset({"iamJwksBaseUrl", "iamRegistryTokenBaseUrl",
                            "registryDataPlaneBaseUrl"})
# ─────────────── СОСТОЯНИЕ КЛЮЧА: ТРИ, А НЕ ДВА ────────────────────────────
#
# Непосеянность — не одно состояние, и разные состояния ЛОМАЮТСЯ ПО-РАЗНОМУ.
# Прежний предикат спрашивал одно («значение в шаблоне пусто») и потому не видел
# двух других: ключ с правдоподобным литералом ЧУЖОГО стенда и ключ, которого в
# шаблоне нет вовсе. Оба выглядели покрытыми, и мера работы переезда занижалась.
#
#   · ПУСТО — строка в шаблоне есть, значения нет. Падает ГРОМКО: страж набора
#     (`require_env_url` и его родня) утверждает ключ по имени ДО первого запроса;
#   · ЛИТЕРАЛ ЧУЖОГО СТЕНДА — значение непустое и правдоподобное (`usr…`, `prj…`),
#     но куёт его ЧУЖОЙ посев. Доезжает до службы и возвращается 403/404, то есть
#     ПОХОЖИМ НА ДЕФЕКТ ПРОДУКТА — самый дорогой из трёх исходов;
#   · НЕТ В ШАБЛОНЕ — строки под ключ нет вовсе. Лечится иначе: сперва строка,
#     потом значение.
#
# Названия — КОНСТАНТЫ, а не текст в двух местах: самопроверка ищет ровно их, и
# переименование не оставит её зелёной на прежнем слове.
KEY_STATE_EMPTY = "пусто"
KEY_STATE_LITERAL = "ЛИТЕРАЛ чужого стенда"
KEY_STATE_ABSENT = "НЕТ в шаблоне"

# КЛЮЧ, КОТОРЫЙ КОЛЛЕКЦИЯ ПИШЕТ САМА, ПРЕПЯТСТВИЕМ НЕ ЯВЛЯЕТСЯ. Генератор заводит
# сотни рабочих записей (`opId`, `_pollCount`, `_provisionalIds`, идентификаторы
# созданного по ходу): их производит сам прогон, и требовать их от стенда значило
# бы объявить неисполнимую возможность.
#
# НАПИСАНИЙ ТРИ, И РАСПОЗНАВАТЕЛЬ ЗНАЕТ ВСЕ ТРИ (`testing.md` §«Гейт на класс»,
# п. 7). Тело шага лежит в JSON строкой, поэтому кавычка бывает и обычной, и
# ЭКРАНИРОВАННОЙ (`set(\"k\"` — так генератор пишет разбор набора ключей: замер
# по дереву даёт 4 вхождения в одной коллекции), а снятие (`unset`) — та же
# принадлежность ключа коллекции, что и запись. Предикат без учёта экранирования
# объявил бы `_facadeByKid` и `_facadeOwnByKid` требованием к стенду — то есть
# завёл бы ЛОЖНУЮ находку там, где ключ производит сам прогон.
_Q = r"\\?['\"]"
OWN_KEY_RE = re.compile(
    r"pm\.(?:environment|collectionVariables|variables|globals)\.(?:set|unset)\(\s*"
    + _Q + r"([A-Za-z_][A-Za-z0-9_]*)" + _Q)

# Предъявитель, которого машинный посев не производит: он требует ЧЕЛОВЕКА.
CEREMONY_PREFIXES = ("jwtHuman", "ceremony")
# ИДЕНТИФИКАТОР ЧЕЛОВЕКА ЦЕРЕМОНИИ — та же природа, что у его предъявителя, и тот
# же производитель. Выведено ЗАМЕРОМ по кейсам, а не по имени: `humanAccCrudUserId`
# читается в папке, чей предъявитель — `jwtHumanAccCrud`, утверждением
# «ownerUserId == caller», и образец требует префикса `usr`. То есть ключ есть
# идентификатор ТОГО ЖЕ вызывающего, и машинный посев не производит его ни при
# каком устройстве: служебная учётка человеком не является, её идентификатор несёт
# префикс `sva`, а подставленное значение дало бы кейс, проверивший подстановку.
#
# ИМЯ ВРЁТ В ОБЕ СТОРОНЫ, поэтому образец узкий. `svaInviteeId` по имени похож на
# приглашённого человека, а кейсы читают его при `subjectType=service_account` —
# это МАШИННЫЙ ключ, и он обязан остаться в машинном препятствии.
CEREMONY_ID_RE = re.compile(r"^human[A-Z][A-Za-z0-9]*UserId$")
# ПРЕДЪЯВИТЕЛЬ ПОВЫШЕННОГО УРОВНЯ — ТОГО ЖЕ ПРИНЦИПАЛА, ЧТО И БЕЗ ПОВЫШЕНИЯ, И
# ПРИРОДУ ОН НАСЛЕДУЕТ ОТ НЕГО (kaname#398). Уровень — свойство сессии входа:
# продукт берёт `acr` только из неё (`token_enrichment_service.go` кладёт
# пробросом, `authzguard/acr_floor.go` читает), и у ЧЕЛОВЕКА повышенный уровень
# куёт только церемония — вход вторым фактором. У МАШИНЫ уровня нет вовсе:
# общее правило повышения (`grpcsrv.EvaluateStepUp`) освобождает машинного
# принципала ПЕРВОЙ ветвью, до всякого сравнения `acr`, и порог его не касается.
#
# ЗДЕСЬ СТОЯЛО «`*StepUp` — церемония, под каким бы именем слот ни стоял», и
# довод опирался на шапку `cases/iam-interactive-client.py`: «`jwtAccountAdminAStepUp`
# is declared unforgeable by the seed itself». Довод ложен: шапка пересказывала
# запись платформы, которую там же сняли как опровергнутую — машинный посев этот
# слот ВЫДАЁТ, и законно, по той же ветви освобождения. Кейсы подтверждают это
# своим устройством: выпуск под `jwtAccountAdminAStepUp` опрашивается под
# `jwtAccountAdminA` (`iam-service-account.py`, `iam-user.py`,
# `iam-authz-grant-check-propagation.py`), то есть оба слота — ОДИН принципал.
# Человек под этим именем был бы другим принципалом, и его операция соседнему
# шагу не читалась бы (замер на автономном стенде: `404 operation … not found`).
#
# Поэтому признак — не суффикс сам по себе, а суффикс ПОВЕРХ ключа церемонии:
# `jwtHumanCeremonyStepUp` — человек, `jwtAccountAdminAStepUp` — машина.
CEREMONY_STEPUP_SUFFIX = "StepUp"
# АДРЕС ПОВЕРХНОСТИ — не удостоверение и не предмет посева: его НАЗЫВАЕТ посадка.
# Объединение всех трёх наборов адресов выше; своя поверхность здесь тоже нужна —
# посев её адреса пишет, и тогда ключ отсеется как покрытый, а не как адрес.
ADDRESS_VARS = EDGE_VARS | OWN_VARS | NEIGHBOUR_VARS


def is_ceremony_key(key: str) -> bool:
    """Ключ, производимый ЦЕРЕМОНИЕЙ человека: предъявитель либо его идентификатор.

    Повышенный уровень наследует природу предъявителя, которого повышает: суффикс
    снимается, и судится то, что осталось (см. `CEREMONY_STEPUP_SUFFIX`).
    """
    if key.endswith(CEREMONY_STEPUP_SUFFIX) and len(key) > len(CEREMONY_STEPUP_SUFFIX):
        return is_ceremony_key(key[: -len(CEREMONY_STEPUP_SUFFIX)])
    return key.startswith(CEREMONY_PREFIXES) or bool(CEREMONY_ID_RE.match(key))


def collections(newman: pathlib.Path) -> list[pathlib.Path]:
    return sorted((newman / "collections").glob("*.postman_collection.json"))


def template_keys(newman: pathlib.Path) -> dict[str, str]:
    """Объявленные ключи шаблона — СО ЗНАЧЕНИЯМИ.

    Прежде отдавалась пара множеств («все» и «пустые»), и вызывающий видел ровно
    два состояния ключа. Непосеянность их не исчерпывает (см. `key_state`), а
    третье — «в шаблоне его нет» — множеством «все» выражалось только вычитанием,
    которого никто не делал.
    """
    path = newman / "environments" / "local.postman_environment.template.json"
    if not path.is_file():
        return {}
    doc = json.loads(path.read_text(encoding="utf-8"))
    return {v["key"]: str(v.get("value", "")) for v in doc.get("values", [])}


def used_keys(text: str) -> set[str]:
    return set(VAR_RE.findall(text)) | set(GET_RE.findall(text))


# ЯРЛЫК КРАЯ НАЗЫВАЕТ ТО, ЧТО ПРЕДИКАТ СЧИТАЕТ. Прежде он звался «край
# платформы» — утверждением о ПРОИЗВОДИТЕЛЕ, — а считалась переменная базового
# адреса. Для восемнадцати коллекций из сорока это утверждение ложно, и отличить
# ложное от истинного читатель мог только прочитав их содержимое — ту самую
# работу, которую перепись обещает не требовать.
#
# Ярлыки собственной поверхности и соседа НЕ переименованы, и это решение:
# `--minted-surface` посева — контракт между посевом и переписью, и его ключ
# `служба (собственный REST-фронт)` сменить здесь в одиночку значило бы развести
# два места об одном предмете. Предмет задачи — ярлык, читаемый как вердикт о
# производителе; у собственной поверхности адрес и производитель совпадают.
SURFACE_EDGE = "адресуется к краю платформы"


def surface_of(text: str, keys: set[str]) -> str:
    """АДРЕСАЦИЯ коллекции: к чьему базовому адресу стучатся её шаги.

    Это НЕ утверждение о производителе: решение о нём объявлено `PRODUCER_LEDGER`.
    """
    addressed = set(CFG_RE.findall(text)) | (keys & (EDGE_VARS | OWN_VARS | NEIGHBOUR_VARS))
    if addressed & OWN_VARS:
        return "служба (собственный REST-фронт)"
    if addressed & EDGE_VARS or "baseUrl" in keys:
        return SURFACE_EDGE
    if addressed & NEIGHBOUR_VARS:
        return "служба + недостижимый сосед"
    return "не определена"


def key_state(key: str, declared: dict[str, str], own: set[str]) -> str | None:
    """Состояние ключа: что стенд обязан ему дать. `None` — не обязан ничего.

    ТРИ СОСТОЯНИЯ, А НЕ ОДНО, и это замер: прежний предикат спрашивал только
    `k in empty` и потому не видел ни ключа с литералом чужого стенда (их в
    шаблоне 16 имён, читают их 35 коллекций), ни ключа, которого в шаблоне нет
    вовсе (4 имени, 9 коллекций).

    ДВА ВЫЧЕТА, И КАЖДЫЙ НАЗВАН, ЧТОБЫ ЕГО НЕ ПРИНЯЛИ ЗА СЛЕПОТУ:

      · ключ, который коллекция ПИШЕТ САМА, — её собственная рабочая запись, а не
        требование к стенду. Замер: таких вычетов из сегодняшних препятствий
        РОВНО НОЛЬ (147 пустых ключей, самозаписанных среди них 0), то есть вычет
        ничего не маскирует — он гатит ТОЛЬКО новое третье состояние;
      · АДРЕС с непустым значением. Его поверхность уже названа отдельной строкой
        («адресуется к краю платформы»), и второй раз он не считается. Пустой либо
        отсутствующий адрес состояние получает — его называет посадка, и эту
        строку долг печатает.
    """
    if key == "runId" or key in own:
        return None
    if key not in declared:
        return KEY_STATE_ABSENT
    if not declared[key]:
        return KEY_STATE_EMPTY
    if key in ADDRESS_VARS:
        return None
    return KEY_STATE_LITERAL


def blockers(surface: str, keys: set[str], declared: dict[str, str],
             own: set[str], minted_by_surface: dict[str, set[str]],
             runs: list[str] | None = None) -> tuple[list[str], dict[str, int]]:
    """Препятствия коллекции. `minted` — ключи, которые посев дерева УМЕЕТ писать.

    ПРЕДМЕТ СЧИТАЕТСЯ ПОКЛЮЧЕВО, А НЕ ОДНИМ ФЛАГОМ «посев есть». Флаг снимал
    препятствие у ВСЕХ сразу: первый заведённый посев объявил бы посеянными и
    коллекции края, чьих удостоверений он не куёт, — и объявил бы молча. Разница
    наблюдаема: у коллекции края остаётся и своё препятствие края, и непокрытые
    ключи, а у собственной поверхности не остаётся ни одного.

    СЛОВО «удостоверение» ЗДЕСЬ НЕ УПОТРЕБЛЯЕТСЯ, и это замер: из шести пустых
    ключей `kaname-own-rest-front` — на день замера единственной коллекции своей
    поверхности — два (`ownRestBaseUrl`,
    `ownInternalRestBaseUrl`) — АДРЕСА собственных фронтов, которые производит
    сам стенд. Прежняя редакция называла удостоверениями все шесть.

    ПРИРОД У НЕПОКРЫТОГО КЛЮЧА ТРИ, И РАЗНЫЕ У НИХ ПРОИЗВОДИТЕЛИ. Прежняя
    редакция сваливала их в одно препятствие «нужен машинный посев», и это не
    неточность формулировки, а ОБЪЯВЛЕНИЕ НЕИСПОЛНИМОЙ ВОЗМОЖНОСТИ: строка звала
    читателя завести машинный посев тому, чего машинный посев не производит.
    Перепись по стволу 37ace71de4 дала на 20 ключей машинного препятствия 4 ключа
    природы «человек» (`humanAccCrudUserId`, `humanAccRdDeriveUserId`,
    `humanAccRdSagaUserId`, `jwtAccountAdminAStepUp`) и 2 природы «адрес»
    (`iamJwksBaseUrl`, `providerPublicBaseUrl`) — то есть каждый третий.
    Четвёртый «человек» того замера отнесён ошибочно: `jwtAccountAdminAStepUp` —
    слот машинного распорядителя (см. `CEREMONY_STEPUP_SUFFIX`, kaname#398).

      · ЦЕРЕМОНИЯ ЧЕЛОВЕКА — предъявитель человека либо его идентификатор;
      · АДРЕС поверхности — его называет посадка, не подписант;
      · машинный посев — удостоверение, которое чеканит сама служба.

    И ПОВЕРХНОСТЬ НАЗЫВАЕТСЯ В СТРОКЕ, А НЕ ТОЛЬКО СЧИТАЕТСЯ. Учёт по
    поверхности здесь с самого начала, а строка про него молчала: «не пишет ни
    один посев ЭТОЙ поверхности» не называла, КАКОЙ. Цена измерена и это план
    целой полосы: печатный долг показывал 39 коллекций с препятствием «нужен
    машинный посев», под него заводилась полоса «расширить посев», — а все 39
    суть коллекции КРАЯ, которым посев собственного фронта не зачитывается НИ
    ОДНИМ ключом by construction (ось 3г). Число, на которое ставился план,
    сдвинуть было нечем, и увидеть это по печатному долгу читатель не мог.

    КЛЮЧ ЗАЧИТЫВАЕТСЯ ТОЛЬКО СВОЕЙ ПОВЕРХНОСТИ, И ЭТО ЗАМЕР. Учёт по одному
    перечню имён снял препятствие посева у ВОСЬМИ коллекций, из которых СЕМЬ —
    коллекции КРАЯ платформы: их `jwtAccountAdmin*` производит чужой посев чужого
    стенда, а совпало только ИМЯ ключа. Предъявитель, выкованный на собственном
    фронте службы, краю не годится ничем — ни издателем, ни адресатом, ни
    арендатором. Поэтому `minted_by_surface` — отображение «поверхность → ключи»,
    и посев, своей поверхности не объявивший, не зачитывается НИКОМУ.
    """
    out = []
    if runs is not None and not runs:
        out.append("ни один шаг конвейера её не гоняет "
                   "(объявление читается разобранным YAML)")
    if surface == SURFACE_EDGE:
        out.append("адресуется к краю платформы (переменная базового адреса)")
    minted = minted_by_surface.get(surface, set())
    states = {k: key_state(k, declared, own) for k in sorted(keys)}
    need = [k for k, s in states.items() if s is not None]
    # ПЕРЕПИСЬ СЧИТАЕТ НЕПОСЕЯННОЕ, А НЕ ВСЁ ОБЪЯВЛЕННОЕ: ключ, который посев ЭТОЙ
    # поверхности куёт, состоянием долга не является — иначе величина росла бы
    # вместе с посевом, то есть двигалась бы в обратную сторону от цели.
    census = {KEY_STATE_EMPTY: 0, KEY_STATE_LITERAL: 0, KEY_STATE_ABSENT: 0}
    for k in need:
        if k not in minted:
            census[states[k]] += 1

    def named(ks: list[str]) -> str:
        """Ключи С ИХ СОСТОЯНИЕМ: чинятся они разным, и знать это надо сразу."""
        shown = ", ".join(f"{k} ({states[k]})" for k in ks[:3])
        return shown + ("…" if len(ks) > 3 else "")

    # КЛЮЧ ЦЕРЕМОНИИ, КОТОРЫЙ ПОСЕВ ЭТОЙ ПОВЕРХНОСТИ КУЁТ, ПРЕПЯТСТВИЕМ НЕ
    # ЯВЛЯЕТСЯ (kaname#398) — по тому же правилу, что машинный: зачитывается
    # только своей поверхности. Кто вправе ковать такой ключ, судит не перепись, а
    # основание объявления волны (`ceremony_credentials.py --verify`): машинный
    # посев с ключом церемонии — находка, и зачесть его здесь было бы нечем.
    ceremony = [k for k in need if is_ceremony_key(k) and k not in minted]
    rest = [k for k in need if not is_ceremony_key(k) and k not in minted]
    address = [k for k in rest if k in ADDRESS_VARS]
    machine = [k for k in rest if k not in ADDRESS_VARS]
    if ceremony:
        out.append(f"нужна ЦЕРЕМОНИЯ ЧЕЛОВЕКА ({len(ceremony)} ключ(ей) — "
                   f"предъявитель человека либо его идентификатор, производит их "
                   f"одна и та же церемония, а машинный посев не производит ни "
                   f"одного: {named(ceremony)})")
    if address:
        out.append(f"нужен АДРЕС поверхности «{surface}» ({len(address)} ключ(ей) — "
                   f"его НАЗЫВАЕТ посадка, ни один подписант его не выпускает: "
                   f"{named(address)})")
    if machine:
        out.append(f"нужен машинный посев поверхности «{surface}» "
                   f"({len(machine)} ключ(ей) окружения, которых не пишет ни один "
                   f"посев ЭТОЙ поверхности: {named(machine)})")
    return out, census


# ─────────────── ПРОГОН — ЭТО КОМАНДА ПРОГОНЩИКА, А НЕ ТЕКСТ ТЕЛА ─────────────
#
# Коллекцию гоняет шаг, чьё тело `run:` ВЫЗЫВАЕТ прогонщик набора
# (`tests/newman/scripts/run.sh`) с аргументом `--service <stem>`. Прежний
# распознаватель искал образец `--service <stem>` по всему телу и потому
# засчитывал прогоном флаг в комментарии тела, в строковом литерале `echo` и в
# данных heredoc: шаг, у которого прогон сняли, а упоминание оставили, числился
# гоняющим, и держателя у такой коллекции перепись не требовала.
#
# Тело разбирается как программа bash — оболочка шагов дерева (`defaults.run.shell:
# bash`, у GitHub-исполнителя она же по умолчанию): слова, кавычки, продолжение
# строки, комментарий с начала слова, разделители команд, перенаправления,
# heredoc и подстановка команды. Прогоном считается простая команда, чьё слово
# команды — путь к прогонщику, после необязательных присваиваний окружения,
# служебных слов (`if`, `then`, `!`, `exec`, …) и интерпретатора `bash`/`sh`;
# `bash -c '<строка>'` разбирается как вложенная программа. Шаг с иной
# оболочкой (`shell: python`, `pwsh`) не читается вовсе: его тело — не bash.
#
# ГРАНИЦА НАЗВАНА: судится команда, а не достижимость. Команда в теле функции
# или в ветке, которая не исполнится, засчитывается; условие `if:` шага и
# задания не вычисляется. Пропуск в обратную сторону — громкий: имя коллекции,
# вычисляемое во время прогона (`--service "$s"`), прогоном не засчитывается, и
# перепись потребует у такой коллекции держателя.
RUNNER_RE = re.compile(r"(?:^|/)scripts/run\.sh$")
STEM_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PREFIX_WORDS = frozenset({"if", "then", "elif", "else", "do", "while", "until",
                           "!", "{", "time", "exec", "command", "env"})
_SHELLS = frozenset({"bash", "sh"})
# Операторы, отсортированные по длине: первым совпадает самый длинный.
_SEP_OPS = ("&&", "||", ";;&", ";;", ";&", "|&", ";", "&", "|")
_REDIR_OPS = ("<<<", "<<-", "&>>", "<<", ">>", "<&", ">&", "&>", "<>", ">|",
              "<", ">")
_OPS = tuple(sorted(_SEP_OPS + _REDIR_OPS, key=len, reverse=True))


class _ShellEOF(Exception):
    """Кавычка либо подстановка не закрыта до конца тела: bash отказал бы."""


def _braced(s: str, i: int, word: list[str]) -> int:
    """`${…}` целиком — одно слово: внутри бывают пробел и `}` вложенной формы."""
    depth, j = 0, i
    while j < len(s):
        if s[j] == "{":
            depth += 1
        elif s[j] == "}":
            depth -= 1
            if depth == 0:
                word.append("$" + s[i:j + 1])
                return j + 1
        j += 1
    raise _ShellEOF


def _dquoted(s: str, i: int, word: list[str], cmds: list[list[str]]) -> int:
    """Тело двойных кавычек с позиции после `"`; подстановки внутри — команды."""
    while i < len(s):
        c = s[i]
        if c == '"':
            return i + 1
        if c == "\\" and i + 1 < len(s) and s[i + 1] in '$`"\\\n':
            if s[i + 1] != "\n":
                word.append(s[i + 1])
            i += 2
        elif c == "$" and s.startswith("$(", i):
            inner, i = _shell_list(s, i + 2, ")")
            cmds.extend(inner)
            word.append("$(…)")
        elif c == "`":
            inner, i = _shell_list(s, i + 1, "`")
            cmds.extend(inner)
            word.append("`…`")
        elif c == "$" and s.startswith("${", i):
            i = _braced(s, i + 1, word)
        else:
            word.append(c)
            i += 1
    raise _ShellEOF


def _skip_heredocs(s: str, i: int, pending: list[tuple[str, bool]]) -> int:
    """С позиции после перевода строки пропускает тела heredoc — это данные."""
    for delim, strip_tabs in pending:
        while i < len(s):
            end = s.find("\n", i)
            line = s[i:] if end < 0 else s[i:end]
            i = len(s) if end < 0 else end + 1
            if (line.lstrip("\t") if strip_tabs else line) == delim:
                break
    pending.clear()
    return i


def _shell_list(s: str, i: int, closer: str | None) -> tuple[list[list[str]], int]:
    """Простые команды программы bash с позиции `i` до `closer` (либо до конца).

    Команда — список слов после снятия кавычек. Возвращает команды и позицию
    после закрывающего знака. Незакрытая кавычка либо подстановка внутри
    вложенного разбора — `_ShellEOF` вызывающему; на верхнем уровне
    (`closer is None`) недописанная команда отбрасывается вместе с подстановками
    внутри неё, как отбросил бы её bash, а завершённые до неё сохраняются — их
    bash уже исполнил.
    """
    cmds: list[list[str]] = []
    cur: list[str] = []
    word: list[str] | None = None
    target: str | None = None      # "delim<-" | "delim" | "skip" — судьба слова
    pending: list[tuple[str, bool]] = []
    depth = 0
    mark = 0                       # len(cmds) после последней завершённой команды

    def end_word() -> None:
        nonlocal word, target
        if word is None:
            return
        w = "".join(word)
        word = None
        if target in ("delim", "delim<-"):
            pending.append((w, target == "delim<-"))
        elif target != "skip":
            cur.append(w)
        target = None

    def end_cmd() -> None:
        nonlocal cur, target, mark
        end_word()
        # Перенаправление не переходит границу команды: `<(` открывает новую.
        target = None
        if cur:
            cmds.append(cur)
        cur = []
        mark = len(cmds)

    n = len(s)
    try:
        while i < n:
            c = s[i]
            if closer == "`" and c == "`":
                end_cmd()
                return cmds, i + 1
            if closer == ")" and c == ")" and depth == 0:
                end_cmd()
                return cmds, i + 1
            if c == "\\":
                if s.startswith("\\\n", i):
                    i += 2
                    continue
                word = (word or []) + [s[i + 1:i + 2]]
                i += 2
                continue
            if c == "'":
                j = s.find("'", i + 1)
                if j < 0:
                    raise _ShellEOF
                word = (word or []) + [s[i + 1:j]]
                i = j + 1
                continue
            if c == '"':
                word = word or []
                i = _dquoted(s, i + 1, word, cmds)
                continue
            if c == "$" and s.startswith("$'", i):
                j, buf = i + 2, []
                while j < n and s[j] != "'":
                    esc = s[j] == "\\" and j + 1 < n
                    buf.append(s[j + 1] if esc else s[j])
                    j += 2 if esc else 1
                if j >= n:
                    raise _ShellEOF
                word = (word or []) + buf
                i = j + 1
                continue
            if c == "$" and s.startswith("$(", i):
                inner, i = _shell_list(s, i + 2, ")")
                cmds.extend(inner)
                word = (word or []) + ["$(…)"]
                continue
            if c == "`":
                inner, i = _shell_list(s, i + 1, "`")
                cmds.extend(inner)
                word = (word or []) + ["`…`"]
                continue
            if c == "$" and s.startswith("${", i):
                word = word or []
                i = _braced(s, i + 1, word)
                continue
            if c == "#" and word is None:
                j = s.find("\n", i)
                i = n if j < 0 else j
                continue
            if c in " \t":
                end_word()
                i += 1
                continue
            if c == "\n":
                end_cmd()
                i = _skip_heredocs(s, i + 1, pending)
                continue
            if c in "()":
                end_cmd()
                depth += 1 if c == "(" else -1
                i += 1
                continue
            op = next((o for o in _OPS if s.startswith(o, i)), None)
            if op is None:
                word = (word or []) + [c]
                i += 1
                continue
            if op in _SEP_OPS:
                end_cmd()
            else:
                # Номер дескриптора перед перенаправлением (`2>&1`) — не слово.
                if word is not None and "".join(word).isdigit():
                    word = None
                end_word()
                target = {"<<": "delim", "<<-": "delim<-"}.get(op, "skip")
            i += len(op)
        if closer is not None:
            raise _ShellEOF
        end_cmd()
        return cmds, i
    except _ShellEOF:
        if closer is not None:
            raise
        del cmds[mark:]
        return cmds, n


def shell_commands(body: str) -> list[list[str]]:
    """Простые команды тела шага `run:` — разбором, а не поиском по тексту."""
    return _shell_list(body, 0, None)[0]


def _runner_routes(argv: list[str]) -> list[tuple[str, str]]:
    """Коллекции, которые называет ОДНА простая команда, — если она прогонщик."""
    k = 0
    while k < len(argv) and (argv[k] in _PREFIX_WORDS or _ASSIGN_RE.match(argv[k])):
        k += 1
    if k < len(argv) and argv[k].rsplit("/", 1)[-1] in _SHELLS:
        k += 1
        while k < len(argv) and argv[k].startswith("-"):
            if argv[k] == "-c" and k + 1 < len(argv):
                return [route for sub in shell_commands(argv[k + 1])
                        for route in _runner_routes(sub)]
            k += 1
    hosted_native = k < len(argv) and argv[k].removeprefix("./") == ".github/scripts/run-rid-native-hosted.sh"
    direct_native = (k + 1 < len(argv) and argv[k].rsplit("/", 1)[-1] == "python3" and
                     argv[k + 1].removeprefix("./") == ".github/scripts/run-rid-native.py")
    if hosted_native or direct_native:
        # Засчитывается только вызов конкретной поддержанной коллекции с двумя путями вывода.
        options = argv[k + (1 if hosted_native else 2):]
        if len(options) == 6 and set(options[::2]) == {"--suite", "--private-dir", "--out"}:
            stem = options[options.index("--suite") + 1]
            if stem in _NATIVE_TESTS:
                return [(stem, "native")]
        return []
    if k >= len(argv) or not RUNNER_RE.search(argv[k]):
        return []
    out: list[tuple[str, str]] = []
    j = k + 1
    while j < len(argv):
        # Та же грамматика, что у разбора прогонщика: `--service` берёт следующее
        # слово целиком. Имя, собранное во время прогона, не литерал — и не счёт.
        if argv[j] == "--service" and j + 1 < len(argv):
            if STEM_RE.match(argv[j + 1]):
                out.append((argv[j + 1], "generic"))
            j += 2
            continue
        j += 1
    return out


def runner_stems(argv: list[str]) -> list[str]:
    """Сохраняет публичный API; вид маршрута читает перепись производителя."""
    return [stem for stem, _ in _runner_routes(argv)]


def _step_shell(step: dict, job: dict, doc: dict) -> str:
    """Оболочка шага: шаг → `defaults.run` задания → процесса → bash исполнителя."""
    def run_defaults(owner: dict) -> object:
        d = owner.get("defaults")
        return d.get("run") if isinstance(d, dict) else None

    for holder in (step, run_defaults(job), run_defaults(doc)):
        if isinstance(holder, dict) and isinstance(holder.get("shell"), str):
            return holder["shell"]
    return "bash"


def _partitioned_native_route(job_id, job, step, doc, argv):
    groups = {
        "rid03": ["registration", "delegation-role", "delegation-target", "delegation-subject", "issuers"],
        "rid05": ["retirement", "recovery"],
        "rid07": ["conflict", "exact"],
    }.get(job_id)
    if groups is None or job.get("continue-on-error") or step.get("continue-on-error") or step.get("if"):
        return None
    if job.get("strategy") != {"fail-fast": False, "matrix": {"partition": groups}}:
        return None
    stem = "registry-installation-" + job_id
    native = ["bash", ".github/scripts/run-rid-native-hosted.sh", "--suite", stem,
              "--private-dir", f"$RUNNER_TEMP/{job_id}-private", "--out", f"$RUNNER_TEMP/{job_id}-summary.json",
              "--partition", "$RID_PARTITION"]
    env = {**(doc.get("env") or {}), **(job.get("env") or {}), **(step.get("env") or {})}
    if argv != native or env.get("RID_PARTITION") != "${{ matrix.partition }}":
        return None
    body = step.get("run", "")
    commands = shell_commands(body)
    if commands[-1:] != [native] or re.search(r"[;|]|&&|\bset\s+\+e\b|(?:^|\n)\s*(?:if|exit)\s", body):
        return None
    return stem


def _rid_grouped_route(jobs: dict, doc: dict, rid: str) -> int | None:
    """Нативный маршрут требует точной матрицы и общего вердикта по всем сводкам."""
    producer_id = f"{rid}-shards"
    stem = f"registry-installation-{rid}"
    group_env = f"{rid.upper()}_GROUP"
    result_env = f"{rid.upper()}_SHARDS_RESULT"
    upload_name = stem + "-${{ matrix.group }}"
    producer_env = {group_env: "${{ matrix.group }}"}
    matrix = {"group": ["shape", "bounds", "enum-catalog"]}
    extra_args = [f"--{rid}-group", f"${group_env}"]
    if rid == "rid09":
        matrix = {"partition": ["negative", "lawful"]}
        extra_args = ["--partition", "$RID_PARTITION"]
        producer_env = {"RID_PARTITION": "${{ matrix.partition }}"}
        upload_name = stem + "-${{ matrix.partition }}"
    elif rid == "rid11":
        matrix = {"group": ["input", "identity", "proof-authority", "availability"], "mode": ["s1", "s2"]}
        extra_args += ["--rid11-mode", "$RID11_MODE"]
        producer_env["RID11_MODE"] = "${{ matrix.mode }}"
        upload_name += "-${{ matrix.mode }}"
    shards, aggregate = jobs.get(producer_id), jobs.get(rid)
    if not isinstance(shards, dict) or not isinstance(aggregate, dict):
        return None
    strategy = shards.get("strategy")
    if strategy != {"fail-fast": False, "matrix": matrix}:
        return None
    if aggregate.get("needs") != ["changes", producer_id]:
        return None
    native = ["bash", ".github/scripts/run-rid-native-hosted.sh", "--suite", stem,
              "--private-dir", f"$RUNNER_TEMP/{rid}-private", "--out", f"$RUNNER_TEMP/{rid}-summary.json",
              *extra_args]
    aggregate_command = ["python3", ".github/scripts/aggregate-rid-native-shards.py", "--source-revision", "$GITHUB_SHA",
                         "--source-tree", "$tree", "--collection",
                         f"$GITHUB_WORKSPACE/tests/newman/collections/{stem}.postman_collection.json",
                         "--input-dir", f"$RUNNER_TEMP/{producer_id}", "--out", f"$RUNNER_TEMP/{rid}-summary.json"]
    def steps(job):
        return [step for step in job.get("steps", []) if isinstance(step, dict)]
    def commands(step, job):
        shell = _step_shell(step, job, doc).split()
        return shell_commands(step["run"]) if (isinstance(step.get("run"), str) and shell and
               shell[0].rsplit("/", 1)[-1] in _SHELLS) else []
    producers = [step for step in steps(shards) if native in commands(step, shards)]
    if len(producers) != 1 or producers[0].get("continue-on-error") or shards.get("continue-on-error"):
        return None
    env = {**(doc.get("env") or {}), **(shards.get("env") or {}), **(producers[0].get("env") or {})}
    if any(env.get(key) != value for key, value in producer_env.items()):
        return None
    uploads = [step for step in steps(shards) if str(step.get("uses", "")).startswith("actions/upload-artifact@") and
               step.get("with", {}).get("name") == upload_name and
               step.get("with", {}).get("path") == "${{ runner.temp }}/" + rid + "-summary.json"]
    if len(uploads) != 1:
        return None
    download = ["gh", "run", "download", "$GITHUB_RUN_ID", "--repo", "$GITHUB_REPOSITORY",
                "--pattern", stem + "-*", "--dir", f"$RUNNER_TEMP/{producer_id}"]
    guarded_commands = [["test", f"${result_env}", "=", "success"],
                        ["git", "rev-parse", "HEAD^{tree}"], ["tree=$(…)"], download, aggregate_command]
    consumers = []
    for i, step in enumerate(aggregate.get("steps", [])):
        if not isinstance(step, dict) or commands(step, aggregate) != guarded_commands:
            continue
        env = {**(doc.get("env") or {}), **(aggregate.get("env") or {}), **(step.get("env") or {})}
        # Команды исполняются последовательно с немедленным отказом bash;
        # операторы оболочки не должны обходить проверку результата групп.
        body = step.get("run", "")
        if any(op in body for op in (";", "|", "&&", "\nif ", "\nexit ")):
            continue
        if _step_shell(step, aggregate, doc) != "bash":
            continue
        if step.get("continue-on-error") or aggregate.get("continue-on-error"):
            continue
        if env.get(result_env) != "${{ needs." + producer_id + ".result }}":
            continue
        if env.get("GH_TOKEN") != "${{ github.token }}":
            continue
        consumers.append(i)
    return consumers[0] if len(consumers) == 1 else None


def _pipeline_routes(workflows: pathlib.Path) -> dict[str, list[tuple[str, str]]]:
    """{stem: [(«задание/шаг», вид маршрута), …]} — вызовы в конвейере.

    Читается РАЗОБРАННЫЙ YAML: ключи `jobs:`, их `steps[]`, тело `run:`. Имя
    коллекции стоит в комментариях объявления десятки раз, поэтому подстрочный
    предикат считал бы собственное объяснение — тот же порядок, что требует ban #17
    от гейта на кириллический ключ задания. Тело `run:` тоже читается РАЗОБРАННЫМ —
    как программа bash (`shell_commands`), и прогоном засчитывается только
    команда прогонщика (`_runner_routes`), а не упоминание флага в её тексте.

    Пустой словарь означает РОВНО «ни один шаг не гоняет ни одной коллекции».
    Отличить это от «объявлений не прочитано» — забота вызывающего: он спрашивает
    `workflow_files` отдельно.
    """
    import yaml  # локально: его отсутствие — третий исход, а не отказ разбора

    out: dict[str, list[tuple[str, str]]] = {}
    for f in workflow_files(workflows):
        try:
            doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            raise Unmet(f"{f.name} не разбирается как YAML: {e}") from e
        if not isinstance(doc, dict):
            continue
        jobs = doc.get("jobs")
        if not isinstance(jobs, dict):
            continue
        aggregate_steps = {rid: _rid_grouped_route(jobs, doc, rid) for rid in ("rid09", "rid11", "rid12")}
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            for i, stepv in enumerate(job.get("steps") or []):
                if not isinstance(stepv, dict):
                    continue
                body = stepv.get("run")
                if not isinstance(body, str):
                    continue
                shell = _step_shell(stepv, job, doc).split()
                if not shell or shell[0].rsplit("/", 1)[-1] not in _SHELLS:
                    continue
                label = f"{f.name}:{job_id}/{stepv.get('name') or f'шаг {i + 1}'}"
                if i == aggregate_steps.get(job_id):
                    out.setdefault(f"registry-installation-{job_id}", []).append((label, "native"))
                for argv in shell_commands(body):
                    partitioned = _partitioned_native_route(job_id, job, stepv, doc, argv)
                    if partitioned is not None:
                        out.setdefault(partitioned, []).append((label, "native"))
                    for stem, route in _runner_routes(argv):
                        out.setdefault(stem, []).append((label, route))
    return out


def pipeline_runs(workflows: pathlib.Path) -> dict[str, list[str]]:
    """Прежняя публичная проекция: stem -> метки шагов, без смены API."""
    return {stem: [label for label, _ in entries]
            for stem, entries in _pipeline_routes(workflows).items()}


def workflow_files(workflows: pathlib.Path) -> list[pathlib.Path]:
    if not workflows.is_dir():
        return []
    return sorted(workflows.glob("*.yml")) + sorted(workflows.glob("*.yaml"))


class Unmet(Exception):
    """Условие не создано: величина не измерена, и ноль вместо неё — ложь."""


def seed_scripts(seed_dir: pathlib.Path) -> list[pathlib.Path]:
    """Посевы дерева — ОТБОРОМ по имени, а не перечнем и не перечнем исключений.

    Отбор глобом, потому что альтернативы хуже обе: выписанный перечень посевов
    разошёлся бы с деревом в одну сторону (новый посев в него не попал бы), а
    «любой .py/.sh, кроме названного» заставлял бы ИСПОЛНЯТЬ соседние файлы
    каталога ради вопроса, посев ли это. Прежняя редакция несла именно такое
    исключение по имени — у него не было предмета, кроме одного файла.
    """
    if not seed_dir.is_dir():
        return []
    out = sorted(p for p in seed_dir.glob("seed_*.py") if p.is_file())
    out += sorted(p for p in seed_dir.glob("seed-*.sh") if p.is_file())
    return out


def _ask(script: pathlib.Path, flag: str) -> tuple[int, list[str]]:
    cmd = ([sys.executable, str(script), flag] if script.suffix == ".py"
           else [str(script), flag])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    return proc.returncode, [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]


def minted_by_seeds(scripts: list[pathlib.Path]
                    ) -> tuple[dict[str, set[str]], list[str]]:
    """Спросить у КАЖДОГО посева, какие ключи он пишет И ДЛЯ КАКОЙ ПОВЕРХНОСТИ.

    Перепись не держит второй копии ни перечня, ни поверхности: копия разошлась бы
    с посевом молча и разошлась бы в одну сторону. Посев, который на вопрос не
    отвечает, в счёт НЕ идёт и называется отдельной строкой — «посев есть, а что он
    пишет, неизвестно» и «посева нет» ведут читателя в разные места.

    ПОВЕРХНОСТЬ СПРАШИВАЕТСЯ ОТДЕЛЬНЫМ ВОПРОСОМ И FAIL-CLOSED. Посев, назвавший
    ключи и НЕ назвавший поверхность, не зачитывается никому: молча зачесть его
    значило бы вернуть учёт по совпадению имён, который и дал 40 → 32 через два
    разных стенда.
    """
    minted: dict[str, set[str]] = {}
    mute: list[str] = []
    for script in scripts:
        try:
            rc_keys, keys = _ask(script, "--minted-keys")
        except (OSError, subprocess.SubprocessError) as e:
            mute.append(f"{script.name}: не запустился ({e})")
            continue
        if rc_keys != 0 or not keys:
            mute.append(f"{script.name}: не назвал ни одного ключа "
                        f"(код {rc_keys})")
            continue
        try:
            rc_surf, surf = _ask(script, "--minted-surface")
        except (OSError, subprocess.SubprocessError) as e:
            mute.append(f"{script.name}: НЕ НАЗВАЛ СВОЕЙ ПОВЕРХНОСТИ "
                        f"(не запустился: {e})")
            continue
        if rc_surf != 0 or len(surf) != 1:
            mute.append(f"{script.name}: НЕ НАЗВАЛ СВОЕЙ ПОВЕРХНОСТИ "
                        f"(код {rc_surf}, строк {len(surf)}) — его {len(keys)} "
                        f"ключ(ей) не зачтены НИКОМУ: имя ключа совпадает через "
                        f"разные стенды, а предъявитель не переносится")
            continue
        minted.setdefault(surf[0], set()).update(keys)
    return minted, mute


def ceremony_need_of(text: str, declared: dict[str, str]) -> list[str]:
    """Ключи ЦЕРЕМОНИИ, которых коллекция ждёт от посева, а не ставит сама.

    ОДНА функция на двух читателей: этот разрез и объявление волны церемонии
    (`tests/authz-fixtures/ceremony_credentials.py`). Перечень волны обязан быть
    равен перечню «нужна церемония» отсюда, и равенство держится построением —
    второй предикат того же предмета разошёлся бы с первым молча.
    """
    own = set(OWN_KEY_RE.findall(text))
    return sorted(k for k in used_keys(text)
                  if key_state(k, declared, own) is not None and is_ceremony_key(k))


def ceremony_need(newman: pathlib.Path) -> dict[str, list[str]]:
    """По КАЖДОЙ коллекции набора — ключи церемонии, которых она ждёт от посева.

    Пустой обход — отказ, а не пустой ответ: «ни одной коллекции не нужна
    церемония» и «не прочитано ни одной коллекции» ведут читателя в разные места.
    """
    cols = collections(newman)
    if not cols:
        raise ValueError(f"в {newman / 'collections'} не прочитано ни одной коллекции")
    declared = template_keys(newman)
    if not declared:
        raise ValueError("шаблона окружения нет — природу ключа вывести не из чего")
    return {col.name[: -len(".postman_collection.json")]:
            ceremony_need_of(col.read_text(encoding="utf-8"), declared)
            for col in cols}


# Входы настоящего производителя: installation_newman_bridge_test.go,
# installation_newman_install_test.go, installation_native_renewal_test.go и
# installation_newman_repeat_test.go и installation_newman_retirement_test.go.
# RID03/05/06/07/09/10 получают входы из собственных Newman adapters и общего моста.
# Контракт относится только к native-маршруту.
_NATIVE_INPUTS = {
    'registry-installation-rid11': frozenset({'jwtRIDOperator', 'rid11Expected', 'rid11ClientAssertion', 'rid11IssuanceOrigin'}),
    'registry-installation-rid12': frozenset({'jwtRIDOperator', 'rid12Expected'}),
    'registry-installation-rid03': frozenset({'jwtRIDOperator', 'jwtRIDIssuer', 'jwtRIDCreator', 'rid03Expected'}),
    'registry-installation-rid05': frozenset({'jwtRIDOperator', 'jwtRIDIssuer', 'rid05Expected', 'rid05ClientAssertion', 'rid05IssuanceOrigin'}),
    'registry-installation-rid06': frozenset({'jwtRIDOperator', 'jwtRIDIssuer', 'jwtRIDCreator', 'rid06Expected'}),
    "registry-installation-rid01": frozenset({
        "jwtRIDOperator", "jwtRIDCreator", "jwtRIDExpiredCreator",
        "rid01Expected", "rid01ClientAssertion", "rid01IssuanceOrigin"}),
    "registry-installation-rid02": frozenset({
        "jwtRIDOperator", "rid02Expected", "ridSystemId"}),
    "registry-installation-rid04": frozenset({
        "jwtRIDOperator", "jwtRIDIssuer", "rid04Expected"}),
    "registry-installation-rid07": frozenset({"jwtRIDOperator", "rid07Expected"}),
    "registry-installation-rid08": frozenset({"jwtRIDOperator", "rid08Expected", "ridSystemId", "ridDeletedAccountId"}),
    "registry-installation-rid09": frozenset({"jwtRIDOperator", "rid09Expected"}),
    "registry-installation-rid10": frozenset({
        "jwtRIDOperator", "jwtRIDCreator", "rid10Expected"}),
}
_NATIVE_TESTS = {
    'registry-installation-rid11': ('TestRID_11_InputAuthnAuthorityBackend', 128),
    'registry-installation-rid12': ('TestRID_12_ClosedShapeAndBounds', 65),
    'registry-installation-rid03': ('TestRID_03_DelegatedGrantAndIssuerBounds', 44),
    'registry-installation-rid05': ('TestRID_05_CreatorDeletionAndNewID', 30),
    'registry-installation-rid06': ('TestRID_06_RevokeDuringApply', 30),
    "registry-installation-rid01": ("TestRID_01_CleanInstallAndRenewal", 8),
    "registry-installation-rid02": ("TestRID_02_ConcurrentAndRepeat", 4),
    "registry-installation-rid04": ("TestRID_04_CreatorRetirement", 14),
    "registry-installation-rid07": ("TestRID_07_ExistingPairConflict", 32),
    "registry-installation-rid08": ("TestRID_08_SnapshotPagesAndFutureAccount", 6),
    "registry-installation-rid09": ("TestRID_09_WholeDeliveryPreflight", 32),
    "registry-installation-rid10": ("TestRID_10_MidRunFaultAndRetirement", 6),
}
# Конкретные читаемые слоты keys.forEach из общего _CONFIG нативных коллекций.
# Не префикс: новый rid10* ключ не считается произведённым автоматически.
_NATIVE_DERIVED = frozenset(
    "rid10" + field + "_" + kind
    for field in ("GetId", "Page")
    for kind in ("accounts", "serviceAccounts", "groups", "roles", "bindings", "delegations")
) | frozenset({"rid10Account_serviceAccounts", "rid10Account_groups", "rid10Account_delegations"})

# Только точные слоты публичных коллекций RID02/09; другим suites они не выдаются.
_NATIVE_SUITE_DERIVED = {
    "registry-installation-rid11": frozenset({"rid10Listed_serviceAccounts"}),
    "registry-installation-rid09": frozenset({
        'rid09GetId_accounts',
        'rid09GetId_serviceAccounts',
        'rid09GetId_groups',
        'rid09GetId_roles',
        'rid09GetId_bindings',
        'rid09GetId_delegations',
        'rid09Page_accounts',
        'rid09Page_serviceAccounts',
        'rid09Page_groups',
        'rid09Page_roles',
        'rid09Page_bindings',
        'rid09Page_delegations',
        'rid09Account_serviceAccounts',
        'rid09Account_groups',
        'rid09Account_delegations',
    }),
    "registry-installation-rid02": frozenset({
        'rid02Account',
        'rid02AccountIndex',
        'rid02AccountTokens',
        'rid02AccountsPage',
        'rid02AccountsSeen',
        'rid02DetailIndex',
        'rid02GDGetSeen',
        'rid02GDId',
        'rid02GDList',
        'rid02GDPage',
        'rid02GDSeen',
        'rid02GDTokens',
        'rid02SADetailIndex',
        'rid02SAGetSeen',
        'rid02SAId',
        'rid02SAList',
        'rid02SAPage',
        'rid02SASeen',
        'rid02SATokens',
    }),
}


def _native_declared(root: pathlib.Path) -> set[str]:
    """Поддержанная suite должна оставаться объявленной самим producer; без исполнения."""
    try:
        tree = ast.parse((root / ".github/scripts/run-rid-native.py").read_text(encoding="utf-8"))
    except (OSError, SyntaxError, UnicodeError):
        return set()
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "CASES"
                and isinstance(node.value, ast.Dict)):
            out = set()
            for key, value in zip(node.value.keys, node.value.values):
                if (isinstance(key, ast.Constant) and isinstance(key.value, str)
                        and key.value in _NATIVE_TESTS and isinstance(value, ast.Tuple)
                        and len(value.elts) == 3 and isinstance(value.elts[0], ast.Constant)
                        and isinstance(value.elts[2], ast.Constant)
                        and (value.elts[0].value, value.elts[2].value) == _NATIVE_TESTS[key.value]):
                    out.add(key.value)
            return out
    return set()


def _native_unused_preamble(text: str) -> set[str]:
    # Эти два чтения общего preamble лишь сохраняют неиспользуемые alias.
    # Зачёт исчезает при любой правке строки или повторном упоминании input/output.
    try:
        doc = json.loads(text)
    except (ValueError, TypeError):
        return set()
    if not isinstance(doc, dict):
        return set()
    events = doc.get("event")
    if not isinstance(events, list):
        return set()
    lines = []
    for event in events:
        if not isinstance(event, dict) or event.get("listen") != "prerequest":
            continue
        script = event.get("script")
        if (isinstance(script, dict) and script.get("type") == "text/javascript"
                and isinstance(script.get("exec"), list)):
            lines.extend(script["exec"])
    return {source for source, target in (
        ("existingProjectId", "_suiteProjectId"),
        ("existingProjectCrossId", "_suiteFolderCrossId"))
        if text.count(source) == text.count(target) == 1 and
        lines.count(f"pm.environment.set('{target}', pm.environment.get('{source}'));") == 1}


def _route_blockers(stem, surface, keys, declared, own, minted, entries, native_declared, text=""):
    # Каждому виду вызова нужен свой producer. Native не снабжает generic даже
    # в одном шаге: объединение препятствий, а не объединение возможностей.
    kinds = {kind for _, kind in entries} or {"generic"}
    blocked, states = [], {}
    for kind in sorted(kinds):
        route_own, route_minted = own, minted
        if kind == "native":
            if stem not in native_declared:
                blocked.append("нативный производитель не объявляет поддержанную коллекцию")
            else:
                route_own = own | _NATIVE_DERIVED | _NATIVE_SUITE_DERIVED.get(stem, frozenset()) | _native_unused_preamble(text)
                # Native не запускает generic seeds; origin даёт run-rid-native.cjs.
                route_minted = {surface: _NATIVE_INPUTS[stem] | {"ownRestBaseUrl"}}
        bl, counts = blockers(surface, keys, declared, route_own, route_minted,
                              [label for label, route in entries if route == kind])
        blocked.extend(b for b in bl if b not in blocked)
        for state in counts:
            states.setdefault(state, set())
        for key in keys:
            state = key_state(key, declared, route_own)
            if state is not None and key not in route_minted.get(surface, set()):
                states[state].add(key)
    return blocked, {state: len(missing) for state, missing in states.items()}


def survey(newman: pathlib.Path, workflows: pathlib.Path):
    """Разрез дерева: (гоняемые, заблокированные, по поверхности, по препятствию, …).

    Вынесен отдельной функцией затем, чтобы держатель согласованности
    (`tests/newman/scripts/pipeline_claims_test.py`) спрашивал ТУ ЖЕ величину, а не
    считал свою: второй счётчик того же предмета расходится с первым молча.
    """
    cols = collections(newman)
    declared = template_keys(newman)
    if not cols:
        raise ValueError(f"в {newman/'collections'} не прочитано ни одной коллекции — "
                         f"перепись беспредметна, а не пуста")
    if not declared:
        raise ValueError("шаблона окружения нет — препятствия вывести не из чего")

    wfs = workflow_files(workflows)
    if not wfs:
        raise Unmet(f"в {workflows} не прочитано ни одного объявления конвейера — "
                    f"величина «гоняется» НЕ ИЗМЕРЕНА, и ноль вместо неё был бы ложью")
    routes = _pipeline_routes(workflows)
    runs = {stem: [label for label, _ in entries] for stem, entries in routes.items()}
    native_declared = _native_declared(newman.parent.parent)

    seed_dir = newman.parent / "authz-fixtures"
    scripts = seed_scripts(seed_dir)
    minted, mute = minted_by_seeds(scripts)

    runnable, blocked = [], []
    by_surface: dict[str, int] = {}
    by_blocker: dict[str, int] = {}
    by_state: dict[str, int] = {KEY_STATE_EMPTY: 0, KEY_STATE_LITERAL: 0,
                                KEY_STATE_ABSENT: 0}
    ceremony_need: dict[str, list[str]] = {}
    for col in cols:
        text = col.read_text(encoding="utf-8")
        keys = used_keys(text)
        surface = surface_of(text, keys)
        by_surface[surface] = by_surface.get(surface, 0) + 1
        # Имя коллекции — БЕЗ приставки формата: `Path.stem` снимает только `.json`,
        # оставляя `.postman_collection`, и перепись читалась бы шумом.
        stem = col.name[: -len(".postman_collection.json")]
        own = set(OWN_KEY_RE.findall(text))
        ceremony_need[stem] = ceremony_need_of(text, declared)
        bl, states = _route_blockers(stem, surface, keys, declared, own, minted,
                                     routes.get(stem, []), native_declared, text)
        for state, n in states.items():
            by_state[state] += n
        if bl:
            blocked.append((stem, surface, bl))
            for b in bl:
                head = b.split(" (")[0]
                by_blocker[head] = by_blocker.get(head, 0) + 1
        else:
            runnable.append((stem, surface, runs.get(stem, [])))
    return (cols, wfs, runs, scripts, minted, mute, runnable, blocked,
            by_surface, by_blocker, by_state, ceremony_need)


def blocked_stems(newman: pathlib.Path, workflows: pathlib.Path) -> dict[str, list[str]]:
    """{stem: [препятствие, …]} — для держателя согласованности дерева."""
    blocked = survey(newman, workflows)[7]
    return {stem: bl for stem, _, bl in blocked}


# ─────────────────── ВЕДОМОСТЬ ПРОИЗВОДИТЕЛЯ: РЕШЕНИЕ, А НЕ ВЫВОД ───────────
#
# Ключ — стебель коллекции, значение — (категория, довод, держатель). Источник решения —
# разрез #24, читавший ПРОДУКТ: какие свойства утверждает коллекция и чей
# производитель их даёт. Адрес, по которому она сегодня стучится, решения не
# определяет: генератор приписывает переменную края каждому шагу сам.
#
# КАТЕГОРИИ ЗАКРЫТЫ, и у каждой свой исход:
#   A — производитель СЛУЖБА: переезжает на собственный фронт;
#   B — служба, но нужен ЧЕЛОВЕЧЕСКИЙ предъявитель: переезжает после полосы личности;
#   C — производитель КРАЙ платформы: остаётся её предметом;
#   D — не про сущности службы вовсе: остаётся в монорепо.
#
# ВЕДОМОСТЬ СВЕРЯЕТСЯ С ДЕРЕВОМ В ОБЕ СТОРОНЫ, и это то, чем снят довод против
# второго списка: коллекция без записи роняет перепись, запись без коллекции
# роняет её же. Перечень поэтому не может ни отстать от дерева, ни пережить его.
#
# ДЕРЖАТЕЛЬ — ТРЕТЬЕ ПОЛЕ, и оно пусто ровно у тех коллекций, которые гоняет шаг
# конвейера: производитель у них уже есть. У остальных держатель — задача, которая
# коллекцию прогонит, в закрытой форме `HOLDER_RE`. Категория говорит, ЧЕЙ
# производитель отвечает на утверждения; держатель — КТО снимет препятствие.
# Это разные вопросы: у одной категории бывают разные держатели (B — церемония
# либо недостижимый сосед, #156), а одна задача держит коллекции разных категорий.
PRODUCER_CATEGORIES = {
    "A": "служба",
    "B": "служба + человеческий предъявитель",
    "C": "край платформы",
    "D": "чужой домен",
}

# ФОРМА ДЕРЖАТЕЛЯ ЗАКРЫТА: адрес задачи и, через тире, что она сделает. Адрес —
# с владельцем и репозиторием, потому что держатель бывает и в дереве платформы, а
# голый `#N` читался бы номером того репозитория, где его прочли. Форма не
# доказывает, что задача жива: состояние спрашивается у трекера отдельно
# (`reconcile_holder_liveness`, kaname#468), и закрытый держатель — находка.
HOLDER_RE = re.compile(r"^PRO-Robotech/[a-z0-9][a-z0-9-]*#[1-9][0-9]* — \S")
HOLDER_REF_RE = re.compile(r"^(PRO-Robotech/[a-z0-9][a-z0-9-]*#[1-9][0-9]*)")

# Держатели, общие нескольким позициям, — ИМЕНОВАННЫЕ ВЕЛИЧИНЫ, а не текст в
# одиннадцати местах: разойдись копии, свод по держателю посчитал бы две задачи.
_HOLDER_EDGE_HALF = (
    "PRO-Robotech/kaname#155 — исход половины предмета, которую производит край: "
    "расщепить коллекцию либо переутвердить по фактическому производителю")
# ИСХОД ПО КОЛЛЕКЦИЯМ ПРЕДМЕТА ПЛАТФОРМЫ РЕШЁН ПО ДЕРЕВУ, А НЕ ПО ЯРЛЫКУ
# (kaname#415). Пять были записаны C с доводом «читает `md.resource`», а коммит
# #50 перевёл их пины на `md.scope` своей двери: против края они упали бы,
# исполнимы только на собственном фронте, и производитель у них — служба.
# `geo-read` снята: обе половины её предмета держит набор geo платформы
# (`region.py`, `zone.py`, `authz-deny.py`).
#
# СЕМЬ КОЛЛЕКЦИЙ ПЕРЕНЕСЕНЫ в наборы платформы, и в этом дереве их нет, как нет и
# их записей: сверка ведомости с деревом идёт в обе стороны. `authz-sa-apitoken`
# и `label-revoke-vpc` — в `services/vpc/tests/newman`, `label-revoke-nlb` — в
# `services/nlb/tests/newman`, `label-revoke-storage` — в
# `services/storage/tests/newman`, `iam-internal-only-check` и
# `iam-project-edge-format` — в `gateway/tests/newman` (держатель переноса —
# PRO-Robotech/kacho#2912); `iam-account-id-edge-format` — в
# `gateway/tests/newman` (PRO-Robotech/kacho#2939). Там кейсы гоняют шаги «гейт —
# newman зелёный (vpc | nlb | storage | api-gateway)».


# ОТКАЗ БЕЗ ВЕРДИКТА ПЕРЕУТВЕРЖДЁН ПО ФАКТИЧЕСКОМУ ПРОИЗВОДИТЕЛЮ (kaname#415):
# `authz-failclosed` гоняет шаг волны свёртки базы задания `stand` —
# `stand-own.sh failclosed-prepare` (тишина в срок кешей рубежа предъявителя,
# прогрев промахом и контроль при живой базе, свёртка), прогон,
# `failclosed-judge` (окно не истекло до конца прогона), а базу возвращает
# следующий шаг (`db-unfold`). Различитель полос края снят вместе
# с краем: на автономном стенде отказ производит сама служба. Держателя у записи
# поэтому нет.
# ФАСАД ТОКЕНОВ РАСЩЕПЛЁН ПО ПРОИЗВОДИТЕЛЮ (kaname#415) и гоняется заданием
# `stand`: полосы, которые на автономном стенде производит сама служба (IBT-04,
# IBT-05, IBT-10, IBT-13), переадресованы на её собственный фронт и публикатор
# ключей; полосы о слушателях края сняты из модуля с держателями, названными его
# шапкой (IBT-06 — пробы регистрации маршрута по обе стороны, IBT-15 — предмет
# снят вместе с поставщиком). Держателя у записи поэтому нет.
# Две коллекции производителя-службы, которые адресовались краю (kaname#416).
# Членство гоняет задание `stand` собственным фронтом. Коллекция интерактивного
# клиента СНЯТА из этого дерева: её дом — набор края платформы
# (`PRO-Robotech/kacho:gateway/tests/newman/cases/iam-interactive-client.py`,
# перенос держит PRO-Robotech/kacho#2913, гоняет шаг «гейт — newman зелёный
# (api-gateway)» на стенде платформы под посадкой `own`).
# Почему не здесь — замер задания `chart-own` (стенд kind): под `own` глагол
# `Create` свой реестр исполняет (kaname#405), но все пять глаголов
# `InternalInteractiveClientService` фронтируются краем
# (`internal/authzguard/caller_policy.go`, `GatewayFrontedInternalRPCs`), а хоп
# собственного внутреннего фронта кругом края не становится by construction:
# `POST /iam/v1/internal/interactiveClients` через него — 403 `AUTHZ_DENIED`.
# Чёрный ящик доходит до этих глаголов только через край.

PRODUCER_LEDGER: dict[str, tuple[str, str, str]] = {
    "registry-installation-rid01": ("A", "Нативная фикстура Kaname выдаёт окружение и восемь публичных фаз. Их выполняет задание rid01, которое проверяет уборку ресурсов своего запуска", ""),
    "registry-installation-rid02": ("A", "Нативная фикстура Kaname выдаёт окружение и четыре публичные фазы повторной установки. Их выполняет задание rid02 с проверкой уборки ресурсов своего запуска; реальный потребитель Registry не подставляется", ""),
    'registry-installation-rid03': ("A", "Нативная фикстура Kaname выдаёт окружение и 44 публичных фаз. Их выполняет задание rid03 с проверкой всех именованных узлов и уборки ресурсов своего запуска; реальный потребитель Registry не подставляется", ""),
    "registry-installation-rid04": ("A", "Нативная фикстура Kaname выдаёт окружение и четырнадцать публичных фаз вывода создателя из эксплуатации. Их выполняет задание rid04 с проверкой уборки ресурсов своего запуска", ""),
    'registry-installation-rid05': ("A", "Нативная фикстура Kaname выдаёт окружение и 30 публичных фаз. Их выполняет задание rid05 с проверкой всех именованных узлов и уборки ресурсов своего запуска; реальный потребитель Registry не подставляется", ""),
    'registry-installation-rid06': ("A", "Нативная фикстура Kaname выдаёт окружение и 30 публичных фаз. Их выполняет задание rid06 с проверкой всех именованных узлов и уборки ресурсов своего запуска; реальный потребитель Registry не подставляется", ""),
    "registry-installation-rid07": ("A", "Нативная фикстура Kaname выдаёт окружение и 32 публичные фазы. Их выполняет задание rid07 с проверкой полной матрицы и уборки ресурсов своего запуска; реальный потребитель Registry не подставляется", ""),
    "registry-installation-rid08": ("A", "Нативная фикстура Kaname выдаёт окружение и шесть публичных фаз. Задание rid08 подтверждает полный час допуска по реальным часам и уборку своего запуска", ""),
    "registry-installation-rid09": ("A", "Нативная фикстура Kaname выдаёт окружение и 32 публичные фазы. Их выполняет задание rid09 с проверкой полной матрицы и уборки ресурсов своего запуска; реальный потребитель Registry не подставляется", ""),
    "registry-installation-rid10": ("A", "Нативная фикстура Kaname выдаёт окружение и шесть публичных фаз сбоя и восстановления посреди установки. Их выполняет задание rid10 с проверкой уборки ресурсов своего запуска; реальный потребитель Registry не подставляется", ""),
    'registry-installation-rid11': ("A", "Нативная фикстура Kaname выдаёт окружение и 128 публичных фаз. Их выполняет задание rid11 с проверкой всех именованных узлов и уборки ресурсов своего запуска; реальный потребитель Registry не подставляется", ""),
    'registry-installation-rid12': ("A", "Нативная фикстура Kaname выдаёт окружение и 65 публичных фаз. Их выполняет задание rid12 с проверкой всех именованных узлов и уборки ресурсов своего запуска; реальный потребитель Registry не подставляется", ""),
    "iam-service-account-creator": ("B", "SAC-E1…E5: собственный публичный REST; машинный creator из seed_own_stand, client_credentials; личный аккаунт ceremonyAccountId и его владелец jwtHumanCeremonyStepUp из seed_ceremony.py --wave; kaname#1003", ""),
    "authz-deny": ("B", "матрица отказов по 6 классам субъектов; `jwtHumanCeremonyNoBindings` — человек без выдач, его куёт волна церемонии автономного стенда (`seed_ceremony.py --wave`); цели привязки `userPA1Id`/`userPureNoBindingsId` — строки людей машинного посева; гоняет задание `stand-ceremony` (kaname#398)", ""),
    "authz-failclosed": ("A", "отказ без вердикта на собственном фронте автономного стенда: при свёрнутой базе удостоверение со свежим вердиктом об отзыве получает 503/14 фиксированным текстом рубежа, которому нужна база, на чтении объекта и на семи списках — никогда 200 с пустой страницей; близнец с чужим `kid` — 401 рубежа предъявителя; производитель всех утверждений — служба; гоняет шаг волны свёртки базы задания `stand` (kaname#415)", ""),
    "basic-access-token": ("A", "выдача и отзыв — ручки iam. ПОЛОВИНА ПРЕДМЕТА ПРОИЗВОДИТСЯ КРАЕМ и потому здесь НЕ гоняется: предъявление непрозрачного секрета ресурсному эндпоинту делает край, а служба лишь АВТОРИТЕТ о нём (`InternalIAMService/ResolveBasicCredential`, чья шапка говорит «Край зовёт этот глагол»); рубеж собственного фронта проверяет подпись и непрозрачную строку не разбирает by construction. Исход выбирается задачей kaname#155", _HOLDER_EDGE_HALF),
    "docker-lane-credential-kind": ("A", "«адрес `:9096` — собственная ручка iam»; предмет — полоса выдачи kaname, не данные реестра", ""),
    "iam-access-binding-account-scope": ("A", "выдачи на ярусе аккаунта; все утверждения — свои коды, свои тела, своя модель. КАТЕГОРИЯ ВОЗВРАЩЕНА В A (kaname#398): `jwtAccountAdminAStepUp` — тот же машинный распорядитель, что `jwtAccountAdminA`, машине порог уровня не подлежит, и его пишет машинный посев; отказ формы идентификатора аккаунта-цели авторизации, который производит край, утверждает набор края платформы (`PRO-Robotech/kacho:gateway/tests/newman/cases/iam-account-id-edge-format.py`); гоняет задание `stand-ceremony`", ""),
    "iam-access-binding-include-revoked": ("A", "чтение с отозванными; статусов кроме 200 не утверждает вовсе. КАТЕГОРИЯ ВОЗВРАЩЕНА В A (kaname#398): `jwtAccountAdminAStepUp` — тот же машинный распорядитель, что `jwtAccountAdminA`, и его пишет машинный посев; гоняет задание `stand-ceremony`", ""),
    "iam-access-binding-revocation-reason": ("A", "причина отзыва выдачи в теле ответа (kaname#963, URG-E1/E2); статусов кроме 200 не утверждает; отзыв требует `jwtAccountAdminAStepUp` — тот же машинный распорядитель, что `jwtAccountAdminA`, его пишет машинный посев; гоняет задание `stand-ceremony`", ""),
    "iam-access-binding-redesign": ("A", "один предъявитель, `iam` целиком, `md.resource` — ноль", ""),
    "iam-account": ("B", "11 человеческих предъявителей из 16; аккаунт принадлежит человеку by construction — у каждого заводящего кейса своя личность уровней «1» и «2», их куёт волна церемонии автономного стенда; гоняет задание `stand-ceremony` (kaname#398)", ""),
    "iam-account-redesign": ("B", "7 человеческих предъявителей из 10 — личности уровней «1» и «2» куёт волна церемонии автономного стенда; гоняет задание `stand-ceremony` (kaname#398)", ""),
    "iam-authz-grant-check-propagation": ("A", "выдача → внутренний `iam:check` собственного внутреннего фронта — всё внутри службы; 1 пин отказа — `md.scope` СВОЕЙ двери (#50); 3 шага из 33 предъявляют `jwtAccountAdminAStepUp` — тот же машинный распорядитель, что `jwtAccountAdminA` (выпуск под одним опрашивается под другим), и его пишет машинный посев. КАТЕГОРИЯ ИСПРАВЛЕНА С C (#415), затем с B (kaname#398); гоняет задание `stand-ceremony`", ""),
    "iam-flat-authz-vbc": ("A", "вывод типа субъекта из префикса id — предмет службы; на строгий разбор края намеренно НЕ опирается", ""),
    "iam-role-rights-stay-named": ("B", "ESC-E1…E4 accepted r4 (kaname#1034): собственный REST-фронт службы; человек Esc уровней 1/2 из seed_ceremony --wave, реестр из seed_registry_resource (kaname#1033); гоняет stand-ceremony", ""),
    "iam-grant-delegation": ("B", "GD-E1…E5, kaname#1011 group twins и IAM-GDU (kaname#1032): собственный REST Kaname; registry roles доставляет stand-own, resource создаёт seed_registry_resource, обычные test SA/ключи/обмен credentials — seed_delegation; людей ceremonyUserId/humanAidAdmSharedUserId/humanEscUserId и их jwtHumanCeremony, jwtHumanCeremonyStepUp, jwtHumanAidAdmSharedStepUp, jwtHumanEscStepUp производит seed_ceremony.py --wave автономного стенда; всю коллекцию читает и гоняет stand-ceremony (kaname#1033)", ""),
    "iam-group": ("A", "CRUD группы и её членов — глаголы службы; 2 пина отказа — `md.scope` СВОЕЙ двери (#50), `md.resource` края не читается; все ключи, включая цель привязки `userINVId`, пишет посев автономного стенда (#415)", ""),
    "iam-invite-grant-fga": ("A", "приглашение → выдача → сходимость модели, всё внутри iam", ""),
    "iam-invite-resend": ("A", "повторная отправка письма приглашения — глагол службы; ограничение частоты и hide-existence производит своя дверь; письмо у приёмника наблюдает стенд с почтой (MAIL-05), не этот набор", ""),
    "iam-list-visibility": ("A", "видимость перечня по членству; один предъявитель, только 200", ""),
    "iam-membership-create": ("A", "создание членства (kaname#181): два машинных распорядителя аккаунтов, исход читается своим списком аккаунта, отказы — своя дверь (403/7 на чужом, несуществующем и пустом аккаунте; `md.resource` не читается)", ""),
    "iam-membership-mine": ("B", "свой список членств `MembershipService.ListMine` (kaname#206, IAM-ID-2 S2 §2.5): читает `jwtHumanCeremonyNoBindings` — человек без выдач видит ровно свои строки; распорядитель аккаунта приглашает его машинным предъявителем; все утверждения — свои коды и тела службы (сужение по субъекту, страница `pageSize`/`pageToken`, `?userId=` ответа не меняет), `md.resource` не читается; людей куёт волна церемонии автономного стенда, гоняет задание `stand-ceremony` (kaname#398)", ""),
    "iam-membership-read": ("B", "`jwtHumanCeremony` + `…StepUp` — человек с поднятым уровнем, его куёт волна церемонии автономного стенда вторым фактором; отказ формы идентификатора аккаунта, который производит край, утверждает набор края платформы (`PRO-Robotech/kacho:gateway/tests/newman/cases/iam-account-id-edge-format.py`); гоняет задание `stand-ceremony` (kaname#398)", ""),
    "iam-permission-catalog": ("A", "каталог прав — данные службы", ""),
    "iam-project": ("A", "CRUD проекта + чужой объект неотличим от промаха (404/code 5) — производит своя дверь", ""),
    "iam-rbac-rules-labels": ("A", "метки правил роли; один предъявитель, только 200", ""),
    "iam-rbac-scope-grant": ("A", "выдача на области; внутренний `iam:check` через внутренний фронт", ""),
    "iam-rbac-subjects": ("A", "субъекты выдач; единственное упоминание края — комментарий о том, ГДЕ живёт внутренний RPC", ""),
    "iam-read-authz-vget": ("B", "несущий кейс — «выдали не-владельцу ЧЕЛОВЕКУ → читает»; человека куёт волна церемонии автономного стенда, гоняет задание `stand-ceremony` (kaname#398)", ""),
    "iam-role": ("A", "CRUD роли и её операций — глаголы службы; пин отказа — `md.scope` СВОЕЙ двери (`assert_unscoped_rejected('iam.roles.create','account')`, #50), `md.resource` края не читается; все ключи пишет посев автономного стенда", ""),
    "iam-role-redesign": ("A", "форма роли; утверждает ОТСУТСТВИЕ полей области на роли — своя проекция", ""),
    "iam-service-account": ("A", "служебная учётка и её ключи — глаголы службы; 2 пина отказа — `md.scope` СВОЕЙ двери (#50), `md.resource` не читается; 9 шагов из 74 (снятие выпущенных ключей) предъявляют `jwtAccountAdminAStepUp` — тот же машинный распорядитель, что `jwtAccountAdminA` (выпуск под одним опрашивается под другим), и его пишет машинный посев. КАТЕГОРИЯ ИСПРАВЛЕНА С C (#415), затем с B (kaname#398); гоняет задание `stand-ceremony`", ""),
    "iam-subject-privileges-read": ("A", "чтение привилегий субъекта; 403 без `md.resource`", ""),
    "iam-system-class-subjects": ("A", "системный класс субъекта (kaname#829, приёмка ред. 6): выдача классу, её ограничения, вопрос `Check` от класса, перечни выдач классу и кластерных администраторов — глаголы и коды службы на собственном фронте; отказ подстановке говорящим (SC-15, полоса kaname#832); сквозной эшелон SC-10, 11, 16, 18 — на стенде платформы, держатель PRO-Robotech/kacho#3256 (их «Дано» — объект сети, зарегистрированный владельцем; служба сетей регистрирует его сама, а на автономном стенде владельца сети нет by construction; на стадии S1 их держат integration-пробы `system_class_s1_integration_test.go`); путь анонима через край утверждает набор края платформы (`PRO-Robotech/kacho:gateway/tests/newman/cases/system_class_anonymous_edge.py`)", ""),
    "iam-system-grant-visibility": ("A", "один запрос, видимость системной выдачи", ""),
    "iam-token-facade-conformance": ("A", "фасад токенов на собственном фронте автономного стенда: ключ, которым проверен принятый предъявитель, публикует своя запись публикатора (IBT-04); выдача и отзыв удостоверений — глаголы службы (IBT-05); принят только асимметричный предъявитель своей чеканки (IBT-10); состав утверждений и названный фронтом принципал — служба (IBT-13); полосы о слушателях края сняты с держателями, названными шапкой модуля (kaname#415); гоняет задание `stand`", ""),
    "iam-user": ("B", "пользователь и его удостоверения — глаголы службы; 5 пинов отказа — `md.scope` СВОЕЙ двери (#50); 17 шагов из 203 — человек церемонии (`jwtHumanCeremony`, `…StepUp`), его куёт волна церемонии автономного стенда; ещё 25 — люди слотов волны (`jwtHumanKn664Leave…`, `jwtHumanKn664Cloud…`, `jwtHumanAidAdmSharedStepUp`; уходящий арендатор kaname#664); ещё 25 — `jwtAccountAdminAStepUp`, машинный распорядитель машинного посева; приглашается человек волны с подтверждённым адресом (kaname#456). КАТЕГОРИЯ ИСПРАВЛЕНА С C (#415); гоняет задание `stand-ceremony` (kaname#398)", ""),
    "iam-whoami": ("B", "оба предъявителя человеческие; утверждает `subject = user:<id>`; людей куёт волна церемонии автономного стенда, гоняет задание `stand-ceremony` (kaname#398)", ""),
    "label-revoke-iam": ("A", "отзыв по метке ВНУТРИ iam; чужих домéнов ноль", ""),
    "rbac-subject-channel-equivalence": ("B", "равнозначность каналов субъекта требует человека как одного из каналов; человека куёт волна церемонии автономного стенда, гоняет задание `stand-ceremony` (kaname#398)", ""),
    "rbac-visibility-set": ("B", "`jwtHumanRbacVisSet` + `…StepUp` — личность уровней «1» и «2» куёт волна церемонии автономного стенда; гоняет задание `stand-ceremony` (kaname#398)", ""),
    # Коллекция СОБСТВЕННОГО фронта: она и есть поверхность службы, поэтому
    # разрезом #24 не судилась — судить было нечего.
    "kaname-own-rest-front": ("A", "собственный REST-фронт службы: предмет коллекции и есть эта поверхность", ""),
    # Полоса входа паролем (Ф3, kacho#1269): собственный слушатель формы службы,
    # предъявителя-JWT не читает вовсе — человек предъявляет пароль, а сессию
    # выдаёт сама служба. Условие стенда — посадка `own`, лист с SAN края и посев
    # человека со способом входа: их создаёт задание `chart-own` (стенд чарта
    # посадки `own` и `seed_login_lane.py`); без них — третья категория.
    "kaname-login-lane": ("A", "собственный слушатель формы службы (Р7, Р16): вход, выход, признак формы, смена пароля, вход с запасным кодом (BCS-14, BCS-16 приёмки `backup-code-set-has-one-form.md`, kaname#297: отказ формы и тело без сводки набора) — всё производит служба; ни одного `jwt…` ключа не читает, человек предъявляет пароль, фактор человеку стенда кейс заводит и снимает сам", ""),
    # Восстановление доступа кодом по почте (Ф5, kacho#1271): два глагола на ТОМ ЖЕ
    # слушателе формы, что вход (`internal/handler/loginlanehttp`), те же
    # переменные полосы и то же условие стенда — посадка `own`; без неё каждый шаг
    # уходит в третью категорию помеченным утверждением. Код завершения набор
    # берёт из письма у приёмника писем стенда (`standMailboxUrl`, дверь `GET
    # /codes` — под именем `codes` чистка отчёта режет значение), и людей
    # заводит сам глаголами полосы: человек посева пароля не меняет.
    "kaname-recovery-lane": ("A", "собственный слушатель формы службы, полоса входа (Ф5-01…03, Ф5-05, Ф5-08, Ф5-18, Ф5-19): ответ на запрос кода один при любом исходе; завершение кодом из письма приёмника стенда — негодный пароль не тратит код, прежние сессии отозваны, новая годна, повтор и одновременное предъявление проходят ровно однажды, счёт по адресу — N спрошено у полосы; окна частоты запроса кода (Ф5-26, Ф5-27) и возраст неотправленного письма (Ф5-14) — по клеткам слушателя метрик процесса, величины окон — из карты настроек процесса (посев `seed_mail_pace.py`); всё производит служба, ни одного `jwt…` ключа не читает, людей заводит сам", ""),
    # Второй фактор (Ф12, kacho#1281): те же слушатель, посадка и условие стенда,
    # что у полосы входа; код по времени вычисляет сам посев из секрета ответа.
    # Гоняет его задание `chart-own` тем же вызовом прогонщика, что вход и
    # восстановление (kaname#417): выход готов к публикации — срез отчёта знает
    # виды удостоверений полосы, а утверждения набора их значений не печатают.
    "kaname-second-factor": ("A", "шесть глаголов второго фактора и поле `secondFactor` входа на собственном слушателе формы службы (Ф12 Р4), форма набора запасных кодов во всех ответах раздела (BCS-01…13, BCS-17, BCS-18, BCS-30…32 приёмки `backup-code-set-has-one-form.md`, kaname#297: `backupCodes` массивом, сводка `backupCodeSet` по таблице Р4, отказ формы запасного кода): всё производит служба, ключей `jwt…` не читает, код вычисляет посев, людей кейсов набора заводит сам набор", ""),
    # Регистрация нашей полосой (Ф4, kacho#1270): тот же слушатель формы, что вход;
    # человека набор заводит сам, адрес — свой у прогона, из человека посева берёт
    # только домен адреса.
    "kaname-registration": ("A", "регистрация на собственном слушателе формы службы (Ф4-17, Ф4-20): первая регистрация, её сессия и единый отказ занятому адресу — всё производит служба, ключей `jwt…` не читает, человека заводит сам набор", ""),
    # Подтверждение адреса (kaname#456): тот же слушатель формы; людей набор заводит
    # сам регистрацией, код письма читает у приёмника писем стенда (`GET /codes`),
    # из человека посева берёт только домен адреса.
    "kaname-address-verification": ("A", "положение подтверждения адреса и глагол подтверждения на собственном слушателе формы службы (EV-01, EV-02, EV-10, EV-11, EV-20, EV-21, EV-30, EV-32) текст отказа, называющий снимающий его шаг (EV-14), и позиции регистрации, наблюдаемые снимком «кто я» и чтениями фронта под токеном нашей церемонии (Ф4-01, Ф4-11…13, Ф4-21…23, Ф4-26, Ф4-27): сессию, отказы положения и регистрации, письмо, смену адреса, приглашение, активацию, снимок и чтения производит служба, ключей `jwt…` не читает, людей заводит сам набор; пригласившего уровнем «2» и клиента церемонии называет посев церемонии стенда чарта", ""),
    # Смена адреса почты (kaname#635): тот же слушатель формы; людей набор заводит
    # сам регистрацией и подтверждением адреса, коды писем читает у приёмника писем
    # стенда (`GET /codes`), из человека посева берёт только домен адреса.
    "kaname-email-change": ("A", "смена адреса почты на собственном слушателе формы службы (EC-25, EC-26, EC-27, EC-35 приёмки `email-change-is-confirmed-from-the-new-address.md`): запрос смены, письмо с кодом на новый адрес, предъявление, уведомление на прежний адрес, неотличимость занятого адреса, отказ свежести и указание повысить уровень человеку с кодом по времени (заведение кода и повышение — глаголы Ф12 той же службы) производит служба, ключей `jwt…` не читает, людей заводит сам набор", ""),
    # Ключи доступа (Ф7, kaname#268): шесть глаголов `AccessKeyService` на
    # собственном фронте; людей набор заводит сам регистрацией, токен человека
    # выковывает нашей церемонией с клиентом посева церемонии, аутентификатор —
    # подставной, в песочнице прогонщика.
    # Публичный близнец администраторов кластера (kaname#661, приёмка ADM-CA):
    # четыре глагола `ClusterService` на собственном публичном фронте; людей
    # обоих уровней куёт волна церемонии автономного стенда.
    "kaname-cluster-admins": ("B", "публичный близнец `ClusterService` на собственном фронте службы (CAP-01…CAP-14, CAP-17, CAP-20, CAP-21 приёмки `cluster-admins-on-the-public-surface.md`): отказы двери и порога, тексты отказов мутаций, операции и промах маршрутизатора производит служба; `jwtHumanCapAdmin`/`…StepUp` и `jwtHumanCapPlainStepUp` — люди, их куёт волна церемонии автономного стенда (`seed_ceremony.py --wave`), цель назначения с непустым именем и служебную учётку-цель заводит тот же посев; гоняет задание `stand-ceremony` (kaname#661)", ""),
    "kaname-access-keys": ("A", "церемония регистрации ключа, перечень, снятие и утверждение на собственном фронте службы (Ф7-01…Ф7-55, приёмка `access-keys-are-ours.md` ред. 15); пол «2» регистрации и снятия ключа и заведение кода у человека с ключом (KN747-01…11, -13…16, приёмка `level-two-is-enrolled-at-level-two.md`): отказы, указание повысить уровень, операции и единый отказ утверждения производит служба, ключей `jwt…` не читает, людей, их коды и ключи заводит и снимает сам набор; сброс ключей и второго фактора администратором облака (LMR-01, LMR-03…05, Ф12-30): допуск надзору облака посева церемонии и отказы распорядителям, постороннему и самому человеку производит фронт службы", ""),
    # Церемония `authorization_code` (LINE-A-1, kaname#423): три поверхности службы
    # — слушатель формы (вход), поверхность выдачи (точка авторизации и
    # токен-эндпоинт), собственный фронт (приём выданного токена). Условие стенда
    # создаёт задание `chart-own` двумя посевами: полосы входа и церемонии
    # (`seed_ceremony.py`, kaname#398). Конфиденциальных клиентов посев заводит
    # глаголом `Create` — производитель клиента со способом секретом у продукта
    # есть (kaname#405), и секрет берётся из ответа вызова.
    "kaname-authorization-code": ("A", "церемония `authorization_code` нашими силами (LINE-A-1): точка авторизации, обмен кода и обёртка токена обновления на поверхности выдачи службы, вход — полоса входа службы, приём токена — собственный фронт; все утверждения производит служба, ключей `jwt…` не читает; конфиденциальные клиенты — глагол `Create` в посеве церемонии", ""),
}

# ДОЛГ ПОЗИЦИЙ ПРИЁМОК УРОВНЯ E: ID сценария → (довод, держатель). Запись живёт,
# пока позицию не несёт ни один модуль кейсов, и снимается тем же изменением, что
# заводит кейс (`reconcile_scenario_debt`).
ScenarioDebt = dict[str, tuple[str, str]]

# ПОЗИЦИЯ, ЧЕЙ СКВОЗНОЙ ДОМ — ДРУГОЙ РЕПОЗИТОРИЙ: ID сценария → (кейс в доме, шаг
# конвейера дома). Это не долг: у позиции есть кейс и шаг, который его гоняет, и нет
# задачи, которая её прогонит. Это и не позиция, которую несёт модуль: модуль лежит
# в чужом дереве, и перепись его не читает. Координаты — в межрепозиторной форме
# `<владелец>/<репозиторий>:<путь>` закрытого вида (`HOME_CASE_RE`, `HOME_STEP_RE`),
# и свой репозиторий домом не бывает: свой модуль судится модулем. Запись сверяется в
# обе стороны, как и долг (`reconcile_scenario_debt`). Сверку с деревом дома перепись
# НЕ выполняет — его рядом нет, — и печатает это строкой вывода.
#
# ФОРМ КЕЙСА ДОМА ДВЕ, И ОБЕ — СКВОЗНЫЕ ПРОБЫ ЧЕРЕЗ КРАЙ (kaname#468): модуль newman
# (`…/tests/newman/cases/<модуль>.py`) и проба браузером (`…/e2e/specs/<проба>.spec.ts`).
# Связку службы с краем платформа утверждает в своём доме и той семьёй, где «Дано»
# строится (`e2e-flow.md` §7а; перенос между семьями без объявленного различия
# законен — там же, «Перенос между newman и playwright»): человек с сессией через
# край, администратор облака, смена ключей обёртки — условия стенда консоли. Прежняя
# форма знала одну семью, и шесть позиций, которые платформа несёт пробами браузером,
# числились долгом с доводом «края нет» у живого держателя.
ScenarioHome = dict[str, tuple[str, str]]
HOME_CASE_RE = re.compile(
    r"^(PRO-Robotech/(?!kaname:)[a-z0-9][a-z0-9-]*):"
    r"(?:(?:[A-Za-z0-9_.-]+/)*tests/newman/cases/[A-Za-z0-9_-]+\.py"
    r"|(?:[A-Za-z0-9_.-]+/)*e2e/specs/[A-Za-z0-9_-]+\.spec\.ts)$")
HOME_STEP_RE = re.compile(
    r"^(PRO-Robotech/[a-z0-9][a-z0-9-]*):\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml «[^«»]+»$")

# Позиции DoD п.7 приёмки секрета клиента (kaname#405,
# `docs/engineering/acceptance/confidential-interactive-client-secret-shown-once.md`).
# Уровень I у них держат интеграционные пробы; здесь — только сквозной уровень.
#
# Стенд посадки `own` у службы один — задание `chart-own`, и его набор ходит REST-ом.
# До глаголов интерактивного клиента REST на нём не доходит: их круг вызывающих —
# край (`internal/authzguard/caller_policy.go`, `GatewayFrontedInternalRPCs`), а хоп
# собственного внутреннего фронта кругом края не становится и получает 403
# `AUTHZ_DENIED`. Посев церемонии зовёт `Create` gRPC-ом с листом края
# (`tests/authz-fixtures/seed_ceremony.py`), поэтому 06 гоняется здесь. Позиции 01,
# 04, 08, 09 и 10 утверждает кейс набора края платформы, и его гоняет шаг
# конвейера края.
_HOME_IC_SECRET = (
    "PRO-Robotech/kacho:gateway/tests/newman/cases/iam-interactive-client.py",
    "PRO-Robotech/kacho:.github/workflows/e2e-newman.yml «гейт — newman зелёный (api-gateway)»")
SCENARIO_HOME: ScenarioHome = {
    sid: _HOME_IC_SECRET
    for sid in ("IC-SECRET-01", "IC-SECRET-04", "IC-SECRET-08", "IC-SECRET-09", "IC-SECRET-10")}

# Записей долга у позиций секрета клиента нет: позиция посадки `external` снята
# приёмкой вместе с предметом (kaname#363, §4 группа E), и её запись ушла тем же
# изменением — иначе перепись красна: запись пережила бы предмет.
SCENARIO_DEBT: ScenarioDebt = {}

# Позиции уровня E формы `**<ID> — <заголовок>** · <уровни>` (опыт J4 по #449):
# прежний распознаватель эту форму не читал, и позиции шести приёмок не были видны
# переписи вовсе. Общая запись «кейса нет» на такие позиции снята kaname#460: каждая
# позиция теперь либо несётся модулем, либо записана ниже СВОИМ доводом — чем
# неисполнима на дереве — и держателем, чей предмет это условие строит.


# Позиции Ф3 и ID-PW-1, чьё «Дано» стенд службы кейсу newman не строит (kaname#467).
# Прочие позиции E этих двух приёмок несёт `tests/newman/cases/kaname-login-lane.py`
# (трасса — его шапка). Здесь — только неисполнимые на дереве, и у каждой названо,
# ЧЕМ: стенд `chart-own` ставит поставляемый профиль как есть, края платформы на нём
# нет (его место занимает прогонщик набора с листом края), а кейс newman ходит
# только HTTP по слушателю формы. Производитель каждой — по §7 приёмки Ф3.
# Фаза Ф3 (kacho#1269) закрыта, а её сквозные позиции на стенде платформы не
# утверждены. Эпик держателем не бывает — он контейнер задач, а не предмет, и записи
# не снимает; позиции держит живая задача о долге позиций уровня E — kaname#925.
# Держатель дважды сменён проверкой живости: kacho#1269 → kaname#468 → kaname#925;
# kaname#468 закрывает долг Ф13 и Ф5, и долг прочих приёмок (31) у неё снят.
_HOLDER_F3_PLATFORM = (
    "PRO-Robotech/kaname#925 — долг позиций уровня E без кейса набора: сквозные позиции "
    "закрытой фазы Ф3 (kacho#1269) — проба на живом стенде платформы после перевода посадки (§7 "
    "приёмки Ф3 называет производителя), где есть край, его полоса сессии и "
    "распорядитель, и позиция утверждается там")
# Ф3-04, Ф3-43 и PWV-03 — переписывание значения и полоса времени по классам
# стоимости. «Дано» значений формата A и B стенд `chart-own` теперь строит посевом
# (`seed-stored-value`, kaname#467; ID-PW-1 редакции 5, Д-01), и наружную половину
# Ф1-04 на каждом формате несут кейсы PWV-01/02 набора полосы входа. Остаток этих
# позиций — не «Дано», а ФОРМА НАБЛЮДЕНИЯ: признак значения после ответа читается
# из хранилища, отказ записи замещения и сдвиг давности — подмена порта и часов, а
# критерий Ф1-48 — измерительный прогон с инъекцией Ф1-49. Кейс newman ходит только
# HTTP по слушателю формы и ничего из этого не делает. Производителя позиций
# называют обе приёмки: Ф3 §7 — `kacho#1269` (вход, переписывание), ID-PW-1 §9 шаги 6–7
# и §9.1 — сквозные пробы PWV-01…03 и прогон Ф1-48 по полосе каждого класса — в фазе Ф3.
_HOLDER_F3_REWRITE = (
    "PRO-Robotech/kaname#925 — долг позиций уровня E без кейса набора: позиции закрытой "
    "фазы Ф3 (kacho#1269; производитель по §7 приёмки Ф3 и §9 ID-PW-1): "
    "переписывание при успешной проверке и полоса времени по классам стоимости "
    "утверждаются пробой, которая читает хранилище, подменяет порт записи и часы и "
    "меряет полосы критерием Ф1-48")
_NEWMAN_HTTP_ONLY = ("кейс newman ходит только HTTP по слушателю формы: хранилища он не "
                     "читает, порта и часов не подменяет")
_NO_EDGE = ("края платформы на стенде `chart-own` нет: его место занимает прогонщик "
            "набора с листом края, и ответов службы он не подменяет")

SCENARIO_DEBT.update({
    "Ф3-04": ("«Дано» (значение формата прежнего поставщика, положенное посевом) стенд "
              "строит — `seed-stored-value`, и вход прежним паролем без требования смены "
              "несёт IAM-LOGINLANE-OK-STORED-FORMAT-A; предмет позиции сверх того — признак "
              "значения ПОСЛЕ ответа (PWV-08.2) и непереписанное значение у близнеца с "
              "неверным паролем (PWV-08.7), то есть чтение хранилища, а " + _NEWMAN_HTTP_ONLY,
              _HOLDER_F3_REWRITE),
    "Ф3-06": ("«Дано» — посадка с доменным именем; поставляемый профиль объявляет "
              "`authn.login.cookieDomain: none`, стенд `chart-own` ставит его как есть, и "
              "атрибуты адресной посадки несёт IAM-LOGINLANE-OK-COOKIE-HOST-ONLY; посадки с "
              "именем ни один стенд службы не поднимает", _HOLDER_F3_PLATFORM),
    "Ф3-13": ("предмет — три исхода края на ответы службы (`Resolve` недоступен, "
              "`UNIMPLEMENTED` о годности и об отсечке), «Дано» — дублёр службы за краем; "
              + _NO_EDGE, _HOLDER_F3_PLATFORM),
    "Ф3-17": ("«Дано» — подставной отказ порта хранилища, а половина ретрансляции — дублёр "
              "службы за краем; хранилище живого стенда отвечает, кейс newman порта не "
              "подменяет, и " + _NO_EDGE, _HOLDER_F3_PLATFORM),
    "Ф3-25": ("принудительный выход — глагол внутреннего gRPC-слушателя без REST-проекции "
              "(`InternalIAMService.ForceLogout`, `INTERNAL_LISTENER`), кейсу newman его не "
              "позвать; гашение носителя — край, и " + _NO_EDGE, _HOLDER_F3_PLATFORM),
    "Ф3-27": ("пять отвергнутых носителей предъявляются полосе личности края, и равенство "
              "ответов судит край; одна причина из пяти — принудительный выход внутренним "
              "gRPC — кейсу newman не позвать ни на одном стенде (блокировку надзором облака "
              "и завершение восстановления кодом из письма стенд `chart-own` производит)",
              _HOLDER_F3_PLATFORM),
    "Ф3-34": ("«Дано» — включённая проверка утечек и дублёр её авторитета; поставляемый "
              "профиль объявляет `authn.login.breachCheck: disabled`, стенд `chart-own` "
              "ставит его как есть", _HOLDER_F3_PLATFORM),
    "Ф3-43": ("«Дано» — подставной отказ записи замещения (PWV-09), сдвиг давности часами "
              "пробы (PWV-18) и два одновременных входа с «запись ровно одна» (PWV-10); "
              "«Тогда» — признак каждого значения после входа и счётчики непереписывания "
              "по причине (PWV-19.5); " + _NEWMAN_HTTP_ONLY, _HOLDER_F3_REWRITE),
    "PWV-03": ("«Тогда» — неразличимость по времени критерием Ф1-48 на полосе КАЖДОГО из пяти "
               "классов стоимости с инъекцией Ф1-49 и печатью N и T, и неизменность признака "
               "и параметров каждого значения после отрицательных полос — по переписи "
               "хранилища; это измерительный прогон, а не кейс, и " + _NEWMAN_HTTP_ONLY,
               _HOLDER_F3_REWRITE),
})


# ПОЗИЦИИ Ф13 И Ф5: ЗАПИСЕЙ ДОЛГА НЕТ НИ ОДНОЙ (kaname#468, kaname#643). Позиции
# Ф5, исполнимые на стенде `chart-own`, несёт `kaname-recovery-lane`, позиции Ф13 —
# `kaname-access-keys` (блок «Ф13 — вход без пароля»); прочие — дом платформы либо
# уровень I, и у каждой ниже названо, чем она несома.
#
# Ф13 — полоса входа ключом в дереве ЕСТЬ (`internal/handler/loginlanehttp/
# handler.go`, `PathAccessKeyBegin`/`PathAccessKeyLogin`, kaname#613). Прежний довод
# «полосы в дереве нет» пережил свой предмет на двадцать семь записей и опровергнут
# предикатом по дереву (kaname#643). Пол «2» на публичном пути производит край
# (`internal/authzguard/public_caller_policy.go`), ответ службы краю о сессии —
# глагол внутреннего слушателя без HTTP-привязки, а кейс newman ходит только HTTP
# по слушателю формы.
#
# ДОМА ПО ЧАСТЯМ «ТОГДА» НАЗЫВАЕТ ПРИЁМКА (редакция 11, §6.4 и §9 п. 9; kaname#468).
# Уровень входа ключом (Ф13-10, Ф13-11, Ф13-12, Ф13-15) и ветви «в», «и» Ф13-06
# утверждает проба браузером дома платформы (`access-key-assurance.spec.ts`,
# kacho#1282) — позиции записаны домом (ниже, `SCENARIO_HOME`). Ф13-06 и первую
# половину Ф13-09 несёт `kaname-access-keys` (кейсы
# IAM-AKLOGIN-NEG-ONE-REFUSAL-EVERY-CAUSE и IAM-AKLOGIN-OK-KEY-LOGIN-OVER-LIVE-SESSION),
# и их записей здесь больше нет. Прежний довод о ветви «л» — «на kind общего
# ранера размах выше потолка годности, исход — «не выполнилось»» — был о
# сквозном уровне, и редакция 11 сняла у ветви уровень E: «л» — уровень I,
# держатель — измерительная проба службы
# (`internal/apps/kaname/api/humansession/access_key_timing_probe_test.go`, ручки
# `KACHO_LOGIN_ACCESS_KEY_TIMING` и `…_INJECT`), и в долг сквозного набора она не
# входит.
#
# Ф13-28 и вторая половина Ф13-09 (отсечка принудительного выхода на крае) —
# уровень I (редакция 13, §5 и §6.4): «Дано» — дублёр службы за краем, и держит их
# Go-проба края платформы (`gateway/internal/middleware`, `gateway/internal/handler`),
# исполняемая в процессе пробы, а не на стенде. Оба прежних пробела — текст F4d-22 на
# обоих глаголах ключа и состав запроса без носителя — закрыты пробами kacho#3273
# (§6.4 называет пробу у каждой части «Тогда»). Сквозного уровня у этих частей нет,
# и в долг сквозного набора они не входят; запись Ф13-28 и её держатель сняты.
# Позиции Ф5: записей долга здесь больше нет ни одной. Ф5-17 и Ф5-25 записей
# здесь больше нет: надзор облака стенда `chart-own` кладёт посев церемонии, и обе
# позиции несёт `kaname-recovery-lane` (kaname#468).
#
# Ф5-24 записи здесь больше нет: её сквозную половину через край несёт проба браузером
# дома платформы (`session-lane-edge.spec.ts`), и позиция записана домом (ниже,
# `SCENARIO_HOME`, kaname#468).
# Ф5-12 записи здесь больше нет: молчащий почтовый узел строит приёмник писем стенда
# (`POST /silence`, `.github/scripts/stand-mailbox.py`), и позицию несёт
# `kaname-recovery-lane` (kaname#468).
# Ф5-20…22 записей здесь больше нет: редакция 12 приёмки Ф5 (§22, kaname#468) сняла
# у полосы времени уровень E по образцу ветви «л» Ф13-06. Держатель — измерительная
# проба уровня I `TestRecovery_F5_20_21_22_RequestTimeIsIndistinguishableAndTheInjectionIsRed`
# (`internal/repo/kaname/pg/recovery_timing_probe_integration_test.go`, ручка
# `KACHO_RECOVERY_TIMING`), и в долг сквозного набора позиции не входят.
# Ф5-14, Ф5-26 и Ф5-27 записей здесь больше нет: их несёт `kaname-recovery-lane`
# (kaname#614, kaname#633). Условия строит стенд `chart-own`: слушатель метрик и
# величины окон из карты настроек процесса, адресат с окном писем приглашения,
# заполненным записью (`tests/authz-fixtures/seed_mail_pace.py`), и задержка
# приёма у приёмника писем (`.github/scripts/stand-mailbox.py`, `POST /hold`).
SCENARIO_DEBT.update({
    # Ф5-29 записи здесь больше нет: позицию несёт `kaname-recovery-lane`
    # (kaname#468) по личности, положенной посевом `seed_wayless_person.py`.
    # Её последнее «И» — неразличимость по времени — часть уровня I: пару полос
    # «A» и «Z» несёт та же измерительная проба, что Ф5-20
    # (`TestRecovery_F5_20_21_22_RequestTimeIsIndistinguishableAndTheInjectionIsRed`,
    # ручка `KACHO_RECOVERY_TIMING`), тем же критерием и с той же инъекцией.
    # Запись с паролем и неподтверждённым адресом (kaname#458 Р2) несёт кейс
    # IAM-RECOVERY-OK-UNVERIFIED-ADDRESS-CLAIMED; позицию Ф5-29 он не держит: её
    # «Дано» — строка без пароля.
})


# kaname#608 — пара «у действующей личности есть способ входа» (AWI) и Ф5
# редакции 9 (Р9, Ф5-29…34). Полоса реализации kaname#608 посадила производителей и
# закрыта, а сквозного кейса позиций в наборе нет; держит их живая задача о долге
# позиций уровня E kaname#925 (держатель сменён проверкой живости).
# Ф5-29…32, Ф5-34 и AWI-12 записей здесь больше нет: их несёт
# `kaname-recovery-lane` (kaname#468) — по личностям без способа входа, которые кладёт
# посев стенда `seed_wayless_person.py` в форме «после переноса», а Ф5-32 — по
# приглашённой глаголом надзора облака. AWI-08 несут кейсы подтверждения адреса
# `kaname-address-verification` (EV-30 — регистрация, Ф4-27 — активация приглашения):
# пароль регистрации входит, личность ACTIVE с паролем.
_HOLDER_608 = (
    "PRO-Robotech/kaname#925 — долг позиций уровня E без кейса набора: AWI-09 — кейсом "
    "через край, когда снятие глагола посажено переходом пина службы и края; AWI-13 — "
    "переписью стенда после выкатки миграции kaname#608; запись снимается тем же изменением")
SCENARIO_DEBT.update({
    "AWI-09": ("глагол заведения личности по внешнему удостоверению снят со службы "
               "(kaname#929): уровень P держит перепись дерева, наблюдаемое на внутреннем "
               "слушателе — проба регистрации слушателя (`Unimplemented`, близнец `Get`); "
               "кейса набора нет — набор ходит только HTTP, а ответ `UNIMPLEMENTED` "
               "приёмки — ответ сервера gRPC; сквозная половина через край — после "
               "подъёма пина службы платформой (каталог прав, маршрут края, допуск)",
               _HOLDER_608),
    "AWI-13": ("перепись — только чтением на стенде после выкатки миграции kaname#608, шаг "
               "выкатки, а не прогона набора; до выкатки перенос посверен по каждой строке на "
               "снимках баз стендов — тупиковых строк после него 0", _HOLDER_608),
})

# Позиции Ф12 и Ф4, чьё «Дано» стенд службы не строит либо чей исход стенд службы
# судить не может (kaname#469). Держатель — живая задача о долге позиций уровня E
# kaname#925; довод называет, чем позиция неисполнима на дереве службы.
#
# Записей Ф12-30, Ф4-01, Ф4-11…13, Ф4-21…23, Ф4-26 здесь больше нет (kaname#925):
# «Дано» каждой стенд `chart-own` строит — администратора облака кладёт посев
# церемонии, приглашение уровнем «2» заводит он же, исчерпанный носитель свободного
# адреса строится сменой адреса, — а снимок «кто я» и чтения в аккаунте читаются
# токеном нашей церемонии на собственном фронте (§7а `e2e-flow.md`). Позиции несут
# `kaname-address-verification` (Ф4) и `kaname-access-keys` (Ф12-30); прежний довод
# «печенье в принципала превращает край» пережил свой предмет — та же дорога
# несла Ф4-27 с редакции 7. Половину, которую производит край платформы (отказ
# отсечённому носителю F4d-22, `invalid resource id` края), набор не утверждает и
# называет в шапке блока.
_F12_EDGE = ("сценарий идёт через край платформы на посадке `own` (Ф3-44, Ф3-45); края у "
             "стенда службы нет, а собственный фронт кругом края не становится")
# Задача фазы Ф12 (kacho#1281) закрыта; её сквозные позиции держит живая задача о
# долге позиций уровня E kaname#925 (держатель сменён проверкой живости).
_HOLDER_F12_PHASE = ("PRO-Robotech/kaname#925 — долг позиций уровня E без кейса набора "
                     "(фаза Ф12 kacho#1281 закрыта): сквозные позиции, чьё «Дано» стенд "
                     "службы не строит, — набором на стенде, где оно строится")
# Полоса времени регистрации (Ф4-14…16) — измерительная форма Ф1-48: на стенде
# `chart-own` (kind на общем ранере) размах выше потолка годности by construction
# (Ф1-50); держатель меры — уровень I, ручка пробы службы.
_HOLDER_F4_TIMING = ("PRO-Robotech/kaname#925 — долг позиций уровня E без кейса набора: "
                     "полоса времени регистрации (форма Ф1-48) — уровень I пересмотром "
                     "приёмки Ф4 по образцу Ф5-20…22 либо стенд с размахом ниже потолка")
_F4_TIMING = ("измерительная (форма Ф1-48): на стенде `chart-own` — kind на общем ранере — "
              "размах полосы выше потолка годности by construction, исход — «не выполнилось» "
              "(Ф1-50); держатель меры — уровень I "
              "(`internal/apps/kaname/api/registration/timing_probe_test.go`)")

SCENARIO_DEBT.update({
    "Ф12-38": (_F12_EDGE + "; предмет — ретрансляция шести глаголов краем, дом "
               "PRO-Robotech/kacho `gateway/` (§6)", _HOLDER_F12_PHASE),
    "Ф12-35": ("неоткрываемый материал производит смена перечня ключей обёртки между шагами "
               "пробы — перекатка процесса с другим ключом; прогон набора процесса не "
               "перезапускает", _HOLDER_F12_PHASE),
    "Ф4-14": (_F4_TIMING + "; обе полосы измерения строятся Ф4-11 и Ф4-12 (§7)", _HOLDER_F4_TIMING),
    "Ф4-15": (_F4_TIMING + "; инъекция в пробу Ф4-14", _HOLDER_F4_TIMING),
    "Ф4-16": (_F4_TIMING + "; исход «не выполнилось» пробы Ф4-14", _HOLDER_F4_TIMING),
    # Измерительная позиция формы Ф1-48: приборы этой формы в дереве — ручка
    # уровня I, потому что на общем ранере размах выше потолка годности by
    # construction (Ф1-50), а стенд `chart-own` — kind на общем ранере.
    "Ф12-33": ("измерительная (форма Ф1-48): на стенде `chart-own` — kind на общем ранере — "
               "размах полосы выше потолка годности by construction, и исход — «не "
               "выполнилось» (Ф1-50); приборы этой формы в дереве потому — ручка уровня I "
               "(`internal/apps/kaname/api/humansession/timing_probe_test.go`, «Почему ручной "
               "прогон»); вдобавок одиннадцать классов без единого отказа по частоте при "
               "`addressAttempts: 5` за `addressWindow: 15m` требуют свежего человека с "
               "подтверждённым адресом на каждые четыре обращения", _HOLDER_F12_PHASE),
})

# Позиции уровня K приёмки идентификатора аккаунта (kaname#549,
# `docs/engineering/acceptance/account-id-may-be-supplied-at-create.md`, §5 полоса
# «сторона платформы»). Уровень K — снаружи через край платформы, и стенд службы
# края не несёт, поэтому позиции записаны домом, а не долгом: край пинит службу с
# полем `id`, и кейсы IAM-ACC-ID-K1 и IAM-ACC-ID-K2 с их близнецами несёт модуль
# набора края платформы (kacho#2984, стадия S2). Его гоняет шаг конвейера края на
# шарде `edge`; запись долга с держателем kacho#2984 снята тем же изменением, что
# назвало дом (kaname#560).
_HOME_AID_EDGE = (
    "PRO-Robotech/kacho:gateway/tests/newman/cases/iam-account-id-at-create.py",
    "PRO-Robotech/kacho:.github/workflows/e2e-newman.yml «гейт — newman зелёный (api-gateway)»")
SCENARIO_HOME.update({sid: _HOME_AID_EDGE for sid in ("AID-K1", "AID-K2")})

# Позиции, чью сквозную половину через край платформа несёт ПРОБАМИ БРАУЗЕРОМ своего
# дома (`e2e-flow.md` §7а: связка службы с краем — дом платформы), kaname#468. Прежде
# они числились долгом с доводом «края на стенде службы нет» у держателя kaname#468,
# чей предикат — «запись снята кейсом либо домом другого репозитория». Пробы стоят в
# `ui-future/e2e/specs/` платформы с пометкой `verifies` по позиции (Ф3-14, Ф3-26,
# Ф5-24, Ф12-20 — `session-lane-edge.spec.ts`; Ф3-24, Ф12-45 — `cloud-admin-lane.spec.ts`),
# гоняет их задание консоли `console-e2e.yml`, и исход гонимого судит его гейт
# исполненного. Ф12-35 (ветвь «в» несёт `second-factor-wrap-rotation.spec.ts`, ветвь «г»
# — нет), Ф12-38 (дублёр службы) и Ф12-30 (распорядители аккаунта) домом не записаны:
# пробы платформы несут их не целиком.
_HOME_PLATFORM_CONSOLE_STEP = ("PRO-Robotech/kacho:.github/workflows/console-e2e.yml «гейт — исполнено всё "
                               "объявленное, упавших нет, трасса на месте»")
_HOME_SESSION_LANE_EDGE = ("PRO-Robotech/kacho:ui-future/e2e/specs/session-lane-edge.spec.ts",
                           _HOME_PLATFORM_CONSOLE_STEP)
_HOME_CLOUD_ADMIN_LANE = ("PRO-Robotech/kacho:ui-future/e2e/specs/cloud-admin-lane.spec.ts",
                          _HOME_PLATFORM_CONSOLE_STEP)
SCENARIO_HOME.update({sid: _HOME_SESSION_LANE_EDGE for sid in ("Ф3-14", "Ф3-26", "Ф5-24", "Ф12-20")})
SCENARIO_HOME.update({sid: _HOME_CLOUD_ADMIN_LANE for sid in ("Ф3-24", "Ф12-45")})
# Ф13-10, Ф13-11, Ф13-12, Ф13-15 — `access-key-assurance.spec.ts` (kacho#1282): уровень
# входа ключом по флагам аутентификатора, копия в ответе входа, ответ края о сессии и
# пол «2» края парой; гоняет его проект `probes:access-key` задания консоли.
_HOME_ACCESS_KEY_ASSURANCE = ("PRO-Robotech/kacho:ui-future/e2e/specs/access-key-assurance.spec.ts",
                              _HOME_PLATFORM_CONSOLE_STEP)
SCENARIO_HOME.update({sid: _HOME_ACCESS_KEY_ASSURANCE
                      for sid in ("Ф13-10", "Ф13-11", "Ф13-12", "Ф13-15")})


# Сквозные позиции приёмки сброса ключей доступа (kacho#2702,
# `docs/engineering/acceptance/cloud-administrator-resets-login-methods.md`, редакция 5)
# и EV-14 (приёмка доступа сверх входа, редакция 5): записей долга здесь больше нет
# (kaname#925). Довод LMR «стенд `chart-own` администратора облака не заводит» пережил
# свой предмет: надзор облака с `system_admin` на кластере и вторым фактором кладёт
# посев церемонии (`seed_ceremony.py`), и LMR-01, LMR-03…05 несёт `kaname-access-keys`
# на собственном фронте службы. EV-14 несёт `kaname-address-verification` — на
# слушателе формы, тем же путём, что EV-11: отказ производит служба, копию текста
# края судит дом платформы.

# ДОВОД ОБ ОТСУТСТВИИ В ДЕРЕВЕ — УТВЕРЖДЕНИЕ О ДЕРЕВЕ, И СУДИТСЯ ОНО ДЕРЕВОМ
# (kaname#643). Двадцать семь записей Ф13 несли довод «полосы входа ключом в
# дереве нет» и после того, как полосу посадили (`internal/handler/loginlanehttp/
# handler.go`, пути `access-key/begin` и `access-key/login`): перепись читала
# довод как прозу, и он пережил свой предмет молча. Поэтому довод, утверждающий
# отсутствие (`ABSENCE_PHRASE_RE`), либо несёт ПРЕДИКАТ — запись `ABSENCE_CLAIMS`:
# метка в доводе, выражение предмета и каталоги, где его не должно быть, — и
# предикат исполняется на каждом прогоне, либо отвергается как непроверяемый.
# Совпадение предиката — находка «опровергнут деревом» с координатой первого
# совпадения. Каталоги, где не прочитано ни одного файла, — находка о слепоте:
# «ноль совпадений» на пустом обходе значил бы «ничего не прочитано». Запись
# предиката, которую не называет ни один довод, пережила свой довод и роняет
# перепись живого дерева. Сегодня отсутствие не утверждает ни один довод: был
# один — у Ф13-21, — и он снят вместе с предметом (kaname#669): причина конца
# сессии при снятии ключа посажена, кейс набора заведён, запись долга ушла.
ABSENCE_PHRASE_RE = re.compile(
    r"(?:в|на) дереве нет|нет (?:в|на) дереве|не называет ни один файл")
AbsenceClaims = dict[str, tuple[re.Pattern, re.Pattern, tuple[str, ...]]]
ABSENCE_CLAIMS: AbsenceClaims = {}


def _tree_hits(root: pathlib.Path, pattern: re.Pattern, dirs: tuple[str, ...]
               ) -> tuple[list[str], int]:
    """Совпадения предиката в каталогах дерева: координаты `путь:строка` и число
    прочитанных файлов."""
    hits: list[str] = []
    files = 0
    for d in dirs:
        base = root / d
        if not base.is_dir():
            continue
        for f in sorted(p for p in base.rglob("*") if p.is_file()):
            try:
                text = f.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            files += 1
            for n, line in enumerate(text.splitlines(), 1):
                if pattern.search(line):
                    hits.append(f"{f.relative_to(root).as_posix()}:{n}")
    return hits, files


def reconcile_absence_claims(root: pathlib.Path, reasons: dict[str, str],
                             claims: AbsenceClaims) -> tuple[list[str], dict[str, int]]:
    """Доводы ведомостей, утверждающие отсутствие в дереве, против самого дерева.

    `reasons` — «чья запись» → довод. Возвращает находки и перепись: доводов об
    отсутствии прочитано, из них с предикатом, файлов осмотрено, и какие
    предикаты названы доводами (`used`)."""
    out: list[str] = []
    census = {"claims": 0, "judged": 0, "files": 0}
    used: set[str] = set()
    for who, why in sorted(reasons.items()):
        matched = [name for name, (marker, _p, _d) in sorted(claims.items()) if marker.search(why)]
        if not matched and not ABSENCE_PHRASE_RE.search(why):
            continue
        census["claims"] += 1
        if not matched:
            out.append(f"довод {who} утверждает отсутствие в дереве, а предиката у него нет "
                       f"(`ABSENCE_CLAIMS`): проза об отсутствии не судится и переживает свой "
                       f"предмет молча — довод: {why[:160]!r}")
            continue
        census["judged"] += 1
        for name in matched:
            used.add(name)
            _marker, pattern, dirs = claims[name]
            hits, files = _tree_hits(root, pattern, dirs)
            census["files"] += files
            if files == 0:
                out.append(f"предикат довода {who} «{name}» беспредметен: осмотрено файлов 0 в "
                           f"{', '.join(dirs)} — «ноль совпадений» значил бы «ничего не прочитано»")
            elif hits:
                out.append(f"довод {who} опровергнут деревом: «{name}» — совпадений "
                           f"{len(hits)} в {', '.join(dirs)}, первое {hits[0]}")
    census["used"] = len(used)
    census["used_names"] = sorted(used)  # type: ignore[assignment]
    return out, census


def _surface_of_stem(stem, runnable, blocked) -> str:
    """Адресация позиции по её стеблю — для сверки двух величин между собой."""
    for s, surface, *_ in [*runnable, *blocked]:
        if s == stem:
            return surface
    return ""


Ledger = dict[str, tuple[str, str, str]]


def producer_of(stem: str, ledger: Ledger | None = None) -> tuple[str, str]:
    """Решение о производителе — ЧИТАЕТСЯ, а не выводится.

    Ведомость — ПАРАМЕТР, а не глобаль: самопроверка судит синтетические деревья,
    и подставить им объявленный перечень значило бы требовать записи о коллекциях,
    которых в дереве нет. Умолчание — объявленная ведомость.
    """
    cat, why, _holder = (PRODUCER_LEDGER if ledger is None else ledger)[stem]
    return cat, why


def holder_of(stem: str, ledger: Ledger | None = None) -> str:
    """Держатель позиции: задача, которая её прогонит. Пусто — держателя нет."""
    return (PRODUCER_LEDGER if ledger is None else ledger)[stem][2]


def reconcile_holders(stems: set[str], runs: dict[str, list[str]],
                      ledger: Ledger | None = None) -> list[str]:
    """Производитель в конвейере — шаг ЛИБО держатель, и сверка идёт В ОБЕ СТОРОНЫ.

    Негоняемая коллекция без держателя — долг без читателя: причина напечатана, а
    кто её снимет, не записано нигде. Держатель у коллекции, которую шаг уже
    гоняет, — запись, пережившая свой предмет: она обязана уйти тем же изменением,
    что завело шаг, иначе ведомость держателей стала бы ведомостью прощения.
    Позиция без записи ведомости здесь не судится — её называет
    `reconcile_producer_ledger`, и второй раз она не считается.
    """
    ledger = PRODUCER_LEDGER if ledger is None else ledger
    out = []
    for stem in sorted(stems & set(ledger)):
        holder = ledger[stem][2]
        where = runs.get(stem, [])
        if where and holder:
            out.append(f"держатель коллекции {stem} ({holder}) пережил предмет: её уже "
                       f"гоняет {'; '.join(where)} — запись снимается тем же изменением, "
                       f"что завело шаг")
        if not where and not holder:
            out.append(f"коллекция {stem} не гоняется ни одним шагом конвейера, а "
                       f"держателя в ведомости нет — кто снимет препятствие, не "
                       f"записано нигде")
        if holder and not HOLDER_RE.match(holder):
            out.append(f"держатель коллекции {stem} вне закрытой формы "
                       f"«PRO-Robotech/<репозиторий>#<номер> — <что сделает>»: {holder!r}")
    return out


# ─────────────── ПОЛОСЫ, НАЗВАННЫЕ ДЕРЖАТЕЛЕМ ───────────────────────────────
#
# Держатель вправе назвать полосы своей коллекции (`IBT-05`, `IBT-13`), и
# названная полоса — утверждение о МОДУЛЕ КЕЙСОВ: задача переутвердит то, что
# модуль несёт. Утверждение стареет вместе с модулем молча. Так и было: полосу
# IBT-12 сняли вместе с зеркалом набора ключей (kaname#361), модуль сказал это
# своей докстрокой, а держатель продолжал называть её полосой, которую задача
# переутвердит.
#
# Полоса модуля — приставка `<СЕМЕЙСТВО>-<номер>` у значения `id=` в вызове,
# которым модуль заводит кейс. Докстрока и комментарий полосы НЕ несут: снятая
# полоса в докстроке названа именно затем, чтобы сказать, что её нет.
# Судится только семейство, которое модуль сам ведёт: ссылка на полосу чужого
# семейства — не утверждение о модуле, и она печатается несудимой, а не
# прощается молча.
LANE_ID_RE = re.compile(r"^([A-Z][A-Z0-9]*)-([0-9]+)(?:-|$)")
LANE_REF_RE = re.compile(r"(?<![A-Za-z0-9-])([A-Z][A-Z0-9]*)-([0-9]+)(?![0-9A-Za-z])")


def module_case_ids(cases: pathlib.Path, stem: str) -> list[str] | None:
    """Значения `id=` вызовов модуля кейсов коллекции. None — модуля нет."""
    import ast as _ast
    mod = cases / f"{stem}.py"
    if not mod.is_file():
        return None
    tree = _ast.parse(mod.read_text(encoding="utf-8"), filename=str(mod))
    return [k.value.value for n in _ast.walk(tree) if isinstance(n, _ast.Call)
            for k in n.keywords
            if k.arg == "id" and isinstance(k.value, _ast.Constant)
            and isinstance(k.value.value, str)]


def reconcile_holder_lanes(cases: pathlib.Path, ledger: Ledger | None = None
                           ) -> tuple[list[str], dict[str, int]]:
    """Полоса, названная держателем, есть у модуля кейсов его коллекции.

    Возвращает находки и перепись: держателей прочитано, полос ими названо, из
    них судимо (семейство модуля). Модуль, не давший ни одного `id=`, при
    названной держателем полосе — находка: «полосы нет» тогда значило бы «кейсов
    не прочитано».
    """
    ledger = PRODUCER_LEDGER if ledger is None else ledger
    out: list[str] = []
    census = {"holders": 0, "named": 0, "judged": 0}
    for stem, (_cat, _why, holder) in sorted(ledger.items()):
        if not holder:
            continue
        census["holders"] += 1
        refs = [f"{fam}-{num}" for fam, num in LANE_REF_RE.findall(holder)]
        if not refs:
            continue
        census["named"] += len(refs)
        ids = module_case_ids(cases, stem)
        if ids is None:
            continue
        if not ids:
            out.append(f"держатель коллекции {stem} называет полосы ({', '.join(refs)}), а "
                       f"модуль кейсов {stem}.py не дал ни одного `id=` — судить их не по чему, "
                       f"и «полосы нет» значило бы «кейсов не прочитано»")
            continue
        lanes = {f"{m.group(1)}-{m.group(2)}" for m in map(LANE_ID_RE.match, ids) if m}
        families = {lane.split("-")[0] for lane in lanes}
        for ref in refs:
            if ref.split("-")[0] not in families:
                continue
            census["judged"] += 1
            if ref not in lanes:
                out.append(f"держатель коллекции {stem} называет полосу {ref}, а модуль кейсов "
                           f"{stem}.py её не несёт ни одним кейсом — полоса снята либо не "
                           f"заведена, и переутверждать задаче нечего")
    return out, census


def reconcile_producer_ledger(stems: set[str],
                              ledger: Ledger | None = None) -> list[str]:
    """Сверка ведомости с деревом В ОБЕ СТОРОНЫ."""
    ledger = PRODUCER_LEDGER if ledger is None else ledger
    out = []
    for stem in sorted(stems - set(ledger)):
        out.append(f"коллекция {stem} есть в дереве, а решения о её производителе "
                   f"не записано — перепись напечатала бы адрес вместо вердикта")
    for stem in sorted(set(ledger) - stems):
        out.append(f"запись про {stem} пережила свой предмет — такой коллекции в "
                   f"дереве нет, и прощать/объявлять нечего")
    for stem, (cat, why, _holder) in sorted(ledger.items()):
        if cat not in PRODUCER_CATEGORIES:
            out.append(f"запись про {stem} называет категорию {cat!r} вне закрытого "
                       f"словаря {sorted(PRODUCER_CATEGORIES)}")
        if not why.strip():
            out.append(f"запись про {stem} без довода — категория без довода есть "
                       f"мнение, а не решение")
    return out


def ledger_matches_ceremony(ceremony_need: dict[str, list[str]],
                            ledger: Ledger | None = None
                            ) -> list[str]:
    """Категория A у коллекции, требующей ЦЕРЕМОНИИ ЧЕЛОВЕКА, — находка.

    Сверка идёт в ОДНУ сторону намеренно. «A требует церемонии» — противоречие
    самой ведомости, и оно машинно разрешимо. Обратное («B не требует церемонии»)
    находкой НЕ объявляется: у B бывает и другое препятствие — недостижимый
    внешний поставщик, — и предикат, объявивший это расхождением, краснел бы на
    верной записи.
    """
    ledger = PRODUCER_LEDGER if ledger is None else ledger
    out = []
    for stem, keys in sorted(ceremony_need.items()):
        if not keys or stem not in ledger:
            continue
        if ledger[stem][0] == "A":
            out.append(
                f"коллекция {stem} объявлена категорией A (производитель — служба, "
                f"переезжает машинным посевом), а читает предъявителя ЦЕРЕМОНИИ "
                f"({', '.join(keys)}): машинный посев его не производит ни при "
                f"каком устройстве, значит это B")
    return out


# ─────────────── ПОЗИЦИИ ПРИЁМОК УРОВНЯ E (kaname#449) ──────────────────────
#
# Каталог приёмок относительно корня дерева: у синтетических деревьев
# самопроверки он свой, поэтому путь выводится от каталога набора, а не от ROOT.
ACCEPTANCE_REL = pathlib.Path("docs") / "engineering" / "acceptance"

# Словарь уровней — объединение легенд приёмок, выведенное обходом каталога, а не
# по памяти: E — наблюдаемо снаружи (стенд: слушатель службы либо край); I —
# изнутри процесса (интеграционный); G — гейт дерева; K — снаружи через край
# платформы (легенда account-id-may-be-supplied-at-create, kaname#549); P —
# свойство дерева, проверяемое переписью; U — модульный. Уровень — одиночная
# латинская заглавная.
LEVELS = "EIGKPU"
# СКВОЗНЫЕ уровни — наблюдаемые снаружи процесса: позиция любого из них обязана
# нестись кейсом, долгом либо домом. K сквозной так же, как E, — только его стенд
# платформы, и без этого множества позиция K выпала бы из переписи молча.
THROUGH_LEVELS = "EK"
_LV = rf"[{LEVELS}](?![A-Za-z0-9])"
# Одиночная латинская заглавная в ХВОСТЕ за перечнем: уровень за незнакомым
# разделителем («I / E», «(I, E)») либо буква вне словаря за знакомым («I + X»)
# были бы потеряны разбором молча. Поэтому хвост судится любой одиночной
# заглавной, а не только буквой словаря.
_LEVEL_IN_TAIL_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z](?![A-Za-z0-9])")

# ЗАКОННЫХ ФОРМ ЗАГОЛОВКА СЦЕНАРИЯ ТРИ (kaname#449, опыт J4), и каждая выведена
# обходом `docs/engineering/acceptance/*.md`:
#   prefix — `**ID: IC-SECRET-01** · I + E — …`: перечень между разделителями;
#   titled — `**Ф3-08 — заголовок** · E + I`: перечень в конце строки, уровни
#            разделены « + » либо « · », за перечнем бывает хвост — пометка
#            редакции `· *новый*`, ссылка `(→ **Ф11-02**)`, довод `— **…**`;
#   parens — `**CRED-CAP-04 (I, управляемые часы).**`: перечень в скобках, за ним
#            бывает примечание после запятой.
# Прежний распознаватель знал одну prefix: позиция E формы titled давала код 0 и
# «позиций 7», пока DoD шести приёмок называл 132 такие позиции.
#
# У каждой формы два выражения. «Несёт перечень» — после разделителя стоит
# одиночная латинская заглавная; «разобрана» — перечень прочитан целиком. Строка,
# несущая перечень и не разобранная, — НЕЗНАКОМАЯ форма, и она называется, а не
# отбрасывается: разбор, молча пропустивший форму, дал бы «позиций E ноль».
# Заголовок, где после разделителя идёт довод словами («· отрицание; близнец —
# …», «(RED)», «(`kacho#1`)»), перечня уровней не несёт и позицией не является.
_BOLD_TITLE = r"(?:[^*]|\*(?!\*))+"
# «Несёт перечень» у формы parens сужен по форме УРОВНЯ, а не ID (kaname#903):
# уровень — одиночная заглавная, за ней не буква и не цифра, как у `_LV`. Проза
# «**Сейчас (S6):** …» перечня не несёт (`S6` — не одиночная заглавная) и молчит,
# а заголовок с настоящим уровнем и ID любой формы (`SYN36`, `syn-36`, `SYN_36`)
# остаётся позицией либо незнакомой формой: сужение по форме ID глушило его
# молча, хотя та же строка формы titled — позиция.
_PARENS_LEVEL = r"[A-Z](?![A-Za-z0-9])"
SCENARIO_FORMS: tuple[tuple[str, str, re.Pattern, re.Pattern], ...] = (
    ("prefix", "«**ID: <ID>** · <уровни> — …»",
     re.compile(r"^\*\*ID: [^*]+\*\* · [A-Z](?![A-Za-z])"),
     re.compile(rf"^\*\*ID: (?P<id>[^*\s]+)\*\* · (?P<lv>{_LV}(?: \+ {_LV})*) — ")),
    ("titled", "«**<ID> — <заголовок>** · <уровни>»",
     re.compile(rf"^\*\*[^*\s]+ — {_BOLD_TITLE}\*\* · [A-Z](?![A-Za-z])"),
     re.compile(rf"^\*\*(?P<id>[^*\s]+) — {_BOLD_TITLE}\*\* · "
                rf"(?P<lv>{_LV}(?:(?: \+ | · ){_LV})*)(?P<tail>(?:\s.*)?)$")),
    ("parens", "«**<ID> (<уровни>).**»",
     re.compile(rf"^\*\*[^*\s]+ \({_PARENS_LEVEL}"),
     re.compile(rf"^\*\*(?P<id>[^*\s]+) \((?P<lv>{_LV}(?: \+ {_LV})*)"
                rf"(?P<tail>(?:, [^)]*)?)\)\.?\*\*")),
)
_LEVEL_SEP_RE = re.compile(r" [+·] ")


def acceptance_positions(acceptance: pathlib.Path
                         ) -> tuple[dict[str, str], int, list[str], dict[str, list[int]]]:
    """Позиции сквозных уровней (`THROUGH_LEVELS`): ID → приёмка; сколько приёмок
    прочитано; незнакомые формы; по каждой форме — [заголовков с перечнем прочитано,
    из них сквозных]."""
    positions: dict[str, str] = {}
    unknown: list[str] = []
    forms: dict[str, list[int]] = {key: [0, 0] for key, *_ in SCENARIO_FORMS}
    docs = sorted(acceptance.glob("*.md")) if acceptance.is_dir() else []
    for doc in docs:
        for n, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            for key, _label, leveled, head in SCENARIO_FORMS:
                if not leveled.match(line):
                    continue
                m = head.match(line)
                tail = (m.groupdict().get("tail") or "") if m else ""
                if m is None or _LEVEL_IN_TAIL_RE.search(tail):
                    unknown.append(f"{doc.name}:{n}: {line[:90]}")
                    break
                forms[key][0] += 1
                if set(_LEVEL_SEP_RE.split(m.group("lv"))) & set(THROUGH_LEVELS):
                    forms[key][1] += 1
                    positions[m.group("id")] = doc.name
                break
    return positions, len(docs), unknown, forms


def carried_positions(cases: pathlib.Path, ids: set[str]) -> dict[str, list[str]]:
    """Какой модуль кейсов несёт позицию: ID стоит в СТРОКОВОМ ЛИТЕРАЛЕ модуля.

    Модуль читается разобранным (`ast`): комментарий, объясняющий, почему позиции
    здесь нет, позицию не несёт. Докстрока — литерал, и она в счёт: трасса
    «сценарий — кейс» в наборе пишется именно ею.
    """
    import ast as _ast
    out: dict[str, list[str]] = {}
    pats = {i: re.compile(r"(?<![A-Z0-9-])" + re.escape(i) + r"(?![0-9])") for i in ids}
    for mod in sorted(cases.glob("*.py")) if cases.is_dir() else []:
        tree = _ast.parse(mod.read_text(encoding="utf-8"), filename=str(mod))
        text = "\n".join(n.value for n in _ast.walk(tree)
                         if isinstance(n, _ast.Constant) and isinstance(n.value, str))
        for i, pat in pats.items():
            if pat.search(text):
                out.setdefault(i, []).append(mod.stem)
    return out


def reconcile_scenario_debt(newman: pathlib.Path, debt: ScenarioDebt,
                            home: ScenarioHome | None = None
                            ) -> tuple[list[str], dict[str, str], dict[str, list[str]], int,
                                       dict[str, list[int]]]:
    """Позиции уровня E против модулей кейсов, записей долга и записей о доме в
    другом репозитории — В ОБЕ СТОРОНЫ.

    Возвращает находки, позиции (ID → приёмка), кто их несёт, сколько приёмок
    прочитано и перепись заголовков по формам.
    """
    home = {} if home is None else home
    positions, docs, unknown, forms = acceptance_positions(newman.parents[1] / ACCEPTANCE_REL)
    carried = carried_positions(newman / "cases", set(positions) | set(debt) | set(home))
    out = [f"заголовок сценария в незнакомой форме (уровни не разобраны): {u}" for u in unknown]
    for sid in sorted(positions):
        if sid not in carried and sid not in debt and sid not in home:
            out.append(f"позиция {sid} ({positions[sid]}) объявлена сквозной (уровень E либо K), а ни "
                       f"кейса в модулях набора, ни записи долга, ни записи о доме в другом "
                       f"репозитории о ней нет")
    for sid, (case, step) in sorted(home.items()):
        if sid not in positions:
            out.append(f"запись дома позиции {sid} пережила предмет: сквозного сценария (E либо K) с таким "
                       f"ID нет ни в одной приёмке")
        elif sid in carried:
            out.append(f"запись дома позиции {sid} пережила предмет: её несёт модуль "
                       f"{', '.join(carried[sid])} этого дерева — запись снимается тем же "
                       f"изменением, что завело кейс")
        if sid in debt:
            out.append(f"позиция {sid} записана и долгом, и домом в другом репозитории — исход "
                       f"у позиции один")
        cm, sm = HOME_CASE_RE.match(case), HOME_STEP_RE.match(step)
        if cm is None:
            out.append(f"кейс дома позиции {sid} вне закрытой формы «PRO-Robotech/<другой "
                       f"репозиторий>:<путь>/tests/newman/cases/<модуль>.py» либо «…:<путь>/"
                       f"e2e/specs/<проба>.spec.ts»: {case!r}")
        if sm is None:
            out.append(f"шаг дома позиции {sid} вне закрытой формы «PRO-Robotech/<репозиторий>:"
                       f".github/workflows/<файл>.yml «<имя шага>»»: {step!r}")
        if cm and sm and cm.group(1) != sm.group(1):
            out.append(f"шаг дома позиции {sid} назван в другом репозитории, чем её кейс: "
                       f"{sm.group(1)} против {cm.group(1)}")
    for sid, (why, holder) in sorted(debt.items()):
        if sid not in positions:
            out.append(f"запись долга позиции {sid} пережила предмет: сквозного сценария (E либо K) с таким "
                       f"ID нет ни в одной приёмке")
        elif sid in carried:
            out.append(f"запись долга позиции {sid} пережила предмет: её несёт модуль "
                       f"{', '.join(carried[sid])} — запись снимается тем же изменением, что "
                       f"завело кейс")
        if not why.strip():
            out.append(f"запись долга позиции {sid} без довода")
        if not HOLDER_RE.match(holder):
            out.append(f"держатель позиции {sid} вне закрытой формы "
                       f"«PRO-Robotech/<репозиторий>#<номер> — <что сделает>»: {holder!r}")
    return out, positions, carried, docs, forms


# ДЕРЖАТЕЛЬ ЖИВ (kaname#468). Запись долга держится задачей, которая её снимет, и
# форма держателя (`HOLDER_RE`) этого не доказывает: закрытая задача ничего не
# снимет, а запись остаётся зелёной. Так и было — Ф5-24 держала закрытая
# kacho#1269, Ф5-12 — закрытая kaname#475. Состояние задачи спрашивается у трекера
# через обёртку, которую подставляет вызывающий: самопроверка — словарём, перепись
# дерева — `gh`. Трекер не ответил — третий исход («не выполнилось»), а не молчание
# и не находка.
HolderTracker = Callable[[str], "str | None"]


def gh_issue_state(ref: str) -> str | None:
    """Состояние задачи `owner/repo#N` по трекеру: 'open' | 'closed' | None (не ответил)."""
    repo, _, num = ref.partition("#")
    try:
        proc = subprocess.run(["gh", "api", f"repos/{repo}/issues/{num}", "--jq", ".state"],
                              capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    state = proc.stdout.strip()
    return state if proc.returncode == 0 and state in ("open", "closed") else None


def reconcile_holder_liveness(ledger: Ledger, scenario_debt: ScenarioDebt, tracker: HolderTracker
                              ) -> tuple[list[str], list[str], dict[str, int]]:
    """Держатель каждой записи — открытая задача. Закрытый — находка с именами записей.

    Возвращает (находки, не выполнилось, перепись). Один держатель спрашивается один
    раз, сколько бы записей он ни держал."""
    held: dict[str, list[str]] = {}
    for stem, row in ledger.items():
        m = HOLDER_REF_RE.match(row[2] or "")
        if m:
            held.setdefault(m.group(1), []).append(f"коллекции {stem}")
    for sid, (_why, holder) in scenario_debt.items():
        m = HOLDER_REF_RE.match(holder or "")
        if m:
            held.setdefault(m.group(1), []).append(f"позиции {sid}")
    bad: list[str] = []
    unmet: list[str] = []
    census = {"holders": len(held), "records": sum(len(v) for v in held.values()),
              "open": 0, "closed": 0, "unknown": 0}
    for ref, records in sorted(held.items()):
        state = tracker(ref)
        if state == "open":
            census["open"] += 1
        elif state == "closed":
            census["closed"] += 1
            bad.append(f"держатель {ref} закрыт, а записи держатся им ({len(records)}): "
                       f"{', '.join(records)} — закрытая задача записи не снимет; передать "
                       f"живому держателю по предмету записи либо снять запись с предметом")
        else:
            census["unknown"] += 1
            unmet.append(f"держатель {ref} ({len(records)} записей): трекер не ответил о "
                         f"состоянии задачи — живость не выполнилась")
    return bad, unmet, census


def run(newman: pathlib.Path, workflows: pathlib.Path | None = None,
        ledger: Ledger | None = None, scenario_debt: ScenarioDebt | None = None,
        scenario_home: ScenarioHome | None = None,
        absence_claims: AbsenceClaims | None = None,
        tracker: HolderTracker | None = None) -> int:
    # Ведомости позиций, как и ведомость производителя, — ПАРАМЕТРЫ. Объявленные
    # берутся только для объявленного дерева: синтетическая ведомость коллекций
    # значит синтетическое дерево, и объявленных позиций у него нет.
    declared_tree = ledger is None and scenario_debt is None and scenario_home is None
    if scenario_debt is None:
        scenario_debt = SCENARIO_DEBT if ledger is None else {}
    if scenario_home is None:
        scenario_home = SCENARIO_HOME if ledger is None else {}
    if workflows is None:
        workflows = ROOT / ".github" / "workflows"
    try:
        (cols, wfs, runs, scripts, minted, mute, runnable, blocked,
         by_surface, by_blocker, by_state, ceremony_need) = survey(newman, workflows)
    except ValueError as e:
        print(f"ОТКАЗ: {e}.", file=sys.stderr)
        return 1
    except ModuleNotFoundError as e:
        print(f"УСЛОВИЕ НЕ СОЗДАНО: нет разборщика YAML ({e}) — объявление конвейера "
              f"не прочитано, величина «гоняется» НЕ ИЗМЕРЕНА.", file=sys.stderr)
        return RC_UNMET
    except Unmet as e:
        print(f"УСЛОВИЕ НЕ СОЗДАНО: {e}.", file=sys.stderr)
        return RC_UNMET

    drift = reconcile_producer_ledger({stem for stem, *_ in
                                       [*runnable, *blocked]}, ledger)
    # КАТЕГОРИЯ СВЕРЯЕТСЯ С ТРЕБОВАНИЕМ ЦЕРЕМОНИИ, А НЕ ТОЛЬКО ОБЪЯВЛЯЕТСЯ.
    # Ведомость сама определяет B как «служба, но нужен ЧЕЛОВЕЧЕСКИЙ
    # предъявитель». Коллекция, объявленная A и читающая предъявителя церемонии,
    # объявлена переводимой машинным посевом — то есть ОБЕЩАЕТ ВОЗМОЖНОСТЬ,
    # неисполнимую by construction: машине поднять уровень нечем.
    # Цена названа: такая запись переносит коллекцию в план переезда, где её
    # нельзя закрыть ничем, и мера работы становится недостижимой.
    drift += ledger_matches_ceremony(ceremony_need, ledger)
    # ПРОИЗВОДИТЕЛЬ В КОНВЕЙЕРЕ: шаг либо держатель, по каждой позиции и в обе
    # стороны (`reconcile_holders`). Судится по объявлению конвейера (`runs`), а не
    # по половинам переписи: у гоняемой шагом коллекции бывают и препятствия — их
    # расхождение со шагом держит `pipeline_claims_test.py`.
    all_stems = {stem for stem, *_ in [*runnable, *blocked]}
    drift += reconcile_holders(all_stems, runs, ledger)
    # ПОЛОСА, НАЗВАННАЯ ДЕРЖАТЕЛЕМ, — утверждение о модуле кейсов, и оно
    # сверяется с модулем, а не с памятью о нём (`reconcile_holder_lanes`).
    lane_drift, lane_census = reconcile_holder_lanes(newman / "cases", ledger)
    drift += lane_drift
    # ПОЗИЦИЯ ПРИЁМКИ — мельче коллекции, и её долг судится отдельно (kaname#449).
    pos_drift, positions, carried, acc_docs, acc_forms = reconcile_scenario_debt(
        newman, scenario_debt, scenario_home)
    if declared_tree and acc_docs == 0:
        pos_drift.append(f"приёмок в {ACCEPTANCE_REL} прочитано 0 — перепись позиций "
                         f"беспредметна: «долга позиций нет» значило бы «ничего не прочитано»")
    drift += pos_drift
    # ДОВОД ОБ ОТСУТСТВИИ судится деревом (kaname#643): по записям долга позиций и
    # по записям ведомости производителя.
    claims = ABSENCE_CLAIMS if absence_claims is None else absence_claims
    reasons = {f"позиции {sid}": why for sid, (why, _h) in scenario_debt.items()}
    reasons.update({f"коллекции {stem}": row[1] for stem, row in
                    (PRODUCER_LEDGER if ledger is None else ledger).items()})
    abs_drift, abs_census = reconcile_absence_claims(newman.parents[1], reasons, claims)
    # Запись предиката без довода истекает сама: на объявленном дереве и всякий
    # раз, когда ведомость предикатов передана явно (синтетика самопроверки).
    if declared_tree or absence_claims is not None:
        for name in sorted(set(claims) - set(abs_census["used_names"])):
            abs_drift.append(f"предикат довода «{name}» (`ABSENCE_CLAIMS`) не называет ни один довод "
                             f"ведомостей — запись пережила свой довод")
    drift += abs_drift
    # ДЕРЖАТЕЛЬ ЖИВ (kaname#468): на объявленном дереве трекер по умолчанию — `gh`;
    # синтетическое дерево без обёртки трекера не судится, и это печатается.
    if tracker is None and declared_tree:
        tracker = gh_issue_state
    live_unmet: list[str] = []
    live_census: dict[str, int] | None = None
    if tracker is not None:
        live_bad, live_unmet, live_census = reconcile_holder_liveness(
            PRODUCER_LEDGER if ledger is None else ledger, scenario_debt, tracker)
        drift += live_bad
    if drift:
        print("ОТКАЗ: ведомость производителя разошлась с деревом:", file=sys.stderr)
        for d in drift:
            print(f"  · {d}", file=sys.stderr)
        return 1

    # «Здесь» — стенды службы, которые поднимает её конвейер: автономный и стенд
    # чарта посадки `own`. Какой именно гоняет коллекцию, называет её строка ниже.
    print("===== сквозной набор на стендах службы (автономный · посадка own): что гоняется, а что нет =====")
    print(f"коллекций в дереве: {len(cols)}")
    print(f"  гоняется здесь:    {len(runnable)}")
    print(f"  НЕ гоняется здесь: {len(blocked)}")
    print()
    # ОБЪЁМ ОСМОТРЕННОГО — рядом с величиной: «гоняется N», напечатанное
    # переписью, которая конвейер не читает, измеряет не то, что называет.
    print(f"объявлений конвейера прочитано: {len(wfs)} "
          f"({', '.join(f.name for f in wfs)})")
    print(f"коллекций гоняют шаги конвейера: {len(runs)}")
    for stem, where in sorted(runs.items()):
        print(f"  · {stem} ← {'; '.join(where)}")
    # ОСТАТОК И ЕГО ДЕРЖАТЕЛИ — ТЕМ ЖЕ ВЫВОДОМ: предикат «каждая из M−N названа
    # с держателем» читается здесь, а не прочтением ведомости. Сверка выше
    # уже отказала бы на позиции без держателя, поэтому «назван у K» при K < M−N
    # здесь не печатается никогда — строка есть свидетель, а не второй суд.
    unrun = sorted(all_stems - set(runs))
    by_holder: dict[str, list[str]] = {}
    for stem in unrun:
        m = HOLDER_REF_RE.match(holder_of(stem, ledger))
        by_holder.setdefault(m.group(1) if m else "—", []).append(stem)
    held_n = sum(len(v) for k, v in by_holder.items() if k != "—")
    print(f"НЕ гоняет ни один шаг: {len(unrun)} — держатель назван у {held_n}")
    print("по ДЕРЖАТЕЛЮ (задача, которая прогонит):")
    for ref, stems in sorted(by_holder.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        print(f"  · {ref}: {len(stems)} ({', '.join(stems)})")
    # Объём осмотренного сверкой полос — рядом со сводом держателей: «ноль
    # находок» без него не отличает «названа живая полоса» от «не судилось ничего».
    print(f"доводы об отсутствии: прочитано {abs_census['claims']} · с предикатом "
          f"{abs_census['judged']} · осмотрено файлов {abs_census['files']}")
    print(f"полосы, названные держателями: держателей прочитано {lane_census['holders']} · "
          f"полос названо {lane_census['named']} · из них судимо модулем кейсов "
          f"{lane_census['judged']}")
    print()
    print("по АДРЕСАЦИИ (к чьему базовому адресу стучатся шаги):")
    for s, n in sorted(by_surface.items(), key=lambda kv: -kv[1]):
        print(f"  {n:3d}  {s}")
    print()
    by_producer: dict[str, int] = {}
    for stem, *_ in [*runnable, *blocked]:
        cat, _why = producer_of(stem, ledger)
        label = f"{cat} — {PRODUCER_CATEGORIES[cat]}"
        by_producer[label] = by_producer.get(label, 0) + 1
    print("по ПРОИЗВОДИТЕЛЮ (объявлено ведомостью, разрез #24):")
    for label, n in sorted(by_producer.items()):
        print(f"  {n:3d}  {label}")
    print()
    # РАСХОЖДЕНИЕ ДВУХ ВЕЛИЧИН — ОТДЕЛЬНОЕ ЧИСЛО, а не то, что читатель обязан
    # сложить сам: адрес края при производителе-службе и есть предмет переезда.
    mismatch = [stem for stem, *_ in [*runnable, *blocked]
                if producer_of(stem, ledger)[0] in ("A", "B")
                and _surface_of_stem(stem, runnable, blocked) == SURFACE_EDGE]
    print(f"адресуется к краю, а производитель — служба: {len(mismatch)}")
    print("  (это и есть предмет переезда; ярлык адреса о производителе не говорит)")
    print()
    print("по препятствию (одна коллекция может иметь несколько):")
    for b, n in sorted(by_blocker.items(), key=lambda kv: -kv[1]):
        print(f"  {n:3d}  {b}")
    print()
    # СОСТОЯНИЕ КЛЮЧА — ОТДЕЛЬНОЙ ПЕРЕПИСЬЮ. Одно число «непосеянных» скрыло бы
    # то, ради чего перепись и делается: пустой ключ падает громко (страж набора
    # утверждает его по имени), литерал чужого стенда — тихо и ПОХОЖЕ НА ДЕФЕКТ
    # ПРОДУКТА, а отсутствующей строки шаблона не хватает раньше значения.
    print("по СОСТОЯНИЮ непосеянного ключа (вхождений по всем коллекциям):")
    for state in (KEY_STATE_EMPTY, KEY_STATE_LITERAL, KEY_STATE_ABSENT):
        print(f"  {state}: {by_state[state]}")
    print()
    print(f"посев общих фикстур: {'есть' if scripts else 'ОТСУТСТВУЕТ'} "
          f"({len(scripts)} скрипт(ов) в authz-fixtures/), "
          f"ключей окружения он пишет: {sum(len(v) for v in minted.values())}")
    for surface, keys in sorted(minted.items()):
        print(f"  · для поверхности «{surface}»: {len(keys)} ключ(ей)")
    for script in scripts:
        print(f"  · {script.name}")
    for m in mute:
        print(f"  · НЕ НАЗВАЛ СВОИХ КЛЮЧЕЙ — {m}")
    print()
    if runnable:
        print("ГОНЯЕТСЯ ЗДЕСЬ (и КАКИМ шагом конвейера):")
        for stem, surface, where in runnable:
            cat, why = producer_of(stem, ledger)
            print(f"  · {stem} — адресация: {surface}; производитель: "
                  f"{cat} ({PRODUCER_CATEGORIES[cat]}) — {why}")
            for w in where:
                print(f"      ← {w}")
        print()
    print("НЕ ГОНЯЕТСЯ ЗДЕСЬ (по каждой позиции — причина):")
    for stem, surface, bl in blocked:
        cat, why = producer_of(stem, ledger)
        print(f"  · {stem} [адресация: {surface}; производитель: "
              f"{cat} ({PRODUCER_CATEGORIES[cat]})] — {why}")
        for b in bl:
            print(f"      — {b}")
        holder = holder_of(stem, ledger)
        if holder:
            print(f"      держатель: {holder}")
    print()
    # ПОЗИЦИИ ПРИЁМОК УРОВНЯ E — числом и по каждой: гоняется ли модуль, который
    # её несёт, либо чем и кем записан её долг.
    ran = [sid for sid in positions if any(runs.get(st) for st in carried.get(sid, []))]
    built = [sid for sid in positions if sid in carried and sid not in ran]
    homed = [sid for sid in positions if sid not in carried and sid in scenario_home]
    owed = [sid for sid in positions if sid not in carried and sid not in scenario_home]
    print(f"ПОЗИЦИИ ПРИЁМОК СКВОЗНЫХ УРОВНЕЙ E И K (прогон на стенде): приёмок прочитано {acc_docs}, "
          f"позиций {len(positions)} — гоняется {len(ran)} · собрана, коллекция не гоняется "
          f"{len(built)} · долг {len(owed)} · в доме другого репозитория {len(homed)}")
    # Дом другого репозитория — ЗАПИСЬ, а не измерение: его дерева рядом нет, и
    # сказать это надо там же, где названо число.
    print(f"  дом в другом репозитории: записей {len(homed)}; сверка с деревом дома здесь НЕ "
          f"выполняется — кейс и шаг названы записью, их наличие в доме этот прогон не измерил")
    # Прочитанное ПО КАЖДОЙ ФОРМЕ: «позиций N» без него не отличает «форма не
    # встречается» от «форму не читают» — ровно тот случай, что был слеп (J4).
    print("  формы заголовка сценария (с перечнем уровней прочитано · из них сквозных, E либо K): "
          + "; ".join(f"{label} {acc_forms[key][0]} · {acc_forms[key][1]}"
                      for key, label, *_ in SCENARIO_FORMS))
    for sid in sorted(positions):
        if sid in carried:
            where = "; ".join(w for st in carried[sid] for w in runs.get(st, []))
            state = (f"гоняется ← {where}" if where else
                     f"собрана в {', '.join(carried[sid])}, коллекция не гоняется "
                     f"(её держатель — строкой выше)")
            print(f"  · {sid} [{positions[sid]}] — {state}")
        elif sid in scenario_home:
            case, step = scenario_home[sid]
            print(f"  · {sid} [{positions[sid]}] — в доме {HOME_CASE_RE.match(case).group(1)}: "
                  f"кейс {case}, шаг {step}")
        else:
            why, holder = scenario_debt[sid]
            print(f"  · {sid} [{positions[sid]}] — ДОЛГ: {why}")
            print(f"      держатель: {holder}")
    print()
    print("ЧТО ЭТОТ ДОЛГ ЗНАЧИТ, СКАЗАНО ПРЯМО:")
    print("  · прогон автономного стенда проверяет свойства, чей производитель —")
    print("    САМА служба (её фронты, их непроницаемость, рубеж, разбор доступа,")
    print("    набор ключей своей чеканки, честный отказ не той форме входа).")
    print("    Список — stand-assert.py;")
    print("  · свойства КРАЯ платформы здесь не проверяются вовсе и остаются")
    print("    предметом её конвейера;")
    print("  · полоса личности у службы одна — `own` (внешнего поставщика нет ВООБЩЕ,")
    print("    kaname#424); автономный стенд идёт на ней, людей заводит полосой входа")
    print("    листом края стенда, а сквозной набор полосы входа и церемонии гоняет")
    print("    стенд чарта — задание `chart-own` (врезка в .github/scripts/stand-own.sh);")
    print("  · человеческого предъявителя не куёт ни один посев: волна церемонии")
    print("    печатает свой долг сама (tests/authz-fixtures/ceremony_credentials.py --debt).")
    print()
    if live_census is None:
        print("живость держателей: НЕ СУДИЛАСЬ — обёртки трекера нет (синтетическое дерево)")
    else:
        print(f"живость держателей: держателей {live_census['holders']} · записей "
              f"{live_census['records']} · открыты {live_census['open']} · закрыты "
              f"{live_census['closed']} · трекер не ответил {live_census['unknown']}")
    if live_unmet:
        print("УСЛОВИЕ НЕ СОЗДАНО — живость держателей не выполнилась:", file=sys.stderr)
        for u in live_unmet:
            print(f"  · {u}", file=sys.stderr)
        return RC_UNMET
    return 0


# ─────────────────────────── доказательство инъекцией ────────────────────────

_F: list[str] = []


def _c(label: str, ok: bool, detail: str = "") -> None:
    print(f"  {'ok  ' if ok else 'FAIL'} {label}")
    if not ok:
        _F.append(label)
        if detail:
            print(f"       {detail}")


def _mk(tmp: pathlib.Path, cols: dict[str, str], tmpl: dict[str, str]) -> pathlib.Path:
    newman = tmp / "tests" / "newman"
    (newman / "collections").mkdir(parents=True, exist_ok=True)
    (newman / "environments").mkdir(parents=True, exist_ok=True)
    for name, body in cols.items():
        (newman / "collections" / f"{name}.postman_collection.json").write_text(
            body, encoding="utf-8")
    (newman / "environments" / "local.postman_environment.template.json").write_text(
        json.dumps({"values": [{"key": k, "value": v} for k, v in tmpl.items()]}),
        encoding="utf-8")
    return newman


def _wf(tmp: pathlib.Path, runs: list[str]) -> pathlib.Path:
    """Синтетическое объявление конвейера: по шагу на каждую гоняемую коллекцию."""
    wf = tmp / ".github" / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    steps = "".join(
        f"      - name: коллекция {r} гоняется\n"
        f"        run: |\n"
        f"          cd tests/newman\n"
        f"          ./scripts/run.sh --service {r}\n"
        for r in runs) or "      - run: echo нечего\n"
    (wf / "e2e-newman.yml").write_text(
        "name: proof\non: [push]\njobs:\n  stand:\n    steps:\n" + steps,
        encoding="utf-8")
    return wf


def _st_ledger(newman: pathlib.Path, workflows: pathlib.Path | None) -> Ledger:
    """Синтетическая ведомость для синтетического дерева: одна запись на коллекцию.

    Самопроверка судит ДРУГИЕ оси; требовать от неё объявленных решений о
    коллекциях, которых в дереве нет, значило бы уронить её на предмете, к
    которому она не относится. Сверку самой ведомости держат оси 10 и 11 ниже —
    там расхождение вносится НАМЕРЕННО; сверку держателя — ось 16.

    Держатель ставится ровно там, где его требует сверка: у коллекции, которую
    шаг синтетического конвейера не гоняет. Иначе оси о посеве и адресации падали
    бы на держателе, к которому они не относятся.
    """
    declared = template_keys(newman)
    try:
        runs = pipeline_runs(workflows) if workflows is not None else {}
    except (Unmet, ModuleNotFoundError):
        runs = {}
    out: Ledger = {}
    for p in sorted((newman / "collections").glob("*.postman_collection.json")):
        stem = p.name.replace(".postman_collection.json", "")
        text = p.read_text(encoding="utf-8")
        own = set(OWN_KEY_RE.findall(text))
        # Категория выводится ТЕМ ЖЕ правилом, что сверяет `ledger_matches_ceremony`:
        # иначе оси 7 и 7б (фикстуры с предъявителем церемонии) падали бы на
        # проверке классификации, к которой они не относятся. Сама проверка от
        # этого не становится вакуумной — её ось ниже подаёт ведомость ЯВНО.
        cer = any(key_state(k, declared, own) is not None and is_ceremony_key(k)
                  for k in used_keys(text))
        holder = "" if runs.get(stem) else "PRO-Robotech/kaname#1 — синтетика самопроверки"
        out[stem] = ("B" if cer else "A", "синтетика самопроверки", holder)
    return out


def _st_run(newman: pathlib.Path, workflows: pathlib.Path | None = None,
            ledger: Ledger | None = None) -> int:
    return run(newman, workflows=workflows,
               ledger=_st_ledger(newman, workflows) if ledger is None else ledger)


def _native_census_self_test(tmp: pathlib.Path, make_workflow) -> None:
    """Лёгкая инъекция только разбора/контракта; не исполняет посевы или RID."""
    native = ("python3 .github/scripts/run-rid-native.py --suite {stem} "
              "--private-dir \"$PRIVATE\" --out \"$PUBLIC\"")
    surface = "служба (собственный REST-фронт)"
    declared = {"ownRestBaseUrl": "https://own"}
    root = tmp / "native-contract"
    producer = root / ".github/scripts/run-rid-native.py"
    producer.parent.mkdir(parents=True)
    _c("native census: отсутствующий producer не объявляет suites", not _native_declared(root))
    producer.write_text("CASES = {" + ",".join(
        repr(stem) + ": (" + repr(test) + ", frozenset(), " + str(count) + ")"
        for stem, (test, count) in _NATIVE_TESTS.items()) + "}\n", encoding="utf-8")
    supported = _native_declared(root)
    _c("native census: producer объявляет точные поддержанные suites", supported == set(_NATIVE_INPUTS))
    for stem, inputs in _NATIVE_INPUTS.items():
        command = native.format(stem=stem)
        wf = make_workflow(tmp / (stem + "-routes"), command)
        entries = _pipeline_routes(wf).get(stem, [])
        hosted = command.replace("python3 .github/scripts/run-rid-native.py",
                                 "bash .github/scripts/run-rid-native-hosted.sh")
        hosted_wf = make_workflow(tmp / (stem + "-hosted-routes"), hosted)
        _c("native census: точный скрипт области памяти " + stem,
           _pipeline_routes(hosted_wf).get(stem) == entries)
        _c("native census: API меток сохранён " + stem,
           pipeline_runs(wf).get(stem) == [label for label, _ in entries]
           and entries and all(kind == "native" for _, kind in entries))
        keys = inputs | _NATIVE_DERIVED | _NATIVE_SUITE_DERIVED.get(stem, frozenset()) | {"ownRestBaseUrl"}
        def blocked(route_entries=entries, accepted=supported, checked=keys):
            return _route_blockers(stem, surface, checked, declared, set(), {},
                                   route_entries, accepted)[0]
        _c("native census: подтверждённые inputs и конкретные slots " + stem, not blocked())
        _c("native census: unknown input остаётся blocked " + stem,
           bool(blocked(checked=keys | {"unproducedInput"})))
        _c("native census: unknown derived slot остаётся blocked " + stem,
           bool(blocked(checked=keys | {"rid10Page_notInSnapshot"})))
        _c("native census: generic seed не снабжает native unknown " + stem,
           bool(_route_blockers(stem, surface, keys | {"genericOnlyKey"}, declared, set(),
                                {surface: {"genericOnlyKey"}}, entries, supported)[0]))
        aliases = {"existingProjectId", "existingProjectCrossId"}
        preamble = json.dumps({"event": [{"listen": "prerequest", "script": {
            "type": "text/javascript", "exec": [
                "pm.environment.set('_suiteProjectId', pm.environment.get('existingProjectId'));",
                "pm.environment.set('_suiteFolderCrossId', pm.environment.get('existingProjectCrossId'));"]}}]})
        def alias_blocked(text):
            return _route_blockers(stem, surface, keys | aliases, declared, set(),
                                   {}, entries, supported, text)[0]
        _c("native census: точный unused preamble " + stem, not alias_blocked(preamble))
        _c("native census: использованный input не исключается " + stem,
           bool(alias_blocked(preamble.replace('"event":', '"existingProjectId": 1, "event":'))))
        _c("native census: использованный output не исключается " + stem,
           bool(alias_blocked(preamble.replace('"event":', '"_suiteProjectId": 1, "event":'))))
        _c("native census: изменённый preamble не исключается " + stem,
           bool(alias_blocked(preamble.replace("pm.environment.set(", "altered.set(", 1))))
        _c("native census: исчезнувшее объявление producer " + stem,
           bool(blocked(accepted=set())))
        _c("native census: исчезнувший workflow route " + stem,
           bool(blocked(route_entries=[])))
        generic = [("same-step", "generic")]
        _c("native census: generic не получает native inputs " + stem,
           bool(blocked(route_entries=generic)))
        mixed = _pipeline_routes(make_workflow(tmp / (stem + "-mixed"),
            command + "\n./scripts/run.sh --service " + stem))[stem]
        _c("native census: mixed в одном шаге сохраняет generic отказ " + stem,
           {kind for _, kind in mixed} == {"native", "generic"} and bool(blocked(route_entries=mixed)))
        _, missing = _route_blockers(stem, surface, keys | {"genericOnlyKey"}, declared, set(),
                                     {surface: {"genericOnlyKey"}}, mixed, supported)
        _c("native census: mixed считает объединение разных пробелов " + stem,
           missing[KEY_STATE_ABSENT] == len(inputs | _NATIVE_DERIVED | _NATIVE_SUITE_DERIVED.get(stem, frozenset())) + 1)
        _c("native census: UNKNOWN native suite не распознана " + stem,
           not runner_stems(shell_commands(command.replace(stem, "registry-installation-rid99"))[0]))
    producer.write_text("CASES = {}\n", encoding="utf-8")
    _c("native census: пустое объявление не поддерживает suites", not _native_declared(root))


def _rid_grouped_census_self_test(tmp: pathlib.Path, rid: str) -> None:
    """Синтетический разбор конвейера без нативных прогонов и внешних вызовов."""
    import copy
    import yaml

    stem, producer_id = f"registry-installation-{rid}", f"{rid}-shards"
    group_env, result_env = f"{rid.upper()}_GROUP", f"{rid.upper()}_SHARDS_RESULT"
    matrix = {"group": ["shape", "bounds", "enum-catalog"]}
    producer_env = {group_env: "${{ matrix.group }}"}
    upload_name = stem + "-${{ matrix.group }}"
    producer = (f"bash .github/scripts/run-rid-native-hosted.sh --suite {stem} "
                f'--private-dir "$RUNNER_TEMP/{rid}-private" --out "$RUNNER_TEMP/{rid}-summary.json" '
                f'--{rid}-group "${group_env}"')
    axis = "group"
    if rid == "rid09":
        axis = "partition"
        matrix = {axis: ["negative", "lawful"]}
        group_env = "RID_PARTITION"
        producer_env = {group_env: "${{ matrix.partition }}"}
        upload_name = stem + "-${{ matrix.partition }}"
        producer = producer.replace('--rid09-group "$RID09_GROUP"', '--partition "$RID_PARTITION"')
    elif rid == "rid11":
        matrix = {"group": ["input", "identity", "proof-authority", "availability"], "mode": ["s1", "s2"]}
        producer_env["RID11_MODE"] = "${{ matrix.mode }}"
        upload_name += "-${{ matrix.mode }}"
        producer += ' --rid11-mode "$RID11_MODE"'
    consumer = (f'test "${result_env}" = success\n'
                'tree="$(git rev-parse HEAD^{tree})"\n'
                'gh run download "$GITHUB_RUN_ID" --repo "$GITHUB_REPOSITORY" '
                f'--pattern {stem}-* --dir "$RUNNER_TEMP/{producer_id}"\n'
                'python3 .github/scripts/aggregate-rid-native-shards.py --source-revision "$GITHUB_SHA" '
                f'--source-tree "$tree" --collection "$GITHUB_WORKSPACE/tests/newman/collections/{stem}.postman_collection.json" '
                f'--input-dir "$RUNNER_TEMP/{producer_id}" --out "$RUNNER_TEMP/{rid}-summary.json"')
    doc = {"jobs": {
        producer_id: {"strategy": {"fail-fast": False, "matrix": matrix},
                      "steps": [{"run": producer, "env": producer_env},
                                {"uses": "actions/upload-artifact@pin", "with": {"name": upload_name, "path": "${{ runner.temp }}/" + rid + "-summary.json"}}]},
        rid: {"needs": ["changes", producer_id], "steps": [
            {"run": consumer, "env": {result_env: "${{ needs." + producer_id + ".result }}", "GH_TOKEN": "${{ github.token }}"}}]}}}
    wf = tmp / f"{rid}-grouped-census"
    wf.mkdir()
    def routes(value):
        (wf / "proof.yml").write_text(yaml.safe_dump(value), encoding="utf-8")
        return _pipeline_routes(wf).get(stem, [])
    _c(f"{rid} grouped: complete aggregate is native", routes(doc) == [(f"proof.yml:{rid}/шаг 1", "native")])
    mutations = [
        ("subset", lambda d: d["jobs"][producer_id]["strategy"]["matrix"][axis].pop()),
        ("duplicate", lambda d: d["jobs"][producer_id]["strategy"]["matrix"][axis].append(matrix[axis][0])),
        ("matrix include", lambda d: d["jobs"][producer_id]["strategy"]["matrix"].update(include=[{axis: matrix[axis][0]}])),
        ("fail fast", lambda d: d["jobs"][producer_id]["strategy"].update({"fail-fast": True})),
        ("literal group", lambda d: d["jobs"][producer_id]["steps"][0]["env"].update({group_env: matrix[axis][0]})),
        ("direct group", lambda d: d["jobs"][producer_id]["steps"][0].update(run=producer.replace("bash .github/scripts/run-rid-native-hosted.sh", "python3 .github/scripts/run-rid-native.py"))),
        ("wrong upload", lambda d: d["jobs"][producer_id]["steps"][1]["with"].update(name="other")),
        ("missing dependency", lambda d: d["jobs"][rid].update(needs=["changes"])),
        ("no aggregate", lambda d: d["jobs"].pop(rid)),
        ("relative collection", lambda d: d["jobs"][rid]["steps"][0].update(
            run=consumer.replace("$GITHUB_WORKSPACE/", ""))),
        ("no success guard", lambda d: d["jobs"][rid]["steps"][0].update(run=consumer.split("\n", 1)[1])),
        ("guard bypass", lambda d: d["jobs"][rid]["steps"][0].update(run=consumer.replace("= success", "= success || true"))),
        ("forged success", lambda d: d["jobs"][rid]["steps"][0]["env"].update({result_env: "success"})),
        ("wrong download", lambda d: d["jobs"][rid]["steps"][0].update(run=consumer.replace(stem + "-*", "*"))),
        ("wrong revision", lambda d: d["jobs"][rid]["steps"][0].update(run=consumer.replace("$GITHUB_SHA", "stale"))),
        ("continue error", lambda d: d["jobs"][rid]["steps"][0].update({"continue-on-error": True})),
        ("shell no errexit", lambda d: d["jobs"][rid]["steps"][0].update(shell="bash {0}")),
    ]
    if rid == "rid11":
        mutations.extend([
            ("missing mode", lambda d: d["jobs"][producer_id]["strategy"]["matrix"]["mode"].pop()),
            ("literal mode", lambda d: d["jobs"][producer_id]["steps"][0]["env"].update(RID11_MODE="s1")),
        ])
    for label, mutate in mutations:
        changed = copy.deepcopy(doc)
        mutate(changed)
        _c(f"{rid} grouped refuses {label}", not routes(changed))
    _c(f"{rid} grouped invocation alone is not a full native route", not _runner_routes(shell_commands(producer)[0]))


def _partitioned_native_census_self_test() -> None:
    stem = "registry-installation-rid07"
    argv = ["bash", ".github/scripts/run-rid-native-hosted.sh", "--suite", stem,
            "--private-dir", "$RUNNER_TEMP/rid07-private", "--out", "$RUNNER_TEMP/rid07-summary.json",
            "--partition", "$RID_PARTITION"]
    job = {"strategy": {"fail-fast": False, "matrix": {"partition": ["conflict", "exact"]}}}
    step = {"env": {"RID_PARTITION": "${{ matrix.partition }}"}, "run": " ".join(argv)}
    _c("RID matrix: exact union is a native route", _partitioned_native_route("rid07", job, step, {}, argv) == stem)
    _c("RID matrix: a literal partition cannot cover the suite",
       _partitioned_native_route("rid07", job, {**step, "env": {"RID_PARTITION": "conflict"}}, {}, argv) is None)
    _c("RID matrix: masked shard exit leaves the suite uncovered",
       _partitioned_native_route("rid07", job, {**step, "run": step["run"] + " || true"}, {}, argv) is None)
    job["strategy"]["matrix"]["partition"].remove("exact")
    _c("RID matrix: missing partition leaves the suite uncovered",
       _partitioned_native_route("rid07", job, step, {}, argv) is None)


def self_test() -> int:
    import io
    import contextlib
    import tempfile
    print("newman-suite-debt: доказательство способности упасть")
    with tempfile.TemporaryDirectory(prefix="debt-proof-") as td:
        tmp = pathlib.Path(td)

        # Ось 1: пустой обход — ОТКАЗ, а не «долга нет».
        empty = _mk(tmp / "empty", {}, {"baseUrl": "http://x"})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = _st_run(empty, workflows=_wf(tmp / "empty", runs=[]))
        _c("ноль коллекций — код 1, а НЕ 0", rc == 1, buf.getvalue()[-200:])
        _c("и отказ называет беспредметность", "беспредметна" in buf.getvalue())

        # Ось 2: коллекция БЕЗ препятствий обязана попасть в «гоняется».
        own = ('{"item":[{"name":"s","request":{"url":{"raw":"{{ownRestBaseUrl}}/x"}}}]}')
        t2 = _mk(tmp / "own", {"own-only": own},
                 {"ownRestBaseUrl": "https://localhost:9098", "runId": ""})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = _st_run(t2, workflows=_wf(tmp / "own", runs=["own-only"]))
        out = buf.getvalue()
        _c("коллекция без препятствий — код 0", rc == 0)
        _c("она в «гоняется здесь»", "гоняется здесь:    1" in out, out[:400])
        _c("и её поверхность названа службой", "собственный REST-фронт" in out)

        # Ось 3: ЗАКОННЫЙ БЛИЗНЕЦ — та же коллекция, но читает пустой ключ посева.
        own2 = ('{"item":[{"name":"s","request":{"url":{"raw":"{{ownRestBaseUrl}}/x"}},'
                '"event":[{"listen":"test","script":{"exec":['
                '"pm.environment.get(\'jwtAccountAdminA\')"]}}]}]}')
        t3 = _mk(tmp / "own-seeded", {"own-seeded": own2},
                 {"ownRestBaseUrl": "https://localhost:9098", "jwtAccountAdminA": "",
                  "runId": ""})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            _st_run(t3, workflows=_wf(tmp / "own-seeded", runs=["own-seeded"]))
        out = buf.getvalue()
        _c("та же коллекция с пустым ключом посева — в «НЕ гоняется»",
           "НЕ гоняется здесь: 1" in out, out[:400])
        _c("и причина названа посевом", "машинный посев" in out, out[:600])

        # Ось 3б: ПОСЕВ СНИМАЕТ ПРЕПЯТСТВИЕ ПОКЛЮЧЕВО, а не одним флагом.
        # Два синтетических посева: один пишет ИМЕННО тот ключ, что читает
        # коллекция, второй — соседний. Различие ровно в одном факте, и оно
        # обязано двигать коллекцию между половинами переписи.
        for lane, minted_key, expect_runs in (("covered", "jwtAccountAdminA", True),
                                              ("other", "jwtSomethingElse", False)):
            base = tmp / f"seed-{lane}"
            t3b = _mk(base, {"own-seeded": own2},
                      {"ownRestBaseUrl": "https://localhost:9098",
                       "jwtAccountAdminA": "", "runId": ""})
            fixtures = t3b.parent / "authz-fixtures"
            fixtures.mkdir(parents=True, exist_ok=True)
            script = fixtures / "seed_probe.py"
            script.write_text(
                "import sys\n"
                "if '--minted-keys' in sys.argv:\n"
                f"    print({minted_key!r})\n"
                "elif '--minted-surface' in sys.argv:\n"
                "    print('служба (собственный REST-фронт)')\n",
                encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                _st_run(t3b, workflows=_wf(base, runs=["own-seeded"]))
            out = buf.getvalue()
            _c(f"посев, пишущий {minted_key}: коллекция "
               f"{'ГОНЯЕТСЯ' if expect_runs else 'НЕ гоняется'}",
               (f"гоняется здесь:    {1 if expect_runs else 0}" in out
                and f"НЕ гоняется здесь: {0 if expect_runs else 1}" in out),
               out[:500])

        # Ось 3в: посев, который на вопрос НЕ ОТВЕЧАЕТ, в счёт не идёт и
        # называется отдельно — «посев есть, а что пишет, неизвестно» и «посева
        # нет» ведут читателя в разные места.
        mute_base = tmp / "seed-mute"
        t3c = _mk(mute_base, {"own-seeded": own2},
                  {"ownRestBaseUrl": "https://localhost:9098",
                   "jwtAccountAdminA": "", "runId": ""})
        mute_fixtures = t3c.parent / "authz-fixtures"
        mute_fixtures.mkdir(parents=True, exist_ok=True)
        (mute_fixtures / "seed_probe.py").write_text(
            "import sys\nsys.exit(2)\n", encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            _st_run(t3c, workflows=_wf(mute_base, runs=["own-seeded"]))
        out = buf.getvalue()
        _c("молчащий посев не снимает препятствия", "НЕ гоняется здесь: 1" in out,
           out[:400])
        _c("и назван отдельной строкой", "НЕ НАЗВАЛ СВОИХ КЛЮЧЕЙ" in out, out[:600])

        # ── Ось 3г: ПОСЕВ СНИМАЕТ ПРЕПЯТСТВИЕ ТОЛЬКО НА СВОЕЙ ПОВЕРХНОСТИ ───
        #
        # Совпадение ИМЕНИ ключа через два разных стенда — не производство ключа.
        # Посев этого дерева куёт `jwtAccountAdminA` на СОБСТВЕННОМ фронте службы;
        # коллекция КРАЯ читает ключ того же имени, но её предъявителя производит
        # чужой посев чужого стенда. Различие ровно в поверхности, и оно обязано
        # двигать коллекцию между половинами переписи.
        for lane, surface_decl, edge_runs in (
                ("own-surface", "служба (собственный REST-фронт)", False),
                ("edge-surface", SURFACE_EDGE, True)):
            base = tmp / f"surface-{lane}"
            edge_seeded = ('{"item":[{"name":"s","request":{"url":{"raw":'
                           '"{{baseUrl}}/iam/v1/x"}},'
                           '"event":[{"listen":"test","script":{"exec":['
                           '"pm.environment.get(\'jwtAccountAdminA\')"]}}]}]}')
            t3g = _mk(base, {"edge-seeded": edge_seeded},
                      {"baseUrl": "http://edge", "jwtAccountAdminA": "", "runId": ""})
            fixtures = t3g.parent / "authz-fixtures"
            fixtures.mkdir(parents=True, exist_ok=True)
            (fixtures / "seed_probe.py").write_text(
                "import sys\n"
                "if '--minted-keys' in sys.argv:\n"
                "    print('jwtAccountAdminA')\n"
                "elif '--minted-surface' in sys.argv:\n"
                f"    print({surface_decl!r})\n",
                encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                _st_run(t3g, workflows=_wf(base, runs=["edge-seeded"]))
            out = buf.getvalue()
            _c(f"посев поверхности «{surface_decl}»: препятствие посева у коллекции "
               f"КРАЯ {'снято' if edge_runs else 'ОСТАЛОСЬ'}",
               ("машинный посев" in out) != edge_runs, out[:600])

        # Ось 3д: посев, не объявивший ПОВЕРХНОСТЬ, в счёт не идёт и назван.
        # Fail-closed: «ключи назвал, поверхность нет» и «поверхность края» ведут
        # читателя в разные места, а молча зачесть — значит вернуть совпадение имён.
        base = tmp / "surface-mute"
        own_seeded_edge = ('{"item":[{"name":"s","request":{"url":{"raw":'
                           '"{{ownRestBaseUrl}}/x"}},'
                           '"event":[{"listen":"test","script":{"exec":['
                           '"pm.environment.get(\'jwtAccountAdminA\')"]}}]}]}')
        t3d = _mk(base, {"own-seeded": own_seeded_edge},
                  {"ownRestBaseUrl": "https://localhost:9098",
                   "jwtAccountAdminA": "", "runId": ""})
        fx = t3d.parent / "authz-fixtures"
        fx.mkdir(parents=True, exist_ok=True)
        (fx / "seed_probe.py").write_text(
            "import sys\n"
            "if '--minted-keys' in sys.argv:\n"
            "    print('jwtAccountAdminA')\n",
            encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            _st_run(t3d, workflows=_wf(base, runs=["own-seeded"]))
        out = buf.getvalue()
        _c("посев без объявленной поверхности не снимает препятствия",
           "машинный посев" in out, out[:600])
        _c("и назван отдельной строкой", "НЕ НАЗВАЛ СВОЕЙ ПОВЕРХНОСТИ" in out, out[:700])

        # ── Ось 6: «ГОНЯЕТСЯ» ЧИТАЕТСЯ ИЗ ОБЪЯВЛЕНИЯ КОНВЕЙЕРА ──────────────
        #
        # Величина обязана измерять то, что называет. Прежняя редакция печатала
        # «гоняется здесь: N», не читая конвейер ВОВСЕ: снятие шага прогона из
        # `e2e-newman.yml` её не меняло, то есть она измеряла «ничто не мешает
        # гонять». Ось доказывает обратное ПАРОЙ: тот же тракт, шаг снят — и
        # коллекция уезжает в другую половину переписи.
        clean = ('{"item":[{"name":"s","request":{"url":{"raw":"{{ownRestBaseUrl}}/x"}}}]}')
        for lane, runs, expect in (("declared", ["own-only"], 1), ("removed", [], 0)):
            base = tmp / f"pipeline-{lane}"
            t6 = _mk(base, {"own-only": clean},
                     {"ownRestBaseUrl": "https://localhost:9098", "runId": ""})
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = _st_run(t6, workflows=_wf(base, runs=runs))
            out = buf.getvalue()
            _c(f"шаг прогона {'объявлен' if runs else 'СНЯТ'} — гоняется {expect}",
               f"гоняется здесь:    {expect}" in out, out[:500])
            if not runs:
                _c("и причина названа отсутствием шага конвейера",
                   "ни один шаг конвейера" in out, out[:700])

        # Ось 6б: `--service` В КОММЕНТАРИИ не считается шагом. Разбор читает
        # разобранный YAML; проверка по подстроке краснела бы на объяснении.
        base = tmp / "pipeline-comment"
        t6b = _mk(base, {"own-only": clean},
                  {"ownRestBaseUrl": "https://localhost:9098", "runId": ""})
        wf = _wf(base, runs=[])
        (wf / "e2e-newman.yml").write_text(
            "name: proof\non: [push]\njobs:\n  stand:\n    steps:\n"
            "      # ./scripts/run.sh --service own-only  (когда-то гонялось здесь)\n"
            "      - run: echo нечего\n", encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            _st_run(t6b, workflows=wf)
        out = buf.getvalue()
        _c("`--service` только в комментарии — НЕ шаг прогона",
           "гоняется здесь:    0" in out, out[:500])

        # ── Ось 6г: ВНУТРИ ТЕЛА `run:` ПРОГОН — ЭТО КОМАНДА, А НЕ ТЕКСТ ─────
        #
        # Ось 6б держит комментарий ВНЕ тела шага; эта — внутри. Флаг в
        # комментарии тела, в строковом литерале, в аргументах чужой команды и в
        # данных heredoc — не прогон: шаг, которому оставили только такое
        # упоминание, коллекцию не гоняет, и перепись обязана потребовать у неё
        # держателя. Пара у каждой формы — та же строка КОМАНДОЙ прогонщика, в
        # том числе в формах, которыми дерево её пишет (продолжение строки и
        # `|| rc=$?` у шага chart-own). Каждая форма судится обоими признаками:
        # ответом разборщика и половиной переписи.
        def _wf_body(base: pathlib.Path, body: str,
                     shell: str | None = None) -> pathlib.Path:
            wfb = base / ".github" / "workflows"
            wfb.mkdir(parents=True, exist_ok=True)
            block = "".join(f"          {ln}\n" if ln else "\n"
                            for ln in body.split("\n"))
            (wfb / "e2e-newman.yml").write_text(
                "name: proof\non: [push]\njobs:\n  stand:\n    steps:\n"
                "      - name: шаг с упоминанием прогонщика\n"
                + (f"        shell: {shell}\n" if shell else "")
                + "        run: |\n" + block, encoding="utf-8")
            return wfb

        body_forms = (
            ("комментарий тела", False,
             "cd tests/newman\n# снято до #999: ./scripts/run.sh --service own-only"),
            ("хвост-комментарий после команды", False,
             "cd tests/newman\ntrue  # ./scripts/run.sh --service own-only"),
            # Комментарий с разделителем команд: без разбора комментария `;`
            # отделил бы упоминание в самостоятельную команду.
            ("комментарий тела с разделителем команд", False,
             "cd tests/newman\n# снято до #999; ./scripts/run.sh --service own-only"),
            ("литерал echo в кавычках", False,
             'cd tests/newman\necho "снято: ./scripts/run.sh --service own-only"'),
            ("аргументы echo без кавычек", False,
             "cd tests/newman\necho снято: ./scripts/run.sh --service own-only"),
            ("литерал аргумента чужой команды", False,
             "printf '%s\\n' './scripts/run.sh --service own-only'"),
            ("данные heredoc", False,
             "cat <<'NOTE'\n./scripts/run.sh --service own-only\nNOTE"),
            ("та же строка командой", True,
             "cd tests/newman\n./scripts/run.sh --service own-only"),
            ("командой с продолжением строки и `|| rc=$?`", True,
             "cd tests/newman\nrc=0\n./scripts/run.sh \\\n  --service own-only \\\n"
             '  --ssl-client-cert "$W/edge.crt" || rc=$?'),
            # Продолжение строки посреди слова снимается целиком, как у bash:
            # имя коллекции склеивается, а не рвётся на два слова.
            ("командой с продолжением строки посреди имени", True,
             "./scripts/run.sh --service own-\\\nonly"),
            ("командой в условии if", True,
             "if ./scripts/run.sh --service own-only; then echo ok; fi"),
            ("командой внутри подстановки в кавычках", True,
             'out="$(./scripts/run.sh --service own-only)"'),
            # Апостроф в комментарии кавычки не открывает: иначе она проглотила
            # бы команду ниже, и настоящий прогон выпал бы из счёта.
            ("командой после комментария с апострофом", True,
             "# it's the recovery lane\n./scripts/run.sh --service own-only"),
            ("командой после heredoc", True,
             "cat <<'NOTE'\nничего\nNOTE\n./scripts/run.sh --service own-only"),
            ("командой через bash -c", True,
             "bash -c './scripts/run.sh --service own-only'"),
        )
        for k, (label, runs_it, body) in enumerate(body_forms):
            base = tmp / f"pipeline-body-{k}"
            t6g = _mk(base, {"own-only": clean},
                      {"ownRestBaseUrl": "https://localhost:9098", "runId": ""})
            wfb = _wf_body(base, body)
            parsed = pipeline_runs(wfb)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                _st_run(t6g, workflows=wfb)
            out = buf.getvalue()
            want = 1 if runs_it else 0
            _c(f"`--service` в теле `run:` — {label}: "
               f"{'ПРОГОН' if runs_it else 'НЕ прогон'}",
               bool(parsed.get("own-only")) == runs_it
               and f"гоняется здесь:    {want}" in out,
               f"разборщик: {parsed}; перепись: {out[:300]}")

        native = ("python3 .github/scripts/run-rid-native.py --suite registry-installation-rid01 "
                  "--private-dir \"$PRIVATE\" --out \"$PUBLIC\"")
        for index, (body, wanted) in enumerate((
            (native, {"registry-installation-rid01"}),
            (native.replace("rid01", "rid04"), {"registry-installation-rid04"}),
            (native.replace("rid01", "rid07"), {"registry-installation-rid07"}),
            (native.replace("rid01", "rid08"), {"registry-installation-rid08"}),
            (native.replace("rid01", "rid09"), {"registry-installation-rid09"}),
            (native.replace("rid01", "rid10"), {"registry-installation-rid10"}),
            (f"echo '{native}'", set()),
            (native.replace("rid01", "rid02"), {"registry-installation-rid02"}),
            (native.replace("rid01", "rid03"), {"registry-installation-rid03"}),
            (native.replace("rid01", "rid05"), {"registry-installation-rid05"}),
            (native.replace("rid01", "rid06"), {"registry-installation-rid06"}),
            (native.replace("rid01", "rid11"), {"registry-installation-rid11"}),
            (native.replace("rid01", "rid12"), {"registry-installation-rid12"}),
            (native.replace("rid01", "rid99"), set()),
            (native.replace("registry-installation-rid01", '"$RID"'), set()),
            ("python3 .github/scripts/run-rid-native.py --out public.json", set()),
        )):
            parsed = pipeline_runs(_wf_body(tmp / f"rid-producer-{index}", body))
            _c(f"Нативный RID требует известную коллекцию, приватный вывод и сводку ({index})",
               set(parsed) == wanted,
               f"разборщик: {parsed}")

        _native_census_self_test(tmp, _wf_body)
        _partitioned_native_census_self_test()
        for rid in ("rid09", "rid11", "rid12"):
            _rid_grouped_census_self_test(tmp, rid)

        # Ось 6д: тело шага с ИНОЙ оболочкой — не программа bash, и её строка,
        # похожая на команду прогонщика, прогоном не засчитывается. Близнец —
        # то же тело под `shell: bash`: различие ровно в оболочке шага.
        same = "./scripts/run.sh --service own-only"
        for k, (shell, runs_it) in enumerate((("python {0}", False),
                                              ("bash {0}", True))):
            base = tmp / f"pipeline-shell-{k}"
            wfb = _wf_body(base, same, shell=shell)
            parsed = pipeline_runs(wfb)
            _c(f"та же строка под `shell: {shell}` — "
               f"{'ПРОГОН' if runs_it else 'НЕ прогон'}",
               bool(parsed.get("own-only")) == runs_it, f"разборщик: {parsed}")

        # Ось 6в: объявлений конвейера НЕТ — третий исход, а не «гоняется 0».
        base = tmp / "pipeline-absent"
        t6c = _mk(base, {"own-only": clean},
                  {"ownRestBaseUrl": "https://localhost:9098", "runId": ""})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = _st_run(t6c, workflows=base / "нет-такого-каталога")
        _c("каталога объявлений нет — код 75, а НЕ 0 и не 1", rc == 75,
           buf.getvalue()[-300:])
        _c("и текст называет несозданное условие",
           "УСЛОВИЕ НЕ СОЗДАНО" in buf.getvalue(), buf.getvalue()[-300:])

        # ── Ось 7: ПРИРОДА КЛЮЧА РАЗЛИЧАЕТСЯ, И «ЧЕЛОВЕК» НЕ ЗОВЁТ МАШИНУ ───
        #
        # ЗАМЕР, А НЕ ИМЯ. `humanAccCrudUserId` читается кейсом как идентификатор
        # ТОГО ЖЕ вызывающего, чей предъявитель — `jwtHumanAccCrud`: утверждение
        # кейса — «ownerUserId == caller», и образец требует префикса `usr`.
        # Значит ключ производит ЦЕРЕМОНИЯ, а машинный посев не производит его ни
        # при каком устройстве: служебная учётка человеком не является, её
        # идентификатор несёт префикс `sva`, и подставленное значение дало бы
        # кейс, проверивший подстановку.
        #
        # ЦЕНА ПРЕЖНЕГО УЧЁТА НАЗВАНА: строка долга звала читателя завести
        # машинный посев тому, чего машинный посев не производит, — то есть
        # ОБЪЯВЛЯЛА возможность, неисполнимую by construction.
        #
        # ЗАКОННЫЙ БЛИЗНЕЦ РЯДОМ и отличается ОДНИМ фактом: `svaInviteeId` —
        # идентификатор СЛУЖЕБНОЙ учётки (кейсы читают его при
        # `subjectType=service_account`), и он обязан остаться машинным.
        for lane, key, want_ceremony in (("human-id", "humanAccCrudUserId", True),
                                         ("machine-id", "svaInviteeId", False)):
            base = tmp / f"nature-{lane}"
            body = ('{"item":[{"name":"s","request":{"url":{"raw":'
                    '"{{baseUrl}}/iam/v1/x"}},'
                    '"event":[{"listen":"test","script":{"exec":['
                    f'"pm.environment.get(\'{key}\')"]}}}}]}}]}}')
            t7 = _mk(base, {"nature": body},
                     {"baseUrl": "http://edge", key: "", "runId": ""})
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                _st_run(t7, workflows=_wf(base, runs=["nature"]))
            out = buf.getvalue()
            # СУДИТСЯ ГОЛОВА ПРЕПЯТСТВИЯ, А НЕ ПОДСТРОКА ВЫВОДА, и это не
            # педантизм: первая редакция этой оси искала «машинный посев» по
            # всему выводу и краснела на СОБСТВЕННОМ объяснении препятствия
            # церемонии («…машинный посев не производит ни одного»). Тот самый
            # класс, который шапка `pipeline_runs` называет про грепанье
            # комментариев, применённый не к конвейеру, а к самой переписи.
            _c(f"{key}: препятствие названо "
               f"{'ЦЕРЕМОНИЕЙ ЧЕЛОВЕКА' if want_ceremony else 'машинным посевом'}",
               ("нужна ЦЕРЕМОНИЯ ЧЕЛОВЕКА" in out) == want_ceremony
               and ("нужен машинный посев поверхности" in out) != want_ceremony,
               out[:900])

        # ── Ось 7б: ПОВЫШЕННЫЙ УРОВЕНЬ НАСЛЕДУЕТ ПРИРОДУ ПРЕДЪЯВИТЕЛЯ ───────
        #
        # Уровень — свойство сессии входа, и у человека его поднимает только
        # церемония (вход вторым фактором). У машины уровня нет: общее правило
        # повышения освобождает машинного принципала первой ветвью, и слот
        # повышенного уровня машинного распорядителя — ТОТ ЖЕ принципал (кейсы
        # выпускают под `jwtAccountAdminAStepUp` и опрашивают под
        # `jwtAccountAdminA`). Прежняя редакция объявляла церемонией ЛЮБОЙ
        # `*StepUp` и опиралась на шапку, пересказывавшую опровергнутую запись
        # платформы (kaname#398).
        #
        # ТРИ ПОЛОСЫ, КАЖДАЯ МЕНЯЕТ ОДИН ФАКТ: человек повышенного уровня —
        # церемония; машина повышенного уровня — машинный посев; та же машина без
        # суффикса — машинный посев (законный близнец второй полосы).
        for lane, key, want_ceremony in (("human-stepup", "jwtHumanCeremonyStepUp", True),
                                         ("machine-stepup", "jwtAccountAdminAStepUp", False),
                                         ("plain", "jwtAccountAdminA", False)):
            base = tmp / f"stepup-{lane}"
            body = ('{"item":[{"name":"s","request":{"url":{"raw":'
                    '"{{baseUrl}}/iam/v1/x"}},'
                    '"event":[{"listen":"test","script":{"exec":['
                    f'"pm.environment.get(\'{key}\')"]}}}}]}}]}}')
            t7b = _mk(base, {"stepup": body},
                      {"baseUrl": "http://edge", key: "", "runId": ""})
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                _st_run(t7b, workflows=_wf(base, runs=["stepup"]))
            out = buf.getvalue()
            _c(f"{key}: препятствие названо "
               f"{'ЦЕРЕМОНИЕЙ ЧЕЛОВЕКА' if want_ceremony else 'машинным посевом'}",
               ("нужна ЦЕРЕМОНИЯ ЧЕЛОВЕКА" in out) == want_ceremony
               and ("нужен машинный посев поверхности" in out) != want_ceremony,
               out[:900])

        # ── Ось 7в: КЛЮЧ ЦЕРЕМОНИИ СНИМАЕТ ПОСЕВ СВОЕЙ ПОВЕРХНОСТИ, И ТОЛЬКО ОН ─
        #
        # Посев церемонии (`seed_ceremony.py`) куёт предъявителя человека на
        # собственном фронте службы; коллекция того же фронта, его читающая,
        # препятствия «нужна церемония» больше не несёт (kaname#398). Та же
        # коллекция при посеве, объявившем ДРУГУЮ поверхность, препятствие
        # сохраняет: предъявитель через стенды не переносится.
        for lane, surface_decl, lifted in (
                ("own", "служба (собственный REST-фронт)", True),
                ("foreign", SURFACE_EDGE, False)):
            base = tmp / f"ceremony-credit-{lane}"
            body = ('{"item":[{"name":"s","request":{"url":{"raw":'
                    '"{{baseUrl}}/iam/v1/x"}},'
                    '"event":[{"listen":"prerequest","script":{"exec":['
                    '"pm.environment.get(\'ownRestBaseUrl\')",'
                    '"pm.environment.get(\'jwtHumanCeremony\')"]}}]}]}')
            t7c = _mk(base, {"cer": body},
                      {"baseUrl": "http://edge", "ownRestBaseUrl": "https://own",
                       "jwtHumanCeremony": "", "runId": ""})
            fx = t7c.parent / "authz-fixtures"
            fx.mkdir(parents=True, exist_ok=True)
            (fx / "seed_ceremony.py").write_text(
                "import sys\n"
                "if '--minted-keys' in sys.argv:\n"
                "    print('jwtHumanCeremony')\n"
                "elif '--minted-surface' in sys.argv:\n"
                f"    print({surface_decl!r})\n",
                encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                _st_run(t7c, workflows=_wf(base, runs=["cer"]))
            out = buf.getvalue()
            _c(f"ключ церемонии, посев поверхности «{surface_decl}»: препятствие "
               f"{'снято' if lifted else 'ОСТАЛОСЬ'}",
               ("нужна ЦЕРЕМОНИЯ ЧЕЛОВЕКА" in out) != lifted, out[:900])

        # ── Ось 8: АДРЕС — НЕ ПОСЕВ, И ЕГО ПРОИЗВОДИТ СТЕНД ──────────────────
        #
        # Тот же класс, что уже назван в шапке `blockers`: из шести пустых ключей
        # своей поверхности два были АДРЕСАМИ, и прежняя редакция звала их
        # удостоверениями. Ключи `iamJwksBaseUrl` и `providerPublicBaseUrl` — того
        # же рода: их не выпускает ни один подписант, их НАЗЫВАЕТ посадка.
        # Законный близнец — предъявитель той же коллекции: он обязан остаться
        # машинным посевом.
        for lane, key, want_address in (("addr", "iamJwksBaseUrl", True),
                                        ("cred", "jwtBootstrap", False)):
            base = tmp / f"addrnature-{lane}"
            body = ('{"item":[{"name":"s","request":{"url":{"raw":'
                    '"{{baseUrl}}/iam/v1/x"}},'
                    '"event":[{"listen":"test","script":{"exec":['
                    f'"pm.environment.get(\'{key}\')"]}}}}]}}]}}')
            t8 = _mk(base, {"nature": body},
                     {"baseUrl": "http://edge", key: "", "runId": ""})
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                _st_run(t8, workflows=_wf(base, runs=["nature"]))
            out = buf.getvalue()
            _c(f"{key}: препятствие названо "
               f"{'АДРЕСОМ' if want_address else 'машинным посевом'}",
               ("нужен АДРЕС поверхности" in out) == want_address
               and ("нужен машинный посев поверхности" in out) != want_address,
               out[:900])

        # ── Ось 9: СТРОКА ДОЛГА НАЗЫВАЕТ ПОВЕРХНОСТЬ, ЧЕЙ ПОСЕВ ТРЕБУЕТСЯ ────
        #
        # ЦЕНА ИЗМЕРЕНА И ОНА — ПЛАН ЦЕЛОЙ ПОЛОСЫ. Учёт поклюсевой и по
        # поверхности стоит здесь с самого начала (оси 3б и 3г), а вот СТРОКА про
        # него молчала: она говорила «которых не пишет ни один посев ЭТОЙ
        # поверхности», не называя, КАКОЙ. Читатель печатного долга видел 39
        # коллекций с препятствием «нужен машинный посев» и заводил полосу
        # «расширить посев» — при том что все 39 суть коллекции КРАЯ, и посев
        # собственного фронта им не зачитывается НИ ОДНИМ ключом by construction.
        # То есть число, на которое ставился план, сдвинуть было нечем.
        #
        # Инъекция: коллекция КРАЯ и посев СВОЕЙ поверхности в одном дереве.
        # Строка обязана назвать ЯРЛЫК АДРЕСАЦИИ края — поверхность, чьего посева
        # нет, — а не поверхность посева, который в дереве лежит. Ярлык берётся
        # КОНСТАНТОЙ: повтори его текстом, и переименование оставило бы эту ось
        # зелёной на прежнем слове.
        base = tmp / "surface-named"
        edge_seeded = ('{"item":[{"name":"s","request":{"url":{"raw":'
                       '"{{baseUrl}}/iam/v1/x"}},'
                       '"event":[{"listen":"test","script":{"exec":['
                       '"pm.environment.get(\'jwtAccountAdminA\')"]}}]}]}')
        t9 = _mk(base, {"edge-seeded": edge_seeded},
                 {"baseUrl": "http://edge", "jwtAccountAdminA": "", "runId": ""})
        fx9 = t9.parent / "authz-fixtures"
        fx9.mkdir(parents=True, exist_ok=True)
        (fx9 / "seed_probe.py").write_text(
            "import sys\n"
            "if '--minted-keys' in sys.argv:\n"
            "    print('jwtAccountAdminA')\n"
            "elif '--minted-surface' in sys.argv:\n"
            "    print('служба (собственный REST-фронт)')\n",
            encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            _st_run(t9, workflows=_wf(base, runs=["edge-seeded"]))
        out = buf.getvalue()
        _c("строка машинного посева НАЗЫВАЕТ поверхность, чей посев требуется",
           f"машинный посев поверхности «{SURFACE_EDGE}»" in out, out[:800])
        _c("и НЕ называет поверхность посева, который в дереве лежит",
           "машинный посев поверхности «служба" not in out, out[:800])

        # ── Ось 12: НЕПОСЕЯННЫЙ КЛЮЧ С ЧУЖИМ ЛИТЕРАЛОМ ──────────────────────
        #
        # ПУСТОЙ КЛЮЧ — НЕ ЕДИНСТВЕННОЕ СОСТОЯНИЕ НЕПОСЕЯННОГО. Шаблон несёт
        # `userNOBId`, `userAAAId`, `projectB1Id` НЕПУСТЫМИ — правдоподобными
        # `usr…`/`prj…` чужого стенда. Посев автономного стенда их не куёт, значит
        # на нём они указывают в пустоту, а перепись их НЕ ВИДЕЛА: предикат
        # спрашивал только про пустое значение.
        #
        # ЦЕНА РАЗНАЯ, И ПОТОМУ ВИД НАЗЫВАЕТСЯ ОТДЕЛЬНО. Пустой ключ падает
        # ГРОМКО — страж набора утверждает его по имени до первого запроса.
        # Литерал чужого стенда доезжает до службы и возвращается 403/404, то есть
        # ПОХОЖИМ НА ДЕФЕКТ ПРОДУКТА.
        #
        # Законных близнеца ДВА, и каждый отличается одним фактом: тот же литерал,
        # но посев его КУЁТ — препятствия нет; и АДРЕС с непустым литералом — его
        # поверхность названа отдельной строкой, второй раз он не считается.
        for lane, minted_key, want in (("unminted", "jwtSomethingElse", True),
                                       ("minted", "userNOBId", False)):
            base = tmp / f"literal-{lane}"
            body = ('{"item":[{"name":"s","request":{"url":{"raw":'
                    '"{{ownRestBaseUrl}}/x"}},'
                    '"event":[{"listen":"test","script":{"exec":['
                    '"pm.environment.get(\'userNOBId\')"]}}]}]}')
            t12 = _mk(base, {"literal": body},
                      {"ownRestBaseUrl": "https://localhost:9098",
                       "userNOBId": "usry4tz0kfahkv1favw1", "runId": ""})
            fx = t12.parent / "authz-fixtures"
            fx.mkdir(parents=True, exist_ok=True)
            (fx / "seed_probe.py").write_text(
                "import sys\n"
                "if '--minted-keys' in sys.argv:\n"
                f"    print({minted_key!r})\n"
                "elif '--minted-surface' in sys.argv:\n"
                "    print('служба (собственный REST-фронт)')\n",
                encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                _st_run(t12, workflows=_wf(base, runs=["literal"]))
            out = buf.getvalue()
            _c(f"непустой `userNOBId`, посев его {'НЕ куёт' if want else 'куёт'} — "
               f"препятствие {'названо' if want else 'снято'}",
               (f"НЕ гоняется здесь: {1 if want else 0}" in out
                and f"{KEY_STATE_LITERAL}: {1 if want else 0}" in out), out[:900])

        # Законный близнец про АДРЕС: непустое значение переменной края вторым
        # препятствием не считается — его поверхность уже названа своей строкой.
        base = tmp / "literal-address"
        edge_plain = ('{"item":[{"name":"s","request":{"url":{"raw":'
                      '"{{baseUrl}}/iam/v1/x"}}}]}')
        t12b = _mk(base, {"edge-plain": edge_plain},
                   {"baseUrl": "http://localhost:18080", "runId": ""})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            _st_run(t12b, workflows=_wf(base, runs=["edge-plain"]))
        out = buf.getvalue()
        _c("непустой АДРЕС края литералом чужого стенда НЕ называется",
           f"{KEY_STATE_LITERAL}: 0" in out, out[:900])
        _c("и его поверхность названа своей строкой",
           "адресуется к краю платформы (переменная базового адреса)" in out,
           out[:900])

        # ── Ось 13: КЛЮЧА НЕТ В ШАБЛОНЕ ВОВСЕ ───────────────────────────────
        #
        # Третье состояние непосеянного: ключ читается, а строки под него в
        # шаблоне НЕТ. Прежний предикат спрашивал `k in empty` и такой ключ не
        # видел by construction — непосеянность выглядела нулём.
        #
        # ЗАКОННЫХ БЛИЗНЕЦА ТРИ, и все три — законные написания того, что
        # коллекция производит САМА (`testing.md` §«Гейт на класс», п. 7):
        # обычные кавычки, ЭКРАНИРОВАННЫЕ кавычки (`set(\"k\"` — так генератор
        # пишет разбор набора ключей) и снятие (`unset('k')` — так снимается
        # временная запись). Ни одно из трёх препятствием не является: стенд
        # такой ключ производить не обязан.
        for lane, extra, want in (
                ("absent", '', True),
                ("self-plain", '","pm.environment.set(\'k13\', \'v\')', False),
                ("self-escaped", '","pm.environment.set(\\"k13\\", \'v\')', False),
                ("self-unset", '","pm.environment.unset(\'k13\')', False)):
            base = tmp / f"absent-{lane}"
            body = ('{"item":[{"name":"s","request":{"url":{"raw":'
                    '"{{ownRestBaseUrl}}/x"}},'
                    '"event":[{"listen":"test","script":{"exec":['
                    '"pm.environment.get(\'k13\')' + extra + '"]}}]}]}')
            t13 = _mk(base, {"absent": body},
                      {"ownRestBaseUrl": "https://localhost:9098", "runId": ""})
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                _st_run(t13, workflows=_wf(base, runs=["absent"]))
            out = buf.getvalue()
            _c(f"ключ вне шаблона, коллекция его "
               f"{'НЕ пишет' if want else f'пишет ({lane})'} — препятствие "
               f"{'названо' if want else 'снято'}",
               (f"НЕ гоняется здесь: {1 if want else 0}" in out
                and f"{KEY_STATE_ABSENT}: {1 if want else 0}" in out), out[:900])

        # ── Ось 14: ПЕРЕПИСЬ ПЕЧАТАЕТ СОСТОЯНИЯ ОТДЕЛЬНО ────────────────────
        #
        # «Оба вида отдельно» — не украшение: читатель, видящий одно число
        # «непосеянных ключей», не отличит громкого отказа стража от тихого
        # 404 по чужому литералу, а чинятся они разным.
        base = tmp / "states"
        body = ('{"item":[{"name":"s","request":{"url":{"raw":'
                '"{{ownRestBaseUrl}}/x"}},'
                '"event":[{"listen":"test","script":{"exec":['
                '"pm.environment.get(\'jwtEmptyOne\')",'
                '"pm.environment.get(\'userNOBId\')",'
                '"pm.environment.get(\'absentOne\')"]}}]}]}')
        t14 = _mk(base, {"states": body},
                  {"ownRestBaseUrl": "https://localhost:9098",
                   "jwtEmptyOne": "", "userNOBId": "usry4tz0kfahkv1favw1",
                   "runId": ""})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            _st_run(t14, workflows=_wf(base, runs=["states"]))
        out = buf.getvalue()
        _c("перепись печатает ТРИ состояния ключа по отдельности",
           all(f"{s}: " in out for s in (KEY_STATE_EMPTY, KEY_STATE_LITERAL,
                                         KEY_STATE_ABSENT)), out[:1200])
        _c("и каждое своим числом",
           f"{KEY_STATE_EMPTY}: 1" in out and f"{KEY_STATE_LITERAL}: 1" in out
           and f"{KEY_STATE_ABSENT}: 1" in out, out[:1200])

        # ── Ось 15: КАТЕГОРИЯ A ПРИ ТРЕБОВАНИИ ЦЕРЕМОНИИ — НАХОДКА ──────────
        #
        # Ведомость сама определяет B как «нужен ЧЕЛОВЕЧЕСКИЙ предъявитель».
        # Запись A у коллекции, читающей предъявителя человека повышенного
        # уровня, объявляет её переводимой машинным посевом — возможность,
        # неисполнимую by construction.
        # Ведомость подаётся ЯВНО, мимо `_st_ledger`: иначе ось судила бы то же
        # правило, которым синтетическая ведомость и строится, то есть себя.
        base = tmp / "misfiled"
        stepup_body = ('{"item":[{"name":"s","request":{"url":{"raw":'
                       '"{{ownRestBaseUrl}}/x"}},'
                       '"event":[{"listen":"test","script":{"exec":['
                       '"pm.environment.get(\'jwtHumanCeremonyStepUp\')"]}}]}]}')
        t15 = _mk(base, {"misfiled": stepup_body},
                  {"ownRestBaseUrl": "https://localhost:9098",
                   "jwtHumanCeremonyStepUp": "", "runId": ""})
        wf15 = _wf(base, runs=["misfiled"])
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = run(t15, workflows=wf15, ledger={"misfiled": ("A", "довод", "")})
        _c("A при требовании церемонии — код 1", rc == 1, f"код {rc}")
        _c("и находка называет коллекцию и ключ",
           "misfiled" in err.getvalue()
           and "jwtHumanCeremonyStepUp" in err.getvalue(), err.getvalue()[:400])

        # ЗАКОННЫЙ БЛИЗНЕЦ ПЕРВЫЙ: та же коллекция, категория B — молчание.
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = run(t15, workflows=wf15, ledger={"misfiled": ("B", "довод", "")})
        _c("ЗАКОННЫЙ БЛИЗНЕЦ: та же коллекция как B — код 0", rc == 0, f"код {rc}")

        # ЗАКОННЫЙ БЛИЗНЕЦ ВТОРОЙ: категория A у коллекции БЕЗ церемонии —
        # молчание. Без него ось краснела бы на любой записи A.
        base = tmp / "filed-ok"
        plain_body = ('{"item":[{"name":"s","request":{"url":{"raw":'
                      '"{{ownRestBaseUrl}}/x"}},'
                      '"event":[{"listen":"test","script":{"exec":['
                      '"pm.environment.get(\'jwtAccountAdminA\')"]}}]}]}')
        t15b = _mk(base, {"filed-ok": plain_body},
                   {"ownRestBaseUrl": "https://localhost:9098",
                    "jwtAccountAdminA": "", "runId": ""})
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = run(t15b, workflows=_wf(base, runs=["filed-ok"]),
                     ledger={"filed-ok": ("A", "довод", "")})
        _c("ЗАКОННЫЙ БЛИЗНЕЦ: A без церемонии — код 0", rc == 0, f"код {rc}")

        # Ось 4: коллекция края попадает в «не гоняется» с причиной про край.
        edge = ('{"item":[{"name":"s","request":{"url":{"raw":"{{baseUrl}}/iam/v1/x"}}}]}')
        t4 = _mk(tmp / "edge", {"edge-only": edge}, {"baseUrl": "http://x", "runId": ""})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            _st_run(t4, workflows=_wf(tmp / "edge", runs=["edge-only"]))
        out = buf.getvalue()
        _c("коллекция края — в «НЕ гоняется»", "НЕ гоняется здесь: 1" in out, out[:400])
        _c("и причина названа АДРЕСАЦИЕЙ, а не вердиктом о производителе",
           "адресуется к краю платформы (переменная базового адреса)" in out, out[:400])
        _c("причина НЕ утверждает о производителе",
           "его производитель — чужой стенд" not in out, out[:400])

        # ── Ось 10: ВЕДОМОСТЬ ПРОИЗВОДИТЕЛЯ СВЕРЯЕТСЯ С ДЕРЕВОМ В ОБЕ СТОРОНЫ ─
        #
        # Это тот механизм, которым снят довод против второго списка: «выписанный
        # перечень разошёлся бы с деревом молча». Молча он не разойдётся — он
        # УРОНИТ прогон, и обе стороны расхождения проверяются здесь по одной.
        # Без этой оси ведомость была бы ровно тем, чего опасалась прежняя шапка.
        lt = _mk(tmp / "ledger", {"edge-only": edge},
                 {"baseUrl": "http://x", "runId": ""})
        lwf = _wf(tmp / "ledger", runs=["edge-only"])

        buf = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            rc = run(lt, workflows=lwf, ledger={})
        _c("коллекция БЕЗ записи ведомости роняет перепись", rc == 1, f"код {rc}")
        _c("и находка называет коллекцию",
           "edge-only" in err.getvalue() and "не записано" in err.getvalue(),
           err.getvalue()[:300])

        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = run(lt, workflows=lwf,
                     ledger={"edge-only": ("C", "довод", ""), "ушедшая": ("A", "довод", "")})
        _c("запись БЕЗ коллекции роняет перепись — перечень не переживает предмет",
           rc == 1, f"код {rc}")
        _c("и находка называет запись",
           "ушедшая" in err.getvalue() and "пережила свой предмет" in err.getvalue(),
           err.getvalue()[:300])

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run(lt, workflows=lwf, ledger={"edge-only": ("C", "довод", "")})
        _c("ЗАКОННЫЙ БЛИЗНЕЦ: ведомость сходится с деревом — перепись печатается",
           rc == 0, f"код {rc}")

        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = run(lt, workflows=lwf, ledger={"edge-only": ("Z", "довод", "")})
        _c("категория вне закрытого словаря — находка", rc == 1, f"код {rc}")

        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = run(lt, workflows=lwf, ledger={"edge-only": ("C", "   ", "")})
        _c("категория БЕЗ довода — находка: это мнение, а не решение",
           rc == 1, f"код {rc}")

        # ── Ось 11: ДВЕ ВЕЛИЧИНЫ РАЗЛИЧИМЫ, и их расхождение названо числом ──
        #
        # Ярлык адресации и решение о производителе обязаны РАСХОДИТЬСЯ на том
        # самом входе, ради которого ведомость и заведена: коллекция стучится к
        # краю, а утверждения её производит служба. Сойдись они здесь — ведомость
        # ничего не добавляла бы к выводу из адреса.
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            run(lt, workflows=lwf, ledger={"edge-only": ("A", "предмет службы", "")})
        out = buf.getvalue()
        _c("адресация и производитель напечатаны ОБЕ",
           f"адресация: {SURFACE_EDGE}" in out and "производитель: A" in out,
           out[:600])
        _c("расхождение названо ОТДЕЛЬНЫМ числом",
           "адресуется к краю, а производитель — служба: 1" in out, out[:900])

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            run(lt, workflows=lwf, ledger={"edge-only": ("C", "предмет края", "")})
        _c("ЗАКОННЫЙ БЛИЗНЕЦ: производитель края — расхождения ноль",
           "адресуется к краю, а производитель — служба: 0" in buf.getvalue(),
           buf.getvalue()[:900])

        # Ось 5: ОБЕ величины печатаются всегда — и когда вторая ноль.
        _c("печатаются обе величины, а не только одна",
           "гоняется здесь:" in out and "НЕ гоняется здесь:" in out)

        # ── Ось 16: У НЕГОНЯЕМОЙ КОЛЛЕКЦИИ ЕСТЬ ДЕРЖАТЕЛЬ, У ГОНЯЕМОЙ — НЕТ ─────
        #
        # Производитель коллекции — шаг конвейера, который её гоняет, либо
        # ДЕРЖАТЕЛЬ в ведомости: задача, которая её прогонит. Без третьего поля
        # «не гоняется» было концом записи: причина печаталась, а кто снимет
        # препятствие, не было записано нигде, и долг стоял без читателя.
        #
        # Пара по каждой стороне, различие ровно в одном факте. Сторона первая:
        # коллекция не гоняется, держателя нет — находка; тот же вход с
        # держателем по форме — молчание. Сторона вторая, САМОИСТЕЧЕНИЕ: шаг её
        # гоняет, а держатель записан — запись пережила свой предмет; тот же
        # шаг без держателя — молчание.
        hdir = tmp / "holder"
        held = _mk(hdir, {"edge-only": edge}, {"baseUrl": "http://x", "runId": ""})
        hwf_none = _wf(hdir / "none", runs=[])
        hwf_runs = _wf(hdir / "runs", runs=["edge-only"])
        holder = "PRO-Robotech/kaname#1 — синтетика: прогонит на своём стенде"
        for label, wf16, entry, want_rc, want_text in (
                ("не гоняется, держателя нет — находка",
                 hwf_none, ("C", "довод", ""), 1, "держателя"),
                ("ЗАКОННЫЙ БЛИЗНЕЦ: не гоняется, держатель по форме — молчание",
                 hwf_none, ("C", "довод", holder), 0, ""),
                ("гоняется шагом, а держатель записан — запись пережила предмет",
                 hwf_runs, ("C", "довод", holder), 1, "пережил"),
                ("ЗАКОННЫЙ БЛИЗНЕЦ: гоняется шагом, держателя нет — молчание",
                 hwf_runs, ("C", "довод", ""), 0, ""),
                ("держатель вне закрытой формы — находка",
                 hwf_none, ("C", "довод", "когда-нибудь прогоним"), 1, "форм")):
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = run(held, workflows=wf16, ledger={"edge-only": entry})
            _c(f"держатель: {label} (код {want_rc})",
               rc == want_rc and (not want_text or (
                   want_text in err.getvalue() and "edge-only" in err.getvalue())),
               f"код {rc}; {err.getvalue()[:300]}")

        # Держатель ПЕЧАТАЕТСЯ рядом с позицией и сводится по задаче: предикат
        # задачи читается выводом переписи, а не прочтением ведомости.
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            run(held, workflows=hwf_none, ledger={"edge-only": ("C", "довод", holder)})
        out16 = buf.getvalue()
        _c("строка позиции называет держателя",
           f"держатель: {holder}" in out16, out16[-900:])
        _c("свод по держателю назван числом",
           "по ДЕРЖАТЕЛЮ" in out16 and "PRO-Robotech/kaname#1: 1" in out16, out16[-900:])
        _c("негоняемые с держателем названы числом",
           "НЕ гоняет ни один шаг: 1 — держатель назван у 1" in out16, out16[-900:])


        # Ось 17: ПОЗИЦИИ ПРИЁМОК УРОВНЯ E (kaname#449). Позиция мельче коллекции:
        # приёмка объявляет сквозным сценарий, и без кейса он не виден ведомости
        # коллекций вовсе. Пара по каждой стороне, различие в одном факте.
        pdir = tmp / "positions"
        pn = _mk(pdir, {"carrier": own}, {"ownRestBaseUrl": "https://localhost:9098", "runId": ""})
        pwf_runs = _wf(pdir / "runs", runs=["carrier"])
        pwf_none = _wf(pdir / "none", runs=[])
        acc = pdir / ACCEPTANCE_REL
        acc.mkdir(parents=True, exist_ok=True)
        base_heads = ("**ID: SYN-01** · I + E — несётся кейсом\n"
                      "**ID: SYN-02** · I — только интеграция\n"
                      "**ID: SYN-03** · E — не несётся ничем\n"
                      "**ID: SYN-05** · отрицание; близнец — SYN-01, довод словами\n")
        (pn / "cases").mkdir(parents=True, exist_ok=True)
        (pn / "cases" / "carrier.py").write_text(
            '"""Модуль кейсов: несёт SYN-01."""\n# SYN-03 здесь только комментарием\nCASES = []\n',
            encoding="utf-8")
        hold = "PRO-Robotech/kaname#1 — синтетика: заведёт кейс"
        pled = {"carrier": ("A", "довод", "")}
        for label, debt, extra, want_rc, want_text in (
                ("позиция E без кейса и без записи — находка; комментарий кейсом не считается",
                 {}, "", 1, "позиция SYN-03"),
                ("ЗАКОННЫЙ БЛИЗНЕЦ: та же позиция записана долгом по форме — молчание",
                 {"SYN-03": ("довод", hold)}, "", 0, ""),
                ("запись долга позиции, которую несёт модуль, — пережила предмет",
                 {"SYN-03": ("довод", hold), "SYN-01": ("довод", hold)}, "", 1, "несёт модуль carrier"),
                ("запись долга позиции без уровня E — без предмета",
                 {"SYN-03": ("довод", hold), "SYN-02": ("довод", hold)}, "", 1, "нет ни в одной приёмке"),
                ("держатель позиции вне закрытой формы — находка",
                 {"SYN-03": ("довод", "когда-нибудь")}, "", 1, "вне закрытой формы"),
                ("перечень уровней в незнакомой форме — находка, а не пропуск",
                 {"SYN-03": ("довод", hold)}, "**ID: SYN-04** · I+E — слитно\n", 1, "незнакомой форме")):
            (acc / "synthetic.md").write_text(base_heads + extra, encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = run(pn, workflows=pwf_runs, ledger=pled, scenario_debt=debt)
            _c(f"позиции: {label} (код {want_rc})",
               rc == want_rc and (not want_text or want_text in err.getvalue()),
               f"код {rc}; {err.getvalue()[:400]}")
        (acc / "synthetic.md").write_text(base_heads, encoding="utf-8")
        for label, wf17, led17, want in (
                ("модуль гоняется шагом", pwf_runs, pled,
                 "позиций 2 — гоняется 1 · собрана, коллекция не гоняется 0 · долг 1"),
                ("модуль собран, коллекцию не гоняет ни один шаг", pwf_none,
                 {"carrier": ("A", "довод", hold)},
                 "позиций 2 — гоняется 0 · собрана, коллекция не гоняется 1 · долг 1")):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                rc = run(pn, workflows=wf17, ledger=led17, scenario_debt={"SYN-03": ("довод", hold)})
            _c(f"позиции: перепись числом — {label}", rc == 0 and want in buf.getvalue(),
               f"код {rc}; {buf.getvalue()[-700:]}")

        # Ось 18: ВСЕ ЗАКОННЫЕ ФОРМЫ ЗАГОЛОВКА СЦЕНАРИЯ (kaname#449, опыт J4).
        # Приёмки пишут уровни тремя формами, выведенными обходом каталога: ID-префикс
        # `**ID: X** · I + E — …`, жирный ID с заголовком `**X — …** · E + I` (уровни
        # в конце строки, за ними бывает хвост) и уровни в скобках `**X (I).**`.
        # Распознаватель, знающий одну, молчит о двух других: позиция E второй формы
        # без кейса давала код 0. Пара по каждой форме, различие в одном факте.
        fdir = tmp / "forms"
        fn = _mk(fdir, {"carrier": own}, {"ownRestBaseUrl": "https://localhost:9098", "runId": ""})
        fwf = _wf(fdir / "runs", runs=["carrier"])
        facc = fdir / ACCEPTANCE_REL
        facc.mkdir(parents=True, exist_ok=True)
        fheads = ("**ID: SYN-01** · I + E — форма ID-префикса\n"
                  "**SYN-11 — несётся кейсом** · E + I\n"
                  "**SYN-12 — не несётся ничем** · E\n"
                  "**SYN-13 — хвост после уровней** · E · *новый, редакция 3*\n"
                  "**SYN-14 — перечень через точку** · I · P\n"
                  "**SYN-15 — ссылка в хвосте** · I (→ **SYN-12**)\n"
                  "**SYN-16 — довод словами, уровней нет** (`kacho#1`)\n"
                  "**SYN-21 (E).** Given стенд.\n"
                  "**SYN-22 (I, управляемые часы).** Given контейнер.\n"
                  "**SYN-23 (U).** Given модуль.\n"
                  "**SYN-24 (RED)** пометка, а не уровни\n")
        (fn / "cases").mkdir(parents=True, exist_ok=True)
        (fn / "cases" / "carrier.py").write_text(
            '"""Модуль кейсов: несёт SYN-11."""\nCASES = []\n', encoding="utf-8")
        ftwin = {s: ("довод", hold) for s in ("SYN-01", "SYN-12", "SYN-13", "SYN-21")}

        def _less(sid):
            return {k: v for k, v in ftwin.items() if k != sid}

        for label, debt, extra, want_rc, want_texts in (
                ("вторая форма: позиция E без кейса и без записи — находка",
                 _less("SYN-12"), "", 1, ("позиция SYN-12",)),
                ("вторая форма: уровни с хвостом за ними — позиция E",
                 _less("SYN-13"), "", 1, ("позиция SYN-13",)),
                ("третья форма: уровни в скобках — позиция E",
                 _less("SYN-21"), "", 1, ("позиция SYN-21",)),
                ("ЗАКОННЫЙ БЛИЗНЕЦ: позиции трёх форм записаны либо несутся — молчание",
                 ftwin, "", 0, ()),
                ("вторая форма: запись долга позиции, которую несёт модуль, — пережила предмет",
                 {**ftwin, "SYN-11": ("довод", hold)}, "", 1, ("несёт модуль carrier",)),
                ("вторая форма: запись долга позиции без уровня E — без предмета",
                 {**ftwin, "SYN-14": ("довод", hold)}, "", 1,
                 ("позиции SYN-14", "нет ни в одной приёмке")),
                ("вторая форма: слитный перечень уровней — незнакомая форма",
                 ftwin, "**SYN-17 — слитно** · E+I\n", 1, ("незнакомой форме", "SYN-17")),
                ("вторая форма: буква вне словаря уровней — незнакомая форма",
                 ftwin, "**SYN-18 — буква вне словаря** · X\n", 1, ("незнакомой форме", "SYN-18")),
                ("вторая форма: уровень за незнакомым разделителем — незнакомая форма, а не "
                 "потерянный E", ftwin, "**SYN-19 — косая черта** · I / E\n", 1,
                 ("незнакомой форме", "SYN-19")),
                ("третья форма: слитный перечень в скобках — незнакомая форма",
                 ftwin, "**SYN-25 (E+I).** Given\n", 1, ("незнакомой форме", "SYN-25")),
                ("третья форма: уровень в примечании скобок — незнакомая форма",
                 ftwin, "**SYN-26 (I, E).** Given\n", 1, ("незнакомой форме", "SYN-26")),
                ("первая форма: буква вне словаря уровней — незнакомая форма",
                 ftwin, "**ID: SYN-02** · X — буква вне словаря\n", 1,
                 ("незнакомой форме", "SYN-02")),
                # Уровень K — снаружи через край платформы (легенда приёмки
                # account-id-may-be-supplied-at-create, kaname#549). Он сквозной, как E:
                # позиция K без кейса и без записи — находка, а не молчание; записанная
                # долгом — законный близнец. Различие в одном факте — записи долга.
                ("вторая форма: позиция K без кейса и без записи — находка, а не незнакомая форма",
                 ftwin, "**SYN-31 — через край** · K\n", 1, ("позиция SYN-31",)),
                ("ЗАКОННЫЙ БЛИЗНЕЦ: та же позиция K записана долгом — молчание",
                 {**ftwin, "SYN-31": ("довод", hold)}, "**SYN-31 — через край** · K\n", 0, ()),
                ("вторая форма: K вторым в перечне — позиция",
                 ftwin, "**SYN-32 — интеграция и край** · I + K\n", 1, ("позиция SYN-32",)),
                ("вторая форма: буква вне словаря ВТОРОЙ за знакомым разделителем — "
                 "незнакомая форма, а не молчание", ftwin,
                 "**SYN-35 — вторая буква вне словаря** · I + X\n", 1,
                 ("незнакомой форме", "SYN-35")),
                ("первая форма: позиция K без записи — находка",
                 ftwin, "**ID: SYN-34** · K — через край\n", 1, ("позиция SYN-34",)),
                ("третья форма: позиция K без записи — находка",
                 ftwin, "**SYN-33 (K).** Given край\n", 1, ("позиция SYN-33",)),
                # kaname#903: «несёт перечень» у скобки судится формой УРОВНЯ, а не ID.
                # «(S6)» — не уровень: молчание при любом слове перед скобкой. Близнец
                # отличается одним фактом — уровнем в скобке: «(E)» за прозой —
                # незнакомая форма, за ID любой формы — позиция, а не тишина.
                ("третья форма: проза перед скобкой без уровня — не заголовок, молчание",
                 ftwin, "**Сейчас (S6):** перечень закрыт\n", 0, ()),
                ("третья форма: ID перед скобкой без уровня — перечня нет, молчание",
                 ftwin, "**SYN-36 (S6):** перечень закрыт\n", 0, ()),
                ("ЗАКОННЫЙ БЛИЗНЕЦ: проза перед скобкой С уровнем — незнакомая форма",
                 ftwin, "**Сейчас (E):** перечень закрыт\n", 1, ("незнакомой форме", "Сейчас")),
                ("ЗАКОННЫЙ БЛИЗНЕЦ: ID и уровень в скобках — разобран в позицию",
                 ftwin, "**SYN-37 (E).** перечень закрыт\n", 1, ("позиция SYN-37",)),
                *((f"третья форма: ID вне переписи «{sid}» с уровнем — позиция, а не тишина",
                   ftwin, f"**{sid} (E).** Given край\n", 1, (f"позиция {sid}",))
                  for sid in ("SYN36", "syn-36", "SYN_36", "SYN.36", "SYN-36a"))):
            (facc / "synthetic.md").write_text(fheads + extra, encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = run(fn, workflows=fwf, ledger=pled, scenario_debt=debt)
            _c(f"формы заголовка: {label} (код {want_rc})",
               rc == want_rc and all(w in err.getvalue() for w in want_texts),
               f"код {rc}; {err.getvalue()[:500]}")
        (facc / "synthetic.md").write_text(fheads, encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = run(fn, workflows=fwf, ledger=pled, scenario_debt=ftwin)
        fout = buf.getvalue()
        _c("формы заголовка: перепись позиций числом по трём формам",
           rc == 0 and "позиций 5 — гоняется 1 · собрана, коллекция не гоняется 0 · долг 4" in fout,
           f"код {rc}; {fout[-900:]}")
        _c("формы заголовка: прочитанное и уровня E названы числом по каждой форме",
           "«**ID: <ID>** · <уровни> — …» 1 · 1; «**<ID> — <заголовок>** · <уровни>» 5 · 3; "
           "«**<ID> (<уровни>).**» 3 · 1" in fout, fout[-900:])

        # Ось 19: ПОЛОСА, НАЗВАННАЯ ДЕРЖАТЕЛЕМ, ЕСТЬ У МОДУЛЯ КЕЙСОВ (kaname#361).
        # Держатель переутверждал полосу IBT-12, снятую вместе с зеркалом набора
        # ключей: модуль сказал это докстрокой, ведомость — нет. Пара по каждому
        # исходу, различие в одном факте против близнеца: названа живая полоса —
        # молчание; снятая (она стоит только докстрокой) либо стоящая только
        # комментарием — находка; полоса чужого семейства не судится; модуль без
        # единого `id=` — находка о слепоте, а не молчание.
        ldir = tmp / "lanes"
        ln = _mk(ldir, {"carrier": own}, {"ownRestBaseUrl": "https://localhost:9098", "runId": ""})
        lwf = _wf(ldir / "none", runs=[])
        (ln / "cases").mkdir(parents=True, exist_ok=True)
        live_mod = ('"""Модуль кейсов. SYN-02 — СНЯТА вместе с предметом."""\n'
                    '# SYN-04 здесь только комментарием\n'
                    'CASES = [Case(id="SYN-01-LIVE"), Case(id="SYN-03-LIVE")]\n')
        blind_mod = 'CASES = [Case(name="SYN-01-LIVE")]\n'
        lhold = "PRO-Robotech/kaname#1 — синтетика: переутвердит полосы "
        for label, mod, holder, want_rc, want_texts in (
                ("ЗАКОННЫЙ БЛИЗНЕЦ: названы живые полосы модуля — молчание",
                 live_mod, lhold + "SYN-01 и SYN-03", 0, ()),
                ("названа полоса, которую модуль называет только докстрокой, — находка",
                 live_mod, lhold + "SYN-01 и SYN-02", 1, ("полосу SYN-02", "carrier")),
                ("названа полоса, стоящая только комментарием, — находка",
                 live_mod, lhold + "SYN-01 и SYN-04", 1, ("полосу SYN-04",)),
                ("полоса чужого семейства не судится — молчание",
                 live_mod, lhold + "SYN-01 и OTHER-07", 0, ()),
                ("модуль без единого id= при названной полосе — находка, а не молчание",
                 blind_mod, lhold + "SYN-01", 1, ("не дал ни одного `id=`",))):
            (ln / "cases" / "carrier.py").write_text(mod, encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = run(ln, workflows=lwf, ledger={"carrier": ("A", "довод", holder)})
            _c(f"полосы держателя: {label} (код {want_rc})",
               rc == want_rc and all(w in err.getvalue() for w in want_texts),
               f"код {rc}; {err.getvalue()[:400]}")
        (ln / "cases" / "carrier.py").write_text(live_mod, encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = run(ln, workflows=lwf,
                     ledger={"carrier": ("A", "довод", lhold + "SYN-01 и OTHER-07")})
        _c("полосы держателя: перепись называет прочитанное, названное и судимое",
           rc == 0 and ("держателей прочитано 1 · полос названо 2 · из них судимо модулем "
                        "кейсов 1") in buf.getvalue(), f"код {rc}; {buf.getvalue()[-900:]}")

        # Ось 20: ПОЗИЦИЯ, ЧЕЙ СКВОЗНОЙ ДОМ — ДРУГОЙ РЕПОЗИТОРИЙ (kaname#416). Позицию
        # несёт кейс набора платформы, и её прогоняет шаг конвейера там. Записью долга
        # она не является — у неё нет задачи, которая её прогонит, — а модулем этого
        # дерева не несётся. Запись о доме судится в обе стороны, как и долг: позиция
        # без уровня E, позиция, которую несёт свой модуль, и позиция с двумя исходами
        # сразу — находки; координата вне закрытой формы — тоже. Различие против
        # законного близнеца — в одном факте.
        (acc / "synthetic.md").write_text(base_heads, encoding="utf-8")
        hcase = "PRO-Robotech/kacho:gateway/tests/newman/cases/synthetic.py"
        hstep = "PRO-Robotech/kacho:.github/workflows/e2e-newman.yml «гейт — синтетика»"
        for label, debt, home, want_rc, want_texts in (
                ("ЗАКОННЫЙ БЛИЗНЕЦ: позиция E записана домом другого репозитория по форме — "
                 "молчание", {}, {"SYN-03": (hcase, hstep)}, 0, ()),
                ("запись дома позиции, которую несёт свой модуль, — пережила предмет",
                 {}, {"SYN-03": (hcase, hstep), "SYN-01": (hcase, hstep)}, 1,
                 ("позиции SYN-01", "несёт модуль carrier")),
                ("запись дома позиции без уровня E — без предмета",
                 {}, {"SYN-03": (hcase, hstep), "SYN-02": (hcase, hstep)}, 1,
                 ("позиции SYN-02", "нет ни в одной приёмке")),
                ("позиция записана и долгом, и домом — исход у позиции один",
                 {"SYN-03": ("довод", hold)}, {"SYN-03": (hcase, hstep)}, 1,
                 ("позиция SYN-03", "исход у позиции один")),
                ("кейс дома без приставки репозитория — находка",
                 {}, {"SYN-03": ("gateway/tests/newman/cases/synthetic.py", hstep)}, 1,
                 ("кейс дома позиции SYN-03", "вне закрытой формы")),
                ("кейс дома в ЭТОМ репозитории — находка: свой модуль судится модулем",
                 {}, {"SYN-03": ("PRO-Robotech/kaname:tests/newman/cases/synthetic.py", hstep)},
                 1, ("кейс дома позиции SYN-03", "вне закрытой формы")),
                ("ЗАКОННЫЙ БЛИЗНЕЦ: дом — проба браузером платформы по форме — молчание",
                 {}, {"SYN-03": ("PRO-Robotech/kacho:ui-future/e2e/specs/synthetic.spec.ts",
                                 "PRO-Robotech/kacho:.github/workflows/console-e2e.yml «гейт — синтетика»")},
                 0, ()),
                ("проба браузером в ЭТОМ репозитории — находка: своя проба судится деревом",
                 {}, {"SYN-03": ("PRO-Robotech/kaname:ui/e2e/specs/synthetic.spec.ts", hstep)}, 1,
                 ("кейс дома позиции SYN-03", "вне закрытой формы")),
                ("файл браузерной семьи вне каталога проб — находка",
                 {}, {"SYN-03": ("PRO-Robotech/kacho:ui-future/e2e/synthetic.ts", hstep)}, 1,
                 ("кейс дома позиции SYN-03", "вне закрытой формы")),
                ("шаг дома без файла конвейера — находка",
                 {}, {"SYN-03": (hcase, "PRO-Robotech/kacho: «гейт — синтетика»")}, 1,
                 ("шаг дома позиции SYN-03", "вне закрытой формы")),
                ("шаг другого репозитория, чем кейс, — находка",
                 {}, {"SYN-03": (hcase, "PRO-Robotech/kaname:.github/workflows/e2e-newman.yml "
                                        "«гейт — синтетика»")}, 1,
                 ("позиции SYN-03", "в другом репозитории, чем её кейс"))):
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = run(pn, workflows=pwf_runs, ledger=pled, scenario_debt=debt,
                         scenario_home=home)
            _c(f"дом позиции: {label} (код {want_rc})",
               rc == want_rc and all(w in err.getvalue() for w in want_texts),
               f"код {rc}; {err.getvalue()[:500]}")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = run(pn, workflows=pwf_runs, ledger=pled, scenario_debt={},
                     scenario_home={"SYN-03": (hcase, hstep)})
        hout = buf.getvalue()
        _c("дом позиции: перепись числом — позиция не в долге, а в доме другого репозитория",
           rc == 0 and ("позиций 2 — гоняется 1 · собрана, коллекция не гоняется 0 · долг 0 · "
                        "в доме другого репозитория 1") in hout, f"код {rc}; {hout[-900:]}")
        _c("дом позиции: строка позиции называет кейс и шаг дома и говорит, что дом здесь "
           "не сверялся",
           f"SYN-03 [synthetic.md] — в доме PRO-Robotech/kacho: кейс {hcase}, шаг {hstep}" in hout
           and "сверка с деревом дома здесь НЕ выполняется" in hout, hout[-900:])

        # Ось 21: ДОВОД ОБ ОТСУТСТВИИ ОПРОВЕРЖИМ ДЕРЕВОМ (kaname#643). Двадцать семь
        # записей Ф13 несли довод «полосы входа ключом в дереве нет» после того,
        # как полосу посадили (`internal/handler/loginlanehttp/handler.go`), и
        # перепись зеленела: довод она читала как прозу. Утверждение об отсутствии
        # в дереве — утверждение о дереве, и судится оно предикатом по дереву.
        # Пара по каждой стороне, различие в одном факте против близнеца.
        root21 = pn.parents[1]
        (root21 / "internal").mkdir(parents=True, exist_ok=True)
        (root21 / "internal" / "lane.go").write_text("package lane\n", encoding="utf-8")
        claim = {"синтетика": (re.compile(r"синтетической полосы в дереве нет"),
                               re.compile(r"/syn/v1/lane"), ("internal",))}
        absent = ("синтетической полосы в дереве нет: путь `/syn/v1/lane` не называет ни один "
                  "файл продукта", hold)
        for label, write, debt, claims, want_rc, want_texts in (
                ("довод об отсутствии, а предмет в дереве есть — опровергнут, находка",
                 'const p = "/syn/v1/lane"\n', {"SYN-03": absent}, claim, 1,
                 ("позиции SYN-03", "опровергнут деревом", "internal/lane.go:2")),
                ("ЗАКОННЫЙ БЛИЗНЕЦ: тот же довод, предмета в дереве нет — молчание",
                 "", {"SYN-03": absent}, claim, 0, ()),
                ("довод об отсутствии без предиката — находка: проза не судится",
                 "", {"SYN-03": absent}, {}, 1, ("позиции SYN-03", "предиката у него нет")),
                ("ЗАКОННЫЙ БЛИЗНЕЦ: довод без утверждения об отсутствии — молчание",
                 'const p = "/syn/v1/lane"\n', {"SYN-03": ("довод", hold)}, {}, 0, ()),
                ("каталога предиката нет — находка о слепоте, а не молчание",
                 "", {"SYN-03": absent},
                 {"синтетика": (claim["синтетика"][0], claim["синтетика"][1], ("nowhere",))}, 1,
                 ("осмотрено файлов 0",)),
                ("запись предиката, которую не называет ни один довод, — пережила довод",
                 "", {"SYN-03": ("довод", hold)}, claim, 1,
                 ("«синтетика»", "пережила свой довод"))):
            (root21 / "internal" / "lane.go").write_text("package lane\n" + write, encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = run(pn, workflows=pwf_runs, ledger=pled, scenario_debt=debt,
                         absence_claims=claims)
            _c(f"довод об отсутствии: {label} (код {want_rc})",
               rc == want_rc and all(w in err.getvalue() for w in want_texts),
               f"код {rc}; {err.getvalue()[:500]}")
        (root21 / "internal" / "lane.go").write_text("package lane\n", encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = run(pn, workflows=pwf_runs, ledger=pled, scenario_debt={"SYN-03": absent},
                     absence_claims=claim)
        _c("довод об отсутствии: перепись осмотренного напечатана числом",
           rc == 0 and "доводы об отсутствии: прочитано 1 · с предикатом 1 · осмотрено файлов 1"
           in buf.getvalue(), f"код {rc}; {buf.getvalue()[-600:]}")

    # Ось 21, живое дерево: ИСТОРИЧЕСКИЙ ДОВОД Ф13 возвращается в ведомость и
    # обязан ей ронять перепись — на настоящем дереве, а не на синтетике. Обе
    # стороны предиката: зарегистрированный предикат даёт «опровергнут» с
    # координатой полосы; без регистрации довод отвергается как непроверяемый.
    # Сверка зовётся напрямую: позиция Ф13 записью долга в дереве больше не стоит,
    # и полная перепись покраснела бы ещё и «пережила предмет» — инъекция роняет
    # только своё.
    old_f13 = ("полосы входа ключом в дереве нет: путей `/iam/v1/auth/access-key/begin` и "
               "`/iam/v1/auth/access-key/login` и вида формы `access-key-login` не называет ни один "
               "файл продукта (`internal`, `cmd`, `proto`, `deploy` → 0) — слать кейсу некуда")
    f13_claim = {"полоса входа ключом": (re.compile(r"полосы входа ключом в дереве нет"),
                                         re.compile(r"access-key/(begin|login)|access-key-login"),
                                         ("internal", "cmd", "proto", "deploy"))}
    live, census = reconcile_absence_claims(ROOT, {"позиции Ф13-01": old_f13}, f13_claim)
    _c("живое дерево: исторический довод Ф13 опровергнут предикатом и назван координатой",
       len(live) == 1 and "опровергнут деревом" in live[0]
       and re.search(r"первое internal/\S+\.go:\d+", live[0]) is not None and census["files"] > 0,
       f"{live} {census}")
    live, _ = reconcile_absence_claims(ROOT, {"позиции Ф13-01": old_f13}, {})
    _c("живое дерево: тот же довод без предиката — отвергнут как непроверяемый",
       len(live) == 1 and "предиката у него нет" in live[0], f"{live}")
    live, census = reconcile_absence_claims(ROOT, {"позиции Ф13-01": "довод без отсутствия"}, f13_claim)
    _c("живое дерево: ЗАКОННЫЙ БЛИЗНЕЦ — довод без утверждения об отсутствии не судится",
       live == [] and census["claims"] == 0, f"{live} {census}")

    # Ось 22: ДЕРЖАТЕЛЬ ЖИВ (kaname#468). Запись долга держится задачей, которая её
    # снимет; закрытая задача ничего не снимет, и запись переживает держателя молча:
    # Ф5-24 держала закрытая kacho#1269, Ф5-12 — закрытая kaname#475. Трекер —
    # подставляемая обёртка, сеть в инъекции не нужна. Различие против близнеца —
    # в одном факте: состояние задачи держателя.
    syn_ledger = {"syn-col": ("C", "довод", "PRO-Robotech/kaname#9001 — снимет препятствие")}
    syn_debt = {"SYN-01": ("довод", "PRO-Robotech/kacho#9002 — заведёт кейс"),
                "SYN-02": ("довод", "PRO-Robotech/kacho#9002 — заведёт кейс")}
    for label, states, want_bad, want_unmet, want_texts in (
            ("ЗАКОННЫЙ БЛИЗНЕЦ: оба держателя открыты — молчание",
             {"PRO-Robotech/kaname#9001": "open", "PRO-Robotech/kacho#9002": "open"}, 0, 0, ()),
            ("держатель позиций закрыт — находка называет обе записи и держателя",
             {"PRO-Robotech/kaname#9001": "open", "PRO-Robotech/kacho#9002": "closed"}, 1, 0,
             ("PRO-Robotech/kacho#9002", "позиции SYN-01", "позиции SYN-02", "закрыт")),
            ("держатель коллекции закрыт — находка называет коллекцию",
             {"PRO-Robotech/kaname#9001": "closed", "PRO-Robotech/kacho#9002": "open"}, 1, 0,
             ("PRO-Robotech/kaname#9001", "коллекции syn-col")),
            ("трекер не ответил — не находка и не молчание, а «не выполнилось»",
             {"PRO-Robotech/kaname#9001": "open"}, 0, 1, ("PRO-Robotech/kacho#9002",))):
        bad, unmet, census = reconcile_holder_liveness(syn_ledger, syn_debt, states.get)
        text = "\n".join(bad + unmet)
        _c(f"живость держателя: {label}",
           len(bad) == want_bad and len(unmet) == want_unmet and all(w in text for w in want_texts)
           and census["holders"] == 2 and census["records"] == 3, f"{bad} {unmet} {census}")
    _, _, census = reconcile_holder_liveness({}, {}, lambda _ref: "open")
    _c("живость держателя: пустая ведомость — ноль держателей названо числом, а не молчанием",
       census == {"holders": 0, "records": 0, "open": 0, "closed": 0, "unknown": 0}, f"{census}")
    # Провязка в перепись — на объявленном дереве: держатель, которого трекер называет
    # закрытым, роняет перепись кодом 1 с именем записи; все открыты — код 0;
    # трекер молчит — код 75.
    declared_refs = sorted({m.group(1) for _w, h in SCENARIO_DEBT.values()
                            if (m := HOLDER_REF_RE.match(h or ""))})
    victim = declared_refs[0] if declared_refs else ""
    for label, tracker, want_rc, want_text in (
            ("ЗАКОННЫЙ БЛИЗНЕЦ: все держатели открыты — код 0", lambda _ref: "open", 0, ""),
            ("один держатель закрыт — код 1 и его имя",
             lambda ref: "closed" if ref == victim else "open", 1, victim),
            ("трекер молчит — код 75, а не зелёное", lambda _ref: None, RC_UNMET, "не выполнилось")):
        err = io.StringIO()
        with contextlib.redirect_stdout(err), contextlib.redirect_stderr(err):
            rc = run(ROOT / "tests" / "newman", tracker=tracker)
        _c(f"живость держателя в переписи дерева: {label}",
           bool(victim) and rc == want_rc and want_text in err.getvalue(), f"код {rc}; {err.getvalue()[-600:]}")
    print()
    if _F:
        print(f"САМОПРОВЕРКА ПРОВАЛЕНА: {len(_F)} — {', '.join(_F)}", file=sys.stderr)
        return 1
    print("ДОКАЗАНО: пустой обход отвергается, поверхность и препятствия выводятся из "
          "коллекции, а законный близнец (тот же адрес, но пустой ключ посева) уезжает "
          "в другую половину переписи.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--newman", default=str(ROOT / "tests" / "newman"))
    ap.add_argument("--workflows", default=str(ROOT / ".github" / "workflows"))
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    return run(pathlib.Path(args.newman), pathlib.Path(args.workflows))


if __name__ == "__main__":
    sys.exit(main())
