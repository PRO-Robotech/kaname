// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package relverdict

// list.go — перечисление объектов, доступных субъекту, СТРАНИЦЕЙ.
//
// ─────────────────────────────────────────────────────────────────────────────
// ЧТО ЭТО ЧИНИТ
//
// У движка перечисление имеет ЖЁСТКИЙ серверный предел и не имеет продолжения:
// запрос вообще не несёт поля страницы, поэтому «лимит» на стороне клиента —
// лишь обрезка уже усечённого ответа. Следствие наблюдалось вживую: ресурсы
// сверх предела становились владельцу НЕВИДИМЫ навсегда при живых правах, а
// предел был общим на тип, а не по-арендаторным — то есть величиной, на которую
// в многоарендной системе закладываться нельзя вовсе.
//
// Здесь предела нет by construction: это наш запрос к нашей таблице, и страница
// делается курсором так же, как везде. Контракт RPC уже несёт
// `next_page_token` — движок его просто не мог заполнить.
//
// ─────────────────────────────────────────────────────────────────────────────
// ПОЧЕМУ КУРСОР ПО ИДЕНТИФИКАТОРУ, А НЕ СМЕЩЕНИЕ
//
// Смещение теряет строки при вставке между страницами и повторяет при удалении.
// Курсор по возрастающему идентификатору не пропускает ни одной строки, которая
// существовала весь обход, — та же дисциплина, что у списочных RPC продукта.
//
// ─────────────────────────────────────────────────────────────────────────────
// СТОИМОСТЬ СТРАНИЦЫ ПРИНАДЛЕЖИТ ЗАПРОСУ, А НЕ НАБОРУ
//
// Кандидаты ограничиваются страницей и курсором В САМОМ ЗАПРОСЕ — до того, как
// раскрутится цепь областей. Иначе выходит «перечисли вселенную → отфильтруй»:
// цепь предков строится для КАЖДОГО объекта типа, страница режется последним
// действием, и один и тот же ответ дорожает с ростом набора при неизменной
// странице. Измерено: на десяти тысячах объектов та же страница читала на
// порядок больше строк, чем на тысяче, и величина не менялась от размера
// страницы вовсе — верный признак того, что предел применялся ПОСЛЕ работы.
//
// Отсюда две вещи, которые обязаны читаться вместе:
//
//   - запрос отдаёт ЗАХОД по кандидатам (не более страницы), помечая каждого
//     «доступен/нет», а страницу набирает Go, повторяя заход с продвинутым
//     курсором. Число заходов ограничено числом кандидатов, а стоимость одного —
//     размером страницы;
//   - НАРУЖУ курсором уезжает последний ОТДАННЫЙ идентификатор, а не последний
//     осмотренный кандидат. Продвижение по кандидатам живёт внутри вызова и
//     наружу не выходит: иначе кандидаты, осмотренные заходом после того, как
//     страница заполнилась, оказались бы за курсором, которого вызывающий не
//     видел, — то есть были бы пропущены. Побочно это оставляет закрытым и то,
//     что курсорная семантика вообще-то разрешает раскрыть: продолжение
//     вправе кодировать недоступную строку. Здесь такой нужды нет.

import (
	"context"
	"fmt"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/hierarchy"
	"github.com/jackc/pgx/v5"
)

// ListQuery — вопрос «какие объекты этого типа доступны субъекту».
type ListQuery struct {
	PreparedPlans PlanSource
	Subject       string
	ObjectType    string
	// Relation — отношение в том виде, в каком его называет МОДЕЛЬ (`v_get`,
	// `ssh`, `admin`), — та же единица, что у прямого вопроса.
	//
	// Не глагол: глаголы, которые обязана давать роль, вычисляет план, и они не
	// равны спрошенному имени всегда (`v_addtargets` выводится от `v_update`).
	// Принимать здесь глагол значило бы (а) объявить, что всякий обратный вопрос
	// про глагол, — модель это опровергает (`ssh`, `console`, `member`
	// глаголами не являются), и (б) держать в одном пакете две единицы одного
	// предмета, различие которых читателю пришлось бы помнить.
	Relation string
	// AfterID — курсор: строго больший идентификатор. Пусто — первая страница.
	AfterID string
	// Limit — размер страницы. Ноль → DefaultPageSize.
	Limit int
}

// DefaultPageSize — размер страницы по умолчанию.
//
// Величина здесь не «сколько влезет», а «сколько отдать за один вопрос»:
// страница обязана быть достаточно мелкой, чтобы её стоимость принадлежала
// запросу, и достаточно крупной, чтобы обход не превращался в тысячу вызовов.
const DefaultPageSize = 500

// listSQL — те же источники, что у вердикта, и та же раскладка по модели, но
// перечислением.
//
// Читается так же: цепь областей КАЖДОГО объекта-кандидата, субъекты, за которых
// говорит вызывающий, затем источники права ПЛАНА. Отличий два, и оба несущие:
// кандидаты берутся из СВОЕЙ базы — из зеркала для типов чужих сервисов и из
// собственной таблицы для типов iam (`labelaxis.go`), а не из ответа чужого
// хранилища с его пределом; а цепь областей строится для каждого кандидата,
// потому что вопрос задан не про один объект.
//
// Кандидатов ровно столько, сколько вмещает заход ($4), и отбираются они
// первичным ключом `(object_type, object_id)` — тем же порядком, каким страница
// отдаётся наружу. Предел стоит ЗДЕСЬ, в источнике кандидатов, а не на последнем
// действии: цепь областей ниже строится по `candidate`, и предел, применённый
// после неё, ограничивал бы только длину ответа, но не работу.
//
// Право отдаётся КОЛОНКОЙ, а не условием отбора: заход обязан назвать своего
// последнего кандидата, иначе курсор нечем продвинуть, когда доступного в заходе
// не нашлось, — и обход встал бы, объявив пустую страницу концом набора при живых
// правах. Внутри колонки — EXISTS, а не соединение: объект, до которого достают
// ДВА основания сразу (своя выдача и администратор облака), обязан занять в
// странице ровно одно место. Соединение отдало бы его дважды — и это не
// косметика: страница отдаётся курсором, повтор съедает место в ней, а повтор на
// границе сдвигает курсор не туда.
//
// $1 subject · $2 object_type в словаре МОДЕЛИ · $3 after_id · $4 размер захода ·
// $5 max_depth ·
// $6 типы предков атомов-фактов · $7 отношения атомов-фактов · $8 глаголы атомов-выдачи
// $9 object_type в словаре КАТАЛОГА — им названы `resource_mirror.object_type`,
// `role_verb.object_type` и `role_rule_selectors.object_types`, тогда как вопрос
// приходит словарём модели. Перевод делается ОДИН раз, на входе, и читает ЖИВУЮ
// строку каталога (`catalogTypeName`, catalogtype.go): таблица, порождённая
// сборкой, о типе, заведённом применением манифеста в работающем процессе, не
// знает (kacho#1986). Двух словарей в одном соединении быть не должно —
// соединение по разным написаниям не совпадает НИКОГДА и молча.
// $12 — предел родителей одного шага; $5 ограничивает только глубину обхода.
const listSQL = `
WITH RECURSIVE speaker_pair(s_type, s_id, via) AS (
    -- СУБЪЕКТ ВЫДАЧИ — ПАРОЙ КОЛОНОК, а не склейкой.
    --
    -- Склейка subject_type || ':' || subject_id выводит колонки из-под любого
    -- индекса: сравнивать приходится вычисленное значение, а вычисленное
    -- значение отбирает строки только ПОСЛЕ того, как они прочитаны. Пара
    -- колонок сужает набор ДО чтения. Паритет, а не новое устройство: соседнее
    -- соединение того же запроса читает членство парой колонок и обслуживается
    -- индексом (member_type, member_id) с самого начала.
    --
    -- Колонка via называет, ОТКУДА взялась пара, и существует ради текстовой
    -- формы ниже: хвост #member раскрывает ЧЛЕНСТВО, и приписать его группе,
    -- которая сама является вызывающим, значило бы расширить ответ на факты,
    -- которых вызывающему не выдавали.
    SELECT split_part($1::text, ':', 1),
           substr($1::text, length(split_part($1::text, ':', 1)) + 2),
           'self'
  UNION ALL
    SELECT 'group', gm.group_id, 'member'
      FROM kaname.group_members gm
     WHERE gm.member_type = split_part($1::text, ':', 1)
       AND gm.member_id   = substr($1::text, length(split_part($1::text, ':', 1)) + 2)
  UNION ALL
    -- КЛАССЫ ГОВОРЯЩЕГО (Р2) — значением запроса, а не выводом по месту: их
    -- вычисляет ОДИН производитель (domain.SpeakerClasses) для всех трёх форм
    -- вопроса, и разойтись форме перечня с формой вопроса негде. Безусловной
    -- подстановки «любой» здесь больше нет: аноним выданного вошедшим не
    -- получает (SC-10), группа — ничего (SC-11). Классов у говорящего не больше
    -- двух, и они приходят двумя скалярами. Строк здесь от этого становится
    -- больше, и порядок соединения с субъектами выдач держит не оценка числа
    -- строк, а обращение вбок в ветви выдач (довод — там). Пустое имя класса не
    -- совпадает ни с одной строкой: у субъекта выдачи пустого идентификатора нет.
    SELECT 'system_class', $10::text, 'class' WHERE ` + speakerExistsSQL + `
  UNION ALL
    SELECT 'system_class', $11::text, 'class' WHERE ` + speakerExistsSQL + `
),
speaker(subject) AS (
    -- ТЕКСТОВАЯ форма — для прямых фактов: их субъект хранится строкой, и она
    -- не разбирается на пару нигде в дереве. Обе формы имени группы, и это не
    -- перестраховка: канонический производитель кортежей пишет
    -- group:<id>#member (хвост раскрывает членство на стороне модели), а голой
    -- формой group:<id> адресуется сама группа как субъект. Признать одну и
    -- промолчать о другой значит НЕДОотвечать ровно на права, выданные
    -- каноническим путём, — тихо, потому что неполный ответ выглядит как
    -- честное «ничего нет».
    SELECT $1::text
  UNION
    SELECT 'group:' || sp.s_id FROM speaker_pair sp WHERE sp.via = 'member'
  UNION
    SELECT 'group:' || sp.s_id || '#member' FROM speaker_pair sp WHERE sp.via = 'member'
  UNION
    -- Классы — из пары колонок, где они уже прошли предикат существования
    -- говорящего (speakerExistsSQL): второе написание параметров здесь вывело
    -- бы класс учётке, которой нет.
    SELECT 'system_class:' || sp.s_id FROM speaker_pair sp WHERE sp.via = 'class'
),
candidate(object_id, labels, access_labels) AS MATERIALIZED (
    -- ЗДЕСЬ СХОДЯТСЯ ДВА СВОЙСТВА, И НИ ОДНО ИЗ НИХ НЕ ВЫВОДИТСЯ ИЗ ДРУГОГО.
    --
    -- (1) ОСЬ. Откуда берутся кандидаты — свойство ТИПА: у ресурса чужого
    -- сервиса это зеркало, у собственного объекта iam — его таблица. Написать
    -- здесь одно зеркало значило бы перечислять пустоту для семи типов и потом
    -- аккуратно спрашивать у неё метки. Поэтому источник подставляется по типу
    -- (см. labelaxis.go), а не выписан одной строкой.
    --
    -- (2) ПРЕДЕЛ. Кандидатов ровно столько, сколько вмещает заход, и отбираются
    -- они тем же порядком, каким страница отдаётся наружу. Предел стоит В
    -- ИСТОЧНИКЕ, до раскрутки цепи областей ниже: применённый после неё, он
    -- ограничивал бы длину ответа, но не работу.
    --
    -- И метки едут ВМЕСТЕ с кандидатом, а не добираются вторым чтением того же
    -- места ниже. Второе чтение было бы соединением по всему типу, и планировщик
    -- на пустой статистике брал его целиком: измерено — страница из 1000
    -- объектов читала лишние 10 000 строк ровно там. Ограниченный источник
    -- кандидатов уже держит нужную строку; брать её у него — не оптимизация, а
    -- отказ от второго, ничем не ограниченного пути к ней. Обе оси несут
    -- колонку меток, поэтому свойство держится на каждой, а не только на
    -- зеркальной.
    --
    -- Оба свойства обязаны читаться вместе ещё и потому, что подстановка
    -- источника выводит это выражение из-под статического гейта
    -- internal/repohygiene TestRecursiveScopeChainCostsTheRequestNotTheSet: он
    -- судит литерал, а собранный на лету SQL сам объявляет вне своего объёма.
    -- Предел здесь держится ПОВЕДЕНЧЕСКОЙ пробой — той, что утверждает
    -- плоскость кривой прочитанных строк, — и она обязана оставаться зелёной на
    -- обеих осях.
    {{candidate_from}}
),
fact_atom(parent_type, relation) AS (
    SELECT * FROM unnest($6::text[], $7::text[])
),
-- Предварительное условие никогда не разрешает доступ. Оно лишь исключает
-- корни, для которых нет ни потенциального факта, ни подходящей выдачи.
-- Все источники и окончательный суд читаются одним снимком этого оператора.
fact_possible AS MATERIALIZED (
    SELECT EXISTS (
        SELECT 1 FROM speaker sp CROSS JOIN fact_atom fa
        CROSS JOIN LATERAL (
            SELECT 1 FROM kaname.relation_fact f
             WHERE f.subject = sp.subject AND f.relation = fa.relation
             LIMIT 1
        ) found
    ) AS possible
),
-- Ограничиваем СЫРЫЕ строки до фильтров: Pg+1 означает неполноту разведки,
-- поэтому в таком случае все кандидаты уходят в прежний полный суд.
-- Это предел дополнительной работы, а не предел прав или результата.
binding_seed AS MATERIALIZED (
    SELECT bs.binding_id, bs.subject_type, bs.subject_id
      FROM speaker_pair sp
      CROSS JOIN LATERAL (
          SELECT s.binding_id, s.subject_type, s.subject_id
            FROM kaname.access_binding_subjects s
           WHERE s.subject_type = sp.s_type AND s.subject_id = sp.s_id
           OFFSET 0
      ) bs
     LIMIT ($4::bigint + 1)
),
selector_seed AS MATERIALIZED (
    SELECT rs.arm, rs.resource_names, rs.match_labels, rs.match_access_labels, rs.verbs_by_type,
           rs.container_type, rs.object_types, rv.verb
      FROM binding_seed bs
      JOIN kaname.access_bindings b ON b.id = bs.binding_id
      JOIN kaname.role_verb rv
        ON rv.role_id = b.role_id AND rv.object_type = $9::text
       AND rv.verb = ANY ($8::text[])
       AND ` + classVerbFilterSQL + `
      CROSS JOIN LATERAL (
          SELECT s.arm, s.resource_names, s.match_labels, s.match_access_labels, s.verbs_by_type,
                 s.container_type, s.object_types
            FROM kaname.role_rule_selectors s
           WHERE s.role_id = b.role_id
           OFFSET 0
      ) rs
     WHERE b.status = 'ACTIVE'
       AND (b.expires_at IS NULL OR b.expires_at > now())
       AND b.revoked_at IS NULL
     LIMIT ($4::bigint + 1)
),
eligible_grant AS MATERIALIZED (
    SELECT * FROM selector_seed rs WHERE $9::text = ANY (rs.object_types)
),
needed_candidate AS MATERIALIZED (
    SELECT c.object_id, c.labels, c.access_labels FROM candidate c
     WHERE (SELECT possible FROM fact_possible)
        OR (SELECT count(*) FROM binding_seed) > $4::bigint
        OR (SELECT count(*) FROM selector_seed) > $4::bigint
        OR EXISTS (
            SELECT 1 FROM eligible_grant rs
            CROSS JOIN LATERAL (SELECT rs.verb AS verb) rv
             -- Метки ВЛАДЕЛЬЦА принадлежат контейнеру, не дочернему объекту
             -- (ND-08). Любая вложенная строка здесь консервативно проходит.
             WHERE rs.container_type IS NOT NULL OR ({{necessary_object_predicate}})
        )
     -- Кандидатов уже не больше $4. Сохраняем ту же границу при
     -- материализации отобранных корней. Скалярный подзапрос меняет
     -- оценку кардинальности в PostgreSQL 16. Иначе даже при пустом
     -- отборе каждый заход тратит секунды на JIT неисполняемой рекурсии.
     LIMIT (SELECT $4::int)
),
adjudicated AS MATERIALIZED (
SELECT c.object_id,
       (
        -- Цепь и устранение повторов принадлежат ОДНОМУ кандидату: обе ветви
        -- читают только его области. Общий набор областей страницы потребовал
        -- бы снова отбирать корень при каждом коррелированном вопросе.
        WITH RECURSIVE scope(s_type, s_id, depth) AS (
            SELECT $2::text, c.object_id, 0
          UNION
            -- Каждый шаг цепи берётся соединением вбок с пределом родителей,
            -- а не общим соединением с таблицей рёбер. Эта ограда сохраняется
            -- и внутри одного кандидата: ограничение кандидатов само по себе
            -- не ограничивает чтение рёбер. В прежней форме с общей цепью
            -- страницы измерялось чтение всех рёбер типа уже на 50 объектах.
            --
            -- Число родителей одного шага ограничено отдельно от числа переходов.
            -- LIMIT не доказывает полноту произвольного графа: captured writer
            -- проверяет её полным чтением до native dispatch. Предел fanout прежний.
            SELECT e.parent_type, e.parent_id, s.depth + 1
              FROM scope s
              CROSS JOIN LATERAL (
                     -- Наличие присланной цепи вычисляется один раз для
                     -- текущей пары type/id. Любое её ребро отменяет ВСЮ
                     -- достройку, а не дополняется родителями из строк iam.
                     WITH physical(parent_type, parent_id, depth) AS MATERIALIZED (
                         SELECT pe.parent_type, pe.parent_id, pe.depth
                           FROM kaname.resource_parent_edge pe
                          WHERE pe.object_type = s.s_type AND pe.object_id = s.s_id
                     ),
                     fallback(parent_type, parent_id, depth) AS (
                         SELECT split_part(f.subject, ':'::text, 1),
                                substr(f.subject, (POSITION((':'::text) IN (f.subject)) + 1)), 1
                           FROM kaname.relation_fact f
                          WHERE s.s_type = 'project'::text
                            AND f.object_type = 'project'::text AND f.object_id = s.s_id
                            AND f.relation = split_part(f.subject, ':'::text, 1)
                            AND POSITION(('#'::text) IN (f.subject)) = 0
                       UNION ALL
                         SELECT 'cluster'::text, c.id, 1
                           FROM kaname.accounts a CROSS JOIN kaname.clusters c
                          WHERE s.s_type = 'account'::text AND a.id = s.s_id
                       UNION ALL
                         SELECT 'account'::text, m.account_id, 1
                           FROM kaname.memberships m
                          WHERE s.s_type = 'iam_user'::text AND m.user_id = s.s_id
                            AND COALESCE(m.account_id, ''::text) <> ''::text
                       UNION ALL
                         SELECT 'account'::text, o.account_id, 1
                           FROM kaname.groups o
                          WHERE s.s_type = 'iam_group'::text AND o.id = s.s_id
                            AND COALESCE(o.account_id, ''::text) <> ''::text
                       UNION ALL
                         SELECT 'account'::text, o.account_id, 1
                           FROM kaname.service_accounts o
                          WHERE s.s_type = 'iam_service_account'::text AND o.id = s.s_id
                            AND COALESCE(o.account_id, ''::text) <> ''::text
                       UNION ALL
                         SELECT 'account'::text, o.account_id, 1
                           FROM kaname.roles o
                          WHERE s.s_type = 'iam_role'::text AND o.id = s.s_id
                            AND COALESCE(o.account_id, ''::text) <> ''::text
                       UNION ALL
                         SELECT 'project'::text, o.project_id, 1
                           FROM kaname.roles o
                          WHERE s.s_type = 'iam_role'::text AND o.id = s.s_id
                            AND COALESCE(o.project_id, ''::text) <> ''::text
                       UNION ALL
                         SELECT lower(o.resource_type), o.resource_id, 1
                           FROM kaname.access_bindings o
                          WHERE s.s_type = 'iam_access_binding'::text AND o.id = s.s_id
                            AND lower(o.resource_type) = ANY (ARRAY['project'::text, 'account'::text, 'cluster'::text])
                            AND COALESCE(o.resource_id, ''::text) <> ''::text
                     )
                     SELECT pe.parent_type, pe.parent_id
                       FROM (
                             SELECT parent_type, parent_id, depth FROM physical
                           UNION ALL
                             SELECT parent_type, parent_id, depth FROM fallback
                              WHERE NOT EXISTS (SELECT 1 FROM physical)
                            ) pe
                      WHERE ` + profileParentSQL + `
                      ORDER BY pe.depth
                      LIMIT $12::int
                   ) e
             WHERE s.depth < $5::int
        ),
        -- scope_distinct — ОБЛАСТИ БЕЗ ПОВТОРОВ, и это ЕДИНСТВЕННОЕ, что читают армы.
        --
        -- Обход выше несёт в кортеже ГЛУБИНУ ШАГА, поэтому UNION не схлопывает предка,
        -- достигнутого разными путями. Форма цепи, которую пишет производитель для
        -- compute и nlb (ownerregister.ParentChain — проект И аккаунт сразу), даёт
        -- аккаунт на глубинах 1 и 2, а стоящий над ним кластер — на 2 и 3: шесть строк
        -- при четырёх различных областях.
        --
        -- Каждая лишняя строка УМНОЖАЕТ ОБА АРМА: ветвь выдач соединена с набором
        -- CROSS JOIN, ветвь фактов — по паре колонок. Отбор различных над ОТВЕТОМ
        -- прячет это в ответе и не трогает СТОИМОСТЬ, а на отказном вопросе короткого
        -- замыкания нет, и цена платится целиком. Измерено пробой
        -- scopedistinct_integration_test.go: 6 строк при 4 различных областях.
        --
        -- ОБХОД СОХРАНЯЕТСЯ ЦЕЛИКОМ — снимается только повтор. Это НЕ переход на одно
        -- чтение таблицы рёбер: тот переход опровергнут (таблица хранит присланную
        -- цепь, а не замыкание), и здесь его нет.
        --
        -- Наименьшая глубина БЕЗОПАСНА, и это проверяемо: единственное употребление
        -- глубины ниже по запросу — дискриминатор якоря sc.depth = 0, а якорь
        -- засевается нулём и по построению остаётся минимумом (выведенная строка даёт
        -- s.depth + 1 при s.depth не меньше нуля, то есть нуля дать не может).
        scope_distinct(s_type, s_id, depth) AS (
            SELECT s_type, s_id, min(depth) FROM scope GROUP BY s_type, s_id
        )
        SELECT (EXISTS (
        -- (1) прямой факт — на самом объекте ЛИБО на предке названного планом
        -- типа. Без второго администратор облака не увидел бы НИ ОДНОГО объекта:
        -- его строка лежит на кластере и под другим именем.
        SELECT 1
          FROM kaname.relation_fact f
          JOIN speaker sp ON sp.subject = f.subject
          JOIN scope_distinct sc
            ON sc.s_type = f.object_type AND sc.s_id = f.object_id
          JOIN fact_atom fa
            ON fa.relation = f.relation
           AND ` + profileFactSQL + `
           AND CASE WHEN fa.parent_type = ''
                    THEN sc.depth = 0
                    ELSE fa.parent_type = sc.s_type
               END

         WHERE ` + factFreshSQL + ` IS TRUE
       ) OR CASE WHEN EXISTS (
        -- (1) прямой факт — на самом объекте ЛИБО на предке названного планом
        -- типа. Без второго администратор облака не увидел бы НИ ОДНОГО объекта:
        -- его строка лежит на кластере и под другим именем.
        SELECT 1
          FROM kaname.relation_fact f
          JOIN speaker sp ON sp.subject = f.subject
          JOIN scope_distinct sc
            ON sc.s_type = f.object_type AND sc.s_id = f.object_id
          JOIN fact_atom fa
            ON fa.relation = f.relation
           AND ` + profileFactSQL + `
           AND CASE WHEN fa.parent_type = ''
                    THEN sc.depth = 0
                    ELSE fa.parent_type = sc.s_type
               END

         WHERE ` + factFreshSQL + ` IS NOT TRUE
       ) THEN NULL::boolean ELSE false END)
    OR EXISTS (
        -- (2) выдача роли на область объекта или любого его предка. Глаголы —
        -- из плана: спрошенное имя не всегда равно глаголу, который обязана
        -- давать роль.
        SELECT 1
          -- Заход с пары «субъект + область»: оба предиката сужают набор ДО
          -- чтения строк, и оба стоят теперь на ОДНОМ отношении (миграция
          -- 732001). Склейка субъекта выводила колонки из-под индекса.
          -- Обращение ВБОК — по паре «субъект + область» на строку, с оградой
          -- OFFSET 0: довод у ветви выдач прямого вопроса (grantArmSQL).
          FROM speaker_pair sp
          CROSS JOIN scope_distinct sc
          CROSS JOIN LATERAL (
                 SELECT s.binding_id, s.subject_type, s.subject_id
                   FROM kaname.access_binding_subjects s
                  WHERE s.subject_type  = sp.s_type AND s.subject_id  = sp.s_id
                    AND s.resource_type = sc.s_type AND s.resource_id = sc.s_id
                 OFFSET 0
               ) bs
          JOIN kaname.access_bindings b ON b.id = bs.binding_id
          JOIN kaname.role_verb rv
            ON rv.role_id = b.role_id AND rv.object_type = $9::text
           AND rv.verb = ANY ($8::text[])
           AND ` + classVerbFilterSQL + `
          JOIN kaname.role_rule_selectors rs
            ON rs.role_id = b.role_id AND $9::text = ANY (rs.object_types)
         WHERE b.status = 'ACTIVE'
           AND (b.expires_at IS NULL OR b.expires_at > now())
           AND b.revoked_at IS NULL
           -- Ветвь правила роли и цель привязки — ОБЩИМ предикатом всех форм
           -- вопроса (grantArmPredicate, grantarm.go).
           AND ({{arm_predicate}})
       )
       ) AS allowed
  FROM (
        -- Точный размер ТОГО ЖЕ материализованного набора: ни один корень не
        -- отсекается. Метки остаются исходными строками, без упаковки страницы
        -- в один массив/JSON и без нового ограничения размера значений.
        SELECT object_id, labels, access_labels FROM needed_candidate
         LIMIT (SELECT count(*) FROM needed_candidate)
       ) c
)
SELECT c.object_id, CASE WHEN a.object_id IS NULL THEN false ELSE a.allowed END AS allowed
  FROM candidate c
  LEFT JOIN adjudicated a ON a.object_id = c.object_id
 ORDER BY c.object_id`

// listQuerySQL — ГОТОВЫЙ запрос перечисления для выбранной оси кандидатов
// (довод — у expandQuerySQL).
func listQuerySQL(labelTable string, nesting bool) (string, error) {
	sql, err := replaceOnce(listSQL, armPredicateMark,
		grantArmPredicate("$9::text", "$2::text", "c.object_id", "c.labels", "c.access_labels", nesting))
	if err != nil {
		return "", err
	}
	sql, err = replaceOnce(sql, "{{necessary_object_predicate}}",
		grantArmPredicate("$9::text", "$2::text", "c.object_id", "c.labels", "c.access_labels", nesting, true))
	if err != nil {
		return "", err
	}
	return strings.Replace(sql, candidateFromMark,
		candidateFrom(labelTable, "$9", "$3", "$4"), 1), nil
}

// List отдаёт страницу доступных объектов и курсор следующей.
//
// Курсор пуст, когда КАНДИДАТЫ ТИПА кончились, — это и есть конец обхода.
// Отдельного запроса «есть ли ещё» нет: он стоил бы столько же, сколько сама
// страница, и на последней странице — всегда впустую.
//
// Заходов может быть несколько, и это не то же самое, что «перечисли вселенную».
// Заход стоит ровно страницу и никогда больше; страница набирается повтором
// захода с продвинутым курсором, а не одним запросом на весь тип. Отсюда
// свойство, ради которого форма и переписана: цена ОДНОГО обращения к базе
// принадлежит запросу, а не набору, — а суммарная цена обхода остаётся ценой
// обхода, как у любого курсора.
//
// Заходы одной страницы читают своими снимками — ровно как страницы одного
// обхода читали ими всегда. Гарантия от этого не сузилась и остаётся той же:
// строка, существовавшая ВЕСЬ обход, не пропускается, потому что курсор
// продвигается монотонно и её диапазон будет осмотрен. Держать всю страницу в
// одном снимке значило бы обещать больше, чем обещает курсор между страницами, —
// то есть обещать разное на соседних границах одного и того же обхода.
func List(ctx context.Context, q pgx.Tx, in ListQuery) (ids []string, nextAfterID string, err error) {
	if in.ObjectType == "membership" {
		return nil, "", errMembershipEnumeration
	}
	if in.Subject == "" || in.ObjectType == "" || in.Relation == "" {
		return nil, "", fmt.Errorf("relverdict: неполный вопрос перечисления %+v — пустая "+
			"часть делает ответ бессмысленным, а пустой список за него неотличим от "+
			"честного «ничего не доступно»", in)
	}
	limit := in.Limit
	if limit <= 0 {
		limit = DefaultPageSize
	}
	// Отношение, которого модель не знает, — ОШИБКА, а не пустая страница: пустую
	// страницу за опечатку в имени ищут в правах, где строки нет ни у кого.
	factParents, factRelations, bindVerbs, err := sourcesOfRequest(ctx, in.PreparedPlans, in.ObjectType, in.Relation)
	if err != nil {
		return nil, "", err
	}
	// Имя типа в словаре КАТАЛОГА — у ЖИВОЙ строки каталога (kacho#1986). Читается
	// ОДИН раз на вызов, как и сборка запроса: заходов у обхода несколько, а тип у
	// них один. Стоит ПЕРЕД выбором оси: ось выбирается по этому же имени
	// (kacho#2036), и второго чтения каталога ради неё не заводится.
	catalogType, nesting, err := catalogTypeName(ctx, q, in.ObjectType)
	if err != nil {
		return nil, "", err
	}
	// Ось меток — и одновременно источник кандидатов: объект собственного типа iam
	// живёт в своей таблице целиком. Неназначенная ось — ошибка, а не пустая
	// страница (см. labelAxisOf).
	labelTable, err := labelAxisOf(catalogType, in.ObjectType)
	if err != nil {
		return nil, "", err
	}
	// Источник кандидатов собирается ОДИН раз на вызов, а не на каждый заход: ось
	// выбирается типом, а тип за время обхода не меняется. Заходы получают уже
	// собранный запрос — иначе одна и та же подстановка повторялась бы столько
	// раз, сколько заходов, и разойтись между ними ей было бы негде, зато
	// стоила бы она на каждом.
	//
	// Метка `{{labels_join}}` отсюда ушла вместе со своим предметом: метки едут
	// колонкой кандидата, второго чтения того же места больше нет.
	sql, err := listQuerySQL(labelTable, nesting)
	if err != nil {
		return nil, "", err
	}

	after := in.AfterID
	for {
		allowed, scanned, last, err := listSweep(ctx, q, sql, in, after, limit,
			factParents, factRelations, bindVerbs, catalogType)
		if err != nil {
			return nil, "", err
		}
		for _, id := range allowed {
			ids = append(ids, id)
			if len(ids) == limit {
				// Страница полна. Курсор — последний ОТДАННЫЙ идентификатор:
				// кандидаты за ним заход осмотрел, но вызывающему не показал, и
				// продвинуть курсор дальше значило бы их потерять.
				return ids, id, nil
			}
		}
		if scanned < limit {
			// Заход не заполнился: кандидатов этого типа за курсором больше нет.
			return ids, "", nil
		}
		after = last
	}
}

// listSweep — один заход: не более `size` кандидатов за курсором, каждый со своим
// ответом «доступен».
//
// Отдаёт ТРИ величины, и третья не выводима из первых двух: сколько кандидатов
// осмотрено (заход неполон ⇒ набор кончился) и каким кандидатом заход кончился
// (курсор следующего захода). Вернуть только доступных значило бы на заходе без
// единого доступного не знать, куда двигаться, — и обход объявил бы конец набора
// при живых правах.
//
// Запрос приходит ГОТОВЫМ, а не берётся из шаблона: источник кандидатов зависит
// от типа, и заход, собравший его сам, отвечал бы по оси зеркала на объекты,
// живущие в собственных таблицах iam, — то есть перечислял бы пустоту, называя
// это отказом в правах.
func listSweep(ctx context.Context, q pgx.Tx, sql string, in ListQuery, after string, size int,
	factParents, factRelations, bindVerbs []string, catalogType string,
) (allowed []string, scanned int, last string, err error) {
	rows, err := q.Query(ctx, sql,
		in.Subject, in.ObjectType, after, size, MaxAncestorDepth,
		factParents, factRelations, bindVerbs, catalogType, classSlot(in.Subject, 0), classSlot(in.Subject, 1), hierarchy.MaxImmediateParents)
	if err != nil {
		return nil, 0, "", fmt.Errorf("relverdict: перечисление: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id string
			ok *bool
		)
		if err := rows.Scan(&id, &ok); err != nil {
			return nil, 0, "", fmt.Errorf("relverdict: чтение строки: %w", err)
		}
		if ok == nil {
			return nil, 0, "", ErrAccessLabelProjectionPending
		}
		scanned++
		last = id
		if *ok {
			allowed = append(allowed, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, "", fmt.Errorf("relverdict: обход: %w", err)
	}
	return allowed, scanned, last, nil
}
