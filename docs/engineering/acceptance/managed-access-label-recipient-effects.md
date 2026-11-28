<!--
Copyright (c) PRO-Robotech
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Управляемые `accessLabels` и изменение прав получателей

**DRAFT** · [#1043](https://github.com/PRO-Robotech/kaname/issues/1043) · база чтения `49e2c61e2a7f094b4bb1251231fe7606aa58f973`.

Критерии предназначены для независимого ревью. Ссылки ниже указывают на проверенные по исходникам
пробы. При приёмке приложить результаты на финальной ревизии и итоговый вердикт.

## Контракт доступа

`labels` и `accessLabels` — две самостоятельные карты, в том числе когда одна из них пуста. У объектов
IAM источником защищённой карты служит собственная запись, у зарегистрированных внешних типов — запись
Kaname по координате из действующего каталога. `matchAccessLabels` совпадает только с полным набором
заданных пар в защищённой карте. Проверить близнецов с неполным защищённым набором и с
другим защищённым значением при совпадающей обычной карте. До явного переноса `matchLabels` читает
обычную карту, и её правка требует проверки всякого добавляемого эффекта. После переноса правка
обычной карты влияет только на оставшиеся обычные селекторы.

Обычное право разрешает вызов на фактической цели. При установке, замене и очистке защищённой метки
отдельное `iam.accessLabel.apply` в действующей выдаче покрывает каждое изменённое определение (UUID,
ключ, тип, каноническая область и актуальная редакция определения). При расширении доступа
доказательство Grant покрывает весь добавляемый эффект в пределах делегирования. Сопоставлять право с
фактическим аккаунтом и проектом из хранимой топологии. Одинаковое имя ключа в соседнем проекте, другом
аккаунте или другом типе даёт отрицательного близнеца. Общее право редактирования, владение, wildcard,
`Apply` на другое определение и право самого получателя по отдельности не подтверждают защищённую выдачу.

При расчёте брать полные множества прав до и после для каждого фактического получателя, включая уже
выданную роль, прямых субъектов и развёрнутых активных членов группы. Элемент сравнения включает тип и
ID субъекта, действие или отношение, тип и ID объекта или селектор, область, ярус, условия и срок.
Объединять независимые действующие источники одного результата, сохраняя их происхождение. Grant
покрывает приращение. `Apply` требуется и при удалении защищённой метки. Для существующего правила на
всю область подтвердить право и на будущие совпадения. При данном конечном `target.resources` сравнивать
только допустимые типизированные ID и их допустимую вложенную область. Ни один вычисляемый в этой
попытке выход не может служить основанием той же выдачи.

## Фикстуры и наблюдаемые результаты

Создать два аккаунта A и B, в A — проекты P и Q. Разместить одноимённые ключи с разными определениями
для P, Q и B. Тестовый владелец политики объявляет `team` со значениями `a` и `b` и независимый ключ
`keep`. Штатными API получить ресурс T в P, соседний ресурс X в P, объекты в Q и B. Для проектного
близнеца штатный PATCH на `/iam/v1/projects/{projectId}` передаёт
`{"accessLabels":{"team":"b","keep":"yes"},"updateMask":"accessLabels"}`. Для собственного ресурса брать
действительный якорь из модели. Внешний мир создавать через опубликованный каталог Registry и служебный
RegisterResource с проверенным родителем. Для обычного читателя сначала доказать действительное
отсутствие других источников нужного права.

Создать активные выдачи двух ролей с `matchAccessLabels.team` для `a` и `b`. U-старый получает только
первое право, U-новый — только второе, U-сохранённый — первое и независимый источник на тот же факт
доступа в AL-09. Дать контрольным субъектам собственный источник, например чтение собственной записи
User, и независимую выдачу на соседний объект. В одном варианте роль выдана группе с активным членом, в
другом — напрямую служебной учётке. Зафиксировать точные ID подтверждённых источников, с которыми
читатель пришёл к исходному решению. Для сравнения решений читатель использует свои учётные данные, для
`ListSubjects` используется отдельно уполномоченный наблюдатель.

| Сценарий | Действие | Что проверять |
| --- | --- | --- |
| AL-01. Две карты | Задать `matchAccessLabels={team:a,keep:yes}`. Сравнить полный набор, полный набор с лишней разрешённой парой и два близнеца, в которых ровно одна защищённая пара отсутствует либо имеет другое значение, а в обычной карте сохранены обе искомые пары. Отдельно менять карты на собственных объектах IAM и через `ResourceMetadataService` на внешнем объекте. | `Get` подтверждает обе карты, включая пустую. Полный набор и полный набор с лишней парой дают совпадение. Неполный набор, другое значение одной пары и пустая карта после очистки дают отсутствие совпадения. Обычный фильтр списка, где он доступен, использует обычную карту. |
| AL-02. Применение по ключу и области | Установить карту на Create/Register. На Update проверить защищённую, обычную и смешанную правки, затем повтор. Без маски пустая или опущенная карта сохраняет прежнюю, непустая заменяет её. Явная маска с `accessLabels` и пустой или опущенной картой очищает её. Непустая карта вне явной маски игнорируется. | Успех с обычным правом, точным `Apply` и покрытым приращением. В каждом отрицательном близнеце меняется одно условие. Проверить только update, только Apply, непокрытого получателя, неизвестный ключ, недопустимое значение, чужой тип или якорь и отозванную выдачу. Повтор той же записи требует права метода, не требует Apply на неизменённые пары, сохраняет версию ресурса и не создаёт новое поколение пересчёта. |
| AL-03. Смена получателей | На T заменить `team=a` на `team=b`, одновременно изменить `labels`. Добавить активную обычную роль по `matchLabels`, чтобы смешанная правка имела два независимых приращения. В отрицательном близнеце изъять покрытие ровно одного приращения. | Успешная операция меняет обе карты одной транзакцией. U-старый теряет право, U-новый его получает, U-сохранённый продолжает получать его от второго источника. Отказ сохраняет обе карты, исходный набор держателей и прежние решения на каждом объекте. |
| AL-04. Role и AccessBinding | Через Role.Create/Update создать правило, расширить глагол либо область у уже выданной роли. Через AccessBinding.Create выдать такую роль конечному набору, в том числе группе или SA. Через Update изменить собственные `labels` Role/Binding и отдельно выполнить защищённую правку их собственных `accessLabels`. | Различимы эффекты правил Role на другие объекты и эффекты селектора на самом объекте Role или Binding. Сверить держателей каждой существующей привязки и включённых конечных объектов, версии роли, получателей и источники. В близнеце без нужного Grant либо нужного Apply частичной записи нет. Защищённая запись собственных меток Role/Binding идёт через подключённый writer. При отсутствии нужного writer защищённая правка отклоняется. |
| AL-05. Group | Поставить, сменить и очистить защищённую метку объекта Group. Отдельно добавить участника в Group с существующей выдачей, затем снять конкретное членство. | Метка объекта Group меняет доступ **к группе** по селектору соответствующего типа. `AddMember` требует доказательства приращения для нового получателя по всем действующим выдачам группы, `RemoveMember` отзывает этот путь. Прямая выдача того же действия бывшему участнику сохраняет точный собственный источник. Проверить отказ постороннему и отсутствие выдачи на одноимённую группу соседней области. |
| AL-06. User и ServiceAccount | Для User пройти действующий вход `UserService.Update` по `record_writer`. Для SA — Create/Update с установкой, mixed и очисткой. Сравнить терминальную операцию с Get другим процессом. Для SA добавить узкие близнецы Disable/Enable. | `record_writer` даёт обычную правку и сам по себе не даёт `Apply`. Сравнить право к записи User/SA отдельно от права, где их идентичность — получатель. Собственное чтение User и независимая выдача SA сохраняют свои основания при снятии защищённого совпадения. Disable по `v_update` — только сужение. Enable покрывает весь восстановленный доступ. |
| AL-07. Явный перенос | Через `RoleService.Update` обновить изменяемую роль тенанта с версией из `RoleService.Get`, маской только `accessLabelSelectorMove` и точными `positions` (`ruleIndex`, отдельно `childIndex`, с нуля). Исходное совпадение задать через `matchLabels`. Для дочерней позиции взять сохранённую изменяемую роль с валидным IAM account → project. В FULL canonical и published провести операции с реальным копированием для нескольких объектов и с уже имеющейся идентичной защищённой парой. | CAS связывает позиции с прочитанной редакцией. Доказать `v_update` на Role и на каждом объекте с записью скопированных меток, точный Apply для записываемых пар и Grant на приращение, если оно есть. Сверить полные эффекты, в том числе конечные цели, PENDING и ACTIVE. Переносятся только выбранные пары, обычные метки и неперенесённые правила сохраняются. После переноса изменить `labels.team` и подтвердить прежний доступ по перенесённому правилу. |
| AL-08. Вложенная цель | Доставить read-only manifest-роль Registry с защищённым условием на `registry.registries` и собственным конъюнктивным `matchAccessLabels` на дочернем `registry.repositories`. Положительный близнец совпадает на обеих записях. Изменить только родителя при неизменном совпадающем ребёнке, затем только одну защищённую пару ребёнка при совпадающем родителе. | У каждого селектора свой объект. Для дочернего права нужны совпадение всех пар ребёнка и совпадение родителя по его записи. Соседний контейнер, чужой аккаунт и посторонний потомок с теми же метками не получают этот путь. Независимые связи сохраняются. Публичный Role.Create отклоняет новые `children` на входе. |
| AL-09. Узкий отзыв | После базового разрешения снять совпадение, отозвать binding или удалить членство. До мутации подтвердить два разных удержанных источника на один и тот же физический кортеж и точный факт для одного получателя на одной цели. В близнеце восстановить те же условия с единственным отзываемым источником. | После подтверждения отзыва провести контекстный Check с bearer получателя и полные List на живом пути ниже. При двух источниках право и тот же факт держатся на подтверждённом оставшемся источнике с его ID. При последнем источнике право исчезает, после пересчёта снимается и физический факт. Узкое снятие со смешанным расширением проходит общую проверку Grant. |
| AL-10. Межпроцессное ожидание | Две одновременные попытки на одной цели с изменением источников во время ожидания первой. Отдельная проба удерживает фоновый пересчёт при открытых слушателях. | Порядок сверки и результаты по стадиям описаны ниже. На границе объёма записать фактические кандидаты, строки и чтения, превышение даёт диагностируемый отказ без частичной записи. |

Для AL-02 законного близнеца создать через `authority-bundle add-access-label` с одним применимым
определением. При попытке задать пересекающееся определение CLI отклоняет объявление. Неоднозначность
проверить отдельно как нарушение целостности под владельцем в синтетической БД. Штатная правка в этой
фикстуре должна завершиться закрытым отказом без частичной записи. [Объявление определения](../../../internal/repo/kaname/pg/access_label_declaration.go)
[Разбор маски Update](../../../internal/apps/kaname/shared/access_labels.go)

Для AL-07 провести перенос с равным эффектом и близнеца, где скопированная защищённая метка активирует
**другую** действующую роль. Отдельно убрать право `v_update` на Role и на одном из копируемых объектов,
Apply на записываемую пару и Grant на дополнительного держателя. Проверить конфликт значения, неверную
позицию, устаревшую версию и неполную перепись. После каждого отказа повторно прочитать Role, обе карты
целевых объектов, выдачи и решения. В enrolled Gen1 точный запрос возвращает синхронный `UNAVAILABLE`
до создания Operation, состояние сохраняется. [Вход Role](../../../internal/apps/kaname/api/role/update.go)
[Право на копирование](../../../internal/repo/kaname/pg/access_label_selector_move_updates.go)
[Провязка Gen1](../../../cmd/kaname/role_gen1_startup.go)
[Провязка FULL](../../../cmd/kaname/full_startup.go)
[Провязка published](../../../cmd/kaname/catalog_publication_runner.go)

Для AL-09 штатные узкие входы проверяются со своим источником права. Group.RemoveMember — право изменения конкретной группы. Role.Delete и Group.Delete —
`v_delete` и ограничения связанных объектов. AccessBinding.Revoke/Delete — обычное право и Grant области
либо сохранённый `delegation_id` с действующей доверенностью на фактического делегата, с учётом защиты
самой привязки. GrantDelegation.Revoke — Grant аккаунта. Для исключения подготовить отрицательного
близнеца с неверной областью или операцией, просроченным делегированием, совпадением только с автором
выдачи и смешанным расширением.

Для каждого отказа зафиксировать стадию (синхронный статус либо `Operation.error`). На подключённых
путях отличать нехватку полномочий (`PERMISSION_DENIED`) от отказа провязки. Собственная защищённая
правка Role или Binding при отсутствии writer возвращает `FAILED_PRECONDITION` до запуска операции. При отказе сверить версию и
содержимое строки, карты, роль, держателей, физические факты, источники, аудит успешной записи, журнал и
постановку пересчёта. Терминальное сообщение об отказе и аудит отказа допустимы. При успешном изменении
сохраняется атомарность строки, аудита фактической дельты и задания пересчёта. Для User сверить также
сохранённую `Operation.response` с записью и журналом одной транзакции.

## Первичная запись и первый Apply

| Проба | Действие и наблюдаемый результат |
| --- | --- |
| AL-11. Account и Project с начальной картой | Для Account использовать кластерное определение `iam.account`, для Project — аккаунтное `iam.project` в фактическом родителе. Проверить право метода, точный Apply и Grant на приращение раздельно. Сравнить успешный `Operation`, Get и Check у целевых и соседних субъектов. Успех сохраняет обычные метки, точную начальную защищённую карту и штатные дочерние записи. Соседний аккаунт, иной тип, устаревшее определение и неизвестное значение дают отказ. Каждый отказ сохраняет исходные строки объекта, связей, держателей и аудита изменения. |
| AL-12. Первый Apply из владельческой установки | В Gen1 `prepared` и `active` проверить кластерный `iam.account` в `cluster:cluster_root` и аккаунтные `iam.user`, `iam.project`. В FULL canonical и published проверить кластерный путь и выдачу по аккаунтным и проектным определениям, включая типы из реально доставленного Registry-каталога. Для кластера получатель — явно указанный активный пользователь с подтверждённым адресом. Для аккаунта и проекта — текущий активный владелец аккаунта с подтверждённым адресом и активным членством в нём. Для каждого определения сверить одну роль, одно правило, одну привязку с одним держателем и одну квитанцию. Повтор той же выдачи, в том числе одновременно, возвращает прежние ID. Смена получателя или координаты и устаревшая ожидаемая редакция до или после выдачи дают отказ без изменения источника и квитанции. Проверить отсутствие нового Apply в соседней области и его потерю при отзыве. Повтор с той же действующей редакцией после отзыва возвращает прежние roleId и bindingId, право остаётся отозванным. |
| AL-13. Метки User и административный сброс второго фактора | Завершить подписанное Update User и отдельно подписанное ResetSecondFactor в том же установленном профиле. Таблица операций должна принимать предусмотренные переходы обоих семейств, сохраняя разные предикаты и ожидаемые тела защитных триггеров. Сверить отдельные исходы. Update User сохраняет второй фактор и состояние сессий, ResetSecondFactor сохраняет обе карты меток. В изолированном PostgreSQL изменить состав, включённость, предикат или тело триггера. Помимо отказа валидатора проверить отказ штатного writer метаданных с сохранением карт и отсутствием аудита успешной записи. Подтвердить, что runtime LOGIN не имеет прямого вызова внутреннего валидатора. |

Для AL-11 дать отдельные результаты по `prepared`, `active`, FULL canonical и FULL published там,
где провязки различаются. Для Account.Create с заданным ID зафиксировать близнецов на свободном и занятом
ID при свободном имени. Без права задать ID оба запроса получают одинаковый синхронный
`PERMISSION_DENIED` с одинаковым безопасным публичным сообщением. С правом задать ID и без точного Apply
оба получают терминальный `PERMISSION_DENIED` с одинаковым безопасным публичным сообщением. Отдельно
проверить конфликт только ID при свободном имени и конфликт только имени при свободном ID. Для Project
проверить повтор имени в одном аккаунте и законного близнеца с тем же именем в другом аккаунте при
подходящих полномочиях и определении. Законному запросу конфликт возвращается как терминальный
`ALREADY_EXISTS` и сохраняет исходную запись. Приращение Grant проверить на свободной координате.
[Account handler, Get и native Check](../../../internal/repo/kaname/pg/account_creation_protected_full_integration_test.go)
[Project handler, Get и native Check](../../../internal/repo/kaname/pg/project_creation_public_grant_integration_test.go)

Для AL-12 пройти `authority-bundle issue-initial-access-label-apply` под LOGIN владельца миграций и
проверить отказ обычному LOGIN на том же профиле. Для Gen1 выбрать `--staged` и фактически доставленный
источник модели (`--image-only` или `--manifest-dir`). У FULL canonical выбрать источник без `--staged`,
у FULL published — `--publication`. Для Registry использовать реально доставленный манифест и
соответствующую редакцию каталога. Сверить фактические model ID, catalog ID, версию projector, профиль
writer и, для published, удержанные revision и digest публикации. Зафиксировать repo-вход с проверкой
`authority_protocol_require_owner()` и соответствующий подписанный контракт. Пара runtime/executor
сверяется по действующему enrollment там, где её использует следующая штатная мутация. Сама команда
первой выдачи работает через владельческий вход. Из JSON команды взять `roleId` и `bindingId`. Сверить
их по UUID определения, сохранённой редакции и получателю с кластерной или аккаунтной квитанцией.
У аккаунтной квитанции сверить также `account_id`, `project_id`. У кластерной подтвердить
`cluster:cluster_root` по привязке. Проверку приращения в следующей штатной операции выполнить отдельно.
[Команда migrator](../../../cmd/migrator/access_label.go)
[Владельческий вход аккаунта](../../../internal/repo/kaname/pg/access_label_initial_owner_apply.go)
[Владельческий вход кластера](../../../internal/repo/kaname/pg/access_label_initial_cluster_apply.go)
[Контракт enrollment Role](../../../internal/repo/kaname/pg/role_gen1_enrollment.go)

## Точное время решения после ожиданий

1. На процессе A начать запрос со старой версией цели. Второй запрос удерживает конкретный lock на
   ключе, записи роли/привязки/группы, поколении публикации или конечном наборе. Подтвердить факт
   ожидания по барьеру БД и ID попытки. В отдельных вариантах второй запрос фиксирует смену метки,
   изменяет определение/состав/родителя/потолок, отзывает источник или откатывается. Для TTL подтвердить по фактическому `decision_at` PostgreSQL
   близнецов `expires_at = decision_at + 1 µs`, `expires_at = decision_at` и
   `expires_at = decision_at - 1 µs`. При остальных действующих условиях разрешает только первый.
2. Снять `decision_at` после последнего обязательного ожидания на стороне writer. Проверка обычного
   права, `Apply`, срока и состояния источников, версии определения/цели/публикации и сравнение OLD/NEW
   используют один подтверждённый снимок источников и один момент решения. Если новое ожидание разрушает
   этот снимок, предыдущую попытку отклонить либо доказать результат заново. В FULL published сменить
   активную редакцию во время ожидания. Для отдельного близнеца опубликовать новую редакцию части модуля
   с новым digest при прежних model ID, model digest и catalog ID. Сверить смену активной редакции
   журнала, а также положительный близнец с той же моделью и неизменной активной редакцией. Связать
   сохранённую запись, аудит и задание с тем же исходом. Проверить оба порядка commit и откат конкурента.
   Просроченный или заменённый источник из снимка до ожидания не даёт успешной записи.
   [Журнал и digest модели](../../../internal/apps/kaname/modulecatalog/catalog_publication.go)
   [Digest части модуля](../../../internal/apps/kaname/modulecatalog/revision.go)
   [Пример публикации с прежней моделью](../../../internal/repo/kaname/pg/access_label_initial_cluster_apply_integration_test.go)
3. Дополнить положительным близнецом, когда нецелевой конкурент меняет отдельный источник. Сверить
   сохранённые собственный и независимый источники по ID, типу субъекта, версии содержимого и сроку. При
   отсутствии одного держателя второй сохраняет тот же точный результирующий факт и право. Сравнить
   состав источников при одинаковом итоговом `allow`, чтобы выявить потерю или подмену держателя.
4. Сохранить безопасную первичную трассу writer/БД с ID попытки, барьером, `decision_at`, версиями
   удержанных и изменившихся источников и кодом результата по стадии. Данные writer подтверждают
   точность до микросекунды. `checkedAt` Check усечён до секунд. Монотонными часами прогона отдельно
   измерить HTTP-задержку от подтверждения записи до решения читателя. Переполнение
   лимита или тайм-аут барьера фиксировать с этапом, наблюдаемым статусом и диагностикой. Для зачёта
   ожидания нужен наблюдаемый барьер.

## Check и конечный List на двух процессах

Один проверенный артефакт, одна БД и одна редакция модели/каталога, два PID, два живых TLS-слушателя. На
A выполнять обычную мутацию, на B читать решение исходного получателя и держателей независимых прав. Повторить
критичный сценарий с обменом процессов. Отметить следующие наблюдения.

| Момент | Ожидаемое наблюдение |
| --- | --- |
| Перед мутацией | Check по действию из каталога и отдельно по нужному отношению возвращает исходное разрешение для точно заданной пары. У штатного List сервиса-владельца и у ListSubjects есть успешное чтение всех страниц. Два контрольных элемента и `pageSize=1` гарантируют продолжение. |
| Сразу после успешного завершения мутации, пока поколение удерживается | Подтвердить, что старая физическая запись ещё существует, а её свежесть для отзываемого пути уже опровергнута. На B допустим актуальный deny/отсутствие в результате либо временный закрытый `UNAVAILABLE`, когда конкретный путь зависит от неподтверждённой проекции и подтверждённого независимого источника на тот же факт нет. Успешная страница перед возможным `UNAVAILABLE` также не содержит отозванного объекта или субъекта. Пути с подтверждённым независимым источником сохраняют allow в той же стадии. |
| После освобождения барьера и штатного пересчёта | Оба слушателя дают точный deny для потерянного пути и allow для сохранённых и покрытых новых получателей. Все страницы завершаются, токены и ID не повторяются, множества содержат ровно ожидаемые элементы. При отзыве последнего держателя старый физический факт снят. В пробе с двумя держателями факт подтверждается оставшимся источником. |

Для конечной выборки отправить контекстный `Authorize.Check` через штатный TLS-вход с реальным bearer
того же получателя, точными subject, type/ID, действием, требуемым отношением из каталога и применимым
контекстом. Сохранить разрешённые поля контекста и подтверждённый сервером principal. Проверить также
`BatchCheck` там, где поддержан. Для List пройти все страницы до пустого `nextPageToken` и сверить точные
множества ID и субъектов. Ресурсный List вызывается от получателя, `Authorize.ListSubjects` на точной
цели — от уполномоченного наблюдателя. Граница запроса — известные ресурсы, среди них T/X, и страницы.
Основное чтение после подтверждения начинается с первой страницы. Успешное продолжение с токеном до
отзыва также не раскрывает потерянное право. Для Registry провести отдельные чтения через IAM
`ListSubjects` и через реальный List службы-владельца. Записать маршрут, процесс и время начала/конца
каждого чтения. [Контракт Authorize](../../../proto/kaname/cloud/iam/v1/authorize_service.proto)

Зафиксировать типовой размер и большую выборку как минимум на предельном числе субъектов одной выдачи
(32 на базе) и отдельно на пределе доказательства по кандидатам. Публикуемые при приёмке наблюдения
должны содержать счётчики кандидатов, держателей, выданных страниц, бюджет и длительность проверки
writer, время от разблокировки до commit и от подтверждения до первого достоверного Check и полного
List. Сохранить результаты до, во время и после удержания worker. Различать уже достоверный deny и
временную недоступность.

## Режимы и покрытие на базовой ревизии

Доказательная база — чистая установка проверяемой схемы и поставки. Режим authority writer задаётся
`authority-protocol.participation`, `full-semantics`, установленным контрактом БД и опубликованной редакцией.
Для разных провязок запуска проверить фактическую фабрику writer и исходы с доступной и отсутствующей
обязательной провязкой.

На чистой БД migrator использует канонический встроенный источник. Отдельная находка для очистки —
`registration_lineage` подставляет исторический writer на границе версий `20261026090000` и
`20261026090001` при сохранённом происхождении прежней схемы.
[Маршрут мигратора](../../../cmd/migrator/registration_lineage.go)

| Режим | Какие входы проверять и что ещё открыто |
| --- | --- |
| Gen1 `participant`, без full semantics | Проверить `prepared` и `active` как два состояния Gen1-контракта, с отдельным SQL LOGIN и при отказе установленного участника. В `serve` есть staged writer метаданных Account/Project/SA и User. Role/Group/Binding используют enrolled пути. Для AL-07 подтвердить синхронный отказ на enrolled Role. Gen1 покрывает начальную карту Account/Project при подключённом подписанном writer. Наличие staged-обработчика или теста writer не закрывает опубликованный либо двухпроцессный сценарий. |
| FULL с локально доставленными манифестами, без опубликованной редакции | Подтвердить startup с совпадающими идентичностью допущенной модели и каталога, зафиксированной в FULL bundle. Пройти применимые сценарии AL-01–13 с действующим writer и записать доступные входы и фикстуры. Локальные проверки подготовленных Role/Group/SA и read-path показывают часть контракта. Нужны служебные входы, живые List и конкурентные близнецы в этой конфигурации. |
| FULL с опубликованной редакцией | Подключить runtime и выделенный executor с провязкой из публикации. Закрепить ревизию на время запроса. Повторить с публикацией новой редакции во время ожидания. В дереве есть startup-проверки Group/User/SA и пары живых тестов для Account и вложенного Registry. Нужна сквозная перепись меток всех типов, включая собственные метки Role/Binding и конечные List. |

Настройки AuthN образуют отдельную ось. Выпускные `ModeProduction` и `ModeProductionStrict` проходят
через настоящие слушатели с удостоверениями читателя, редактора и служебного вызывающего. `ModeDev`
доступен тестовой сборке. Пробы writer в нём используют явных субъектов. Сборка тестов с этим режимом
проверяет отдельную провязку. Результаты выпускного запуска фиксируются отдельно. Для Registry матрица
охватывает действующие контракты публикации и регистрации.

| Тесты, найденные на базе | Какую часть можно проверить ими | Пробел |
| --- | --- | --- |
| `TestRoleAccessLabelProtectedApplyThroughActualCreateAndUpdate` ([Role API](../../../internal/repo/kaname/pg/role_access_label_positive_api_integration_test.go)), `TestProtectedSelectorTransportAndPreparedWriterGuards` ([маршрут Role](../../../internal/apps/kaname/api/role/access_label_authoring_route_test.go)) | Подготовленный Role Create/Update, `matchAccessLabels` и явное Apply в правилах, защита маршрута. | `TestRoleGen1InitialOwnAccessLabelsRequireExactApply` и `TestRoleFullInitialOwnAccessLabelsRequireExactApply` ([собственные метки](../../../internal/repo/kaname/pg/role_gen1_initial_access_labels_integration_test.go)) проверяют начальную карту. Сквозные Check/List после смены и очистки нужны отдельно. |
| `TestFullBindingMetadataLabelGrant`, `TestBindingGen1MetadataRequiresGrantAfterHandoff`, `TestBindingGen1MetadataNestedTargetSelectsOnlyItsOwnProject` ([FULL](../../../internal/repo/kaname/pg/binding_metadata_grant_integration_test.go), [Gen1](../../../internal/repo/kaname/pg/binding_metadata_gen1_integration_test.go)) | Обычные метки объекта Binding и точное основание выдачи, в том числе область вложенной цели. | `TestFullBindingProtectedCreateUsesExactNativeScope`, `TestFullBindingProtectedUpdateNativeScopeRetainsThenRevokesOnCommit` и соответствующие пробы Gen1 ([точная область](../../../internal/repo/kaname/pg/binding_managed_scopes_integration_test.go), [Gen1 Create](../../../internal/repo/kaname/pg/binding_creation_gen1_integration_test.go)) проверяют защищённые поля. Живой Check/List для отзыва нужен отдельно. |
| `TestGroupProtectedMetadataCommitsExactOutputsThroughAPI`, `TestGroupGen1MetadataGuardAndEnrolledHandler`, `TestGroupMembershipParticipantReclassifiesAfterWaitAndCancels` ([FULL Group](../../../internal/repo/kaname/pg/metadata_group_protected_integration_test.go), [Gen1 Group](../../../internal/repo/kaname/pg/group_metadata_gen1_integration_test.go), [членство](../../../internal/repo/kaname/pg/group_membership_participant_integration_test.go)) | FULL Update меток Group через handler, точная запись и отрицательные близнецы, обычные метки в enrolled Gen1, повторная классификация членства после ожидания. | `TestGroupCreationEnrolledPublicOperation` ([Create](../../../internal/repo/kaname/pg/group_creation_enrolled_integration_test.go)) и `TestGroupGen1ProtectedMetadataApplyGrantAndImmediateRevoke` ([Gen1 Update](../../../internal/repo/kaname/pg/group_metadata_gen1_protected_integration_test.go)) дополняют AL-05. Матрица живых Check/List по режимам нужна отдельно. |
| `TestUserMetadataGen1SignedOperations`, `TestUserMetadataSignedProtectedOperationCommit`, `TestPublishedFullStartupUserMetadataRequiresApply`, `TestUserAccessLabelsTwoNativeReplicas` ([Gen1](../../../internal/repo/kaname/pg/user_metadata_gen1_integration_test.go), [commit](../../../internal/repo/kaname/pg/user_metadata_protected_commit_integration_test.go), [startup](../../../cmd/kaname/full_user_metadata_startup_integration_test.go), [реплики](../../../cmd/kaname/user_access_labels_native_test.go)) | Подписанная запись, отдельные обычные/защищённые метки, привязка Apply к ключу, ответ операции и Get с другой реплики. | Двухпроцессный User-тест не выполняет послеотзывный Check/List. Нужна проба с потерянным и сохранённым держателями и всеми страницами. |
| `TestServiceAccountCreationEnrolledPublicOperation`, `TestMetadataAccessLabelsActualServiceAccountUpdate`, `TestFullServiceAccountStateActualEnableDisableNoopAuditAndDenied`, `TestPublishedFullStartupNativeMetadataRequiresApply` ([Create](../../../internal/repo/kaname/pg/service_account_creation_enrolled_integration_test.go), [Update](../../../internal/repo/kaname/pg/metadata_access_label_service_account_api_integration_test.go), [состояние](../../../internal/repo/kaname/pg/service_account_state_integration_test.go), [startup](../../../cmd/kaname/full_native_metadata_startup_integration_test.go)) | SA Create/Update в `prepared`, `active`, `full`, включая начальные метки, Apply, mixed, очистку, no-op, снятие одного из двух источников. Есть FULL Enable/Disable и проверка провязки Apply для Account/Project/Group/SA. | Нужна сквозная проба SA по TLS с исходами Create/Update и подтверждённым Check/List после отзыва на обоих процессах. |
| `TestMetadataAccessLabelsActualProjectUpdateUsesExactScope`, `TestFullStartupProtectedRegisterResource`, `TestFullStartupProtectedRegisterResourceWithExistingApply`, `TestExternalMetadataOrdinaryAndNoopCommit`, `TestExternalMetadataOwnerWriteCompletesAtomically` ([Project](../../../internal/repo/kaname/pg/metadata_access_label_project_api_integration_test.go), [Register](../../../cmd/kaname/full_resource_startup_protected_registration_integration_test.go), [обычные метки](../../../internal/repo/kaname/pg/metadata_external_ordinary_program_integration_test.go), [смешанная правка](../../../internal/repo/kaname/pg/metadata_external_writer_integration_test.go)) | Канонический проект и раздельные словари, старт с защищённой регистрацией, подписанное обычное/смешанное обновление внешних метаданных. | Нужны перепись всех типов из принятого каталога и живой List службы-владельца. |
| `TestRoleSelectorMoveUpdateCommitsPendingNoCopy`, `TestRoleSelectorMoveUpdatePreservesActiveSelectedPairs`, `TestRoleSelectorMoveUpdatePreservesActiveNestedProjectNoCopy`, `TestRoleSelectorMoveProjectCopyCommitsWithRole` ([API и конечный Check](../../../internal/repo/kaname/pg/role_selector_move_commit_integration_test.go), [SQL commit](../../../internal/repo/kaname/pg/role_selector_move_root_apply_integration_test.go)) | Точная маска и версия, PENDING/ACTIVE, nested project, копирование под общей записью роли. | SQL bridge проверяет этап копирования. Для сквозной приёмки нужны два процесса, все страницы и смешанная дельта для посторонней роли. |
| `TestResourceAccessLabelRequirementsBindDeltaAndScope`, `TestResourceAccessLabelRequirementsUseProjectOwnerAndExactProject`, `TestInitialAccessLabelApplyIssuesExactAndRevocableOwnerGrant` ([точные требования](../../../internal/repo/kaname/pg/access_label_resource_requirements_integration_test.go), [выдача Apply](../../../internal/repo/kaname/pg/access_label_initial_owner_apply_integration_test.go)) | Идентичность определения, область, значения, отзыв источника, отсутствие лишнего требования для неизменённого ключа и ограничение бюджета. | Эти проверки уровня БД нужно провести через обычные входы Create/Update каждого заявленного ресурса. |
| `TestAccessLabelsPredicateKeepsOrdinaryLabelsSeparate`, `TestAccessLabelsArriveInEveryNativeReadShape`, `TestNestedProtectedProjectRequiresSameAccount`, `TestListNecessaryRoots_AlternateArmsAndDirectFactAreIndependent` ([предикаты](../../../internal/repo/kaname/pg/relverdict/access_labels_predicate_integration_test.go), [List](../../../internal/repo/kaname/pg/relverdict/list_necessary_roots_integration_test.go)) | Разделение карт, native Check/batch/List/ListSubjects/Expand, вложенная область, отдельный прямой источник. | Чтение SQL и проверка построенного запроса только дополняют публичные пробы AL-01, AL-08 и AL-09. |
| `TestAccessLabelRolePreparationRechecksDefinitionAfterWait`, `TestRoleMoveCopyAuthorityChecksOnlyFinalKeysFromHeldRoots`, `TestFullMetadataRenameWaitExpiresBeforeOldAuthorityDecision`, `TestExternalMetadataOrdinaryHoldsBeforeFinalClock` ([ожидание Role](../../../internal/repo/kaname/pg/access_label_role_prepare_integration_test.go), [копирование](../../../internal/repo/kaname/pg/access_label_selector_move_copy_authority_integration_test.go), [TTL](../../../internal/repo/kaname/pg/metadata_mutation_integration_test.go), [внешний writer](../../../internal/repo/kaname/pg/metadata_external_ordinary_root_integration_test.go)) | Пересверка после блокировки определения, отказ на слишком ранние часы, истечение до решения, удержание источников внешнего объекта. | Нужен единый `decision_at` для всей попытки, проверенный для каждой отличающейся провязки и комбинации источников AL-10. |
| `TestStagedAccountCreateProtectedApplyAndGrant`, `TestFullAccountCreateProtectedApplyAndGrant`, `TestProjectCreateGen1SignedPublicInitialAccessLabels`, `TestFullProjectCreatePublicInitialAccessLabels` ([Account Gen1](../../../internal/repo/kaname/pg/account_creation_protected_gen1_integration_test.go), [Account FULL](../../../internal/repo/kaname/pg/account_creation_protected_full_integration_test.go), [Project Gen1](../../../internal/repo/kaname/pg/project_creation_gen1_integration_test.go), [Project FULL](../../../internal/repo/kaname/pg/project_creation_public_grant_integration_test.go)) | AL-11. Начальная карта Account/Project и раздельные исходы Apply и Grant в PostgreSQL. | Проба Account Gen1 вызывает подписанную команду напрямую. Штатные порт, Get и Check с другой реплики требуют сквозной пробы для каждой различающейся провязки. |
| `TestInitialClusterAccessLabelApplyGen1ExactAndRevocable`, `TestInitialClusterAccessLabelApplyFULLExactAndRevocable`, `TestUserMetadataGen1SignedOperations`, `TestProjectCreateGen1SignedPublicInitialAccessLabels`, `TestInitialAccessLabelApplyIssuesExactAndRevocableOwnerGrant` ([кластер](../../../internal/repo/kaname/pg/access_label_initial_cluster_apply_integration_test.go), [User Gen1](../../../internal/repo/kaname/pg/user_metadata_gen1_integration_test.go), [Project Gen1](../../../internal/repo/kaname/pg/project_creation_gen1_integration_test.go), [FULL project scope](../../../internal/repo/kaname/pg/access_label_initial_owner_apply_integration_test.go)) | AL-12. Выдача владельцем установки на точное определение и повтор. Кластерная проба FULL имеет canonical и published. Аккаунтные определения User и Project в Gen1 проверяются в prepared и active. Есть проектная область в FULL canonical. | Нужна проверка CLI на чистой установке, включая аккаунтную и проектную выдачу в FULL published и доставленные определения Registry. |
| `TestUserMetadataSignedProtectedOperationCommit/signed_operation_update_triggers_must_match` ([состав защитных триггеров](../../../internal/repo/kaname/pg/user_metadata_protected_commit_integration_test.go)) | AL-13. Валидатор проверяет состав, предикаты и тела триггеров. Есть отрицательные контроли дрейфа и запрет EXECUTE для runtime. | Общая проба должна завершить обе операции, включая ResetSecondFactor по штатному входу, и подтвердить их независимые результаты на одном профиле. |
| `TestAccessLabelsTwoNativeReplicas`, `TestAccessLabelsTwoNativeReplicasLarge`, `TestAccessLabelsNestedTwoNativeReplicas` и `TestAccessLabelsNestedTwoNativeReplicasLarge` ([Account](../../../cmd/kaname/access_label_two_replica_native_test.go), [Registry](../../../cmd/kaname/access_label_nested_native_test.go)) | Прямой Account и вложенный Registry, один или максимальное число субъектов, живые TLS процессы и удержанное поколение. Читаются Account.List и Registry ListSubjects. | Эти тесты требуют `KANAME_ACCESS_LABEL_REPLICA_ACCEPTANCE=1` и закреплённых `KANAME_RID_*` артефактов. Паритет по остальным режимам и типам, List служб-владельцев и обмен процессами требуют своих наблюдений. |

При переводе черновика в приёмку приложить матрицу `действующий режим × операция × тип × читающая
поверхность` из авторитетного каталога. Для каждого прогона сохранить точный SHA кандидата, хеши
бинарников, модель/каталог, профиль процесса и контракт БД, команды с подстановками для секретов и
машинный список выполненных, отказавших и невыполненных сценариев. Для диагностики публиковать
безопасные коды стадий и контрольные суммы. Перед публикацией проверить отсутствие bearer-токенов,
паролей, DSN и ключевого материала в квитанциях и очищенных логах. Выпуск удостоверений для
пользователей и SA проверяется по IAM-01–03. [Критерии удостоверений](signed-iam-operation-admission.md)

Отсутствующий writer, ошибку создания мира и пропущенную пробу записывать как пробел. Для общего
DoD #1043 нужен также результат переписи `internal/authzmap` с
фактическими N/M, находками с координатами для неизвестного глагола и неизвестной декларации,
отказом на пустом обходе и успешным законным близнецом. Опорные тесты
`TestCatalogGrantDeclarationsCoverOwnCatalog`, `TestCatalogGrantDeclarationDecision` и
`TestCatalogGrantWithdrawalsJoinProduction`.
[Гейт каталога](../../../internal/authzmap/catalog_grant_declarations_test.go)
