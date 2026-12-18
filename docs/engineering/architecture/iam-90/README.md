<!-- Copyright (c) PRO-Robotech; SPDX-License-Identifier: AGPL-3.0-or-later -->

# Kaname IAM 90/100. Архитектура и порядок реализации

**Статус — проект программы, 18 декабря 2026 года.** Цель — довести функциональную оценку с 54 до 90 и оценку безопасности с 67 до 90. Начальные значения получены по контрактам и исходникам. Достижение целевых уровней подтверждается результатами испытаний по [методике E10](E10.md) на согласованных ревизиях.

**С чего начать.** Согласовать границу аккаунта в E04, идентификаторы и момент фиксации изменений в E03, обязательные события E05 и правила измерения E10. Их контракты нужны остальным компонентам. Одновременно можно готовить сценарии двух независимых IdP, самостоятельной установки и восстановления.

## Эпики и рабочие документы

| Документ | Приоритет | Эпик | Дочерние задачи по порядку работ |
|---|---|---|---|
| [E01 · Корпоративный вход по OIDC и SAML, MFA и повторное подтверждение личности](E01.md) | P0 | [kaname#1194](https://github.com/PRO-Robotech/kaname/issues/1194) | [kaname#1203](https://github.com/PRO-Robotech/kaname/issues/1203) · [kaname#1204](https://github.com/PRO-Robotech/kaname/issues/1204) · [kaname#1205](https://github.com/PRO-Robotech/kaname/issues/1205) |
| [E02 · SCIM 2.0 и жизненный цикл пользователей и групп в аккаунте](E02.md) | P0 | [kaname#1195](https://github.com/PRO-Robotech/kaname/issues/1195) | [kaname#1206](https://github.com/PRO-Robotech/kaname/issues/1206) · [kaname#1208](https://github.com/PRO-Robotech/kaname/issues/1208) · [kaname#1207](https://github.com/PRO-Robotech/kaname/issues/1207) |
| [E03 · Сквозной отзыв сеансов, удостоверений и прав доступа](E03.md) | P0 | [kaname#1196](https://github.com/PRO-Robotech/kaname/issues/1196) | [kaname#1209](https://github.com/PRO-Robotech/kaname/issues/1209) · [kacho#3366](https://github.com/PRO-Robotech/kacho/issues/3366) · [kaname#1211](https://github.com/PRO-Robotech/kaname/issues/1211) |
| [E04 · Изоляция аккаунтов и контроль административных операций](E04.md) | P0 | [kaname#1197](https://github.com/PRO-Robotech/kaname/issues/1197) | [kaname#1210](https://github.com/PRO-Robotech/kaname/issues/1210) · [kaname#1212](https://github.com/PRO-Robotech/kaname/issues/1212) · [kaname#1214](https://github.com/PRO-Robotech/kaname/issues/1214) |
| [E05 · Аудит IAM, подтверждаемая доставка в SIEM и обнаружение аномалий](E05.md) | P0 | [kaname#1199](https://github.com/PRO-Robotech/kaname/issues/1199) | [kaname#1217](https://github.com/PRO-Robotech/kaname/issues/1217) · [kaname#1219](https://github.com/PRO-Robotech/kaname/issues/1219) · [kaname#1221](https://github.com/PRO-Robotech/kaname/issues/1221) |
| [E06 · Объяснение решений, симуляция изменений и анализ эффективного доступа](E06.md) | P1 | [kaname#1198](https://github.com/PRO-Robotech/kaname/issues/1198) | [kaname#1213](https://github.com/PRO-Robotech/kaname/issues/1213) · [kaname#1215](https://github.com/PRO-Robotech/kaname/issues/1215) · [kaname#1216](https://github.com/PRO-Robotech/kaname/issues/1216) |
| [E07 · Временный доступ, независимое одобрение и пересмотр привилегий](E07.md) | P1 · отложен | [kaname#1201](https://github.com/PRO-Robotech/kaname/issues/1201) | [kaname#1218](https://github.com/PRO-Robotech/kaname/issues/1218) · [kaname#1222](https://github.com/PRO-Robotech/kaname/issues/1222) · [kaname#1220](https://github.com/PRO-Robotech/kaname/issues/1220) |
| [E08 · Самостоятельная установка IAM, консоль администратора и Terraform](E08.md) | P1 | [kaname#1200](https://github.com/PRO-Robotech/kaname/issues/1200) | [kaname#1223](https://github.com/PRO-Robotech/kaname/issues/1223) · [kaname#1224](https://github.com/PRO-Robotech/kaname/issues/1224) · [kacho#3367](https://github.com/PRO-Robotech/kacho/issues/3367) |
| [E09 · Отказоустойчивость, восстановление IAM и проверяемая цепочка поставки](E09.md) | P1 | [kaname#1202](https://github.com/PRO-Robotech/kaname/issues/1202) | [kaname#1225](https://github.com/PRO-Robotech/kaname/issues/1225) · [kaname#1226](https://github.com/PRO-Robotech/kaname/issues/1226) · [kaname#1227](https://github.com/PRO-Robotech/kaname/issues/1227) |
| [E10 · Доказательная оценка IAM и приёмка цели 90/100 по обеим шкалам](E10.md) | P0 | [kaname#1193](https://github.com/PRO-Robotech/kaname/issues/1193) | [kaname#1229](https://github.com/PRO-Robotech/kaname/issues/1229) · [kaname#1228](https://github.com/PRO-Robotech/kaname/issues/1228) · [kaname#1230](https://github.com/PRO-Robotech/kaname/issues/1230) |

[Координация и приёмка программы](https://github.com/PRO-Robotech/kaname/issues/1193) · [Версионированная матрица](scorecard.json) · [Проверка двух шкал](E10.md#e10-1)

## Границы архитектуры

1. **Ролевая модель фиксирована.** Сохраняются типы принципалов и объектов авторизации, отношения, роли, глаголы, группы и семантика AccessBinding. Новые сущности конфигурации, доказательств и процессов используют действующие полномочия. При отсутствии достаточного полномочия операция недоступна. Расширение роли или создание нового типа ресурса прав выходит за рамки программы.
2. **Идентичность и участие в аккаунте разделены.** Доверенный внешний IdP подтверждает личность. Участие в аккаунте определяет доступность данного контекста. Права на ресурс вычисляет штатный решатель. Названия групп, роли и произвольные атрибуты внешнего JWT сами по себе прав не дают.
3. **Существующие механизмы выдачи сохраняются.** Обычная выдача, автоматическое управление группой и срочная выдача после одобрения проверяют фактический эффект и полномочия инициатора. Предпросмотр и одобрение не заменяют проверку при записи.
4. **Граница прекращения доступа измеряется на потребителе.** Принимающие компоненты учитывают действительность удостоверения, аккаунта и членства, а затем текущее право на действие. Состояние потока проверяется после открытия. Автономно действующие артефакты получают отдельные условия.
5. **Обязательное событие связано с результатом операции.** Версия, идентификатор субъекта, область, результат и корреляция достаточны для сверки. Передача в SIEM и обработка получателем проверяются отдельно.

## Последовательность поставки

```mermaid
flowchart TD
  T["E10 · Методика и исходные измерения"] --> A["E04 · Границы аккаунта"]
  T --> B["E03 · Отзыв"]
  T --> C["E05 · Аудит"]
  A --> D["E01 · Вход сотрудника"]
  D --> E["E02 · Жизненный цикл"]
  B --> E
  C --> F["E06 · Анализ доступа"]
  A --> F
  F --> G["E07 · Временный доступ, после решения"]
  D --> H["E08 · Установка и управление"]
  R["Р4 · Федерация нагрузок"] --> H
  B --> I["E09 · Отказ и восстановление"]
  C --> I
  E --> Q["E10 · Итоговая приёмка"]
  G --> Q
  H --> Q
  I --> Q
  R --> Q
```

Стрелки показывают зависимости результатов. Подготовку тестовых данных и интерфейсов можно вести параллельно. E10 применяется в двух точках — перед началом работ и после сборки поставки.

| Этап | Что согласовать | Условие перехода |
|---|---|---|
| 1. Основание | E03, E04, E05 и E10 | Известны границы полномочий, источники истины, события, потребители и критерии измерения. Есть неизменяемый исходный набор проверок |
| 2. Корпоративные клиенты | E01, E02, E06 и интеграция Р4 | Сотрудник входит в два аккаунта. Отключение в одном прекращает доступ только там, причина и результат видны в аудите. Прогноз изменения совпадает с фактом |
| 3. Поставка | E08, E09 и испытания всех принимающих компонентов | Чистая установка, настройка приложения и автоматизации, обновление, отказ и восстановление проверены на заявленных профилях |
| 4. Управление временным доступом | E07 по подтверждённому продуктовому решению | Проведён цикл запроса, независимого решения, истечения и пересмотра. При сохранении отложенного статуса F4 остаётся на подтверждённом уровне |
| 5. Приёмка | E10 и все поставляемые компоненты | У обеих осей есть доказуемое значение, перечислены пропуски. Цель требует ≥ 90 по каждой оси и прохождения обязательных сценариев |

## Связь с федерацией рабочих нагрузок

[Принятый состав Р4](https://github.com/PRO-Robotech/kaname/blob/f7dea72d3dc59590a2dfdca802c40e062686b40d/docs/engineering/architecture/workload-federation/README.md) остаётся отдельным направлением. Состояние реализации проверяется по связанным задачам. Программа сохраняет его границы.

| Существующий эпик | Что переиспользуем | Что уточняет программа |
|---|---|---|
| [Kaname #1185](https://github.com/PRO-Robotech/kaname/issues/1185) | Доверие к источнику, точный внешний субъект SA, контролируемая ротация | E01 разделяет корпоративный вход человека и вход рабочей нагрузки. Общие принципы ротации не дают взаимозаменяемости токенов |
| [Kaname #1186](https://github.com/PRO-Robotech/kaname/issues/1186) | Получение токена, происхождение, отзыв и события Р4 | E03 и E05 определяют правила всех удостоверений, потребителей и обязательный аудит |
| [Kachō #3364](https://github.com/PRO-Robotech/kacho/issues/3364) | Kubernetes, Iori, CI, Terraform, подключение IdP и переход со старого формата | E08 расширяет эксплуатацию до полного сценария установки. E09 проверяет восстановление состояния доверия |

## Условия достижения 90 по каждой оси

В функциональной оценке прирост распределяется по шести категориям — анализ доступа +4, корпоративный вход +8, жизненный цикл +6, JIT и пересмотр +6, рабочие нагрузки +6, консоль и IaC +6. Без реализации [отложенного E07](E07.md) при остальных целевых уровнях получается **84/100**. [Решение владельца по #1063](https://github.com/PRO-Robotech/kaname/issues/1063#issuecomment-7649912372) остаётся в силе.

По безопасности целевые изменения составляют +4 за контекст и MFA, +4 за отзыв, +3 за изоляцию, +9 за аудит и обнаружение аномалий, +3 за отказоустойчивость. Для токенов и ключей требуется сохранить подтверждённый уровень 4/5. Все прибавки условны до прохождения критериев. E10 не добавляет баллов.

## Указатель работ

### E01 · Корпоративный вход по OIDC и SAML, MFA и повторное подтверждение личности

- [E01.1 · Доверие к IdP и привязка личности](E01.md#e01-1) — [kaname#1203](https://github.com/PRO-Robotech/kaname/issues/1203)
- [E01.2 · Вход по OIDC и SAML](E01.md#e01-2) — [kaname#1204](https://github.com/PRO-Robotech/kaname/issues/1204)
- [E01.3 · Федеративный MFA, step-up и отзыв](E01.md#e01-3) — [kaname#1205](https://github.com/PRO-Robotech/kaname/issues/1205)

### E02 · SCIM 2.0 и жизненный цикл пользователей и групп в аккаунте

- [E02.1 · SCIM Users и подключение к аккаунту](E02.md#e02-1) — [kaname#1206](https://github.com/PRO-Robotech/kaname/issues/1206)
- [E02.2 · SCIM Groups и управляемые членства](E02.md#e02-2) — [kaname#1208](https://github.com/PRO-Robotech/kaname/issues/1208)
- [E02.3 · Отключение пользователя и сверка каталога](E02.md#e02-3) — [kaname#1207](https://github.com/PRO-Robotech/kaname/issues/1207)

### E03 · Сквозной отзыв сеансов, удостоверений и прав доступа

- [E03.1 · Фиксация отзыва сеансов, семейств и ключей](E03.md#e03-1) — [kaname#1209](https://github.com/PRO-Robotech/kaname/issues/1209)
- [E03.2 · Доставка изменений до API, gateway и активных потоков](E03.md#e03-2) — [kacho#3366](https://github.com/PRO-Robotech/kacho/issues/3366)
- [E03.3 · Реестр получателей и измерение p99 прекращения доступа](E03.md#e03-3) — [kaname#1211](https://github.com/PRO-Robotech/kaname/issues/1211)

### E04 · Изоляция аккаунтов и контроль административных операций

- [E04.1 · Изоляция чтения и изменений по аккаунту и проекту](E04.md#e04-1) — [kaname#1210](https://github.com/PRO-Robotech/kaname/issues/1210)
- [E04.2 · Блокировка членства, аккаунта и глобальной личности](E04.md#e04-2) — [kaname#1212](https://github.com/PRO-Robotech/kaname/issues/1212)
- [E04.3 · Повторная проверка полномочий административных операций](E04.md#e04-3) — [kaname#1214](https://github.com/PRO-Robotech/kaname/issues/1214)

### E05 · Аудит IAM, подтверждаемая доставка в SIEM и обнаружение аномалий

- [E05.1 · Версия события и атомарная запись аудита IAM](E05.md#e05-1) — [kaname#1217](https://github.com/PRO-Robotech/kaname/issues/1217)
- [E05.2 · Подтверждаемая доставка в SIEM и сверка целостности](E05.md#e05-2) — [kaname#1219](https://github.com/PRO-Robotech/kaname/issues/1219)
- [E05.3 · Обнаружение аномалий и проверка реагирования](E05.md#e05-3) — [kaname#1221](https://github.com/PRO-Robotech/kaname/issues/1221)

### E06 · Объяснение решений, симуляция изменений и анализ эффективного доступа

- [E06.1 · Объяснение решения Check и источников доступа](E06.md#e06-1) — [kaname#1213](https://github.com/PRO-Robotech/kaname/issues/1213)
- [E06.2 · Симуляция изменений на изолированном снимке](E06.md#e06-2) — [kaname#1215](https://github.com/PRO-Robotech/kaname/issues/1215)
- [E06.3 · Поиск и разбор избыточного доступа](E06.md#e06-3) — [kaname#1216](https://github.com/PRO-Robotech/kaname/issues/1216)

### E07 · Временный доступ, независимое одобрение и пересмотр привилегий

- [E07.1 · Каталог временного доступа и запрос](E07.md#e07-1) — [kaname#1218](https://github.com/PRO-Robotech/kaname/issues/1218)
- [E07.2 · Независимое одобрение и срочная выдача](E07.md#e07-2) — [kaname#1222](https://github.com/PRO-Robotech/kaname/issues/1222)
- [E07.3 · Периодический пересмотр доступа](E07.md#e07-3) — [kaname#1220](https://github.com/PRO-Robotech/kaname/issues/1220)

### E08 · Самостоятельная установка IAM, консоль администратора и Terraform

- [E08.1 · Установка и первый вход владельца](E08.md#e08-1) — [kaname#1223](https://github.com/PRO-Robotech/kaname/issues/1223)
- [E08.2 · Подключение корпоративного IdP и приложения](E08.md#e08-2) — [kaname#1224](https://github.com/PRO-Robotech/kaname/issues/1224)
- [E08.3 · Консоль и декларативное управление через Terraform](E08.md#e08-3) — [kacho#3367](https://github.com/PRO-Robotech/kacho/issues/3367)

### E09 · Отказоустойчивость, восстановление IAM и проверяемая цепочка поставки

- [E09.1 · Высокая доступность и эксплуатационные показатели](E09.md#e09-1) — [kaname#1225](https://github.com/PRO-Robotech/kaname/issues/1225)
- [E09.2 · Восстановление базы, ключей и связей](E09.md#e09-2) — [kaname#1226](https://github.com/PRO-Robotech/kaname/issues/1226)
- [E09.3 · Проверяемые релизы и совместимое обновление](E09.md#e09-3) — [kaname#1227](https://github.com/PRO-Robotech/kaname/issues/1227)

### E10 · Доказательная оценка IAM и приёмка цели 90/100 по обеим шкалам

- [E10.1 · Зафиксировать методику и воспроизводимый расчёт двух шкал](E10.md#e10-1) — [kaname#1229](https://github.com/PRO-Robotech/kaname/issues/1229)
- [E10.2 · Собирать доказательства по ревизиям и контролировать границы модели](E10.md#e10-2) — [kaname#1228](https://github.com/PRO-Robotech/kaname/issues/1228)
- [E10.3 · Проводить сквозную приёмку и публиковать решение о готовности](E10.md#e10-3) — [kaname#1230](https://github.com/PRO-Robotech/kaname/issues/1230)

## Точка отсчёта

Для проверки архитектуры использованы [Kaname 6d22ecaf](https://github.com/PRO-Robotech/kaname/tree/6d22ecaf74f0ac15e9ccb46d7b92f0a8dd8f95f7), [Kachō 41d7edad](https://github.com/PRO-Robotech/kacho/tree/41d7edad9b9f5a65e8a77135b13d0d986999ce22) и [Iori 043830e5](https://github.com/PRO-Robotech/iori/tree/043830e5c8c6118d33e7263c0dc7e4564f0f9a82). Проверки конкретной поставки должны отражать фактически собранные версии.

Для сравнения функций полезны [корпоративная синхронизация AWS IAM Identity Center](https://docs.aws.amazon.com/singlesignon/latest/userguide/provision-automatically.html), [AWS IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html), [Google Policy Simulator](https://docs.cloud.google.com/policy-intelligence/docs/iam-simulator-overview), [Google Privileged Access Manager](https://docs.cloud.google.com/iam/docs/pam-overview) и [федерации сервисных аккаунтов Yandex Cloud](https://yandex.cloud/ru/docs/iam/concepts/workload-identity). В Kaname выбран вариант с действующими принципалами и проверками полномочий.
