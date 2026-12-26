<!-- Copyright (c) PRO-Robotech; SPDX-License-Identifier: AGPL-3.0-or-later -->

# Р4. Федерация рабочих нагрузок в Kaname

**Статус — проект для обсуждения и реализации.** Обновлено 18 декабря 2026 года. Описанные ниже API, параметры и целевые показатели относятся к проекту. Проверенные базовые ревизии — [Kaname 6d22ecaf](https://github.com/PRO-Robotech/kaname/tree/6d22ecaf74f0ac15e9ccb46d7b92f0a8dd8f95f7), [Kachō 41d7edad](https://github.com/PRO-Robotech/kacho/tree/41d7edad9b9f5a65e8a77135b13d0d986999ce22) и [Iori 043830e5](https://github.com/PRO-Robotech/iori/tree/043830e5c8c6118d33e7263c0dc7e4564f0f9a82).

**Результат для клиента.** Владелец аккаунта один раз подключает доверенный источник. Для каждой нагрузки с доступом администратор привязывает точное имя у этого источника к выбранному сервисному аккаунту Kaname. Ключи провайдера хранятся централизованно. Каталог Kubernetes ServiceAccount не импортируется. Действующие права и проверки сохраняются.

## Документы и задачи

| Документ | Основные решения | Задача | Эпик |
|---|---|---|---|
| [01. Внешние издатели аккаунта](01-account-issuers.md) | Общий ресурс `IdentityProvider` (`WORKLOAD` / `HUMAN_LOGIN`), `transportTrust`, совместимость `Account.Get`/`Account.Update`, отделение владельца доверия от владельца SA | [kaname#1187](https://github.com/PRO-Robotech/kaname/issues/1187) | [kaname#1185](https://github.com/PRO-Robotech/kaname/issues/1185) |
| [02. Ссылки на внешних субъектов](02-subject-bindings.md) | SAKey.Issue/List/Revoke, полный Grant, ограничения PostgreSQL и квоты | [kaname#1188](https://github.com/PRO-Robotech/kaname/issues/1188) | [kaname#1185](https://github.com/PRO-Robotech/kaname/issues/1185) |
| [03. Источники и ротация ключей](03-key-rotation.md) | Управляемая доставка, OIDC JWKS, закреплённые ключи, плановая и аварийная смена | [kaname#1189](https://github.com/PRO-Robotech/kaname/issues/1189) | [kaname#1185](https://github.com/PRO-Robotech/kaname/issues/1185) |
| [04. Обмен токенов по RFC 8693](04-token-exchange.md) | Протокол, выбор провайдера и адресата, срок, повторный обмен | [kaname#1190](https://github.com/PRO-Robotech/kaname/issues/1190) | [kaname#1186](https://github.com/PRO-Robotech/kaname/issues/1186) |
| [05. Сквозной отзыв и аудит](05-revocation-audit.md) | Действующие токены, соединения, измерение прекращения доступа и доставка событий | [kaname#1191](https://github.com/PRO-Robotech/kaname/issues/1191) | [kaname#1186](https://github.com/PRO-Robotech/kaname/issues/1186) |
| [06. Kubernetes и Iori](06-kubernetes-iori.md) | Точное имя, проверка UID, подготовка приложения, отдельная проекция | [iori#2](https://github.com/PRO-Robotech/iori/issues/2) | [kacho#3364](https://github.com/PRO-Robotech/kacho/issues/3364) |
| [07. CI, Terraform и консоль](07-ci-terraform.md) | Профили GitHub Actions и GitLab, SDK, вход без сохранённого секрета | [kacho#3365](https://github.com/PRO-Robotech/kacho/issues/3365) | [kacho#3364](https://github.com/PRO-Robotech/kacho/issues/3364) |
| [08. Миграция и приёмка](08-migration-acceptance.md) | Перенос по аккаунтам, переходное окно, возврат и 15 сценариев испытаний | [kaname#1192](https://github.com/PRO-Robotech/kaname/issues/1192) | [kacho#3364](https://github.com/PRO-Robotech/kacho/issues/3364) |

## Порядок реализации

1. **Управление доверием** · [kaname#1185](https://github.com/PRO-Robotech/kaname/issues/1185). Согласовать идентификатор провайдера и неизменяемую политику. Параллельно подготовить защищённые привязки SA и доставку открытых ключей.
2. **Выдача и прекращение доступа** · [kaname#1186](https://github.com/PRO-Robotech/kaname/issues/1186). Согласовать обмен и чтение отзыва вместе. Сначала обновить всех получателей токенов, затем разрешить выпуск для пилотных аккаунтов.
3. **Внедрение и перевод клиентов** · [kacho#3364](https://github.com/PRO-Robotech/kacho/issues/3364). На этапе проектирования можно собирать перечень зависимостей и готовить клиентов. Пилот требует готовой цепочки доверия, выдачи и отзыва. После пилота переводить аккаунты по одному с подтверждением оператора.

```mermaid
flowchart TD
  A["01 · Издатель и политика"] --> B["02 · Привязка к SA"]
  A --> C["03 · Ключи и ротация"]
  B --> D["04 · Контракт обмена"]
  C --> D
  B --> E["05 · Отзыв и аудит"]
  C --> E
  D --> F["Готовность всех получателей"]
  E --> F
  F --> G["06 · Kubernetes и Iori"]
  F --> H["07 · CI, Terraform и консоль"]
  G --> I["08 · Приёмка и перевод аккаунтов"]
  H --> I
```

Связанный интерфейс прежнего формата обсуждается в [kacho#3360](https://github.com/PRO-Robotech/kacho/issues/3360). Он нужен для совместимости с существующими клиентами. Новая форма предлагает выбрать готового издателя и указать точное имя без копирования ключей.

## Пример

```mermaid
flowchart LR
  subgraph A["Аккаунт A"]
    P["Внешний издатель prod · ключи K1,K2"]
    B1["точный sub payments/backend"]
    B2["точный sub payments/report"]
    B3["точный sub monitoring/metrics"]
    S1["SA Kaname · payments-reader"]
    S2["SA Kaname · metrics-writer"]
    P --> B1 --> S1
    P --> B2 --> S1
    P --> B3 --> S2
  end
  subgraph B["Аккаунт B"]
    Q["Внешний издатель prod · свой адресат"]
    C["точный sub payments/backend"]
    S3["SA Kaname · tenant-b"]
    Q --> C --> S3
  end
  S1 --> F["Существующие Check, группы и AccessBinding"]
  S2 --> F
  S3 --> F
```

**Инвариант.** Один подписанный адресат выбирает одного провайдера. Пара `(provider_id, exact_sub)` определяет максимум одну активную привязку. У провайдера и целевого SA один `account_id`. После обмена `principal_type = service_account` и `principal_id = sva_id`. Права вычисляются штатно. Внешнего субъекта нельзя передать в `Check` или добавить в группу как новый тип участника.

**Ограничение по делегированию.** В [исходном Р4](https://github.com/PRO-Robotech/kacho-workspace/blob/ec43ac2688e484de4a7b65cbc49d4c3974e2dc7d/obsidian/kacho/docs/external-subject-federation-decision.md#L488-L503) предлагался самостоятельный тип объекта прав. Здесь у издателя есть запись, API, версия, срок и жизненный цикл в слое аутентификации. Управление делится между уже существующими действиями над Account и SA. Отдельно делегировать управление только провайдером prod или дать роль «пользователь конкретного IdP» при этих ограничениях нельзя. Состав доверенных субъектов виден в пределах прав на соответствующие SA.

## Сравнение с облачными реализациями

| Критерий | AWS IAM / EKS IRSA | Google Cloud Workload Identity Federation | Yandex Cloud | Предложение для Kaname |
|---|---|---|---|---|
| Область доверия | IAM OIDC provider в AWS account | Pool в проекте, провайдеры в пуле | Федерация в каталоге, возможно несколько | Провайдер в аккаунте, любое число в границах квоты. Отдельный pool для Р4 не нужен |
| Где хранится разрешение | Trust policy целевой роли доверяет ARN провайдера и ограничивает claims | Сопоставление атрибутов и условия провайдера, далее IAM для principal/principalSet или право действовать как SA | Привязка федерации, subject и SA | Явная ссылка на IdP и точный subject в удостоверении SA. Действующую роль не редактируем |
| Выбор цели | Клиент называет RoleArn, в IRSA его обычно задаёт аннотация KSA | STS получает имя провайдера в параметре audience. При работе от SA далее запрашивается его токен | В обмене audience указывает ID целевого SA | Подписанный aud входа выбирает IdP. Сервер сам находит SA. В форме можно выбрать только разрешённый сервис-получатель |
| Идентичность после обмена | Временные credentials сессии роли | Внешний principal напрямую либо impersonation SA | IAM-токен SA | Обычный короткий access JWT Kaname для SA |
| Подключение ключей | OIDC discovery и JWKS. EKS обновляет ключ подписи раз в 7 дней | Discovery либо загруженный JWKS | URL открытых ключей в настройках федерации | Локальные снимки JWKS. Обновление вне запроса, с явно одобренным источником |
| Разделение администрирования | Регистрация IdP и доверие роли выполняются раздельно | Управление провайдером и полномочия на SA раздельны | Отдельные права на федерацию и целевой SA. Допускаются разные каталоги | Владелец управляет корнем доверия, действующий механизм выдачи удостоверения проверяет каждую цель. Межаккаунтные ссылки запрещены |
| Отзыв выданного | Для старых сессий роли есть отдельная запрещающая политика по времени | Отключение провайдера останавливает обмен, уже выданные токены продолжают давать доступ | В рассмотренном контракте нет обещания мгновенного прекращения всех старых сессий при удалении связи | Проверка актуальности всей цепочки при предъявлении. Цель p99 ≤ 5 с на управляемых путях, включая потоки |

Сравнение AWS основано на [IAM OIDC provider](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html), [привязке IRSA](https://docs.aws.amazon.com/eks/latest/userguide/associate-service-account-role.html), [STS AssumeRoleWithWebIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html), [ротации ключей EKS](https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html) и [отзыве сессий роли](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html). Для аналогии выбран IRSA с OIDC. У EKS Pod Identity другой протокол.

Для Google использованы [два режима доступа WIF](https://docs.cloud.google.com/iam/docs/workload-identity-federation), [настройка Kubernetes](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-kubernetes), [границы атрибутов и коллизии](https://docs.cloud.google.com/iam/docs/best-practices-for-using-workload-identity-federation), [параметры STS](https://docs.cloud.google.com/iam/docs/reference/sts/rest/v1/TopLevel/token) и [семантика disabled и jwksJson](https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools.providers). В GCP область имени внешнего principal задаёт pool, поэтому одинаковый `google.subject` из двух провайдеров пула требует внимания. В Р4 область имени уже ограничена конкретным провайдером.

Для Yandex Cloud проверены [область федерации, привязки и полномочия](https://yandex.cloud/ru/docs/iam/concepts/workload-identity), [форма обмена](https://yandex.cloud/ru/docs/iam/operations/wlif/setup-wlif), [создание федерации](https://yandex.cloud/ru/docs/iam/workload/oidc/workload-identity/api-ref/grpc/Federation/create) и [создание привязки](https://yandex.cloud/ru/docs/iam/workload/workload-identity/api-ref/grpc/FederatedCredential/create).

**Выбор.** Для интерфейса ближе всего Yandex Cloud. От AWS полезно взять явное согласие владельца полномочий целевой идентичности и точные проверки `aud` и `sub`. От GCP — обособленный провайдер, проверку устойчивых атрибутов CI и способ работы через локальный SA. Прямой внешний principal из GCP и изменение политик ролей AWS выходят за ограничение задачи.

## Что считать завершением

Показать вход реальных клиентов, два независимых аккаунта, плановую и аварийную ротацию, точечный отзыв уже выданных токенов и состояние открытых потоков. Проверить полный Grant при выдаче, равенство решений Check у одного SA и доставку событий после сбоя. Для каждого результата приложить ревизии, конфигурацию и измерения. Полный перечень приведён в [плане приёмки](08-migration-acceptance.md).

Решение не меняет типы принципалов, группы, ролевую модель и AccessBinding. Оно не включает корпоративный вход человека, SCIM, проектирование новых ролей или прямые разрешения внешним субъектам.
