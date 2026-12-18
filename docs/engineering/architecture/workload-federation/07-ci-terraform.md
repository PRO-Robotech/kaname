<!-- Copyright (c) PRO-Robotech; SPDX-License-Identifier: AGPL-3.0-or-later -->

# Р4. GitHub Actions, GitLab CI, Terraform и клиентские настройки

[Оглавление](README.md) · [Эпик kacho#3364](https://github.com/PRO-Robotech/kacho/issues/3364) · [Задача kacho#3365](https://github.com/PRO-Robotech/kacho/issues/3365)

**Статус — предложение к реализации.** Параметры Terraform и интерфейсы SDK ниже проектные. Поддержка каждого источника подтверждается на реальных заданиях и целевой установке Kachō.

Задание запрашивает краткоживущий JWT у своей платформы, обменивает его через `POST /iam/v1/token` по RFC 8693 и предъявляет access token целевому сервису.
Провайдер и точный внешний `sub` указывают одну ссылку на существующий SA того же аккаунта. Результат имеет обычный principal сервисного аккаунта.
Права вычисляются через `Check`, группы и `AccessBinding`. [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html#section-2) · [Модель прав SA](https://github.com/PRO-Robotech/kaname/blob/6d22ecaf74f0ac15e9ccb46d7b92f0a8dd8f95f7/proto/kaname/cloud/iam/v1/fga_model.fga#L858-L913)

## Профили внешних токенов

Kaname проверяет зарегистрированный `iss`, подпись ключом из утверждённого набора по `kid`, единственный `aud` со значением `assertionAudience`, точный `sub`, время и предел срока исходного JWT.
Требуемые поля профиля образуют набор типизированных условий равенства. Для выпуска должны пройти все условия. Отсутствующий claim и несовпадение типа дают отказ.
Сервис назначения задаётся отдельно в поле `audience` формы и должен быть разрешён установкой и ссылкой.

| Источник | Условия профиля сверх базовых | Как получить JWT |
|---|---|---|
| GitHub Actions | Точные `repository_owner_id` и `repository_id`, зафиксированный `ref` либо `environment`. Для reusable workflow требуется точный `job_workflow_ref`. У production-профиля явно заданы разрешённые события и защита среды. | В нужном job выставить `permissions.id-token: write`. Доверенный шаг получает токен через `getIDToken(assertionAudience)`. [GitHub OIDC](https://docs.github.com/en/actions/reference/security/oidc) |
| GitLab CI | Точные `job_project_id`, `ref`, `ref_type`. Production требует разрешённый `pipeline_source` и защищённый ref с `ref_protected` равным `"true"` для строкового профиля. | Настроить `id_tokens.<name>.aud`. Отдельный явно выбранный профиль для старых установок проверяет `project_id` и допускает только согласованные типы pipeline с проверенной семантикой ID. [GitLab ID tokens](https://docs.gitlab.com/ci/secrets/id_token_authentication/) |
| HCP Terraform | Точные `terraform_organization_id`, `terraform_workspace_id`, `sub` и `terraform_run_phase`. Для `plan` и `apply` — разные ссылки и SA с правами соответствующей фазы. | Задать `TFC_WORKLOAD_IDENTITY_AUDIENCE` в workspace и передать токен текущей фазы провайдеру через хук агента. [Claims HCP Terraform](https://developer.hashicorp.com/terraform/cloud-docs/dynamic-provider-credentials/workload-identity-tokens) |
| Terraform CLI в Kubernetes или CI | Условия фактического издателя, например Kubernetes ServiceAccount или GitLab CI. | Передать путь к проекции либо временный файл текущего задания. Terraform читает файл при обновлении. [Проекции Kubernetes](https://kubernetes.io/docs/concepts/storage/projected-volumes/#serviceaccounttoken) |

Для GitHub сохраняется точный `sub`, реально выпускаемый при выбранных настройках организации, репозитория и окружения. [GitHub subject и workflow](https://docs.github.com/en/actions/reference/security/oidc#example-subject-claims)

Для GitLab запрещён автоматический переход с `job_project_id` на `project_id`. В merge request `project_id` может описывать проект-источник.
Production-профиль ограничивает источник задания проверенным сценарием, включая отказ для форков и непредусмотренных MR. [Поля GitLab](https://docs.gitlab.com/ci/secrets/id_token_authentication/#token-payload)

В HCP Terraform `pre-plan` и `pre-apply` на агенте получают `TFC_WORKLOAD_IDENTITY_TOKEN` своей фазы и помещают его во временный файл с доступом только исполнителя.
В `$TFC_AGENT_ENV` добавляется только путь `KACHO_SUBJECT_TOKEN_FILE` для текущей фазы. Файл удаляется при завершении фазы. Поддержка этого профиля зависит от доступности хуков агента. [Доставка токена в хук](https://developer.hashicorp.com/terraform/cloud-docs/dynamic-provider-credentials/manual-generation) · [Переменные для фазы](https://developer.hashicorp.com/terraform/cloud-docs/agents/hooks#setting-terraform-environment-variables)

Предельный срок входного JWT надо согласовать с таймаутом job GitLab или фазы HCP Terraform. Слишком долгий JWT даёт отказ с диагностикой в авторизованном аудите. [Срок токена GitLab](https://docs.gitlab.com/ci/secrets/id_token_authentication/#token-payload) · [Срок токена HCP Terraform](https://developer.hashicorp.com/terraform/cloud-docs/dynamic-provider-credentials/workload-identity-tokens#standard-claims)

## Обновляемый клиент и SDK

1. SDK объединяет протокол обмена, проверку TLS, сроки запроса и передачу Bearer в клиент сервиса. Адаптер источника перечитывает файл или снова запрашивает JWT у платформы, если это позволяет её API. Профиль задаёт доверенный HTTPS адрес обмена и целевой сервис. Удостоверение передаётся только доверенному адресату, перенаправление на другой origin отклоняется.
2. SDK хранит результат в памяти, раздельно для настроенного источника, адреса обмена и целевого сервиса. Один запрос обновляет его для параллельных вызовов. Обновление начинается до `expires_in` с небольшим разбросом. Повтор разрешён в пределах бюджета и срока исходного JWT. При `429` учитывается `Retry-After`.
3. Просроченный источник или необходимый повторный выпуск без свежего JWT останавливает вызов. `invalid_request` и `invalid_target` завершают обмен отказом. При подтверждённом отказе аутентификации кэшированный токен удаляется. Повтор исходной операции после обновления разрешён только для безопасной операции или запроса с тем же действующим ключом идемпотентности.
4. Провайдер Terraform получает токен на каждый вызов через общий клиент. Срок одного вызова и бюджет опроса асинхронной операции остаются отдельными. Исходный JWT, access token и материал подписи исключаются из plan, state, вывода, артефактов и диагностики. [Один транспорт Terraform Kachō](https://github.com/PRO-Robotech/kacho/blob/41d7edad9b9f5a65e8a77135b13d0d986999ce22/terraform/internal/client/client.go#L77-L145)

### Пример подключения GitLab CI к Terraform

В Kaname подготовлен `wip-example-ci` с точным `sub` задания и указанием разрешённого сервиса `https://access.example.invalid`. Runner передаёт провайдеру только путь к временному файлу через предлагаемый `KACHO_SUBJECT_TOKEN_FILE`. Для Kubernetes путь к проекции можно задать напрямую полем `subject_token_file`.

```yaml
kacho-plan:
  id_tokens:
    KACHO_WORKLOAD_JWT:
      aud: https://iam.example.invalid/workload-providers/wip-example-ci
  script:
    - |
      set +x
      umask 077
      KACHO_SUBJECT_TOKEN_FILE="$(mktemp)" || exit 1
      export KACHO_SUBJECT_TOKEN_FILE
      trap 'rm -f -- "$KACHO_SUBJECT_TOKEN_FILE"' EXIT
      printf '%s' "$KACHO_WORKLOAD_JWT" > "$KACHO_SUBJECT_TOKEN_FILE" || exit 1
      unset KACHO_WORKLOAD_JWT
      terraform plan
```

```hcl
provider "kacho" {
  endpoint       = "https://api.kacho.example.invalid"
  token_endpoint = "https://api.kacho.example.invalid/iam/v1/token"
  audience       = "https://access.example.invalid"
}
```

Файл хранится в области задания с доступом только его исполнителя и за пределами cache и artifacts.
Пример предполагает, что `terraform init` выполнен, срок JWT покрывает фазу, а `CI_DEBUG_TRACE` отключён.

## Управление из Terraform и консоли Kachō

В Terraform предлагаются отдельные управляемые ресурсы для регистрации издателя и ссылочного удостоверения. Они читают версии и состояние по идентификаторам, поддерживают import, выявляют расхождения на `plan`, используют штатные условия CAS и ключ идемпотентности. Изменение корня требует интерактивного подтверждения уполномоченного человека с ACR2. Обычный CI получает уже утверждённый `providerId` и отпечаток политики. Он может менять ссылки в пределах допуска на целевой SA и полного Grant. Существующий ресурс ключей обслуживает прежнюю выдачу по её контракту. [Текущий ресурс SA key](https://github.com/PRO-Robotech/kacho/blob/41d7edad9b9f5a65e8a77135b13d0d986999ce22/terraform/internal/provider/iam_sa_key_resource.go#L29-L55)

В настройках аккаунта каталог провайдеров показывает профиль, источник ключей, адресат входного JWT, версию и отпечаток политики, статус, срок и свежесть ключей. Команды корня доверия доступны по текущему допуску Account.Update. Список связей читается в пределах полномочий по каждому SA.

В панели SA оператор выбирает провайдера, вводит точный `sub` и условия профиля, указывает целевой сервис и срок. Перед выдачей панель показывает известные ограничения и действующие права выбранного SA в пределах допуска оператора. Подтверждённый `sub` можно перенести из безопасного результата проверки конкретного запуска. Панель показывает конфигурацию источника с `assertionAudience` и отдельно параметры обмена с целевым `audience`. Действующие связи отображают статус, срок, `lastUsedAt` и действие отзыва. В шаблоны настройки попадают только идентификаторы, публичные параметры и путь к файлу. [Панель токенов SA Kachō](https://github.com/PRO-Robotech/kacho/blob/41d7edad9b9f5a65e8a77135b13d0d986999ce22/ui-future/iam/src/components/organisms/SaKeysPanel/SaKeysPanel.tsx#L12-L23)

## Переход с `KACHO_TOKEN`

Сегодня Terraform Kachō читает `token` либо `KACHO_TOKEN` и передаёт его клиенту как фиксированный Bearer. Режим Р4 выбирается явно путём `subject_token_file` или другим предусмотренным обновляемым источником. Наличие статического и динамического варианта одновременно даёт ошибку конфигурации до обращения к API. [Действующая настройка провайдера](https://github.com/PRO-Robotech/kacho/blob/41d7edad9b9f5a65e8a77135b13d0d986999ce22/terraform/internal/provider/provider.go#L55-L85)

1. Инвентаризировать jobs, workspace, плановые расписания, использованные SA и адресаты. Проверить, разделяются ли прежние удостоверения с другими заданиями.
2. Зафиксировать доверенного издателя, согласовать точные claims и минимальный набор прав SA. Подготовить изолированный запуск без статического параметра. Проверить равенство ожидаемых прав, отрицательные сценарии, обновление токена и аудит.
3. Перевести штатный job, включая следующие `plan` и `apply`, и проверить расписания по фактическим запускам. Удалить `KACHO_TOKEN` из настроек и секретов переведённых заданий. После согласования с владельцем и проверки оставшихся потребителей отозвать прежнее удостоверение.
4. Для аварийной остановки в окне параллельной работы закрыть оба действующих допуска. Восстановление согласованной конфигурации требует явного выбора профиля. Отозванные удостоверения остаются отозванными.

## Приёмочные сценарии

| Сценарий | Наблюдаемый результат |
|---|---|
| GitHub Actions с разрешённым репозиторием, ref или environment и reusable workflow | Положительный job получает свой SA. Чужой owner ID или repository ID, неверный ref, форк и другой `job_workflow_ref` отклоняются. |
| GitLab с точным ID, ref и `pipeline_source` | Разрешённый job проходит. Чужой ID, подстановка `project_id` в новом профиле, ложный `ref_protected`, слишком длинный TTL и недопустимый MR отклоняются. |
| HCP Terraform выполняет штатные `plan` и `apply` | Используются токены своих фаз и разные SA. План не разрешает мутацию. Перекрёстное использование токенов, иной workspace и запуск без токена текущей фазы дают отказ. |
| Terraform продолжает опрос операции дольше TTL первого access token | Клиент обновляет токен и завершает опрос. Одновременные вызовы делят одно обновление. Истёкший источник, отзыв, недействительный TLS и конфликт режимов останавливают операцию без подстановки старого токена. |
| Импорт, расхождение и отзыв связи | `plan` показывает изменения без записи. Неавторизованный `apply` отклоняется. UI показывает актуальный статус и отказывает в чтении чужих связей. |
| Миграция задания и проверка следов | Новый job проходит без `KACHO_TOKEN`, отозванный путь закрыт. В state, сохранённом plan, логе с диагностикой и артефактах проверено отсутствие исходного JWT и токена Kaname. |

## Границы первой версии

Критерии профиля задают, кто может войти как SA. Решения о доступе к ресурсам принимают существующие проверки IAM.
Подключение требует издателя с настраиваемым одиночным `aud` и подтверждённым способом получить токен в выбранном окружении.
Источник с фиксированным JWT обслуживает работу только в пределах его срока. Длительные задания требуют свежего JWT от платформы или другого подтверждённого профиля исполнения.
