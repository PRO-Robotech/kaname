# Федерация рабочих нагрузок Р4: реестр внешних издателей, привязки `PROVIDER_REF`, обмен RFC 8693, сквозной отзыв и аудит

Приёмка [PRO-Robotech/kaname#1185](https://github.com/PRO-Robotech/kaname/issues/1185) и [PRO-Robotech/kaname#1186](https://github.com/PRO-Robotech/kaname/issues/1186).
Документ фиксирует контракт и условия приёмки первой промышленной поставки федерации рабочих нагрузок Р4 в контуре **только Kaname** (по обновлённым DoD от 2026-12-23 запуск и изменения `kacho` не требуются). Результаты практического прогона и решение о включении по установке фиксируются отдельно в [PRO-Robotech/kaname#1193](https://github.com/PRO-Robotech/kaname/issues/1193).

## Граница поставки и архитектура

Основание — спецификации `docs/engineering/architecture/workload-federation/` (`README.md`, `01-account-issuers.md` .. `08-migration-acceptance.md`).

- Р4 удостоверяет внешнюю рабочую нагрузку как существующий сервисный аккаунт (`service_account`) Kaname без постоянных клиентских секретов.
- Полномочия нагрузки определяются исключительно действующими ролями, группами и `AccessBinding` этого сервисного аккаунта через штатный `Check`. Внешние JWT claims и Kubernetes RBAC прав в Kaname не выдают.
- Новые типы принципалов и ролей не вводятся. Делегирование от имени пользователя (`actor_token` / OBO, `PRO-Robotech/kaname#1237`) находится за границей Р4.
- Профили Iori controller/admission, внешних CI (GitHub Actions, GitLab CI), HCP Terraform и 24-часового внешнего SIEM soak-теста принимаются отдельно в рамках полного профиля `PRO-Robotech/kaname#1193`.

## Схема данных и инварианты PostgreSQL

Схема Р4 вводится миграциями:
- `20261224140000_workload_federation_r4_p0.sql` — реестр `kaname.external_issuers`, неизменяемые политики `kaname.external_issuer_policies`, ключи и локальные снимки `kaname.external_issuer_keys`, `kaname.external_issuer_keyset_snapshots`, `kaname.external_issuer_keyset_snapshot_keys`, аварийные запреты `kaname.external_issuer_key_revocations`, ссылочные привязки `kaname.federated_subject_bindings`, барьеры переназначения `kaname.federation_subject_fences`, курсорный журнал `kaname.federation_invalidation_events` и столбец `trust_format` в `kaname.service_account_oauth_clients`.
- `20261224140100_workload_federation_r4_wave3.sql` — ужесточение `trust_format NOT NULL DEFAULT 'INLINE'`, поддержка `INLINE` и `PROVIDER_REF` (включая атомарную замену `replaces_key_id`) в защищённом SQL-писателе `authority_sa_key_issue_*_v1`, таблица подтверждений `kaname.iori_workload_enrollments` и триггер `federation_invalidation_on_sa_disable` на `kaname.service_accounts`.
- `20261224140200_workload_federation_r4_wave4.sql` — строгая проверка готовности политики (`state = 'ACTIVE'`, `active_generation >= 1`, действующий подтверждённый снимок ключей) в `authority_sa_key_issue_prewait_v1`, таблица идемпотентности команд издателя `kaname.external_issuer_command_idempotency` и таблица раздельных квитанций доставки аудита `kaname.audit_outbox_sink_deliveries`.

### Ключевые инварианты схемы

1. **Изоляция аккаунтов:** издатель принадлежит одному `account_id` и получает глобально уникальный серверный `assertion_audience`. Два аккаунта могут доверять одинаковым `iss` и `sub` через разные регистрации и `assertion_audience`. Составные внешние ключи закрепляют совпадение `account_id` между `external_issuers`, `external_issuer_policies`, `service_accounts` и `federated_subject_bindings`.
2. **Готовность политики и защищённая выдача (`SAKey.Issue` / `Replace`):**
   - `SAKey.Issue` и замена `replaces_key_id` для `PROVIDER_REF` допускаются только при `external_issuers.state = 'ACTIVE'`, неистёкшем сроке издателя и политики, `external_issuer_policies.active_generation >= 1` и наличии подтверждённого непросроченного снимка в `external_issuer_keyset_snapshots`.
   - До подтверждения первого снимка выбранной версии политики возвращается `FAILED_PRECONDITION`. При неудачной замене `replaces_key_id` прежняя привязка, её строка `service_account_oauth_clients` и действующие токены полностью сохраняются.
   - Защищённый писатель (`authority_sa_key_issue_*_v1`) требует полный Grant для целевого SA и сохраняет явный `trust_format = 'INLINE'` для `SECRET`, `KEYPAIR` и `FEDERATED (INLINE)`.
3. **Идемпотентность `Account.Update` и видимость `Account.Get`:**
   - Команды `external_issuer_change` (`create`, `prepare_policy`, `revoke_key`, `disable`, `retire`) выполняются человеком с ACR2 и ролью `owner` или `system_admin` аккаунта, под `expected_etag` CAS для существующего издателя.
   - Мутация состояния, событие `audit_outbox`, запись идемпотентности (`external_issuer_command_idempotency`, хранит только SHA-256 ключа и дайджест запроса) и завершённая `Operation` в `kaname.operations` фиксируются атомарно в одной транзакции PostgreSQL; ошибки `MarkDone` не игнорируются. Повтор с тем же `idempotency_key` и телом возвращает ту же `Operation`, изменение тела с тем же ключом даёт конфликт (`ALREADY_EXISTS`), устаревший ETag — `ABORTED`.
   - `Account.Get` (`include_external_issuers = true`) привязывает курсор `external_issuers_page_token` к аккаунту, вызывающему, сеансу/удостоверению, области и параметрам выборки (`provider_id`, `page_size`) и вычисляет `active_bindings_count` строго по сервисным аккаунтам, видимым вызывающему через штатный `SAKey.List` (`iam_service_account#v_list`).
4. **Обмен RFC 8693 и подтверждение на primary:**
   - `POST /iam/v1/token` с `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` и `subject_token_type=urn:ietf:params:oauth:token-type:jwt` проверяет подпись по локальному снимку без исходящих HTTP-запросов, ограничивает `exp <= 5 мин` и минимумом всех сроков цепочки (включая `iori_workload_enrollments.confirmed_until` для профиля `IORI`), повторно подтверждает всю цепочку и `kaname.active_account_ids` после блокировок по `clock_timestamp()` и атомарно фиксирует обязательный `audit_outbox`.
5. **Сквозной отзыв (E03) и разделённый аудит (E05):**
   - `tokenrevocation.Revoked` проверяет цепочку `provider → policy → key → binding → credential → SA → account` на всех прямых путях Kaname (`presentedcred`, `/internal/tokens/introspect`, потоки) с порогом `p99 <= 5 с` от коммита БД. Плановая ротация `K1 → K1+K2 → K2` сохраняет действующие токены `K1` до `exp`, аварийный запрет `K1` прекращает доступ по `K1` с сохранением `K2`.
   - Штатный log-отправитель (`corelib/audit.Shipper`) владеет `kaname.audit_outbox.status`, а внешний SIEM-доставщик (`auditdelivery.Shipper`) отслеживает квитанции по `(sink_name, event_id)` в отдельной таблице `kaname.audit_outbox_sink_deliveries` по `clock_timestamp()`, поэтому запись в лог никогда не вытесняет события из очереди SIEM.

## Сценарии приёмки

| Дано | Когда | Тогда |
|---|---|---|
| Издатель в состоянии `PENDING_KEYS` либо новая версия политики `v2` без подтверждённого снимка (`active_generation = 0`) | Выполняется `SAKey.Issue` или `Replace` (`replaces_key_id`) на эту версию политики | Возвращается `FAILED_PRECONDITION`, запись в БД не выполняется, прежняя ссылка и действующие токены продолжают работать |
| Владелец аккаунта с ACR2 выполняет `Account.Update(external_issuer_change)` с `idempotency_key` | Ответ потерян и запрос повторяется с тем же ключом/телом; затем тот же ключ отправляется с изменённым телом | Идентичный повтор возвращает ту же `Operation` без повторной мутации; изменённое тело даёт `ALREADY_EXISTS`; устаревший `expected_etag` даёт `ABORTED` |
| Читатель аккаунта (`account#v_get`) видит `SAKey.List` только для одного из двух привязанных SA | Выполняется `Account.Get(include_external_issuers=true)` с пагинацией и попытка воспроизвести курсор другим вызывающим или фильтром | `active_bindings_count` учитывает только видимый SA; чужой, повреждённый или смещённый курсор отклоняется с `INVALID_ARGUMENT` |
| События аудита Р4 в `kaname.audit_outbox` уже переведены штатным log-отправителем в `status = 'sent'` | Запускается SIEM-доставщик при временном отказе и восстановлении приёмника | `auditdelivery.Shipper` доставляет 100% событий через `audit_outbox_sink_deliveries`, сохраняет непрерывность по аккаунтам и сводит остаток очереди к `0` без дублей и утечек JWT/секретов |
| Два одновременно работающих кластера `kind-a` и `kind-b` (разные ключи подписи, одинаковые `iss` и `sub=system:serviceaccount:r4:probe`) и одна установка Kaname; `kind-a/r4/probe` → SA A (Project A RO), `kind-b/r4/probe` → SA B (Project B RW), `kind-a/r4/control` → SA A | Pod обменивают реальные projected JWT и вызывают `ProjectService.Get/Update`, затем меняется `AccessBinding` SA A на действующем токене, kubelet дважды ротирует токен в каждом кластере и выполняется точечный `SAKey.Revoke` первой ссылки | Матрица `ProjectService.Get/Update` совпадает во всех 4 строках; смена прав даёт `отказ → успех → отказ` на том же токене; перекрёстная аудитория и непривязанный KSA отклоняются; обе ротации в каждом кластере и рестарт Pod работают без статических секретов; после `SAKey.Revoke` прекращаются обмен и доступ по токену `kind-a/r4/probe`, а `kind-a/r4/control` и `kind-b/r4/probe` продолжают работать |
