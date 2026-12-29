<!--
Copyright (c) PRO-Robotech
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Карта конкурентных путей Kaname

Карта для [AA-01](active-active.md#aa-01-все-общие-и-локальные-состояния) эпика
[kaname#1282](https://github.com/PRO-Robotech/kaname/issues/1282). Карта сопровождает реализацию
в ветке `1282` и описывает код, включая границы совместимости при обновлении. Отмеченные ниже свойства PostgreSQL, порядок завершения и границы
ресурсов проверяются на совместно работающих репликах по
[условиям приёмки](active-active.md). Ссылки ведут к местам, по которым
карту можно пересверить для следующего SHA.

В таблицах **локально** означает работу каждого процесса, **общая запись**
означает общий эффект в PostgreSQL, **по ключу** означает независимые единицы
работы или изолированные конфликты. Для одноразовых операций, квот, сроков,
прав и подтверждённых эффектов авторитетна запись PostgreSQL. Добавление pod
увеличивает локальную ёмкость, а гарантии общего эффекта определяются одним
пишущим primary, транзакциями и ограничениями базы.

## Точки запуска и посадка продукта

| Точка запуска | Владение, транзакции и граница отказа | Проверка |
|---|---|---|
| `kaname serve` и запуск без аргументов | `main` → `runServe` → `buildServices`, публичные и внутренние регистраторы, `httpSurfaces` и группа фоновых задач. Входы слушателей — `grpcSrv.Serve`, `internalSrv.Serve` и `servicehost.ServeSurface`. Для HTTP группа задач ожидает возвращённый `wait`. Контекст сигнала, остановка слушателей, `rootShutdown.Await`, `operations.Start` и `operations.Wait` локальны. При остановке процессы прекращают брать новые запросы, ожидают свою работу и освобождают пул. Восстановление общего эффекта зависит от пути ниже. [main.go](../../../cmd/kaname/main.go), [serve.go](../../../cmd/kaname/serve.go), [wiring.go](../../../cmd/kaname/wiring.go), [root_shutdown.go](../../../cmd/kaname/root_shutdown.go) | Запустить одновременно три pod. Проверить запрос на каждом, снять готовность и прервать процесс с открытым HTTP, RPC, LRO и фоновой задачей. |
| `kaname-launch install`, `check-runtime`, `initialize`, `serve` | После готовности кластера [оператор](../../../operator/internal/controller/reconciler.go) за один проход подаёт три независимые `DatabaseRole`. Согласование `Database` требует `applied` текущего поколения всех трёх. До готовности текущего поколения `Database` новый Deployment не создаётся. [Проверка порядка](../../../operator/internal/controller/database_reconcile_test.go) включает конфликт владения и `clusterRef`. Оператор ставит launcher, проверяет runtime LOGIN и состояние узла БД, затем запускает инициализацию с отдельным LOGIN мигратора. `initialize` берёт сессионный advisory lock установки на отдельном проверенном соединении. Держит его через запуск migrator и подготовку ролей. После управляемого Up та же сессия держит INIT, AUTH и допуск дочерних команд. Новые сессии сверяют primary, OID базы, LOGIN и блокировки родителя до изменения прав. Пишущая транзакция повторяет сверку перед COMMIT и удерживает совместимые замки до фиксации. [Проверка допуска](../../../operator/cmd/kaname-launch/managed_authority.go). `serve` надзирает за своим процессом, локально наблюдает замену ключей, сертификатов и учётных данных. [main.go](../../../operator/cmd/kaname-launch/main.go), [database_check.go](../../../operator/cmd/kaname-launch/database_check.go), [authority.go](../../../operator/cmd/kaname-launch/authority.go), [supervise.go](../../../operator/cmd/kaname-launch/supervise.go) | Потерять владельца блокировки и primary на init, дождаться повторного запуска следующего pod, проверить роли и версии миграций на одном primary. Перенаправить соединение после Up и отозвать допуск до COMMIT. [Проверка на PostgreSQL](../../../operator/cmd/kaname-launch/managed_authority_postgresql_test.go). |
| `kaname-migrator up`, `status`, `down`, `authority-bundle` | `newRootCmd` регистрирует команды схемы и управления bundle. В `up` проходит SQL по порядку goose, включая DDL, GRANT и seed. Нативная посадка сериализует вызовы migrator блокировкой launcher. Смена bundle использует свои advisory-замки и проверку ревизии. При управляемом запуске команды подготовки bundle, ролей и писателей также сверяют допуск launcher на каждом соединении и в каждой пишущей транзакции перед COMMIT. [Проверка CLI](../../../cmd/migrator/managed_authority.go). Отдельно учитываются `pg_advisory_lock(1262569292,4)` для переноса истории Iori и drain при переходе bundle. Команды подготовки каталога, ролей, зачисления писателей, первоначального access label и ремонта вызываются как административные шаги. [main.go](../../../cmd/migrator/main.go), [authority_bundle.go](../../../cmd/migrator/authority_bundle.go), [iori_registration_history.go](../../../cmd/migrator/iori_registration_history.go) | Проверить PostgreSQL 16 с чистой базой, с предыдущей схемой и двумя соседними версиями API. Отдельно проверить отказ неразрешённого downgrade и восстановление ролей с новыми OID. |
| `kaname signing-key`, `second-factor-key` | Ручной жизненный цикл ключей подписи использует общий keystore. Перепаковка TOTP читает строки, обновляет их по ожидаемому прежнему состоянию и при конкурирующем изменении перепроверяет. Под помогает только своей версией перечня ключей обёртки. При прерывании завершённые строки остаются, остаток подхватывает повтор операции. [signing_key_command.go](../../../cmd/kaname/signing_key_command.go), [second_factor_key_command.go](../../../cmd/kaname/second_factor_key_command.go), [secondfactorwrap](../../../internal/apps/kaname/api/secondfactorwrap) | Одновременно ротировать ключ и выдавать/проверять токен. Перепаковать TOTP во время проверки и повторить после остановки процесса. |
| `kaname-installation-operator` | Controller-runtime координируется Lease в namespace установки. Участник согласует Kubernetes-ресурсы, сертификаты, роли и Secret или CSI. Состояние установки хранится в KanameInstallation и управляемых ресурсах. Lease контроллера не участвует в обработке API и очередях Kaname. [main.go](../../../operator/cmd/kaname-installation-operator/main.go), [reconciler.go](../../../operator/internal/controller/reconciler.go), [workload.go](../../../operator/internal/controller/workload.go) | Во время 1→3→5→3→1 остановить контроллер, проверить уже готовые pod и возобновление согласования после перезапуска. |
| `iamctl` и `authzmap-tables` | Первый запускает клиентское API, второй генерирует представление карты авторизации. Самостоятельных серверных очередей и аренд API у команд нет. Их конкурентные эффекты идут через перечисленные ниже RPC или локальные файлы. [iamctl](../../../cmd/iamctl/main.go), [authzmap-tables](../../../cmd/authzmap-tables/main.go) | Сверить клиентские повторные запросы с контрактами серверных операций, если меняется клиентский ключ идемпотентности. |

[`workloadPlan.config` и `deployment`](../../../operator/internal/controller/workload.go)
задают для `KanameInstallation` режим `production-strict`, участника
протокола авторитета, локальный runtime-пул и отдельный role-writer.
Управляемый PostgreSQL и ссылка на CNPG используют пишущий сервис, у
внешней БД это обязанность указанного endpoint. Чтения с `SlaveDSN`
поддержаны композицией `runServe`, конфиг оператора его не задаёт.
`MaxUnavailable=0`, `MaxSurge=1`. Нативная установка включает публичные
gRPC 9090, REST 9098 и registry token 9096, внутренние gRPC 9091, REST 9099,
login lane 9100 и JWKS 9097, а также метрики 9095. Старт `Gen1` и статический
или опубликованный `FULL` разводятся через [`prepareFullStartupMode`](../../../cmd/kaname/full_startup.go).
У опубликованного FULL реплика дополнительно проверяет активную редакцию и
связанный набор модулей через [`preparePublishedFullStartup`](../../../cmd/kaname/published_startup.go).

## API, авторитет и порядок захвата

Регистраторы [`registerPublicServices` и `registerInternalServices`](../../../cmd/kaname/grpc_register.go)
и [сборка обработчиков](../../../cmd/kaname/wiring.go) служат оглавлением
маршрутов. У REST обе стороны выполняют соответствующие gRPC RPC через
[`restfront`](../../../internal/restfront). Для любой новой ручки надо повторно
проверить связку «перехватчики → use case → способ открытия транзакции →
функции, триггеры и индексы PostgreSQL».

| Маршрут или группа RPC | Общее состояние, область и порядок | Срыв, новый pod и проверка |
|---|---|---|
| Public `RegisterAccountServiceServer`, `RegisterProjectServiceServer`, `RegisterUserServiceServer`, `RegisterServiceAccountServiceServer`, `RegisterGroupServiceServer`, `RegisterMembershipServiceServer` | `accounts`, `projects`, `users`, `service_accounts`, `groups` и `memberships`. Общая развилка ниже. В подписанных вариантах запрос фиксирует набор владельцев и источник полномочий, получает общий или аккаунтный вход, затем строки родителя→потомка, роли и предмета в порядке соответствующего SQL-компилятора. Потолки и квоты в триггерах. Для создания и удаления учитываются отсутствующий ID, уникальное имя, инкарнация, ссылки, каскады, журнал ресурса и отзыва. Для [ServiceAccount.Create](../../../internal/repo/kaname/pg/service_account_creation_writer.go) после подтверждённого отката при смене полного состава политики в Gen1 без меток доступа повтор ждёт ранее допущенных писателей на AUTH `(1262569283, 0)` в autocommit. Блокировка освобождается до нового снимка. FULL сохраняет резерв на одном backend. Оба пути заново проверяют право и завершают исходную операцию без второго POST. Прерывание ожидания сервером не создаёт ресурс или эффект. В Gen1 [удаление сервисного аккаунта](../../../internal/repo/kaname/pg/service_account_delete_gen1.go) до ожидания строки блокирует точные эпохи политики. После ожидания сверяет полный состав, план владельцев, действующего автора, состояние аккаунта и `v_delete`. Обе проверки точных ключей [учитываются в бюджете](../../../internal/repo/kaname/pg/policy_partition_plan.go). Ссылки на живые ключи или OAuth-клиента прерывают операцию до удаления. [Проверка ожидания](../../../internal/repo/kaname/pg/service_account_delete_gen1_wait_integration_test.go) охватывает истечение права во время ожидания, отзыв между чтением и входом в запись и изменение чужого членства при неизменных точных ключах. [buildServices](../../../cmd/kaname/wiring.go), [CRUD writer](../../../internal/repo/kaname/pg/crud_authority_writer.go), [operation admission](../../../internal/repo/kaname/pg/operation_admission.go), [account suspension](../../../cmd/kaname/account_suspension_startup.go) | Незакоммиченная транзакция откатывается. Подтверждённый результат живёт в ресурсах, операциях и истории. Проверить дубликат и независимую запись, перенос проекта/группы и изменение членства, удаление/повторное заведение и suspend/resume при запоздалой сверке. |
| Public `RegisterIdentityProviderServiceServer`, публичный REST и совместимый `Account.Update` | Общий реестр `external_issuers`, политики, ключи и поколения. [Команда](../../../internal/repo/kaname/pg/workload_federation_wave4_repo.go#L56) резервирует пару (аккаунт, автор) и ключ идемпотентности транзакционным advisory lock. При новом запросе допускает операцию, в точке сохранения перепроверяет аккаунт и автора, затем блокирует провайдера и зависимые строки. ETag ограждает изменение провайдера. Успех, аудит, запись идемпотентности и результат операции фиксируются вместе. Одинаковый ключ и совместимое содержание возвращают прежнюю операцию. [gRPC](../../../cmd/kaname/grpc_register.go#L30), [REST](../../../internal/restfront/registration.go#L112), [совместимый API](../../../internal/apps/kaname/api/account/external_issuers.go#L292), [чтение результата](../../../cmd/kaname/operation_results.go#L63) через актуальную проверку прав. | [Проверки единого контракта](../../../internal/repo/kaname/pg/workload_federation_wave6_dod_integration_test.go#L183). Сверить повтор после разрыва между COMMIT и ответом через другой pod, конфликт ETag и независимый прогресс другого провайдера. |
| `IdentityProviderService.Test` | Сетевые пробы выполняются вне транзакции. PostgreSQL хранит `last_test_result` и аудит по (аккаунт, провайдер). Сохранение обновляет строку по этим двум ключам, в том числе при расхождении проверенной и текущей ревизий. Готовность и включение провайдера `HUMAN_LOGIN` сверяют проверенную ревизию с текущей конфигурацией. [Диагностика](../../../internal/apps/kaname/api/identity_provider/handler.go#L229), [запись](../../../internal/repo/kaname/pg/identity_provider_repo.go#L665), [условие включения](../../../internal/repo/kaname/pg/identity_provider_repo.go#L350) | Повтор на другом pod заново выполняет пробу. Позднее завершение старой пробы может перезаписать результат новой. Открыта проверка готовности при обратном порядке завершения. |
| Public `RegisterRoleServiceServer`, `RegisterAccessBindingServiceServer`, `RegisterGrantDelegationServiceServer` | Истина — правила и роль, `access_bindings`, субъекты, делегирование, materialized members/tuples, `relation_fact`, версии авторитета, аудит и outbox. Связывание арендаторов образует полный набор аккаунтов. У сверки по объекту `dedupSortBindingIDs` сортирует объединение ID. `AcquireBindingLocks` в переданном порядке берёт `hashtext(binding_id)`, затем следуют строки привязок, ролей и зеркала объекта. Для подписанного решения вход авторитета и source proof предваряют изменение, SQL компилирует применение перед окончательным временем БД. У делегирования отдельный ключ `account/delegate`, у снятия важны эффективные права и все источники выдачи. [lock API](../../../internal/repo/kaname/pg/reconcile_adapter.go), [binding decision](../../../internal/repo/kaname/pg/binding_decision.go), [role locks](../../../internal/repo/kaname/pg/role_mutation_locks.go), [delegation writer](../../../internal/repo/kaname/pg/grant_delegation_repo.go) | Два источника права, повтор отзыва, смена роли/группы/селектора рядом с apply и повтор после потери COMMIT. Проверить положительные и отрицательные совпадения, чужой аккаунт, исчезнувшие/появившиеся строки и независимый ключ. |
| Public `RegisterChildRegistrationServiceServer`, `RegisterResourceMetadataServiceServer` и internal `RegisterInternalIAMServiceServer` | Зеркало ресурсов, контейнеры и родство, pointer/receipt регистратора и выбранная роль писателя. Capture включает отсутствие объекта, существующую инкарнацию, положение предков и область регистрации; применение перепроверяет источники. Регистрация ребёнка учитывает родительский эффект, signed prepare/hold/recheck/outcome и предотвращает выдачу завершённого результата для другой инкарнации. Внутренний IAM также содержит проверку Basic и принудительный logout. [resource registration](../../../internal/apps/kaname/api/internal_iam/register_resource.go), [decision](../../../internal/repo/kaname/pg/resource_decision_run.go), [child registration](../../../internal/repo/kaname/pg/resource_child_run.go), [metadata](../../../internal/apps/kaname/api/resource_metadata), [force logout](../../../internal/apps/kaname/api/internal_iam/force_logout.go) | Два регистратора, инвалидация pointer, перенос контейнера, удаление и запись того же логического ID, обрыв между эффектом и ответом. Проверять роль исполнения, аудит и изоляцию арендаторов. |
| Public и internal `RegisterAuthorizeServiceServer`, public `RegisterPermissionCatalogServiceServer`, `RegisterIdentityQuotaServiceServer` | Решения читают PostgreSQL через собственные ворота и моделью запроса. Для критичных чтений есть primary-варианты пула, account/scope/expiry guard и граница опубликованной редакции. Обычное чтение `Repository.Reader` может использовать standby при настроенном `SlaveDSN`. Локальные семафоры и группы выдачи результатов служат ёмкости/отмене, локальные снимки `catalog.Snapshot` и `authzsnapshot.Store` обслуживают immutable факты. [AuthorizeService](../../../internal/service/authorize_service.go), [read wiring](../../../cmd/kaname/wiring.go), [pool selection](../../../internal/repo/kaname/pg/repository.go), [snapshot](../../../internal/authzsnapshot/snapshot.go) | После отзыва на A выполнить `Check` и реальную операцию на A, B, C, отдельно с запаздывающим standby и недоступным primary при настроенной реплике чтения. |
| Public `RegisterCatalogPublicationServiceServer`, internal `RegisterInternalModuleServiceServer` | Активная и ожидающая публикации, ревизии модулей, активный bundle и watermark общие. `AdvanceNextCatalogPublication` ведёт жизненный цикл через общий drain и проверяет свежесть исходной ревизии, идентичность БД и каталога. SQL DDL/публикация удерживает общие таблицы; `publishedWriterGenerations.mu` строит локальные наборы писателей для снимка. [lifecycle](../../../internal/repo/kaname/pg/authority_bundle_lifecycle.go), [published writer](../../../cmd/kaname/catalog_publication_runner.go), [active publication](../../../internal/repo/kaname/pg/catalog_active_publication.go), [module commands](../../../internal/apps/kaname/api/module) | Два активатора, перезапуск между передачей решения и активацией, попытка писателя со старой редакцией, смешанные версии pod и замена опубликованной модели в запросе. |
| Public `RegisterClusterServiceServer`, internal `RegisterInternalClusterServiceServer`, `RegisterInternalUserServiceServer` | Строки кластера, админских выдач, субъекта/членства и журнала. У legacy revoke serial lock, у participant `RunAdminDecision` и SQL preflight по области. Глобальные изменения кластера и наследованные права затрагивают несколько аккаунтов. [cluster uses](../../../internal/apps/kaname/api/cluster), [cluster admin writer](../../../internal/repo/kaname/pg/cluster_admin_grant_writer.go), [cluster decision](../../../internal/repo/kaname/pg/cluster_admin_decision.go) | Повтор Grant/Revoke из двух pod. Одновременно приостановить/возобновить аккаунт и проверить старую авторизацию на этом кластере. |
| Public `RegisterSAKeyServiceServer`, `RegisterUserTokenServiceServer`, `RegisterAccessKeyServiceServer`, internal `RegisterInternalInteractiveClientServiceServer`, `RegisterInternalBootstrapTokenServiceServer` | Владельцы, ключи и OAuth-клиенты общие. Проверка владельца, наличие и квота ключей, SQL-уникальность и запись в operations определяют выпуск. Блокировки строки владельца и строки ключа/вызова определяют конкуренцию с отзывом. Bootstrap provision забирает общий `kaname_bootstrap_sa_provision` для уникальной установки. [SA keys](../../../internal/repo/kaname/pg/sa_key_issue_writer.go), [user tokens](../../../internal/repo/kaname/pg/user_token_issue_writer.go), [access keys](../../../internal/repo/kaname/pg/access_key_registration_writer.go), [bootstrap token](../../../internal/repo/kaname/pg/bootstrap_token_repo.go), [interactive clients](../../../internal/apps/kaname/api/interactive_client) | Переключить pod между Begin/Complete/ReadResult. Два одновременных завершения и предел ключей. Отключение владельца конкурирует с выпуском, секрет ответа проверяется на однократное чтение и очистку. |
| Public `RegisterOperationServiceServer`, internal `RegisterInternalOperationsServiceServer` | `operations`, owner admissions, commit evidence, resource incarnations, tombstones и deletion hold. Порядок зависимостей зависит от типа операции. Защита read/result — строка операции, актуальный владелец/инкарнация и её SQL-видимость. Часть исполнителей LRO живёт в исходном pod и восстанавливается по durable доказательству. [operation repo](../../../internal/repo/kaname/pg/operation_owner.go), [operation resolver](../../../internal/apps/kaname/operationresolver/resolver.go), [internal operations](../../../internal/apps/kaname/api/internal_operations) | Потерять инициатора до начала, в транзакции, после фиксации и до выдачи ответа. Сопоставить эффект, аудит, видимость из другого аккаунта и одной инкарнации, вторичную выдачу секрета. |
| Internal `RegisterInternalSubscriptionServiceServer` | `resource_journal` и `subscription_origin`, capture/birth-триггеры, курсоры и граница retention. Доступ к проекту/записи перепроверяется на primary. Поток занимает локальный слот и отдельное соединение LISTEN, после обрыва читатель возобновляется по курсору и сверяется с сохранённой нижней границей. [wiring](../../../cmd/kaname/subscription_wiring.go), [journal](../../../internal/subscriptionjournal/journal.go), [ownership SQL](../../../internal/migrations/20261221161000_subscription_event_ownership.sql) | Переподключить в другую реплику после потери NOTIFY. Проверить дедупликацию по позиции, удаление ресурса, смену инкарнации и курсор старше retention. |
| Internal `RegisterInternalHumanSessionServiceServer` и `RegisterInternalSessionRevocationsServiceServer` | Разрешение сессии, `human_sessions`, собственный revocation journal и cutoff-триггеры. При принудительном выходе граница определяется до ожидания строки пользователя. После захвата завершаются только его сессии с authenticated_at ≤ границы. Семейства, обе отсечки, аудит и [итог операции](../../../internal/repo/kaname/pg/force_logout_receipt.go) меняются в той же транзакции. Отмена конкурирует с последней записью по ID операции. При обрыве на COMMIT исполнитель сверяет результат на primary. Конкурирующая выдача перечитывает границу. [session writes](../../../internal/repo/kaname/pg/human_session_repo.go), [revocation hooks](../../../internal/repo/kaname/pg/hook_pool_adapters.go) | [Вход на границе, откат и повтор](../../../internal/apps/kaname/api/internal_iam/force_logout_login_boundary_integration_test.go), [отзыв и квитанция на разных pod](../../../operator/test/kind/session-force-logout.py). [Отмена и потеря ответа на COMMIT](../../../internal/apps/kaname/api/internal_iam/force_logout_admission_integration_test.go), [подтверждение отката](../../../internal/apps/kaname/api/internal_iam/force_logout_open_rollback_integration_test.go). |

### Развилка писателей PostgreSQL

- [`Repository.Writer`](../../../internal/repo/kaname/pg/repository.go) и
  [`PoolTxBeginner.Begin`](../../../internal/repo/kaname/pg/pool_tx_beginner.go)
  имеют совместимую legacy-полосу с исключительным `(1262569292,0)` до бизнес-строк.
  `HumanAdmissionParticipant.begin` при существующем адресе и других обычных
  сценариях использует глобальную ветку signed entry. Короткая синхронизация
  на ingress/egress не эквивалентна независимости операций во время удержания
  транзакции.
- [`lockAuthorityAccounts`](../../../internal/repo/kaname/pg/authority_writer.go)
  получает общий shared lock `(1262569283,0)`, затем уникальные ключи аккаунтов
  `(1262569281, hashtext(account_id))` в числовом порядке. Глобальный план берёт
  первую блокировку исключительной. [`coordinatedAuthorityWriter`](../../../internal/repo/kaname/pg/writer_protocol.go)
  делает discovery владельцев, запускает typed/FULL entry и связывает модель,
  каталог и источник с аттестацией транзакции. SQL версию, lockset, LOGIN,
  положительные и отрицательные результаты перепроверяет самостоятельно.
- У каталога и регистратора отдельные ключи `CatalogLockKey` и
  `kaname.resource_registration_writers`, у переключения writer assignment
  и первичного seed свои ключи. У административной смены контракта дополнительно
  общие таблицы/ревизии и drain. У восстановления доказательства source change
  есть fallback `awaitSnapshotWriters` и `acquireReservedPolicyDiscovery`
  с исключительной кластерной блокировкой. Вторая функция держит сессионную
  блокировку до освобождения lease соединения. Область применимости зависит
  от операции и выданных SQL-прав. [catalog writer](../../../internal/repo/kaname/pg/catalog_writer.go),
  [registration registry](../../../internal/repo/kaname/pg/registration_account_writer.go),
  [policy reservation](../../../internal/repo/kaname/pg/reserved_policy_discovery.go)
- Предварительный захват FK, строк ролей, выдач, связей родителя, grant
  children и SQL `LOCK TABLE … NOWAIT` заданы в конкретных preflight.
  Примеры широких областей — legacy bootstrap, защищённые обновления,
  объединённые source-population и `user_unblock`. Граница проверки — точные
  определения функций из установленной схемы и участие триггеров после
  применения всех миграций. Проверка AA-02 должна удерживать операцию в
  каждой такой области и показывать, какую независимую запись она допускает.

### Повтор создания роли и отзыва привязки

| Путь | Когда меняется порядок повтора | Граница ожидания и результат |
| --- | --- | --- |
| [Создание роли Gen1](../../../internal/repo/kaname/pg/role_gen1_execute.go) | Только `40001` о смене общего состава привязок при `reserve-role` | После очистки предыдущей попытки дождаться уже допущенных писателей на AUTH. Автоматическая транзакция освобождает ключ до нового RR. Сверка перед применением остаётся обязательной. |
| [Создание роли FULL](../../../internal/apps/kaname/api/role/authority_policy.go) | `role-binding-stage-changed` при удержании или повторной сверке эпохи, только если репозиторий подтвердил глобальный охват | [Локальный план](../../../internal/repo/kaname/pg/role_mutation_stage.go) повторяет чтение без исключительного AUTH. Охват хранится только для следующей попытки в процессе. Сценарий [full-local](../../../internal/repo/kaname/pg/role_binding_epoch_retry_integration_test.go) завершает запись в A до фиксации B. |
| [Отзыв](../../../internal/repo/kaname/pg/binding_withdrawal.go) | Устаревший снимок даёт подсказку об области ожидания. Только `40001` о смене полной ревизии политик включает [согласование повторов](../../../internal/repo/kaname/pg/binding_withdrawal_turn.go) | Внутри участника одновременно пробует один претендент. Между репликами служебная транзакция пробует `(1262569350,0)` без блокирования. При занятом ключе отдаёт соединение до паузы. Только получившая ключ попытка запрашивает другое соединение для обычного писателя. |

Обычная выдача, первый отзыв, удаление и истечение срока обходят очередь
повторов. Для согласования нужна оценка как минимум трёх свободных мест
в пуле. На второе соединение даётся до 50 мс, на согласование до 5 с и
не более половины остатка срока запроса. Оценка мест допускает гонку.
Если пул заполнился даже между проверкой и выдачей второго соединения
или служебная транзакция недоступна, остаётся обычная
попытка с тем же контекстом. Потеря служебного соединения не меняет
результат транзакции записи. Все пути сохраняют три попытки, новую
проверку полномочий и подписанный вход в RC. При неизвестном результате
фиксации или неподтверждённом откате записи повтор запрещён.

[Проверка отзыва](../../../internal/repo/kaname/pg/binding_project_withdrawal_integration_test.go)
останавливает все первые попытки на границе между RR и RC. Для каждой
исходной операции сверяются однократный эффект, аудит, отзыв и сохранение
независимого чтения. [Проверка пула](../../../internal/repo/kaname/pg/binding_withdrawal_turn_integration_test.go)
охватывает отмену, занятый и малый пул, потерю соединения до чтения и
после фиксации. Конкурирующая обычная запись по-прежнему способна изменить
повторный снимок. Эта очередь не гарантирует завершение при произвольном
потоке конфликтующих записей. Конкуренция пулов в одном процессе и
замена реплик на стенде проверяются раздельно.

### Замена удостоверения по ссылке на провайдера

В [защищённом выпуске](../../../internal/repo/kaname/pg/sa_key_issue_writer.go)
сначала резервируется запись удостоверения, затем запись привязки.
[Миграция 44332](../../../internal/migrations/20261228044332_provider_replacement_order.sql)
применяет `NOWAIT` к обеим строкам. Старый обмен удерживает первую строку,
старый отзыв может удерживать вторую. Только точный конфликт подготовки
после подтверждённого отката допускает ожидание через пул приложения.
Соединение исполнителя к этому моменту свободно. Следующая попытка читает
новый снимок и снова проверяет владельца и политику. Потеря ответа на
ROLLBACK останавливает повтор. Время действия, истёкшее во время ожидания,
даёт отказ по состоянию.

После ожидания квоты исполнитель сверяет сроки провайдера, политики,
активного снимка, привязки и удостоверения по часам БД перед записью.
Запись аудита может ждать освобождения строки бюджета SIEM. После неё
исполнитель снова проверяет все пять сроков и поколение до выдачи квитанции.
Тест удерживает строку бюджета и проверяет оба исхода. Если срок истёк,
сохраняются прежняя пара и отсечка, счётчик очереди остаётся прежним.
Если срок действует, появляется одна квитанция и одно событие в очереди.
В [прямом пути](../../../internal/repo/kaname/pg/workload_federation_repo.go)
квота может ждать внутри триггера удаления или вставки. Повторная проверка
после аудита предшествует записи результата. При отказе транзакция
откатывает замену, отсечку, квоту, инвалидацию и аудит.

## HTTP, сессии и одноразовые действия

| Поверхность | Состояние, транзакция и конкурентность | Срыв и проверка |
|---|---|---|
| `knobLoginLane` и маршруты `PathLogin`, `PathLogout`, `PathPassword`, `PathCSRF`, `PathPasswordEnroll`, `PathSessions`, `PathSessionsEnd`, `PathSessionsEndOthers` | Локальный хешер и bounded очередь проверки, общие `users` и `user_login_methods`, `login_failures` и сессии. В writer лицо берётся до метода входа, ключа, сессии и cutoff. SQL защищает пересечение смены пароля, снятия ключа и выдачи bearer. Маркер CSRF проверяется по контракту HTTP формы. [login composition](../../../cmd/kaname/loginlane.go), [routes](../../../internal/handler/loginlanehttp/handler.go), [session writer](../../../internal/repo/kaname/pg/human_session_repo.go) | Начать на A, продолжить на B после потери A. Смена пароля, logout и одновременный вход сохраняют границу отзыва. Сравнить процессные пределы с общим лимитом. |
| `PathRegister`, `PathVerifyEmail`, `PathVerifyEmailConfirm`, `PathEmailChange`, `PathEmailChangeConfirm` | `RegisterUseCase.Execute` нормализует адрес, выполняет хеширование и списывает окно источника перед основной транзакцией. `RunRegistrationWrite` или его signed ветка применяет лицо, метод входа, личный аккаунт/проект/owner binding, сессию, verification-код и outbox/audit. Если создана привязка владельца, `EnqueueOwnerBindingReconcile` записывает её первое поколение в общую очередь до COMMIT той же транзакции. Сессия и основание прав владельца фиксируются одновременно. До подтверждения адреса доступ закрыт. [После подтверждения](../../../internal/repo/kaname/pg/registration_owner_binding_rights_integration_test.go) владелец может читать личные ресурсы даже до первого фонового прохода. Любая реплика продолжает сведение проекта при обрыве ответа. [Проверка отмены и перехвата](../../../internal/repo/kaname/pg/registration_owner_binding_work_integration_test.go) охватывает Gen1 и FULL. Ключи свежей регистрации и граница совместимости раскрыты ниже. У подтверждения и смены проверяются текущее лицо, прежний/новый адрес, состояние приглашения и одноразовая строка кода. Запрос письма резервирует очередь почты, а обычное подтверждение резервирует аудит и проверяет отсутствие ожидающего приглашения под замком пользователя. Подписанная активация и завершение восстановления сохраняют ранний резерв обеих очередей. [register.go](../../../internal/apps/kaname/api/registration/register.go), [registration store](../../../internal/repo/kaname/pg/registration_store.go), [admission participant](../../../internal/repo/kaname/pg/human_admission_participant.go), [bootstrap proof](../../../internal/repo/kaname/pg/personal_bootstrap_command.go) | Два независимых адреса на барьере после эффектов до фиксации, одинаковые нормализованные адреса, появление приглашения после чтения, отмена/блокировка, прежняя версия writer, повтор и потеря ответа. Отдельно считать списание окна источника. |
| `PathRecovery`, `PathRecoveryComplete`, `lane.recovery.RunRecovery` | [Приём запроса](../../../internal/apps/kaname/api/humansession/recovery_dispatch.go) сохраняет адресную или пустую запись до ответа. В [очереди](../../../internal/repo/kaname/pg/recovery_dispatch.go) нет самого адреса, кода или способа входа. В одной транзакции обработчик блокирует доступный запрос, затем пользователя, проверяет принадлежность адреса, способ входа и срок по часам БД. Код, письмо, списание окна и удаление запроса атомарны. Занятый ключ откладывается, потеря локального сигнала восстанавливается опросом. При подтверждении сначала блокируется человек, затем код и изменение сессий. [Завершение](../../../internal/repo/kaname/pg/recovery_completion_store.go), [коды](../../../internal/repo/kaname/pg/recovery_code_repo.go) | Уничтожить принявшую реплику до выпуска и доставить на другой. Проверить пустой запрос до появления пользователя, смену адреса, блокировку и отмену, отказ окна, истечение, повтор и невозможность двойного выпуска. |
| `PathSecondFactor`, `PathSecondFactorEnroll`, `PathSecondFactorConfirm`, `PathSecondFactorRemove`, `PathSecondFactorBackupCodes`, `PathStepUp`, `PathStepUpAccessKeyBegin`, `PathAccessKeyBegin`, `PathAccessKeyLogin` | Локальное вычисление доказательства, общие verifier, step, lookup set, challenge и счётчик подлинности. Захваты лица до ключа/сессии и условные обновления привязывают вызов к форме, сессии, ключу и сроку. На этапе применения guard перечитывает текущее состояние. [login method SQL](../../../internal/repo/kaname/pg/login_method_repo.go), [access key SQL](../../../internal/repo/kaname/pg/access_key_repo.go), [routes](../../../internal/handler/loginlanehttp/handler.go) | Начало, вызов и завершение на разных pod, двойное потребление кода, одноразового элемента/шага/challenge, гонка reset/revoke, смена перечня ключей упаковки. |
| `knobRegistryExchange` и пути `clienttokenhttp.TokenPath`, `ceremonyhttp.AuthorizePath`, `ceremonyhttp.DiscoveryPath` | Registry `/iam/token` читает права/область из PostgreSQL и подписывает короткоживущий результат. Собственная OAuth церемония использует общие коды, семьи и refresh/issued rows. `CeremonyVaults` хранит текущую SQL-транзакцию и промежуточное состояние только в контексте запроса, завершает условное потребление кода и вращение семейства. Ожидание секунды выпуска происходит до BEGIN. После захвата семейства и кода проверяются срок, отзыв и возможность погашения. При подписи сверяются время входа и отсечка. `ClientAssertionReplayRepo.Redeem` защищает пару клиент/утверждение SQL-уникальностью. [registry token](../../../internal/registrytokenwire), [ceremony wiring](../../../cmd/kaname/ceremony.go), [ceremony vaults](../../../internal/repo/kaname/pg/oauth_ceremony_vaults.go), [assertion replay](../../../internal/repo/kaname/pg/client_assertion_replay_repo.go) | [Граница входа, отказ и повтор кода](../../../internal/repo/kaname/pg/oauth_ceremony_code_issue_wait_integration_test.go). Один code/refresh/assertion на двух pod, смена pod после authorize, восстановление после обрыва, отзыв сессии и семьи перед выпуском, параллельно работающий другой ключ. |
| Workload federation через `clienttokenhttp.TokenPath` | При включённом обмене [сборка](../../../internal/clienttokenwire/build.go#L289) использует общую квоту и PostgreSQL для верификации источника и привязки. [Финальное подтверждение](../../../internal/repo/kaname/pg/workload_federation_repo.go#L1519) читает под блокировками аккаунт, провайдера, политику, ключ, сервисный аккаунт, credential, привязку и для Iori запись `clusterId/accountId/applicationId`. Проверяет отзыв, активное поколение, fences и сроки по `clock_timestamp()` после ожиданий. Отметка использования и аудит фиксируются вместе до возврата токена. SAKey создаёт общую привязку и credential через [подписанного писателя](../../../internal/repo/kaname/pg/sa_key_issue_writer.go#L181) или [репозиторий](../../../internal/repo/kaname/pg/workload_federation_repo.go#L693). [Отзыв](../../../internal/repo/kaname/pg/workload_federation_repo.go#L900) блокирует привязку перед удалением credential, а [обмен](../../../internal/repo/kaname/pg/workload_federation_repo.go#L1654) блокирует те же строки в обратном порядке. Удаление фиксирует отсечку, инвалидацию и аудит. | [Проверка общего лимита](../../../internal/workloadfed/active_active_exchange_test.go#L55), [матрица обмена и отзыва](../../../internal/repo/kaname/pg/workload_federation_wave6_dod_integration_test.go#L1082). При смене pod перепроверять актуальную цепочку на primary. AA-02 остаётся открытой для общего порядка блокировок обмена и отзыва, включая прогресс независимой привязки. |
| `knobJWKSProxy` и `tokenintrospecthttp.IntrospectPath` | Общий `token_signing_keys`, доступность текущего и предыдущего ключа. JWKS кэшируются локально. `presentedcred.Reader` при каждом предъявлении проверяет отзыв на primary. При смене локальной эпохи во время положительной проверки перечитывает его один раз в прежнем бюджете. Для федеративных токенов проверяется вся цепочка. [Хранилище ключей](../../../internal/repo/kaname/pg/signing_key_repo.go), [чтение](../../../internal/presentedcred/reader.go#L550), [цепочка федерации](../../../internal/repo/kaname/pg/minted_token_revocation_repo.go#L313), [introspection](../../../internal/handler/tokenintrospecthttp) | Ротировать ключ и отзывать токен на A, непосредственно после фиксации читать на B с прогретым кэшем JWKS, терять уведомления и соединение. Проверять gRPC и introspection отдельно. |
| `workloadKeyset.Register` на `knobJWKSProxy` | [Три внутренних маршрута](../../../internal/handler/workloadkeysethttp/handler.go#L73) публикуют снимок, читают состояние и выдают журнал с курсором читателя. [Публикация](../../../internal/repo/kaname/pg/workload_federation_repo.go#L457) блокирует провайдера → политику → ключи, сверяет ожидаемое поколение и запреты, фиксирует снимок, ревизию, инвалидацию и аудит вместе. Повтор с тем же ожидаемым поколением и содержимым читает уже опубликованный снимок. Статус и журнал читают общую БД. [Сборка с проверкой сертификата клиента](../../../cmd/kaname/serve.go#L1958). | [Контракт публикации и курсора](../../../internal/handler/workloadkeysethttp/handler_test.go#L114). Проверить обмен и публикацию после смены pod, конфликт двух публикаций одной политики и продвижение независимого провайдера. |
| `knobPublicREST`, `knobInternalREST`, `knobMetrics` | REST строит локальный транспорт к соответствующему gRPC. `/metrics`, готовность, liveness и диагностика — состояние процесса плюс чтение зависимостей. Результаты изменения общих данных определяются RPC. [корневая сборка поверхностей](../../../cmd/kaname/serve.go), [readiness](../../../cmd/kaname/readiness.go) | Снять готовность A и проверить новое соединение с B, доступность после failover и готовность после db-check и миграций. |

Для свежей регистрации новая точка входа
[`authority_parallel_registration_enter_v2`](../../../internal/migrations/20261228044302_registration_order.sql)
проверяет чистую транзакцию READ COMMITTED и до общей границы захватывает
уникальные хеши адреса, пользователя и внешнего идентификатора по возрастанию
в пространстве `1262569343`. До ожидания этих ключей участник разделяет
с другими регистрациями защиту версии `(1262569344,0)`. Откат требует
исключительного захвата без ожидания и отклоняется при занятой защите.
Дубль остаётся за своим адресом, даже когда
исключительный писатель ждёт две независимые регистрации. Внутри этого
порядка сохранены все проверки и ключи v1, в том числе поздние координаты
в пространстве `1262569340`. Порядок проверяется для всех четырёх пар
клиентов в `TestParallelHumanRegistrationOrderTransition`. При откате к v1
действующая реплика после подтверждённого ROLLBACK открывает новую транзакцию
с оставшимся параллельным входом.

При включённом [учёте SIEM](../../../internal/migrations/20261228044329_registration_siem.sql)
свежая регистрация накапливает число событий в строке своего процесса и XID.
Квитанция и пересчёт после очистки в этой транзакции учитывают уже созданные
события. При публикации применяется только остаток. Занятая строка общего
бюджета даёт внутренний `40001` без ожидания с удержанием корневой ревизии.
Транзакция повторно проверяет вход и заново рассчитывает изменения.
Другие производители сохраняют прежний порядок учёта.

У [отложенной фиксации](../../../internal/migrations/20261228044305_registration_carrier.sql)
свежей регистрации ранний триггер оставляет строки текущего XID и процесса.
Последний триггер проверяет зафиксированный запрос, для Gen1 завершение
личной операции и для обеих моделей точную пару владельца и администратора.
Он получает ключи `1262569345` в порядке уникальных хешей ролей, затем
обе строки их ревизий по ID в порядке `C` с `NOWAIT`. После двух повышений
снимает обе строки очереди и обновляет корневую ревизию вместе с журналом.
Бюджет ожидания двух ключей составляет до 250 мс с учётом меньшего таймаута
клиента. На запись корня передаётся остаток. PostgreSQL применяет таймаут
к каждому захвату, включая работу триггера журнала. Читатель `KEY SHARE`
совместим с обновлением. Остальные команды сохраняют прежний порядок
и немедленный отказ при конфликте строк. [Проверка COMMIT](../../../internal/repo/kaname/pg/registration_carrier_commit_integration_test.go)
различает отказ, отмену, ранний вызов, неполный набор и потерю приоритета
адреса на прежней схеме.

Свежая регистрация с доступной SQL-функцией
[`authority_parallel_registration_enter_v1`](../../../internal/migrations/20261228044053_parallel_registration.sql)
получает shared вход контракта и табличный `SHARE` на
`authority_parallel_registration_gate`. Дальше берёт ключи нормализованного
адреса, ID лица и постоянного subject в порядке уникальных числовых hash,
проверяет отсутствие строк и ставит отсортированные `SHARE`/`ROW EXCLUSIVE`
на списки таблиц источников. Совместимые регистрации держат эту границу до
фиксации. Писатели затронутых таблиц берут конфликтующий `ROW EXCLUSIVE`
на gate через entry/statement triggers. Исключения проверяются до доступа к
строкам, бизнес-эффекты и bootstrap intent подтверждаются deferred trigger.
В нём объединяются инкременты корневой ревизии.
Известный адрес переключается в обычную полосу. Решение о наличии entry
кэшируется при сборке участника, поэтому смешанный состав pod требует пробы
на реальной схеме. [Вход Go](../../../internal/repo/kaname/pg/admission_parallel.go)

### Повторная инициализация встроенного IAM

Для пустого плана статического Gen1 [проверка](../../../internal/repo/kaname/pg/module_seed_approval_replay.go)
сначала разделяет защиту жизненного цикла `(1262569283,0)`, затем без ожидания
берёт `SHARE` на таблицы каталога, подтверждения и публикации. Под этой
защитой сверяет владельца, состояние профиля, ограничения и триггеры,
отпечатки документа, результата и каталога, права и точное подтверждение.
В случае совпадения возвращает существующий UUID. При отсутствии совпадения
сначала завершает транзакцию, затем запускает обычную подготовку. Ошибка
отката останавливает работу. [Интеграционный тест](../../../cmd/migrator/module_seed_approval_integration_test.go)
удерживает чтение рабочей таблицы и проверяет повтор и отказы при смене
схемы, плана и фазы.

### Активация приглашённого пользователя

Подтверждение почты и завершение восстановления используют одну
[команду создания личных ресурсов](../../../internal/repo/kaname/pg/personal_bootstrap_command.go).
Под барьером полномочий проверяется согласованная версия четырёх функций,
общих с созданием проекта. В [миграции приглашений](../../../internal/migrations/20261228044259_invitation_delivery.sql)
клиент резервирует сначала таблицу аудита, затем таблицу почты до первой
записи. Владелец SQL повторяет проверку перед решением. Режим
`ROW EXCLUSIVE NOWAIT` допускает параллельную доставку других событий.
Несовместимая блокировка прерывает попытку с откатом. Сроки кода и
приглашения сверяются по часам PostgreSQL. После отката можно сообщить
об истечении приглашения, только если подтверждена действительность кода.

[Проверка независимости](../../../internal/repo/kaname/pg/personal_verification_queue_scope_integration_test.go)
останавливает запись в одну очередь, пока запрос письма пользуется только
почтой либо подтверждение активного пользователя только аудитом. Состояние
пользователя перепроверяется под блокировкой до погашения кода. Приглашение
нельзя активировать на пути обычного подтверждения. Завершение восстановления
сохраняет общий порядок резервирования обеих очередей даже при отсутствии
адресата.

[Подтверждение](../../../internal/apps/kaname/api/humansession/verification.go)
и [восстановление](../../../internal/apps/kaname/api/humansession/recovery_complete.go)
сохраняют поколение личной привязки через `EnqueueOwnerBindingReconcile`
в транзакции активации. После потери pod продолжает любой исполнитель
очереди. Уведомления и аудит подтверждаются независимо. Замеры размера
выполняются при фактическом пересчёте, включая общий проход P8.

Проверки охватывают [оба порядка фиксации и коллизии](../../../internal/repo/kaname/pg/personal_bootstrap_delivery_integration_test.go),
[исходы COMMIT и повтор](../../../internal/repo/kaname/pg/personal_bootstrap_commit_integration_test.go),
[переходы схемы](../../../internal/repo/kaname/pg/personal_bootstrap_delivery_migration_integration_test.go)
и [совместную работу версий в Kind](../../../operator/test/kind/pg-invitation.sh).
Полный список условий приведён в [I01–I05](../acceptance/active-active-invitation-delivery.md).

### Когда можно сохранить результат расчёта

- [Проверка истории ревизий](../../../internal/migrations/20261228044104_binding_publication_delta.sql)
  использует записи об изменениях, сделанные владельцем внутри той же транзакции.
  Учитываются [новые регистрации](../../../internal/migrations/20261228044058_binding_registration_delta.sql)
  и независимые публикации. Нужны непрерывное покрытие, та же версия источника
  и неизменные общие зависимости. Для новых объектов за границами снимка
  [следующее поколение](../../../internal/migrations/20261228044057_binding_follow_on.sql)
  ставится до фиксации результата.
- [Подтверждение адреса](../../../internal/migrations/20261228044256_binding_verification_delta.sql)
  записывает в закрытый журнал до 4096 последних позиций по номеру корневой
  ревизии. Ключи — ID пользователя и аккаунта. Подходят только переходы из NULL
  в конечное время у одной строки ACTIVE без других различий. Оба счётчика
  ревизий сохраняют исходное поведение. [Проверяющий код](../../../internal/repo/kaname/pg/binding_inventory_delta.go)
  до входа в запись отсеивает устаревшую локальную попытку. В подписанной
  транзакции SQL заново проверяет весь интервал с исходного снимка. При
  [локальном захвате](../../../internal/repo/kaname/pg/binding_local_epoch.go) проверяет добавившиеся
  изменения. Обе фазы используют единый бюджет. На локальном пути
  пересечение любого ключа требует нового расчёта. На всех путях новый
  расчёт обязателен при неизвестном приросте или выпадении записи.
  Окончательное решение о владении принимается с записью квитанции.
  [Сценарии V01–V07](../acceptance/active-active-binding-verification.md)
  включают [изменения между фазами](../../../internal/repo/kaname/pg/binding_verification_interval_integration_test.go),
  [границы бюджета и смену владельца](../../../internal/repo/kaname/pg/binding_verification_budget_integration_test.go)
  и [обе стороны обновления](../../../internal/repo/kaname/pg/binding_verification_migration_integration_test.go).
- [Пустая программа одного аккаунта](../../../internal/repo/kaname/pg/binding_empty_account.go)
  использует обе функции [миграции 211](../../../internal/migrations/20261228044335_binding_empty_account.sql)
  только после полной проверки источников в REPEATABLE READ. Ключи — аккаунт,
  привязка, поколение и UUID аренды. Исполнитель проверяет обе сигнатуры,
  владельца, права и тела функций в транзакции допущенного писателя.
  В том же запросе он проверяет, остались ли на соединении временные
  таблицы ожиданий, программы или эффектов предыдущей записи. Даже
  [пустые таблицы после COMMIT](../../../internal/repo/kaname/pg/binding_empty_account_integration_test.go)
  требуют обычной программы владельца и её штатной очистки. Содержимое
  предыдущей транзакции не служит подтверждением для нового поколения.
  Обнаружение стоит две строки и одно чтение. Первая проверка требует ещё
  шесть строк и восемь чтений, завершение — восемь строк и десять чтений.
  При меньшем остатке бюджета или полном отсутствии пары сохраняется обычный
  путь. Неполная пара останавливает попытку. Изменения прав, делегирование,
  локальное зеркало и несколько аккаунтов требуют обычного пути.
  В [транзакции применения](../../../internal/repo/kaname/pg/binding_stage.go)
  после блокировки эпох, привязки, ролей и зависимых строк последней
  блокируется строка очереди. Функция с правами вызывающего записывает
  `applied_generation` и проверяет результат у владельца в одном SQL-операторе.
  Время после ожидания, полнота исходного снимка и поколение обязательны.
  [После потери ответа COMMIT](../../../internal/repo/kaname/pg/binding_empty_account_integration_test.go)
  другая реплика подтверждает сохранённый результат ровно один раз.
  Новое поколение остаётся в очереди. У восстановленной квитанции нет
  повторной длительности. [Проверка обновления](../../../operator/test/kind/pg-mixed-account-binding.sh)
  сверяет привязку, права и квитанции обоих образов после отката и возврата.
- [Публикации Gen1 и FULL](../../../internal/migrations/20261228044314_binding_publication_full.sql)
  пополняют общий журнал. [Создание отдельного аккаунта](../../../internal/migrations/20261228044317_binding_account_create_delta.sql)
  записывается отложенным триггером той же транзакции только после проверки
  завершённой команды. Создатель, новый аккаунт, проект, привязка и домашний
  аккаунт не должны пересекаться с зависимостями проекта. Проверяются также
  входящие связи с отсутствовавшими ключами. Писатель захватывает позицию
  `xid8 % 4096` через `pg_try_advisory_xact_lock(1262569346, position)`,
  затем журнал в режиме `ROW EXCLUSIVE NOWAIT`. При конфликте он пропускает
  запись истории. Пробел в истории требует нового снимка.
- Для задания по прямым зависимостям проекта [проверка v3](../../../internal/repo/kaname/pg/binding_inventory_delta.go)
  сверяет поколение, видимость транзакций, число областей и сумму ревизий.
  Подписанная транзакция берёт с `NOWAIT` последовательно `ROW EXCLUSIVE`
  на таблицу ревизий, `ROW SHARE` на журнал создания и `ACCESS SHARE` на
  указатели и зеркало. Чтение журнала совместимо с `SHARE`. Применение,
  квитанция и следующее поколение фиксируются вместе. При потере исполнителя
  другой владелец сверяет квитанцию прежнего поколения перед подтверждением.
  На прежней схеме остаётся v2. При частичной установке v3 запись запрещена.
  Если функция исчезла при откате миграции, нужен новый снимок. Смена версии,
  откат и восстановление описаны в [C01–C08](../acceptance/active-active-binding-account-create.md).
- При [подтверждении приглашения](../acceptance/active-active-binding-invite-confirmation.md)
  одна транзакция активирует членство в прежней области и создаёт личную.
  [Миграция подтверждения адреса](../../../internal/migrations/20261228044320_binding_invite_confirmation_delta.sql)
  сохраняет v3 и добавляет v4. Запись об активации ограничена 4 096
  позициями. Проверка v4 сначала вычитает интервалы регистрации, обычного
  подтверждения и публикации. При оставшемся разрыве сверяет каждую
  активацию с зависимостями проекта, поколениями и ревизиями обеих областей.
  Непрерывная независимая серия оставляет одну заявку следующему поколению.
  Для существовавших областей идентификатор поколения сохраняется после
  переноса данных в новый кластер. Сравнивать его с горизонтом XID новой БД
  нельзя.
- [Миграция 213](../../../internal/migrations/20261229001342_binding_target_project.sql)
  добавляет [точечный обход](../../../internal/repo/kaname/pg/binding_target_project.go)
  для прямого `iam.project/get` одного пользователя. Ключ очереди остаётся
  прежним, это идентификатор привязки. В снимке RR исполнитель подтверждает
  авторскую роль, селектор, активное членство и единственную цель. Владелец
  БД проверяет пару аккаунт и проект, источники и прежние вклады. Изменение
  глобальной эпохи требует нового снимка. Иной селектор, прежний вклад вне
  пары или полная схема 212 оставляют полный обход. Неудачная точечная
  проверка, полный обход, чтения эпох в RR и проверки при записи в RC
  расходуют один бюджет. Исчерпание возвращает `54000` без эффекта и ACK.
  [Исполнитель](../../../internal/repo/kaname/pg/binding_stage_sequence.go)
  в пределах одного RR берёт членов и собственные вклады обеих координат
  из полной описи привязки, включая записи журнала без члена. При смене
  поколения или снимка опись строится заново.
  [Планировщик записи](../../../internal/repo/kaname/pg/policy_partition_plan.go)
  может использовать определение единственной роли из своей транзакции RR.
  В бюджет входит её чтение, сохраняются ключи аккаунта, роли и носителя.
  В RC исполнитель сверяет зависимости под блокировками. Изменение роли
  требует отката и нового решения.
  [Каталог](../../../internal/repo/kaname/pg/binding_target_project_catalog.go)
  для явной цели из одного проекта в области аккаунта сверяется до выбора
  пути и под AUTH перед записью. Неполная установка
  останавливает оба пути. При Down во время захвата нужна подтверждённая
  отмена транзакции и проверка полного предыдущего каталога в новом снимке.
  После потери аренды новый исполнитель заново читает заявку и её поколение.
  Квитанция сохраняет `target_v1` и две координаты либо `scoped_v1`
  и фактический размер полного обхода. Для сверки после переноса проверяй
  действующие права функций пустой программы с учётом стандартного ACL
  PostgreSQL при `proacl IS NULL` и отдельно проверяй явный отзыв.
- Для прямой привязки пользователя ко всему проекту
  [миграция 212](../../../internal/migrations/20261228044338_binding_project_projection.sql)
  добавляет захват v2 и проверку v5. В исходном снимке RR остаются все
  источники и решения. Из них владелец БД отдельно отмечает отклонённых
  пользователей и аккаунты без связей с проектом и без других зависимостей
  по тем же ключам. Эта отметка живёт только во временной таблице сессии.
  [Проверка каталога](../../../internal/repo/kaname/pg/binding_inventory_projection.go)
  требует точных сигнатур, тел, владельца и прав всех трёх функций. При
  отсутствии миграции или подходящих координат остаётся прежний проверяющий
  код. Частичная установка останавливает применение.
- В транзакции записи v5 проверяет те же интервалы, что v4. Только для
  пересечения подтверждения адреса с отклонённым пользователем или его
  прежним аккаунтом закрытая функция перечитывает текущие строки и членства.
  Она проверяет разрешённый переход по журналу, граф и прежнее отрицательное
  решение без кортежей. Чтение выполняется с проверкой доступности таблиц
  через `NOWAIT`. Иные пересечения, включая самого получателя прав,
  требуют нового снимка. Квитанция и обязательство проверить новые объекты
  фиксируются вместе. Бюджет общий для всех фаз.
  Проверки охватывают [420 приглашений](../../../internal/repo/kaname/pg/binding_project_projection_integration_test.go),
  [границы чтений](../../../internal/repo/kaname/pg/binding_projection_budget_integration_test.go),
  [смену исполнителя и изменение проекта](../../../internal/repo/kaname/pg/binding_projection_lease_integration_test.go)
  и [откат между фазами](../../../internal/repo/kaname/pg/binding_projection_rollback_integration_test.go).
- [Проверка каталога роли](../acceptance/active-active-binding-account-certificate.md)
  выполняется один раз в рамках расчёта привязки аккаунта, если в снимке
  подтверждены живая роль и собственный корневой объект. Все координаты и
  исходные строки проверяются независимо. Чтение журнала приглашений
  начинается только при непокрытом интервале активации.
- При [расчёте привязки из очереди](../../../internal/repo/kaname/pg/binding_stage.go)
  одна сессия хранит результаты компиляции от снимка до конца применения.
  Перед первой командой создаётся обычная таблица с индексом и TOAST.
  После всех страниц и выгрузки буферов пустая локальная программа одного
  аккаунта допускает таблицу без них. Обе формы требуют нового CREATE,
  проверки владельца и прав на столбцы. К подготовке относятся выделение
  буферов и создание таблицы. Смена схемы между чтением и записью не
  определяет формат хранения. При допуске писатель проверяет доступную
  версию функций и бюджет. В трассировке учитывается либо прямой UPDATE,
  либо вызов финализатора схемы 211. В [проверках](../../../internal/repo/kaname/pg/binding_verification_interval_integration_test.go)
  другое соединение подтверждает записанное поколение и единственную
  квитанцию. Повторный ACK отклоняется.
- Для [локальной сверки аккаунта](../../../internal/migrations/20261228044103_binding_account_registration_delta.sql)
  заданы конкретные ключи возможных новых совпадений. После проверки снимка
  [локальное применение](../../../internal/migrations/20261228044105_binding_local_epoch_guard.sql)
  защищает их разделяемыми блокировками в стабильном порядке. Оно удерживает
  эпохи аккаунтов и отдельную ревизию обычных корневых изменений. Прежняя
  строка ROOT сохраняет все изменения и остаётся доступной для фиксации
  независимой новой регистрации. Для неподтверждённых зависимостей применяется
  прежняя полная проверка. [Проверки барьерами и откат](../../../internal/repo/kaname/pg/binding_local_epoch_integration_test.go).
- [Журнал измерений](../../../internal/migrations/20261228044102_binding_observations.sql)
  пишется при подтверждении поколения. Время ожидания включает обмен с БД,
  удержание измеряется до ответа на фиксацию или откат. При восстановлении
  ранее применённого результата измерения утраченной попытки не подменяются
  нулями. Для ограниченной очистки у runtime есть DELETE, права UPDATE нет.
- Подписанное создание роли регистрирует автора операции в транзакции
  фактического применения. Права на проект и роль при обновлении и чистой
  установке проверяются под отдельными логинами. [Применение](../../../internal/repo/kaname/pg/role_gen1_review.go)
  и [проверка установки](../../../operator/test/kind/pg-checks.sh).
  При создании роли и смене меток [команда записи](../../../internal/migrations/20261228044311_role_output_reservation.sql)
  до проверки времени резервирует аудит и затем сведение. Для записи без
  изменения селектора нужен только аудит. При полном отсутствии изменений
  обе очереди остаются прежними. Подготовительный вызов nextval защищает
  последовательность от DDL в этой транзакции. Он не создаёт события.
  Каждая сторона использует транзакционный ключ из пространства своей
  очереди по hashtext от конкретного ID. Отдельное чтение после захвата
  видит чужой COMMIT. При откате исчезают результат и оба резервирования.
  На другой реплике повтор проверяет актуальные данные и права. Общий
  барьер authority исключает смену функций до завершения записи.
  [Публичные команды](../../../internal/repo/kaname/pg/role_gen1_writer_integration_test.go)
  и [критерии Q01–Q05](../acceptance/active-active-role-outputs.md)
  охватывают обе версии и обе очередности подтверждения.

## Локальная ёмкость и общие ограничения

| Правило | Где хранится и кто спорит за состояние | Проверка масштабирования |
|---|---|---|
| gRPC admission public/internal, предел нагрузки по модулю/экземпляру и источнику | `newInternalAdmissions` и public admission создаются на каждом слушателе. `corelib/grpcsrv.Admission` держит собственные окна, счётчики, bounded concurrency и ожидание. `publicAdmissionSubject` различает доверенного отправителя, предъявителя и источник анонимного запроса. REST использует локальные пределы тела и параллелизма перед тем же gRPC. [admission](../../../cmd/kaname/admission.go), [REST limits](../../../cmd/kaname/restfrontlimits.go) | Сравнить burst одного ключа и свободный другой ключ на 1, 3, 5 pod. Значения per-process задокументировать как ёмкость либо обеспечить общее окно там, где контракт устанавливает общую квоту. |
| Собственные потолки аккаунтов, ключей, ресурсов и credentials | `projectOwnCeilings`/`projectAdmissionRate` проецируют конфигурацию в `own_ceilings` и `account_admission_rate_limits` перед слушателями. Триггеры проверяют счётчик источника/носителя и изменение ресурса в базе. Основной ключ квоты — носитель/вид или область/тип ресурса, значение по ключу общее для pod. [own ceilings](../../../internal/repo/kaname/pg/own_ceilings_repo.go), [SQL rate](../../../internal/migrations/20260917120000_registration_carrier_keys_the_admission_rate.sql), [quota](../../../internal/migrations/0001_initial.sql) | Разный конфиг соседних версий запускается на одной БД. Проверить, что поздний старт сохраняет действующий общий контракт. Проверить достижение ровно предела при параллельных списаниях, откат и новый период. |
| Регистрация, почта, подтверждение адреса, recovery и password failures | Source pace в `source_request_windows`, квота регистрации по носителю в `identity_admission_windows`, письма в `invite_mail_windows` и попытки входа в `login_failures`. У счётчика попыток входа чтение и запись происходят в разных вызовах с проверкой/хешированием между ними. У окна почты и окна source charge — условный SQL-оператор по ключу. [source windows](../../../internal/repo/kaname/pg/verification_code_repo.go), [failure records](../../../internal/repo/kaname/pg/human_session_repo.go), [mail rate SQL](../../../internal/migrations/20260916100000_invite_mail_windows.sql) | Проверить одно окно при конкурирующих предъявлениях, перезапуске и смене окна. Для password failures замерить отдельно уже допущенные параллельные запросы вокруг порога. |
| `client-token` и `authorize` | Общая БД хранит интенсивность обменов клиента и авторизации по источнику, а также скользящее окно ошибочных доказательств. `quotas.RunCleanup` убирает истёкшие данные партиями. Резерв отклонённого обмена можно вернуть только в ту же запись. В профиле оператора пределы составляют 5 и 10 в секунду, 50 ошибочных доказательств за 15 минут. Конкурентные записи одного ключа ожидают до получения соединения. Для допуска к хранилищу у ошибочных доказательств и авторизации общий локальный предел `min(N, max(2, N−2))`, где N — ёмкость пула. Отказы занятости возвращают 503, исчерпанная квота возвращает 429. [Тесты пула](../../../internal/repo/kaname/pg/oauth_quota_capacity_integration_test.go). [Проводка](../../../cmd/kaname/serve.go), [реализация](../../../internal/oauthquota), [проверки](../../../internal/repo/kaname/pg/oauth_quota_integration_test.go) | По одному клиенту/источнику сравнить исчерпание и восстановление окна на 1/3/5 pod и при рестарте с тем же ключом. [Сценарий Kind](../../../operator/test/kind/quota-active.py) сверяет насыщение и независимые запросы на 1, 3 и 5 pod, замену одного из трёх, отзыв ключей и следующее окно после возврата к одной реплике. |
| Слоты PostgreSQL, потоков, вычислений и shutdown | `connBudgetComplaint` оценивает runtime pool, streams и два фоновых LISTEN, `prepareRolePolicyPool` перепроверяет с role-writer. План оператора резервирует `(replicas+1)×(10+3+4+2)+3` соединений управляемой БД. Пересчёт привязки удерживает один backend от снимка до подтверждённой очистки временных объектов после COMMIT. При любом другом исходе соединение закрывается. Отзыв и другие подписанные операции с временными таблицами по-прежнему закрывают выделенное соединение. Cert/HTTP transport, Argon2 `Envelope`, maintenance semaphore (2 на участника), recovery worker и обработчики Check ограничены локально. Пул дополнительного standby, соединения ручных команд, миграций и обслуживание первичного узла проверяются отдельно. [capacity guard](../../../cmd/kaname/connbudget_guard.go), [role pool](../../../cmd/kaname/role_policy_pool_startup.go), [CNPG capacity](../../../operator/internal/controller/database.go), [binding stage](../../../internal/repo/kaname/pg/binding_stage.go) | На rollout измерить реальные подключения по ролям/назначениям, отмену ожидающего, возврат слотов после failover и стоимость захвата/удержания каждого типа. |
| Локальные mutex, once и фоновые снимки | `authzmodel`/`catalog.Snapshot`/`authzsnapshot.Store` и `publishedWriterGenerations` управляют локальными редакциями, `presentedcred.Reader` — снимком JWKS и эпохой чтения отзыва, `issuingsource.Rule` извлечением источника, `ceremonyRequest` и `ceremonyUnit` запросной транзакцией. `rootShutdown`, LRO/drain guards, регистрация метрик, outcome counters, `identityGrowth`, refusal domain и DTO registry живут в процессе. `policyLeaseTx.once` отвечает за однократный возврат локального соединения, `sa_key_issue_startup` и `user_token_issue_startup` локально собирают писателя из актуальной модели. [модель](../../../internal/authzmodel/authzmodel.go), [catalog snapshots](../../../internal/catalog/snapshot.go), [policy lease](../../../internal/repo/kaname/pg/policy_partition_writer.go), [GoDispatcher](../../../internal/apps/kaname/api/humansession/dispatch.go) | Перезапуск до и после появления snapshot, потеря уведомления при смене revision, отмена долгого обращения и отсутствие удержания mutex на сетевом ожидании там, где работа разных ключей независима. |

## Фоновые задачи и доставка

| Запуск из `runServe` | Общее состояние, порядок и обязательство после отказа | Проверка |
|---|---|---|
| `projectOwnCeilings`, `projectAdmissionRate`, `completeInitialFullInstallation` и исходный module seed | До слушателей каждый pod проверяет общий режим. Инициализация FULL ждёт approvals, использует операции установки, подписанные bundles и отдельный role-writer. Seed каталога и ролей проходит через общий writer guard и ключи пакета/модуля/ревизии. Одной записи конфигурации достаточно всем репликам, разный конфиг в rollout требует проверки. [initial FULL](../../../cmd/kaname/installation_initial_full.go), [catalog apply](../../../cmd/kaname/module_catalog_apply.go), [module roles](../../../cmd/kaname/module_roles_apply.go), [module seed](../../../cmd/kaname/module_seed_apply.go) | Одновременный старт трёх pod с одной версией, затем смешанный состав, прерывание на каждом шаге подтверждения seed и повтор без второго эффекта. |
| `bootstrapAdminTask` → `bootstrapReconciler.Run` | При заданном `KANAME_BOOTSTRAP_ROOT_EMAIL` каждый процесс проверяет соответствующего активного и подтверждённого пользователя. Запись начинается через `authorityprotocol.OpenParticipant` с областью кластера, читает лицо `FOR SHARE` и конкурирует по уникальности пары cluster/admin. В той же транзакции записываются аудит и журнал кортежей. Проверка повторяется по таймеру. [bootstrap](../../../internal/apps/kaname/seed/bootstrap_admin.go), [serve](../../../cmd/kaname/serve.go) | Остановить на INSERT до COMMIT, параллельно активировать приглашение, переключить pod и сверить ровно одну выдачу с аудитом и фактическим правом. |
| `reconcileWorker.Run` → `ClaimReconcileEvents`, `RequestBinding`, `ReconcileObject`, удаление ресурса | Рабочий путь получает по одному событию `resource_reconcile_outbox` через `ClaimReconcileAttempt`. Уведомление ускоряет обработку, опрос подхватывает пропуск. Короткая транзакция блокирует строку события с `SKIP LOCKED` и записывает попытку. При применении последней проверяется строка этой попытки. Для UPSERT привязки нужны две записи — поколение события и результат обработки самого объекта. При потере ответа можно повторить только оставшуюся часть. Подтверждение блокирует событие, затем попытку. Старая выборка `ClaimReconcileEvents` учитывает активную аренду. [Исполнитель](../../../internal/apps/kaname/seed/reconcile_attempt.go), [проверка перед фиксацией](../../../internal/repo/kaname/pg/reconcile_attempt.go), [схема](../../../internal/migrations/20261228044100_reconcile_attempts.sql) | Удержать первый объект после SELECT, запустить другой pod и проверить повтор по тому же ID, порядок delete/upsert одного объекта, незатронутый ключ, потерю NOTIFY, poisoned и восстановление после COMMIT до mark-sent. |
| `GoPostCommit` и `GoPostCommitWithTimeout` в мутациях IAM | Создание access binding, изменение меток аккаунта, проекта, роли, привязки, группы, пользователя и service account, а также fan-out затронутых привязок роли запускают локальную фоновую работу с ограничением времени. Эффект должен восстановиться из транзакционного reconcile event и сверки. Forward может встретить тот же ключ, что потребитель. [helper](../../../internal/apps/kaname/shared/postcommit.go), [binding create](../../../internal/apps/kaname/api/access_binding/create.go), [role update](../../../internal/apps/kaname/api/role/update.go) | Остановить pod после COMMIT мутации до локального запуска. Проверить продвижение только по долговечному событию, пересечение forward с очередью и последовательность revoke/restore. |
| `consumeBindings` → `ClaimBinding`, `RenewBinding`, `AcknowledgeBinding` | На каждой реплике два потребителя. Каждый получает не больше одного задания и при повторе занимает одно место до входа в пул БД. Ключом служит `binding_id` в `binding_reconcile_work`. Выборка по готовности с `SKIP LOCKED` фиксирует поколение, UUID попытки и срок 15 с по часам PostgreSQL. При выборе работы с группами короткая транзакция проверяет видимые незавершённые аренды. Проверка уменьшает число пересекающихся пересчётов по именам и меткам. Смена селекторов и старые клиенты могут дать пересечение. Перед фиксацией прав исполнитель проверяет токен, поколение и срок под блокировкой строки и записывает результат вместе с эффектом. После утраты ответа новый исполнитель подбирает именно прежнее поколение и использует подтверждение. Более позднее изменение остаётся в очереди. [Обработка](../../../internal/apps/kaname/seed/binding_work.go), [подтверждение](../../../internal/repo/kaname/pg/binding_work.go), [схема](../../../internal/migrations/20261228044051_binding_reconcile_work.sql), [результаты применения](../../../internal/migrations/20261228044054_binding_claim_receipts.sql) | Шесть одновременных независимых снимков на трёх репликах, пропуск занятого ключа, потеря процесса до/после apply, истечение и передача той же работы, возобновление старого владельца и смена поколения во время обработки. Проверять сам эффект и отметку ACK отдельно. |
| `reconcileWorker.Run` → `ScheduleSelectors`, `SweepStagedBinding` и `ConvergeBinding` | Строка `schedule(sweep)` даёт одному инициатору на срок построить список активных bindings с selector. `bindingStage` берёт REPEATABLE READ snapshot и inventory пакетом, фиксирует состояние привязки/роли, grant sources, ресурсы, предков и наборы/отсутствие строк; расчёт формирует временный spool. [Захват дочерних строк](../../../internal/repo/kaname/pg/grant_mutation_preflight.go) одной привязки сохраняет до 255 пар ctid/xmin с номером таблицы в памяти попытки. На 256-й строке он переносит снимок страницами в pg_temp на том же соединении и продолжает чтение без повторов. Массовый отзыв сразу использует pg_temp. Оба пути сверяют версии строк в одном порядке. При потере попытки новый исполнитель читает снимок заново. Apply берёт authority→epoch→binding→role и child locks, подтверждает срез и срок, применяет данные/аудит. Для глобального пакета `REJECTED` и аудита [SQL v2](../../../internal/migrations/20261228044109_binding_rejection_lockset.sql) сверяет фактические блокировки до, между и после двух вставок. Только их построчные триггеры используют временный набор с проверкой транзакции и команды. [Выбор версии](../../../internal/repo/kaname/pg/binding_bulk_rejections.go) сохраняет v1 при прежней схеме и на границе бюджета. Отмена любой вставки откатывает весь эффект с подтверждением, задание подхватит другой исполнитель. Широкая область кластера и повтор после смены epoch сохраняют общие точки конфликта. [binding inventory](../../../internal/repo/kaname/pg/binding_inventory.go), [capture/apply](../../../internal/repo/kaname/pg/binding_stage.go), [sequence](../../../internal/repo/kaname/pg/binding_stage_sequence.go), [worker](../../../internal/apps/kaname/seed/reconcile_worker.go) | Менять по одному положительному и отрицательному источнику под управляемым барьером. Проверить имя/роль/группу, появление ресурса, новый предок, изменение метки, чужую область и непрерывные регистрации. Зафиксировать время удержания глобальной границы, отсутствие потери актуального поколения и прежние бюджеты чтений. |
| `backfillRunner.RunOnce` и `backfillRunner.RunEvery` → `StartBindingPass`/`ReadBindingPass` → `verifyGate.Verify`/`verifyGate.VerifyRelationSatisfiesAction` | Короткая транзакция на строке расписания `converge` создаёт один конечный список активных ID и поколений. Срок следующего прохода считается [на primary](../../../internal/repo/kaname/pg/binding_pass_schedule.go) от общего `started_at`. Замена наблюдателя не сдвигает срок. [Наблюдатель](../../../internal/apps/kaname/seed/binding_converge.go) опрашивает индекс незавершённых работ без постоянно занятого соединения. При потере ответа на публикацию сначала повторно читает тот же проход. При старте с той же сборкой повторно используется только свежий полный непустой отчёт с подтверждениями всех поколений. В [источник отчёта](../../../internal/migrations/20261228044106_binding_pass_origin.sql) входят UUID прохода, ревизия продукта, OID базы и время старта postmaster. После восстановления, смены primary и при неполных сведениях требуется новая сверка. При завершении прохода PostgreSQL атомарно публикует счётчики, проверенные диапазоны поколений и отпечаток отсортированного списка. Архив позволяет перечитать результат после смены прохода. После подтверждённого завершения прежней версии [наблюдатель](../../../internal/apps/kaname/seed/binding_work.go) один раз запрашивает текущий стартовый проход даже при отказах в старом отчёте. Сохраняет прежнюю ошибку и отдельно учитывает периодический проход. [Два наблюдателя](../../../internal/repo/kaname/pg/binding_failed_origin_integration_test.go) совместно завершают восстановление без повторной публикации. `TryAcquireSingletonBackfillLock` относится к совместимому пути без `Work`. В `runServe` очередь задана. [Исполнитель](../../../internal/apps/kaname/seed/migrate_backfill.go), [публикация](../../../internal/migrations/20261228044055_binding_completion_history.sql), [проверки прав](../../../internal/apps/kaname/seed/verify_gate.go) | Одновременно инициировать P8, прервать инициатора, применить новое поколение во время прохода и перезапустить наблюдателя. Сверить весь исходный набор с независимым списком и правами, включая удаление/deferred/failed. |
| `runExpiry` → `ListExpiredBindingIDs` → `ExpireBinding` | Каждая реплика независимо получает свободную истёкшую привязку по сроку и ID через `ClaimExpiryAttempt`. Только актуальный владелец фиксирует отзыв, аудит и снятие прав. При продлении или удалении учитывается фактическое состояние на момент операции. Просроченные аренды без действующей работы удаляются ограниченными партиями. В пути без распределённой очереди используется `ListExpiredBindingIDs`. Срок при чтении проверяет `relverdict`. [Получение задания](../../../internal/repo/kaname/pg/reconcile_attempt.go), [отзыв](../../../internal/repo/kaname/pg/binding_withdrawal.go), [проверка прав](../../../internal/repo/kaname/pg/relverdict/query.go) | Удержать P8 и первую истёкшую привязку, убедиться в отказе на настоящем ресурсе после TTL и продвижении последующих независимых истечений. |
| `DrainSelectorVerbsQueue` и `DrainPublishedSelectorVerbsQueue` | [Постановка](../../../internal/migrations/20261228044108_selector_verbs_queue.sql) обновляет поколение для role_id, включая повторный INSERT старого писателя. Реплика арендует одну строку через SKIP LOCKED на минуту и рассчитывает карты до входа в транзакцию. После общей проверки полномочий порядок такой — роль FOR SHARE NOWAIT, селекторы, pending, строка попытки FOR UPDATE NOWAIT. Прочие ожидания ограничены 250 мс или меньшим лимитом. [Фиксация](../../../internal/repo/kaname/pg/selector_verbs_queue.go) требует актуальных поколения, токена, срока по часам БД и публикует квитанцию вместе с картами и снятием pending. После потери ответа сохраняется квитанция именно этого поколения. Очистка по 64 записи пропускает занятую и ожидающую работу. [selector verbs](../../../internal/apps/kaname/seed/selector_verbs_queue.go) | Два drain с одной очередью, задержать первую роль, изменить её глаголы между выбором и apply и проверить независимую роль и выход из переходной схемы. |
| `inviteMailDrainerTask` и `startInviteMailBackstop` | `invite_mail_outbox` хранит намерение по адресату. Пять [производителей](../../../internal/repo/kaname/pg/invite_mail_outbox/outbox.go) получают транзакционный advisory lock по `user_id` до назначения ID. [Проверка порядка](../../../internal/repo/kaname/pg/invite_mail_outbox/partition_order_integration_test.go) останавливает каждого производителя, проверяет независимый ключ, отмену и откат. При смешанном составе строгий порядок публикации работает после ухода прежних писателей. [Обработчик](../../../internal/maildelivery/worker.go) опрашивает БД независимо от NOTIFY. [Захват](../../../internal/repo/kaname/pg/invite_mail_outbox/delivery.go) учитывает первую доступную запись адресата, состояние прежних попыток и паузу повторов. При захвате письма восстановления сверяются `recovery_codes.code_digest`, пользователь, момент постановки и погашение. Чтение по уникальному индексу не блокирует код. Подтверждённый срок старого сообщения фиксируется под замком письма до COMMIT. При отсутствии совпадения старое письмо не обещает срок. [Проверки](../../../internal/clients/recovery_mail_delivery_integration_test.go) охватывают просрочку по часам БД, погашение, удаление строки между повторами и перехват без смены содержания. Два исполнителя на pod отправляют разные письма вне транзакции. Ключ, домен и дата сохраняются в `invite_mail_delivery`. [SMTP](../../../internal/clients/invite_mail.go) повторяет `Message-ID` даже при смене процесса. Отдельный backstop собирает метрики и выполняет retention. [Запуск](../../../cmd/kaname/invite_mail_wiring.go), [публикация](../../../internal/repo/kaname/pg/invite_mail_outbox/outbox.go) | [PG16 и тестовый SMTP](../../../internal/clients/invite_mail_delivery_integration_test.go) проверяют потерю 250 и ACK, отмену, прогресс другого адресата, паузу и откат. Для устранения повторов после приёма нужен relay с дедупликацией по `Message-ID`. |
| `auditShipper.Run` и `runAuditOutboxMetrics` | `audit_outbox` сохраняет исходный факт и статус приёма. [Исполнитель](../../../internal/auditdelivery/worker.go) берёт общую строку протокола `FOR SHARE`, одно событие `FOR UPDATE SKIP LOCKED`, затем 30-секундную попытку в [audit_delivery](../../../internal/migrations/20261228044114_audit_delivery.sql). Принимающий обработчик структурного журнала вызывается после COMMIT. При подтверждении в том же порядке сверяются событие, поколение, UUID и срок по часам БД. Обновление источника и снятие попытки атомарны. При ошибке повтор через 1–300 с. [Запуск](../../../cmd/kaname/audit_shipper_wiring.go), [метрики](../../../cmd/kaname/outbox_metrics_wiring.go) | [Три отправителя и PG16](../../../internal/repo/kaname/pg/audit_delivery_integration_test.go), отмена, задержка, перехват, смена полномочий, независимый прогресс и отказ после изменения источника. Получатель объединяет повторы по `audit.id`. `sent` означает приём обработчиком журнала процесса. Доставку в хранилище за пределами pod подтверждает сам сборщик. |
| `watcher.Run` | [Каждая реплика с `presentedReader`](../../../cmd/kaname/serve.go#L2188) опрашивает `federation_invalidation_events` через [SELECT по `seq > lastSeq`](../../../internal/repo/kaname/pg/workload_federation_wave2_repo.go#L258) каждые 250 мс порциями до 200. Курсор и последние ревизии объектов локальны, замок используется только для локального состояния. [Разрыв последовательности и новый отзыв](../../../internal/workloadfed/invalidation_watcher.go#L109) повышают локальную эпоху чтения отзыва. При ошибке ленты срабатывает журналирование, решение о предъявленном токене продолжает зависеть от чтения primary. Остановка отменяет цикл. Новый pod начинает с нулевого курсора. Цикл работает и при остановке новых обменов. | [Тесты наблюдателя](../../../internal/workloadfed/invalidation_watcher_test.go#L38). Открыта оценка догоняющего чтения и размера локальной карты при росте ленты и числа pod. Номер выделяется до COMMIT, а курсор пропускает поздно зафиксированные записи с меньшим `seq`. Проверить доступ при недоступной ленте на прогретой и новой репликах. |
| `workloadOpsTasks` → `runOIDCSyncLoop` | [Сборка опциональных задач](../../../cmd/kaname/workload_ops.go#L148) добавляет цикл при `KANAME_WORKLOAD_FEDERATION_OIDC_SYNC_ENABLED=true`. При старте и затем по таймеру каждая включённая реплика [последовательно обходит](../../../internal/workloadfed/oidcsync.go#L289) все подходящие политики. HTTP выполняется вне пишущей транзакции, ETag и состояние опроса локальны. Публикация использует тот же CAS, что push. Для 304 или неизменившихся ключей [подтверждение](../../../internal/repo/kaname/pg/workload_federation_wave2_repo.go#L45) блокирует провайдера `FOR KEY SHARE`, затем политику `FOR UPDATE`, сверяет поколение и фиксирует свежесть с аудитом. После остановки другой цикл читает актуальный снимок из БД. | [Тест обновления и 304](../../../internal/workloadfed/oidcsync_test.go#L166). AA-10 открыта. Реплики повторяют одинаковые сетевые чтения и подтверждения. Нужна проверка прогресса независимых политик при медленном источнике и смене исполнителя. |
| `workloadOpsTasks` → `runAuditShipperLoop` | Включается для заданного `KANAME_AUDIT_SIEM_SINK_URL`. Каждый процесс периодически считает задолженность и [может выбрать ту же доступную партию без аренды](../../../internal/auditdelivery/pg_store.go#L63). HTTP выполняется вне транзакции. [Квитанция или срок повтора](../../../internal/auditdelivery/pg_store.go#L138) сохраняются по (получатель, событие). Первая успешная квитанция сохраняется при повторе. После потери процесса с событием без квитанции возможна повторная отправка, получатель дедуплицирует по ID события. [Первый запуск](../../../internal/auditdelivery/pg_store.go#L200) берёт табличные блокировки источника и квитанций для создания общей строки бюджета. Далее триггеры [считают задолженность](../../../internal/migrations/20261228010000_workload_audit_reserve.sql#L20) в этой строке при записи аудита и подтверждении доставки. | [Перезапуск, частичные квитанции и изоляция](../../../internal/repo/kaname/pg/workload_federation_wave7_e05_persistent_integration_test.go#L121), [последнее место в бюджете](../../../internal/repo/kaname/pg/workload_siem_budget_integration_test.go#L17). AA-09 и AA-10 открыты для разделения работ между pod, конкурирующих повторов и оценки ожиданий на общей строке бюджета при росте нагрузки. |
| `fga_outbox`, `subject_change_outbox` и журнал ресурса | `fga_outbox` применяется через SQL fold `relation_fact_follows_journal`, в транзакции мутации. Tombstone и материализация сохраняют координату кортежа и связь с реальным источником. Дубли требуют одинаковых правил дедупликации и порядка ключей. `subject_change_outbox` и `resource_journal` — общие журналы для курсоров и подписок. Состояние читателя, watermark и удержание задают допустимое удаление. [relation fact fold](../../../internal/migrations/20261005040457_relation_fact_fold_takes_locks_in_one_order.sql), [outbox writes](../../../internal/repo/kaname/pg/fga_outbox), [subject retention](../../../internal/repo/kaname/pg/subject_change_retention.go), [subscription](../../../internal/subscriptionjournal) | Сравнить отправку события и факт до/после COMMIT, применить удаление и новый источник в изменённом порядке, проверить cursor после потери NOTIFY. |
| `runProviderCompensationMetrics` и `runReconcileOutboxMetrics` | Первый читает оставшуюся `provider_compensation_outbox`, writer/drainer внешнего IdP снят вместе с соответствующей административной функцией. Отдельная уборка удаляет доставленные. Для живых записей прежней установки механизм миграции/разрешения следует проверить. Второй считывает агрегаты очереди сверки. [наследуемая очередь](../../../internal/clients/provider_compensation_outbox.go), [компенсации retention](../../../internal/repo/kaname/pg/provider_compensation_retention.go), [metrics](../../../cmd/kaname/reconcile_outbox_metrics_wiring.go) | В совместимой обновляемой базе сверить прежние недоставленные и poisoned записи. Для текущей установки подтвердить отсутствие производителя новых компенсаций. |
| `startLROReconciler`, `operations.StartRetentionSweep`, `startSecretBackstop` | На каждом pod [цикл восстановления](../../../cmd/kaname/recovery.go) стартует сразу и повторяется с интервалом 5 с. За один проход отводится до 3 с и до 128 опросов. [RecoverOperation](../../../internal/repo/kaname/pg/operation_recovery.go) выбирает одну доступную операцию с `SKIP LOCKED`. Попытка, отметка эффекта и результат хранятся на primary. После потери ответа COMMIT отмена и восстановление закрывают прежнее соединение до [сверки](../../../internal/repo/kaname/pg/operation_commit_witness.go) полного XID, версий обеих строк и полномочий primary. Timeline и время запуска связывают писателя с единственной активированной передачей без изменения поколения. [Проверка с синхронными репликами](../../../cmd/migrator/operation_transfer_live_commit_test.go) различает временную паузу, подтверждённый переход и физическое восстановление. Описание по командам см. в [карте операций](active-active-operation-inventory.md). [Очиститель](../../../internal/repo/kaname/pg/ops_secret_sweeper.go) читает до 200 завершённых ответов каждого типа после обеих отсрочек и двух минут запаса, пропускает занятые и освобождает соединение перед разбором. Повторно захватывает сначала операцию, затем разрешение на обработку. Сверяет ID, тип, время и отпечаток ответа. Очистка и отметка сохранённой версии атомарны. Нечитаемая версия остаётся для разбора. Новые байты и потерянная до COMMIT попытка возвращаются в следующий проход. [recovery wiring](../../../cmd/kaname/recovery.go), [secret backstop](../../../cmd/kaname/secret_backstop.go), [corelib version](../../../go.mod) | Потеря исходного pod и неопределённый COMMIT, заблокированный resolver, повтор с тем же ID, исключение pinned и live операций из уборки, прогресс соседнего ключа. |
| `startExpiredCredentialReclaim` | После DB cutoff и grace чистит партии из `user_oauth_clients` и `service_account_oauth_clients`. Берёт небольшую партию через `SKIP LOCKED`, защищает владельцев и каскады, может работать в dry-run. Rerun не сохраняет локальную позицию. [reclaim wiring](../../../cmd/kaname/expired_credential_reclaim.go), [reclaimer SQL](../../../internal/repo/kaname/pg/expired_credential_reclaimer.go) | Совместить release квоты, продление и удаление/снятие владельца, затем выключить занятый pod и проверить повтор без снятия живой записи. |
| `startSigningKeyMaintenance` | На каждом pod общий предел раунда в две минуты действует для `RotateIfDueWithinDeadline`, `ObserveRetirements` и `SweepRemovable`. Единственный ACTIVE обеспечен в БД. Ожидаемое поколение проверяет `ReplaceActive(next,expected)`. После прерывания следующий проход разбирает незавершённую публикацию. Наблюдатель делит по ID до 32 зафиксированных RETIRED через SKIP LOCKED. [Срок публикации](../../../internal/migrations/20261228044119_signing_retirement_observation.sql) учитывает момент первого наблюдения после исключения старых процессов и последнюю дату ключа. До истечения 105 минут снятие и откат защиты запрещены. Компрометация действует сразу. [maintenance](../../../cmd/kaname/signing.go), [keystore](../../../internal/apps/kaname/api/signingkeys/keystore.go), [key repo](../../../internal/repo/kaname/pg/signing_key_repo.go) | Одновременная ротация, остановка между созданием и активацией, компрометация, время приемлемости прежнего ключа и положительное/отрицательное чтение на каждой реплике. |
| `startRetentionSweeps` → `startJournalRetentionSweep` и собственный sweeper | В `retention.Subjects` входят replay утверждений, отозванные сессии, minted cutoff, окно регистрации, журнал смены субъекта, обработанный reconcile outbox, доставленные компенсации, записи access token церемонии. `WithHumanSessions` добавляет сессии, failures, recovery/verification/email-change codes, pending MFA, три вида challenges, окна источника и отправки. Ошибки входа, новые подключения TOTP, три вида испытаний ключей, коды подтверждения и смены адреса, окна источника и доставленные компенсации удаляются независимыми ограниченными партиями. Удаление берёт только подходящие по часам БД строки через `FOR UPDATE SKIP LOCKED`. Другой исполнитель подбирает освобождённый остаток после отката. Письма с уже истёкшими кодами снимаются также без отметки доставки. Удаление журнала защищено watermark и retention reader. [wiring](../../../cmd/kaname/retention.go), [registry](../../../internal/apps/kaname/retention/registry.go), [login reapers](../../../cmd/kaname/loginlane.go), [subject change](../../../internal/repo/kaname/pg/subject_change_retention.go) | На PG16 [два исполнителя](../../../internal/repo/kaname/pg/independent_retention_contention_integration_test.go) используют разные пулы под рабочей ролью. Проверяются все девять занятых кандидатов, отказ при фиксации и повторный пустой проход. Под нагрузкой проверить границы времени, сохранность подлежащего доставке, причину удаления недоставленного письма с истёкшим кодом, удержание cursor и отсутствие ожидания на занятом ключе. |
| `superviseStartupTask` → `runMaintenance`, `orphanScopeSweeper.RunOnce`, `orphanMirrorSweeper.RunOnce`, `danglingProjectMirrorSweeper.RunOnce` | На старте и по отдельному [таймеру](../../../cmd/kaname/maintenance_task.go) каждые 30 с для известной ревизии или 5 мин для сборки без номера [планировщик](../../../internal/repo/kaname/pg/startup_census.go) использует отдельный `pg_try_advisory_xact_lock` каждого вида для совместимости со старым процессом. Согласованный снимок REPEATABLE READ охватывает SQL переписи и запись времени её завершения в [расписании](../../../internal/migrations/20261228044110_startup_sweep_work.sql). Переиспользование ограничено пятью минутами, той же сборкой, БД и запуском сервера. [Зеркало без родителя](../../../internal/repo/kaname/pg/orphan_mirror_adapter.go) и [с отсутствующим проектом](../../../internal/repo/kaname/pg/dangling_project_mirror_adapter.go) диагностируются на одном соединении на проход. Явный ремонт владельцем повторно проверяет строку в отдельной подписанной транзакции. | Проверить отмену и перехват, одновременные разные виды, совместную версию и ручной ремонт в [тестах согласованного снимка](../../../internal/repo/kaname/pg/startup_mirror_census_integration_test.go). При отмене до фиксации отметка об успехе не появляется. |
| `orphanScopeSweeper.RunPending` и `orphanScopeSweeper.Plan` → `PlanOrphanScopes` → `ClaimOrphanScope` → `CompleteOrphanScope` | Каждая реплика [забирает из очереди](../../../internal/repo/kaname/pg/orphan_scope_adapter.go) одну отсутствующую область по типу и ID с UUID поколения, уникальной попыткой и арендой по часам БД. Планирование не заменяет уже выданную попытку. [Отзыв](../../../internal/apps/kaname/seed/orphan_scope_sweep.go) повторно проверяет физическое отсутствие аккаунта или проекта, выполняет снятие прав, outbox и аудит. Подписанный писатель выбирается для каждой попытки по [действующей публикации](../../../cmd/kaname/maintenance_task.go). В [одной порции](../../../internal/apps/kaname/shared/revoke_scope_bindings.go) до восьми выдач. Занятый advisory-ключ прерывает порцию сразу, ожидание строки ограничено 50 мс, попытка ограничена двумя секундами. Строка очереди захватывается последней без ожидания, сверяются попытка, поколение и срок. Полный отзыв закрывает область. Если есть продолжение, предыдущий токен гасится, очередь освобождается и порция аудируется отдельно в той же транзакции. | [Перехват](../../../internal/repo/kaname/pg/orphan_scope_work_integration_test.go) после потери процесса возможен без перезапуска и новой переписи. Сбой одного задания откладывает только его. Проверить приостановленный аккаунт и проект, позднюю попытку, отсутствие частичного отзыва, пул из одного соединения, запрет потери незаконченной работы при откате. |
| В том же startup task `resource_mirror.Divergence`, `seed.BackfillOwnerBindingsWithFacts`, `seed.ReseedSystemRoleVerbs`, `seed.ReseedSystemRoleRuleRefs`, `seed.LogSystemGrantCensus` | Дивергенция и перепись — чтение, backfill строит общие owner binding rows, список задаёт ID системных ролей. Для каждой роли обе проекции читают текущие правила под замком роли в своей транзакции. [Писатель установки](../../../internal/repo/kaname/pg/installation_authority_writer.go) удаляет лишние и добавляет отсутствующие строки. Совпадение охвата и всех полей селектора сохраняет строку и точную карту. Отдельно выполняются сверка карты и снятие задания. При статическом и опубликованном контракте исходные наборы различаются. Запуск на каждой реплике повторяет перечисление, старт периодического P8 ждёт завершения этой локальной задачи. [owner backfill](../../../internal/apps/kaname/seed/migrate_backfill.go), [verb reproject](../../../internal/apps/kaname/seed/role_verb_reseed.go), [rule refs](../../../internal/apps/kaname/seed/role_rule_ref_reseed.go) | [Барьер перед применением](../../../internal/repo/kaname/pg/binding_restart_integration_test.go) — при повторном старте сохраняется вектор ревизий и один расчёт. Перемена правила между чтением списка и записью восстанавливает новые ссылки и глаголы, включая подстановку. |
| `catalogSnapshot.Run`, `runPublishedAuthorization`, `identityGrowth.Run`, `admission.report` | Локальные каталоги и метрики читают общую базу. Снимок активной публикации пинится в запросе, перед применением writer или ответом выполняется относящаяся к пути проверка. Чтение метрик общих таблиц каждым pod увеличивает совокупные чтения. [snapshot](../../../cmd/kaname/catalog_snapshot_wiring.go), [publication refresh](../../../cmd/kaname/published_authorization.go), [identity metrics](../../../cmd/kaname/identity_growth_wiring.go) | Снять observer и восстановить, проверить считывание активной редакции и рост стоимости наблюдения с числом реплик. |

## Пересверка SQL и обновления

Источники SQL включают запросы адаптеров, код миграций и тела установленных
`SECURITY DEFINER` функций, включая те, которые формируются через
`DO … EXECUTE` и заменяются поздними миграциями. Для каждого семейства ниже
нужно получить именно эффективные определения в чистой и обновлённой БД.
Порядок следует по фактическим поискам/проверкам положительных и отрицательных
строк. Наличие общего барьера в DDL или drain важно сопоставить с вызовами
из работающего pod.

| Семейство SQL | Что должно присутствовать в сверке |
|---|---|
| Базовая форма IAM, журналы и SQL constraints | [`0001_initial.sql`](../../../internal/migrations/0001_initial.sql) плюс поздние замены. Проверить индексы и предикаты уникальности для пользователя (включая нормализованный адрес и external ID), членства/группы, областей и имён, ключей, квот, операций, admin grant, credential challenge, outbox. Каскады/FK берут строчные блокировки, хотя SQL вызова содержит только один INSERT/UPDATE/DELETE. |
| Лицо, допуск, ключ, отзыв и восстановление | [`20260917120000`](../../../internal/migrations/20260917120000_registration_carrier_keys_the_admission_rate.sql), [`20260927190000`](../../../internal/migrations/20260927190000_address_verification_is_our_verb.sql), [`20261003202945`](../../../internal/migrations/20261003202945_subject_cutoff_writes_both_records_under_one_lock.sql), [`20261007150000`](../../../internal/migrations/20261007150000_email_change_is_confirmed_from_the_new_address.sql), [`20261008120000`](../../../internal/migrations/20261008120000_access_key_revoke_ends_the_sessions_of_the_person.sql), [`20261012120000`](../../../internal/migrations/20261012120000_address_claimed_ends_the_sessions_of_the_previous_holder.sql), [`20261228044053`](../../../internal/migrations/20261228044053_parallel_registration.sql). Проверить совпадение порядка carrier/person → method/code/key → session/cutoff/audit, уникальные bearer/refresh/assertion координаты и deferred guard. |
| Авторитет, каталог, публикация, Gen1 и FULL | [`20261113150000`](../../../internal/migrations/20261113150000_authority_writer_protocol_checks_its_transaction.sql) (`authority_protocol_*`), [`20261113190000`](../../../internal/migrations/20261113190000_authority_bundle_lifecycle_drains_before_activation.sql), [`20261114000000`](../../../internal/migrations/20261114000000_policy_source_epochs.sql), [`20261114140000`](../../../internal/migrations/20261114140000_full_writer_contract_is_owner_activated.sql), [`20261121130000`](../../../internal/migrations/20261121130000_publication_revision_closes_authority_at_commit.sql), [`20261121140000`](../../../internal/migrations/20261121140000_publication_activation_watermark.sql). Проверить SQL lock keys, set role, ratification на COMMIT, справедливость drain, повторную загрузку после сбоя, владельца и доступ к каждому фактически вызываемому entry. |
| Права, source-population, registry и отмена | [`20261005040457`](../../../internal/migrations/20261005040457_relation_fact_fold_takes_locks_in_one_order.sql), [`20261026090001`](../../../internal/migrations/20261026090001_reconcile_registration_and_creator_lineages.sql), [`20261113220000`](../../../internal/migrations/20261113220000_binding_stage_epochs.sql), [`20261113230000`](../../../internal/migrations/20261113230000_binding_mutation_scopes.sql), [`20261114050000`](../../../internal/migrations/20261114050000_binding_delegation_mutation_preflight.sql), [`20261130153500 registry delivery`](../../../internal/migrations/20261130153500_registry_delivery.sql) и [`20261228044052`](../../../internal/migrations/20261228044052_binding_inventory.sql). Проверить scope/epoch lock, grant children, source proofs, block/retirement, source receipt, trigger fold и поколение прохода. Учесть изменения таблиц и режимов залочки, генерируемые `registry_delivery`. |
| Ресурсные решения, child, ACL и metadata | [`20261114130000`](../../../internal/migrations/20261114130000_resource_decisions_compile_before_clock.sql), [`20261115100000`](../../../internal/migrations/20261115100000_metadata_updates_prepare_before_authority_clock.sql), [`20261115150000`](../../../internal/migrations/20261115150000_full_crud_commands_compile_before_clock.sql) и цепочка child [`20261115160000`](../../../internal/migrations/20261115160000_child_registration_catalog_contract.sql) – [`20261115270000`](../../../internal/migrations/20261115270000_child_registration_runtime.sql). Порядок plan→preflight→clock→receipt/apply, в том числе owner grant, cross-account и изменение родителей. Для reserved discovery проверить [`20261203100000`](../../../internal/migrations/20261203100000_authority_policy_discovery_reservation.sql), [`20261203100001`](../../../internal/migrations/20261203100001_authority_resource_policy_discovery_reservation.sql), [`20261203100002`](../../../internal/migrations/20261203100002_authority_group_policy_discovery_reservation.sql) и доступы runtime роли. |
| Операции и подписка | Цепочка SQL [`20261220192000`](../../../internal/migrations/20261220192000_operation_resource_incarnations.sql) – [`20261221032000`](../../../internal/migrations/20261221032000_operation_signed_user.sql), [`20261221041100`](../../../internal/migrations/20261221041100_accounts_track_suspension_revision.sql), [`20261221122000`](../../../internal/migrations/20261221122000_account_scope_requires_active.sql), [`20261221140000`](../../../internal/migrations/20261221140000_account_cluster_reconcile.sql) и [`20261221161000`](../../../internal/migrations/20261221161000_subscription_event_ownership.sql). Проверить ownership origin/incarnation, capture/birth guards, отсутствие прежней привязки после повторного создания, сохранение наблюдаемого курсора и остановку доступа для приостановленной области. |
| Федерация, провайдеры и SIEM | [Реестр, версии, привязки, fences и лента](../../../internal/migrations/20261224140000_workload_federation_r4_p0.sql#L62), [Iori и события отключения SA](../../../internal/migrations/20261224140100_workload_federation_r4_wave3.sql#L85), [идемпотентность команд и квитанции SIEM](../../../internal/migrations/20261224140200_workload_federation_r4_wave4.sql#L20), [единый провайдер](../../../internal/migrations/20261225180000_identity_provider_unified_and_transport_trust.sql), [перенос прежних квитанций](../../../internal/migrations/20261227190000_audit_siem_durable_receipts_upgrade.sql), [триггеры общего бюджета](../../../internal/migrations/20261228010000_workload_audit_reserve.sql#L57). При смене версии сверить уникальные ключи, полный порядок источников, переход старых квитанций, повтор команд и непрерывность доставки. |
| Распределённая работа и логический перенос | [`20261228044051`](../../../internal/migrations/20261228044051_binding_reconcile_work.sql), [`20261228044050`](../../../internal/migrations/20261228044050_logical_restore_function_privileges.sql) и [`operator/postgres/logical-restore.sql`](../../../operator/postgres/logical-restore.sql). Проверить активные роли после переноса, stale OID, порядок восстановленных триггеров, просроченные leases, scope и доступность прежних незавершённых поколений. |

Для структурной пересверки сначала получить точки входа и ссылки на классы
блокировок из исходников. Разделять `Up` и `Down` и учитывать SQL в пакетах
зависимостей, закреплённых в [go.mod](../../../go.mod).

```sh
rg --files cmd operator/cmd internal/migrations -g 'main.go' -g '*.sql'
rg -in '(pg_(try_)?advisory_.*lock|lock table|for (no key |key )?(update|share)|skip locked|create( or replace)? (constraint )?trigger|create( or replace)? unique index)' \
  cmd operator/cmd internal/repo internal/migrations -g '*.go' -g '*.sql' -g '!**/*_test.go'
```

На изолированной PostgreSQL для каждой посадки получить реестр всех
пользовательских функций, триггеров и уникальных индексов. Включить новые
и изменённые определения, видимые только после разворачивания SQL. Эти
метаданные позволяют привязать security definer и скрытые каскады к строкам
карты. Динамическое поведение фиксируется барьерами и `pg_locks` на каждом
из двух соединений.

```sql
SELECT n.nspname, p.oid::regprocedure AS routine,
       pg_get_userbyid(p.proowner) AS owner, p.prosecdef, p.proacl,
       pg_get_functiondef(p.oid) AS definition
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname IN ('kaname', 'kaname_history') AND p.prokind IN ('f', 'p')
ORDER BY n.nspname, routine;

SELECT n.nspname, c.relname, t.tgname, t.tgenabled, t.tgfoid::regprocedure,
       pg_get_triggerdef(t.oid) AS definition
FROM pg_catalog.pg_trigger t
JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname IN ('kaname', 'kaname_history') AND NOT t.tgisinternal
ORDER BY n.nspname, c.relname, t.tgname;

SELECT n.nspname, c.relname, pg_get_constraintdef(k.oid) AS definition
FROM pg_catalog.pg_constraint k
JOIN pg_catalog.pg_class c ON c.oid = k.conrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname IN ('kaname', 'kaname_history')
ORDER BY n.nspname, c.relname, k.conname;

SELECT n.nspname, c.relname, pg_get_indexdef(i.indexrelid) AS definition
FROM pg_catalog.pg_index i
JOIN pg_catalog.pg_class c ON c.oid = i.indrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname IN ('kaname', 'kaname_history') AND i.indisunique
ORDER BY n.nspname, c.relname, i.indexrelid::regclass::text;
```

## Границы решений и оставшиеся проверки

| Наблюдение | Условие, которое остаётся проверить или исправить |
|---|---|
| `applyClaim` передаёт попытку в обе транзакции применения. Отдельное подтверждение использует результат из БД даже после потери ответа на COMMIT. [Проверки прежнего владельца](../../../internal/repo/kaname/pg/binding_claim_integration_test.go) | AA-05. Заморозить A перед apply, дать B перехватить ту же работу, отпустить A до следующего renew. Подтвердить запрет применения и ACK на A. |
| Соответствие события поколению хранится по паре привязки и ID события. Номер события отражает выделение ID до COMMIT, поэтому меньший новый номер тоже принимается. [Очередь](../../../internal/repo/kaname/pg/binding_work.go), [проверка двух фаз](../../../internal/repo/kaname/pg/binding_work_integration_test.go) | AA-05, AA-06, AA-10. Проверить повтор A→B→A и меньший новый ID после большего, подтвердить независимость права от повторной доставки и отсутствие ложных поколений/потерь. Для остальных типов доказать разделение работы и порядок по объекту. |
| `ReadBindingPass` загружает результат из истории, а таблица отчёта хранит состояние независимо от процесса, завершившего проход. Прежние проходы, начатые до обновления схемы, могут не иметь подтверждения поколения. [История](../../../internal/migrations/20261228044055_binding_completion_history.sql) | AA-05, AA-06. Требуется повторно читаемый результат по ID и поколению. Проверка — потерять наблюдателя сразу после CAS, начать следующий проход и восстановить всю прежнюю перепись. При замене pod получатель сверяет происхождение исходного startup и указывает ID отчёта без повторного учёта. [Проверка Kind](../../../.github/scripts/stand-binding-snapshot.sql) сопоставляет с ним полный состав и подтверждения поколений. |
| Операции TTL разделены по привязкам. Переходная очередь глаголов разделена по ролям и поколениям. Переписи старта используют отдельные транзакции планирования. Общая очередь уборки сохраняет остаток по области и допускает смену исполнителя. [expiry](../../../internal/apps/kaname/seed/reconcile_worker.go), [verbs](../../../internal/apps/kaname/seed/selector_verbs_queue.go), [startup](../../../cmd/kaname/serve.go) | AA-06, AA-10. Проверить разделение всех независимых ключей, быстрое возобновление после остановки, прогресс TTL за занятой записью и сохранность расследуемых записей. |
| Квоты клиентского обмена, авторизации и отказов перенесены в PostgreSQL для продуктовых профилей. При первом обновлении локальные счётчики старых процессов недоступны новым репликам. У оператора параметр совместимости `revocation-cache-ttl` равен 30 с. Текущий читатель проверяет отзыв на каждом предъявлении. При смешанном составе проверяется прежнее окно действующих старых реплик. [Переходы между pod](../../../operator/test/kind/session-active.py). [token/authorize limits](../../../internal/clienttokenwire/build.go), [proof window](../../../internal/failurewindow/window.go), [cache](../../../internal/presentedcred/reader.go), [operator config](../../../operator/internal/controller/workload.go) | AA-08, AA-09. Подтвердить семантику смены pod по каждому активному пути, включая прогретый кэш, простой и нагрузку одного и разных ключей. |
| [Общее переключение почты и аудита](../../../internal/migrations/20261228044112_delivery_protocol.sql) | Новая БД начинает с разрешённой доставки. Апгрейд ждёт подтверждения поколения от [контроллера](../../../operator/internal/controller/delivery.go) после ухода прежних pod. [Инициализатор](../../../operator/cmd/kaname-launch/delivery.go) проверяет маркер образа и UUID. При явной паузе автоматическое разрешение запрещено. Откат схемы проверяет обе очереди до первого DROP. [Реальные роли и переходы PG16](../../../internal/repo/kaname/pg/delivery_protocol_integration_test.go). [Ограждение](../../../internal/migrations/20261228044116_delivery_fence.sql) останавливает прежний обработчик до внешнего вызова. При захвате и ACK проверяются поколение протокола и действующая защита очереди. [Откат](../../../internal/repo/kaname/pg/delivery_v1_rollback_integration_test.go) проверяется и на обеих прежних версиях. |
| [Запросы восстановления доступа](../../../internal/migrations/20261228044115_recovery_dispatch.sql) | AA-03, AA-08, AA-10. Выделение номера под краткой блокировкой по нормализованному адресу упорядочивает публикацию. Пустая запись не меняет адресата после регистрации. Срок начинается в БД при постановке. При неуспешной выдаче точка сохранения отменяет все её эффекты. [PG16](../../../internal/repo/kaname/pg/recovery_dispatch_integration_test.go) проверяет обе границы COMMIT, сохранность предыдущего кода, неблокирующую обработку других пользователей, шесть сочетаний состояния и пароля, доступ при обновлении, отмену, тайминг ответа и обработку без уведомления. |
| Для свежей регистрации SQL сужает блокировки между самими свежими регистрациями, проверяя ключи пользователя и затронутые области и откладывая изменение корневой ревизии до COMMIT. Старый и обычный входы, широкие preflight и global reserved discovery остаются смежными путями. [fresh registration SQL](../../../internal/migrations/20261228044053_parallel_registration.sql), [reserved discovery](../../../internal/repo/kaname/pg/reserved_policy_discovery.go) | AA-02, AA-03, AA-04. Барьеры должны измерить ожидание и длительность удержания при чередовании свежих, приглашённых, сверки и прочих независимых операций. |

При выборе письма или аудита другой работник может зафиксировать аренду
после снимка запроса, но до захвата исходной строки. Пустой результат
условного UPSERT означает занятость кандидата. Откат освобождает обе
строки до выбора на новом снимке. За один опрос допускается до четырёх
выборов, затем отдельное отложенное пробуждение. Ошибки БД и транспорта
в этот цикл не входят. [Конкурентный захват обеих очередей](../../../internal/repo/kaname/pg/delivery_claim_contention_integration_test.go)
проверяет чужую квитанцию, FIFO и прогресс независимого получателя.

**Передача primary с работающей доставкой.** [Новая попытка](../../../internal/deliverygate/claims.go)
сначала получает один из двух общих транзакционных advisory-замков,
затем блокирует протокол и запись. Одиночное совпадение ключа не
останавливает очереди. До сетевого вызова все замки освобождены.
Подтверждение входит сразу через протокол. Если исходная строка аудита
занята другой попыткой и вернулся `55P03`, [исполнитель](../../../internal/auditdelivery/worker.go)
после подтверждённого отката повторяет только запись результата, до трёх
раз с паузой 25 мс в том же бюджете. Поколение, содержимое, токен и срок
аренды проверяются заново. Ошибка COMMIT в этот цикл не входит.

Если перед записью квитанции остались попытки, [владелец](../../../cmd/migrator/operation_transfer_delivery.go)
после отката в новой транзакции на том же соединении берёт оба ключа
эксклюзивно в фиксированном порядке. На ожидание отведено две секунды.
Начатые доставки могут подтвердиться. До окончания ожидания владелец
не удерживает блокировки записей протокола и операций. Затем он повторяет
проверку источника, согласования и синхронных реплик. Последнее чтение
под блокировкой протокола и обеих таблиц обязательно до COMMIT. Оно
учитывает и просроченные аренды, и выдачи прежних версий. При отказе
откат возвращает выдачу. [Проверка обеих очередей на PG16](../../../internal/repo/kaname/pg/delivery_transfer_gate_integration_test.go).

**Доставка при смене версии.** После ухода старых исполнителей
[оператор](../../../operator/internal/controller/delivery_activation.go)
повторно проверяет установку, Deployment, объекты ReplicaSet и pod по
одноразовому запросу из инициализатора. Только этот init-контейнер получает
короткоживущий projected token. Role даёт patch одного ConfigMap и чтение
конкретных объектов по имени. [Инициализатор](../../../operator/cmd/kaname-launch/delivery_kubernetes.go)
сверяет UID, поколения, версии объектов и решение оператора. Затем в
[короткой транзакции](../../../operator/cmd/kaname-launch/delivery.go)
без ожидания замка сравнивает версию строки, UUID и режим. При смене
БД разрешение нужно получить заново. После потери ответа повтор читает
фактический режим. У Kubernetes и PostgreSQL разные точки фиксации.
Старые обращения непосредственно перед отправкой по-прежнему запрещает
ограждение в БД. Если судьба прежнего внешнего вызова неизвестна,
владелец сохраняет паузу до сверки с получателем.
[Опыт с первой версией отправителя](../../../operator/test/kind/pg-legacy.sh)
связывает блокировку строки с процессом PostgreSQL у отправляющего pod и
разрывает соединение после приёма письма. [Тестовый SMTP](../../../.github/scripts/stand-mailbox.py)
удерживает последний ответ. Нужны отдельное подтверждение остановки старых
pod, ровно один факт приёма по выделенному адресу и одна запись исходной
очереди. Смена restartToken сама по себе не снимает паузу. После сверки
владелец возвращает pending с новым UUID, повторный допуск восстанавливает
остальные письма и аудит.

**Переход с прежними процессами.** [Флаг](../../../internal/migrations/20261228044118_operation_response_review.sql)
в строке протокола блокирует очистку ответов и наблюдение вывода ключей на
заполненной схеме. Обе миграции инвалидируют допуск старой версии строки.
Для уже действующей доставки сохраняются аренды и поколение. После ухода
прежних pod [оператор](../../../operator/internal/controller/delivery.go)
ожидает решения владельца об изоляции прежних исполнителей. В запрос входят
объекты установки и Deployment, состав исходных pod и ReplicaSet, версия
и экземпляр БД. Перед применением инициализатор заново проверяет решение,
сеансы и версию строки. При смене состава или базы требуется новый запрос.
[Инструкция](../../../operator/README.md#обновление-заполненной-базы-и-остановка-старых-процессов).

**Разблокировка пользователя.** [Обе модели](../../../internal/migrations/20261228044120_user_unblock_effect_reservation.sql)
держат вход в общий протокол до конца команды. Подготовка и удержание источников
остаются общей областью. Резервирование изменяемых данных до финального времени
проверяет операцию, при необходимости пароль и домашнее членство, затем ID аудита.
Занятость помечается до эффекта. [Исполнитель](../../../internal/repo/kaname/pg/user_unblock_writer.go)
заново проверяет состав после подтверждённого отката. После трёх конфликтов
возвращает Aborted. Отмена, неизвестная фиксация и чужой 55P03 не дают права на
повтор эффекта. Две отсечки отзыва, снятие блокировки, аудит и итог операции
фиксируются вместе. Смена пары SQL-функций ждёт завершения начатой команды,
при откате занятый ключ отклоняет DDL.

**Продолжение начальной установки.** Миграция 208 закрепляет экземпляр
и эпоху уже при своём COMMIT. Если ещё не завершён один из шагов 209–213,
[инициализатор](../../../operator/cmd/kaname-launch/operation_bootstrap.go)
принимает точный префикс того же манифеста при совпадении отпечатка журнала,
происхождения базы, линии времени и параметров записи. Допуск закрыт,
права чтения версии и исполнитель ещё не подготовлены. После последней
миграции инициализатор завершает выдачу прав и открывает допуск один раз.
Установка с существующим кластером и без подтверждения происхождения базы
сохраняет обычную проверку изоляции прежних процессов владельцем.

[Шаг 211](../../../internal/migrations/20261228044335_binding_empty_account.sql),
[шаг 212](../../../internal/migrations/20261228044338_binding_project_projection.sql)
и [шаг 213](../../../internal/migrations/20261229001342_binding_target_project.sql)
меняют каталог функций в обоих направлениях. После проверки владельца эксклюзивный барьер AUTH
дожидается писателей, допущенных в общий протокол. Ожидание ограничено
десятью секундами. Транзакция чтения может продолжить снимок между
`access_bindings` и `access_binding_subjects` без захвата этих таблиц миграцией.

**Откат доставки.** [CLI владельца схемы](../../../cmd/migrator/delivery_rollback.go)
объединяет запрошенную часть связанных миграций с 20261228044112
по 20261229001342 в одну транзакцию. Для активации приглашений, пересчёта
и разблокировки пользователя первым захватывается общий ключ команд полномочий.
При переходе через 060000, 065630, 065800, 065900 или 065930 CLI вызывает
`authority_protocol_drain()` один раз перед первым изменением. Тела отката
проверяют, что транзакция по-прежнему удерживает барьер.
Под блокировкой журнала Goose проверяется последняя запись каждого шага,
включая ближайшую сохраняемую миграцию при откате на промежуточный номер.
Отсутствующая или отменённая запись прерывает откат до DDL. При снятии 209
требуется и свободная очередь входа v2 на ключе `(1262569344,0)` до первого
изменения схемы, включая групповые откаты с 211, 212 и 213. Снятие только шагов выше 209
сохраняет этот вход и не требует освобождения очереди. Затем проверяются
режим, исходные события и попытки аудита, исходные письма и их попытки,
очередь восстановления, пользователей, операции и ключи подписи. До DDL проверяются состав истории,
занятые очереди и долг всех снимаемых шагов. Блокировка таблиц с NOWAIT
даёт 55P03, попытки и неприменённые запросы дают 55000. Ожидание журнала
до начала транзакции и зависимых объектов PostgreSQL ограничено.

Перед снятием защиты надо остановить и изолировать от повторного запуска все
поколения отправителей, сверить доставку с приёмниками, закрыть подключения
к этой БД. Включая соединения контроллеров, пулов и средств наблюдения.
Владелец подтверждает это при вызове
`kaname-migrator down --target 20261228044115 --confirm-delivery-workers-stopped`.
При отказе сохранить изоляцию, проверить состояние через `status`, устранить
причину. После успеха проверить новую генерацию, оба флага выключены,
обе исходные очереди и их содержимое сохранены. Повторный `up` сохраняет
эту паузу. Только владелец может вернуть режим pending с новым UUID для
повторного допуска. Откат дальше границы 20261228044112 снимает сам протокол.
Тогда изоляцию обеспечивает владелец до проверки новой установки, поскольку
следующий `up` заново определит режим по данным. Ранее выпущенные миграции
вне группы выполняются отдельными шагами Goose.
[Проверка CLI на PostgreSQL](../../../cmd/migrator/delivery_rollback_integration_test.go).

Для терминального письма без действующей попытки используется
[порядок сверки с получателем](../../../deploy/sql/archive-terminal-invite-mail.md).
[Команда владельца](../../../deploy/sql/archive-terminal-invite-mail.sql)
требует ручной паузы с проверенным UUID, сверяет ID и штамп, сохраняет
решение в закрытой схеме и снимает обе строки одной транзакцией. Отправка
не имитируется. При потере ответа повтор с теми же данными сверяет архив.
При резервировании учитывается отдельная схема архива.
[Проверки на PostgreSQL](../../../internal/repo/kaname/pg/invite_mail_outbox/terminal_archive_integration_test.go).

**Срок действия и уборка писем.** [Обработчик](../../../internal/repo/kaname/pg/invite_mail_outbox/retention.go)
берёт допуск доставки, затем ограниченную партию исходных строк по ID
с пропуском занятых. Следующая команда в READ COMMITTED видит штамп,
который мог появиться между выбором и захватом письма. При действующей
аренде результат по-прежнему принадлежит отправителю. У получившего
подтверждение SMTP письма остаётся квитанция. Просроченное письмо без
попытки удаляется. Для прерванной попытки штамп остаётся с окончательным
решением, открытый код удаляется, время приёма SMTP остаётся пустым.
Позднее подтверждение теряет силу. Прежнее основание отказа сохраняется.

[Защита в PostgreSQL](../../../internal/migrations/20261228044308_bearer_letter_retention.sql)
принимает точный срок восстановления из письма. Для прежнего формата
всех трёх видов она ищет срок в соответствующей таблице кодов по пользователю,
времени общей транзакции и свёртке. Целые минуты применяются только при
отсутствии исходной записи. Нечитаемый явный срок не превращается в ноль.
При откате до версии с прежним уборщиком триггер продолжает защищать
новые письма под именем `bearer_letter_retention_legacy`. При повторном
обновлении он заменяется в транзакции под блокировкой таблицы. CLI удаляет
защиту совместимости при снятии таблицы штампов. Проверки охватывают
[сроки](../../../internal/repo/kaname/pg/bearer_letter_sweep_integration_test.go),
[конкуренцию](../../../internal/repo/kaname/pg/independent_retention_contention_integration_test.go)
и [сверку с получателем](../../../internal/repo/kaname/pg/invite_mail_outbox/retention_integration_test.go).

Для штампа, уже потерявшего исходную строку на старой версии, требуется
[решение владельца](../../../deploy/sql/archive-orphan-invite-mail.md).
[Отдельная команда](../../../deploy/sql/archive-orphan-invite-mail.sql)
проверяет отсутствие письма под блокировкой и записывает подтверждённое
решение. Она не создаёт письмо и не ставит отметку доставки.
[Переход и глубокий откат](../../../internal/repo/kaname/pg/invite_mail_outbox/orphan_archive_integration_test.go)
проверяют подлинную пару ролей, конфликт и повтор решения.

[Поколение адреса](../../../internal/migrations/20261228044117_recovery_address_generation.sql)
меняется в транзакции смены почты, включая возврат к прежнему адресу. До первой
смены сохранённые запросы совместимы с пустым поколением. Чтение цели
и повторная проверка под блокировкой используют одно правило. На входе
[ожидание по ключу](../../../internal/localadmission/writers.go) до получения
соединения применяется к постановке восстановления и операциям общих лимитов
OAuth. У процессов раздельные очереди ожидания. Срок и порядок исполнения
между pod определяет PostgreSQL. Проверяются насыщение очереди, независимые
ключи, отмена, отказ переполненному запросу и возврат соединений.

## Что покрывает автоматическая сверка

[Тест проводки](../../../cmd/kaname/active_active_inventory_test.go) сверяет
с картой пути запуска программ, регистрацию сервисов gRPC, HTTP-поверхности,
явные маршруты login lane и запуск задач в композиционном корне. Предметные
проверки PostgreSQL нужны отдельно. Текущие тесты
[распределения работы](../../../internal/repo/kaname/pg/binding_work_integration_test.go),
[трёх исполнителей](../../../internal/repo/kaname/pg/binding_workers_integration_test.go),
[смены снимка под регистрациями](../../../internal/repo/kaname/pg/binding_registration_conflict_integration_test.go)
и [параллельной регистрации](../../../internal/repo/kaname/pg/admission_parallel_integration_test.go)
дают исходные точки. Для приёмки нужны результаты продуктовых сценариев
выше и профилей [AA-02…AA-12](active-active.md#обязательные-проверки) на одном SHA.
