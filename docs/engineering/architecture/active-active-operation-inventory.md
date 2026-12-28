<!--
Copyright (c) PRO-Robotech
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Допуск, фиксация и восстановление операций Kaname

Карта дополняет [карту конкурентных путей](active-active-inventory.md) для
[L01](../acceptance/active-active-operation-recovery.md). Дескрипторы объявляют
62 RPC с ответом `Operation` и 60 типов метаданных. `ClusterService` и
`InternalClusterService` делят два типа. Уникальных RPC с отложенным запуском
40, а точек запуска 41, включая 39 вызовов `RunOperation` и два вызова
`RunResourceDeletion`. Число точек учитывает общие реализации и раздельные
signed/совместимые ветви. Синхронных RPC 24. У `SAKeyService.Issue` и `AccountService.Update`
режим зависит от выбранной команды. Установочное делегирование
использует глагол создания и тот же тип метаданных, без отдельного публичного RPC.

`A` — фоновый, `S` — синхронный. В колонке «Допуск» используются общие пути:

- `generic` — `OperationRepo.Create` или `CreateWithPrincipal` до запуска.
  Публичный запрос привязан к проверенному автору, живому сеансу или
  удостоверению и исходной области по `operation_admissions`. Служебный
  запуск без публичного удостоверения использует внутренний вход репозитория.
- `create` — `AdmitResourceCreation` переносит подтверждение рождения новой
  инкарнации в writer; допуск привязан к выбранному ID и родителю.
- `delete` — обычный допуск и `RunResourceDeletion`; публичное удаление
  может запускаться после проверки авторской квитанции.
- `machine` — внутренний слушатель, допуск конкретного внутреннего метода;
  общая служебная личность не получает право на отмену как человек.
- `project` — `admitProjectChange` дополнительно связывает исходный проект и
  хранимый точный ответ, с обычным допуском совместимого пути.
- `signed` — зарезервированная закрытым писателем команда, если она выбрана;
  совместимый путь проходит обычный допуск. Signed `Unblock` использует
  обычный допуск и закрытое тело эффекта.
- `provider` — [общий писатель реестра](../../../internal/repo/kaname/pg/workload_federation_wave4_repo.go).
  Синхронный вызов проверяет область и ключ повтора под блокировкой.
  Новая операция получает допуск в этой же транзакции. Изменение, аудит,
  точный ответ и при наличии ключа ссылка на операцию фиксируются вместе.
  При отказе тело изменения откатывается к точке сохранения. Если допуск
  уже зафиксирован, сохраняется ошибка. При потере процесса до этой записи
  восстановление видит допуск без эффекта. Повтор с тем же ключом сначала
  сверяет автора, область и команду. При совпадении читает исходный результат.
- `access` — отдельный допуск `AccountSuspensionControl`, фиксирующий аккаунт,
  оператора, действие, ключ идемпотентности и ожидаемую редакцию.
- `revoke` — специальный `AdmitRevocation` проверенного шлюза. Допуск
  и защищённое намерение cutoff/JTI фиксируются вместе до выдачи попытки.

`E` — `execution_effect=applied` записан в транзакции эффекта, точный штатный
ответ дописывает тот же исполнитель при успешном возврате. Если ответ потерян,
восстановление подтверждает саму фиксацию и оставляет минимальную квитанцию.
`T` — тот же COMMIT хранит точные терминальные метаданные и ответ или
долговечную ошибку. `P` — отдельное свидетельство подтверждённой первой фазы
или частичного действия. Знак `/` указывает на развилку писателей или исходов.
После ожидания предметных блокировок право применения проверяется перед
фиксацией по выданной попытке и сроку primary. Для SQL-команд, которые уже
сохранили терминал внутри транзакции, последняя проверка признаёт только
собственную фиксацию той же транзакции. Сам факт существования ресурса ничего
не доказывает для текущей операции.

| RPC | Метаданные | Ответ | Режим | Допуск | Точка входа и транзакция эффекта | Доказательство |
| --- | --- | --- | --- | --- | --- | --- |
| `AccessBindingService.Create` | `CreateAccessBindingMetadata` | `AccessBinding` | `A` | `create` | [access_binding/create.go](../../../internal/apps/kaname/api/access_binding/create.go). Прямая и делегированная выдача, FULL и закрытая Gen1 выдача сходятся в `bindingDecisionOnce`; legacy — `doCreate`. Строка, состав субъектов, аудит и обязанности. | `E` |
| `AccessBindingService.Delete` | `DeleteAccessBindingMetadata` | `google.protobuf.Empty` | `A` | `generic` | [access_binding/delete.go](../../../internal/apps/kaname/api/access_binding/delete.go). `withdrawBindingOnce` или legacy `deleteOnce`. Отзыв фактов и удаление выдачи. | `E` |
| `AccessBindingService.Revoke` | `RevokeAccessBindingMetadata` | `AccessBinding` | `A` | `generic` | [access_binding/revoke.go](../../../internal/apps/kaname/api/access_binding/revoke.go). `withdrawBindingOnce` или legacy `doRevoke`. Статус, снятие фактов и аудит. | `E` |
| `AccessBindingService.Update` | `UpdateAccessBindingMetadata` | `AccessBinding` | `A` | `generic` | [access_binding/update.go](../../../internal/apps/kaname/api/access_binding/update.go). FULL `bindingDecisionOnce`, Gen1 `EnrolledBindingMetadataWriter.updateOnce`, legacy `DoWithOperationTx`. В том числе принятие без изменения; reconcile из отдельной очереди. | `E` |
| `AccessKeyService.FinishRegistration` | `RegisterAccessKeyMetadata` | `RegisterAccessKeyResponse` | `A` | `generic` | [access_keys/finish_registration.go](../../../internal/apps/kaname/api/access_keys/finish_registration.go). `AccessKeyRegistrationWriter.RegisterAccessKey` либо `RegistrationWriter`. Потребление challenge, вставка ключа и аудит. | `E` |
| `AccessKeyService.Revoke` | `RevokeAccessKeyMetadata` | `RevokeAccessKeyResponse` | `A` | `generic` | [access_keys/revoke.go](../../../internal/apps/kaname/api/access_keys/revoke.go). `RevokeWriter` в `RevokeUseCase.commit`. Удаление ключа, cutoff, аудит и точный ответ с идентификатором отозванного ключа. | `T` |
| `AccountService.Create` | `CreateAccountMetadata` | `Account` | `A` | `create` | [account/create.go](../../../internal/apps/kaname/api/account/create.go). Gen1 `stagedAccountCreation.CreateAccount`; FULL CRUD и legacy `DoWithOperationTx`. Аккаунт, default project, owner grant, аудит и обязанности. | `E` |
| `AccountService.Delete` | `DeleteAccountMetadata` | `google.protobuf.Empty` | `A` | `delete` | [account/delete.go](../../../internal/apps/kaname/api/account/delete.go). FULL CRUD или обычный writer через `DoWithOperationTxVoid`. Удаление, снятие прав и аудит. | `E` |
| `AccountService.Resume` | `ResumeAccountMetadata` | `google.protobuf.Empty` | `S` | `access` | [account/suspension.go](../../../internal/apps/kaname/api/account/suspension.go). `AccountSuspensionControl.complete` → `account_access_command` на строке аккаунта; проверка ожидаемой редакции и ключа. | `T` |
| `AccountService.Suspend` | `SuspendAccountMetadata` | `google.protobuf.Empty` | `S` | `access` | [account/suspension.go](../../../internal/apps/kaname/api/account/suspension.go). `AccountSuspensionControl.complete` → `account_access_command`; проверка ключа и запись отсечки, статуса и аудита. | `T` |
| `AccountService.Update` | `UpdateAccountMetadata` | `Account` | `A/S` | `generic/provider` | [account/update.go](../../../internal/apps/kaname/api/account/update.go). `AccountMetadataWriter` или FULL `AccountAccessLabelsWriter`, legacy update. Метаданные, аудит и событие меток. [Изменение провайдера](../../../internal/apps/kaname/api/account/external_issuers.go) использует общий синхронный писатель. | `E/T` |
| `CatalogPublicationService.ApplyPublication` | `ApplyCatalogPublicationMetadata` | `ApplyCatalogPublicationResponse` | `S` | `generic` | [module/catalog_publication.go](../../../internal/apps/kaname/api/module/catalog_publication.go). `RunInCatalogPublicationTx`; повторы и публикация получают ответ из того же допуска. Каталог, модель, отзыв и аудит. | `T` |
| `ClusterService.GrantAdmin` | `GrantClusterAdminMetadata` | `ClusterAdminGrant` | `S` | `generic` | [cluster/grant_admin.go](../../../internal/apps/kaname/api/cluster/grant_admin.go). `runAdminOperation` → `RunAdminDecision`/`Begin`. Выдача, FGA и при изменении аудит. | `T` |
| `ClusterService.RevokeAdmin` | `RevokeClusterAdminMetadata` | `ClusterAdminGrant` | `S` | `generic` | [cluster/revoke_admin.go](../../../internal/apps/kaname/api/cluster/revoke_admin.go). `runAdminOperation` → `RunAdminDecision`/`Begin`. Отзыв, FGA, аудит и гарантия последнего администратора. | `T` |
| `GrantDelegationService.Create` | `CreateGrantDelegationMetadata` | `GrantDelegation` | `A` | `generic` | [grant_delegation/create.go](../../../internal/apps/kaname/api/grant_delegation/create.go). `doDelegationWriteTx` у обычной выдачи и установки. При установке тот же commit связывает квитанцию с победившей парой. | `E` |
| `GrantDelegationService.Revoke` | `RevokeGrantDelegationMetadata` | `GrantDelegation` | `A` | `generic` | [grant_delegation/revoke.go](../../../internal/apps/kaname/api/grant_delegation/revoke.go). `applyStagedRevoke` или `revokeOnce`. Отзыв делегирования и производных выдач. | `E` |
| `GrantDelegationService.Update` | `UpdateGrantDelegationMetadata` | `GrantDelegation` | `A` | `generic` | [grant_delegation/update.go](../../../internal/apps/kaname/api/grant_delegation/update.go). `doDelegationWriteTx` берёт блокировку и проверяет сужение. Расширение и успешный ответ без изменений сохраняют точный результат в той же транзакции. | `T` |
| `GroupService.AddMember` | `AddGroupMemberMetadata` | `google.protobuf.Empty` | `A` | `generic` | [group/add_member.go](../../../internal/apps/kaname/api/group/add_member.go). FULL writer проверки прав или совместимый writer членства; факт членства и outbox. | `E` |
| `GroupService.Create` | `CreateGroupMetadata` | `Group` | `A` | `create` | [group/create.go](../../../internal/apps/kaname/api/group/create.go). `enrolledGroupCreation.CreateGroup` либо группа/ownership/audit в обычном writer. | `E` |
| `GroupService.Delete` | `DeleteGroupMetadata` | `google.protobuf.Empty` | `A` | `generic` | [group/delete.go](../../../internal/apps/kaname/api/group/delete.go). `GroupLifecycleWriter` либо обычный writer. Снятие прав и durable обязанности. | `E` |
| `GroupService.RemoveMember` | `RemoveGroupMemberMetadata` | `google.protobuf.Empty` | `A` | `generic` | [group/remove_member.go](../../../internal/apps/kaname/api/group/remove_member.go). `GroupMembershipWriter` либо обычный writer. Факт снятия, аудит и subject-change. | `E` |
| `GroupService.Update` | `UpdateGroupMetadata` | `Group` | `A` | `generic` | [group/update.go](../../../internal/apps/kaname/api/group/update.go). Gen1 `EnrolledGroupMetadataWriter.updateOnce`, FULL prepared metadata и обычный writer. Метаданные, аудит и reconcile. | `E` |
| `IdentityProviderService.Create` | `CreateIdentityProviderMetadata` | `IdentityProvider` | `S` | `provider` | [Создание](../../../internal/apps/kaname/api/identity_provider/handler.go) через `Handler.executeCommand`. | `T` |
| `IdentityProviderService.Disable` | `DisableIdentityProviderMetadata` | `IdentityProvider` | `S` | `provider` | [Отключение](../../../internal/apps/kaname/api/identity_provider/handler.go) через `Handler.executeCommand`. | `T` |
| `IdentityProviderService.Enable` | `EnableIdentityProviderMetadata` | `IdentityProvider` | `S` | `provider` | [Включение](../../../internal/apps/kaname/api/identity_provider/handler.go) через `Handler.executeCommand`. | `T` |
| `IdentityProviderService.PreparePolicy` | `PrepareIdentityProviderPolicyMetadata` | `IdentityProvider` | `S` | `provider` | [Подготовка политики](../../../internal/apps/kaname/api/identity_provider/handler.go) через `Handler.executeCommand`. | `T` |
| `IdentityProviderService.Retire` | `RetireIdentityProviderMetadata` | `IdentityProvider` | `S` | `provider` | [Вывод из эксплуатации](../../../internal/apps/kaname/api/identity_provider/handler.go) через `Handler.executeCommand`. | `T` |
| `IdentityProviderService.RevokeKey` | `RevokeIdentityProviderKeyMetadata` | `IdentityProvider` | `S` | `provider` | [Отзыв ключа](../../../internal/apps/kaname/api/identity_provider/handler.go) через `Handler.executeCommand`. | `T` |
| `IdentityProviderService.UpdateConfig` | `UpdateIdentityProviderConfigMetadata` | `IdentityProvider` | `S` | `provider` | [Изменение конфигурации](../../../internal/apps/kaname/api/identity_provider/handler.go) через `Handler.executeCommand`. | `T` |
| `InternalClusterService.GrantAdmin` | `GrantClusterAdminMetadata` | `ClusterAdminGrant` | `S` | `machine` | [cluster/grant_admin.go](../../../internal/apps/kaname/api/cluster/grant_admin.go). Тот же `runAdminOperation` с внутренним допуском и типизированной квитанцией. | `T` |
| `InternalClusterService.RevokeAdmin` | `RevokeClusterAdminMetadata` | `ClusterAdminGrant` | `S` | `machine` | [cluster/revoke_admin.go](../../../internal/apps/kaname/api/cluster/revoke_admin.go). Тот же `runAdminOperation` с внутренним допуском и типизированной квитанцией. | `T` |
| `InternalIAMService.ForceLogout` | `ForceLogoutMetadata` | `ForceLogoutResult` | `S` | `generic` | [internal_iam/force_logout.go](../../../internal/apps/kaname/api/internal_iam/force_logout.go). `forceLogoutOwnSessions`: cutoff и bulk закрытие сессий; подтверждённая отсечка при отказе teardown сохраняется с частичной ошибкой и аудитом. | `T/P` |
| `InternalInteractiveClientService.Create` | `CreateInteractiveClientMetadata` | `CreateInteractiveClientResponse` | `S` | `machine` | [interactive_client/usecases.go](../../../internal/apps/kaname/api/interactive_client/usecases.go). `CommitClientOperation` сохраняет клиента, проверочное значение и открытый ответ вместе. Секрет доступен только в исходном ответе. Отдельного события аудита у этого метода нет. | `T` |
| `InternalInteractiveClientService.Delete` | `DeleteInteractiveClientMetadata` | `InteractiveClient` | `S` | `machine` | [interactive_client/usecases.go](../../../internal/apps/kaname/api/interactive_client/usecases.go). `CommitClientOperation` фиксирует удаление и отзыв производных credentials; принятый no-op тоже подтверждается. | `T` |
| `InternalInteractiveClientService.Update` | `UpdateInteractiveClientMetadata` | `InteractiveClient` | `S` | `machine` | [interactive_client/usecases.go](../../../internal/apps/kaname/api/interactive_client/usecases.go). `CommitClientOperation` фиксирует метаданные и точный ответ, включая no-op. | `T` |
| `InternalModuleService.Apply` | `ApplyModuleMetadata` | `ApplyModuleResponse` | `S` | `generic` | [module/apply.go](../../../internal/apps/kaname/api/module/apply.go). Gen1/FULL `CatalogWriteRepo.RunInWriteTx`. После подтверждения, потолков, опоры и аудита; принятие той же редакции имеет квитанцию. | `T` |
| `InternalSessionRevocationsService.Revoke` | `RevokeMetadata` | `SessionRevocation` | `S` | `revoke` | [session_revocations/revoke.go](../../../internal/apps/kaname/api/session_revocations/revoke.go). `ExecuteRevocation` → `commitCutoff` и `commitJTI`. Одиночный отзыв сохраняет результат с эффектом. При двух этапах отдельный допуск фиксирует полномочия шлюза. После отсечки `resumeRevocation` проверяет право и исходный срок перед записью JTI. | `T/P` |
| `MembershipService.Create` | `CreateMembershipMetadata` | `Membership` | `A` | `generic` | [user/invite.go](../../../internal/apps/kaname/api/user/invite.go). `InviteDecisions.once` либо `DoWithOperationTx`. Членство, TTL, возможная выдача, аудит, событие и почтовое обязательство. | `E` |
| `ProjectService.Create` | `CreateProjectMetadata` | `Project` | `A` | `create` | [project/create.go](../../../internal/apps/kaname/api/project/create.go). Gen1 `enrolledProjectCreation.CreateProject`; FULL prepared CRUD либо обычный writer. Проект, роль, выдача, аудит. | `E/T` |
| `ProjectService.Delete` | `DeleteProjectMetadata` | `google.protobuf.Empty` | `A` | `project` | [project/delete.go](../../../internal/apps/kaname/api/project/delete.go). FULL CRUD или обычный writer; `admitProjectChange` связывает удаление и точный ответ с исходным допуском. | `E/T` |
| `ProjectService.Update` | `UpdateProjectMetadata` | `Project` | `A` | `project` | [project/update.go](../../../internal/apps/kaname/api/project/update.go). Gen1/FULL metadata writer, protected labels или обычный writer; `admitProjectChange` связывает метаданные и точный ответ с исходным допуском. | `E/T` |
| `ResourceMetadataService.Update` | `UpdateResourceMetadataMetadata` | `ResourceMetadata` | `S` | `generic` | [resource_metadata/update_usecase.go](../../../internal/apps/kaname/api/resource_metadata/update_usecase.go). `mirrorMetadataOperation.finish` после обычного или закрытого protected writer. Composite key, снимок ответа и no-op. | `T` |
| `RoleService.Create` | `CreateRoleMetadata` | `Role` | `A` | `create` | [role/create.go](../../../internal/apps/kaname/api/role/create.go). Gen1 `enrolledRoleMutations.execute`; prepared и legacy через `rolePolicySelection.runPrepared`. Роль, проекции, аудит и reconcile. | `E` |
| `RoleService.Delete` | `DeleteRoleMetadata` | `google.protobuf.Empty` | `A` | `generic` | [role/delete.go](../../../internal/apps/kaname/api/role/delete.go). FULL CRUD или обычный writer в `DoWithOperationTxVoid`. Удаление, снятие и аудит. | `E` |
| `RoleService.Update` | `UpdateRoleMetadata` | `Role` | `A` | `generic` | [role/update.go](../../../internal/apps/kaname/api/role/update.go). Gen1 raw и prepared/legacy через `rolePolicySelection.runPrepared`. Версия роли, правила, проекции и обязанности. | `E` |
| `SAKeyService.Issue` | `IssueSAKeyMetadata` | `IssueSAKeyResponse` | `A/S` | `generic` | [sa_keys/usecases.go](../../../internal/apps/kaname/api/sa_keys/usecases.go). Обе формы федерации проходят `shared.RunOperation`. [Ссылка на провайдера](../../../internal/apps/kaname/api/sa_keys/provider_ref.go) и привязка сохраняются с квитанцией в транзакции выбранного писателя. Secret/keypair — `RunCredentialIssue`, квота, владелец и writer выпуска; квитанция без секрета. | `E/T` |
| `SAKeyService.Revoke` | `RevokeSAKeyMetadata` | `RevokeSAKeyResponse` | `A` | `generic` | [sa_keys/usecases.go](../../../internal/apps/kaname/api/sa_keys/usecases.go). `doRevoke` сохраняет удаление, аудит и точный ответ с идентификатором и временем отзыва в одной транзакции. [Для провайдера](../../../internal/repo/kaname/pg/workload_federation_repo.go) та же транзакция устанавливает границу повторной привязки и фиксирует инвалидацию. | `T` |
| `ServiceAccountService.Create` | `CreateServiceAccountMetadata` | `ServiceAccount` | `A` | `create` | [service_account/create.go](../../../internal/apps/kaname/api/service_account/create.go). Gen1/FULL `enrolledServiceAccountCreation.CreateServiceAccount` либо `DoWithOperationTx`. Запись, права, аудит. | `E` |
| `ServiceAccountService.Delete` | `DeleteServiceAccountMetadata` | `google.protobuf.Empty` | `A` | `generic` | [service_account/delete.go](../../../internal/apps/kaname/api/service_account/delete.go). Gen1 policy/FULL CRUD или legacy. Удаление, отзыв ключей и аудит. | `E` |
| `ServiceAccountService.Disable` | `DisableServiceAccountMetadata` | `ServiceAccount` | `A` | `generic` | [service_account/set_enabled.go](../../../internal/apps/kaname/api/service_account/set_enabled.go). Gen1/FULL `ServiceAccountStateWriter` или legacy. Погашение действующих полномочий, статус и аудит. | `E` |
| `ServiceAccountService.Enable` | `EnableServiceAccountMetadata` | `ServiceAccount` | `A` | `generic` | [service_account/set_enabled.go](../../../internal/apps/kaname/api/service_account/set_enabled.go). Тот же writer статуса и согласованных фактов; допустим уже включённый аккаунт. | `E` |
| `ServiceAccountService.Update` | `UpdateServiceAccountMetadata` | `ServiceAccount` | `A` | `generic` | [service_account/update.go](../../../internal/apps/kaname/api/service_account/update.go). `ServiceAccountMetadataWriter` / protected labels / legacy; метаданные, аудит и reconcile. | `E` |
| `UserService.Block` | `BlockUserMetadata` | `User` | `A` | `generic` | [user/set_blocked.go](../../../internal/apps/kaname/api/user/set_blocked.go). `IdentityLifecycleWriter` либо обычный writer. Статус, cutoff и аудит. | `E` |
| `UserService.Delete` | `DeleteUserMetadata` | `google.protobuf.Empty` | `A` | `delete` | [user/delete.go](../../../internal/apps/kaname/api/user/delete.go). `IdentityLifecycleWriter` либо обычный writer; отсечение, удаление, отзыв и аудит. | `E` |
| `UserService.RemoveFromAccount` | `RemoveUserFromAccountMetadata` | `google.protobuf.Empty` | `A` | `generic` | [user/remove_from_account.go](../../../internal/apps/kaname/api/user/remove_from_account.go). `IdentityLifecycleWriter` либо обычный writer. Отзыв членства и аудит; принятый no-op. | `E` |
| `UserService.ResendInvite` | `ResendInviteMetadata` | `User` | `A` | `generic` | [user/resend_invite.go](../../../internal/apps/kaname/api/user/resend_invite.go). `DoWithOperationTx`; лимит и durable mail intent или подтверждённый no-op. | `E` |
| `UserService.ResetAccessKeys` | `ResetAccessKeysMetadata` | `User` | `A` | `generic` | [user/reset_access_keys.go](../../../internal/apps/kaname/api/user/reset_access_keys.go). `AccessKeysResetWriter`; удаление ключей, погашение challenge, cutoff и аудит. | `E` |
| `UserService.ResetSecondFactor` | `ResetSecondFactorMetadata` | `User` | `A` | `signed` | [user/reset_second_factor_signed.go](../../../internal/apps/kaname/api/user/reset_second_factor_signed.go). Gen1/FULL `ResetSecondFactorWriter.ApplyOperation`; совместимый `SecondFactorResetStore`. Сброс, cutoff и аудит. | `T/E` |
| `UserService.Unblock` | `UnblockUserMetadata` | `User` | `A` | `signed` | [user/unblock_signed.go](../../../internal/apps/kaname/api/user/unblock_signed.go). Gen1/FULL `UserUnblockWriter.UnblockUser`; совместимый `setInviteStatusUseCase`. Статус, cutoff и аудит. | `T/E` |
| `UserService.Update` | `UpdateUserMetadata` | `User` | `A` | `signed` | [user/update.go](../../../internal/apps/kaname/api/user/update.go). Для protected labels `userAccessLabelsWriter.UpdateUserAccessLabels` и точная квитанция; обычные метки — identity/legacy writer и reconcile. | `T/E` |
| `UserTokenService.Issue` | `IssueUserTokenMetadata` | `IssueUserTokenResponse` | `S` | `generic` | [user_tokens/usecases.go](../../../internal/apps/kaname/api/user_tokens/usecases.go). `RunCredentialIssue`; writer под квотой пользователя фиксирует credential, аудит и квитанцию без материала выпуска. | `T` |
| `UserTokenService.Revoke` | `RevokeUserTokenMetadata` | `RevokeUserTokenResponse` | `A` | `generic` | [user_tokens/usecases.go](../../../internal/apps/kaname/api/user_tokens/usecases.go). `doRevoke` сохраняет ответ с идентификатором и исходным временем отзыва вместе с удалением, cutoff и аудитом. | `T` |

## Отмена и восстановление

[Диспетчер](../../../internal/apps/kaname/shared/operation_execution.go)
передаёт проверку выданной попытки исходному исполнителю. До преобразования
ошибки в ответ RPC он отдельно запоминает, удалось ли подтвердить откат.
При потере подтверждения оставляет операцию незавершённой для сверки после
истечения аренды. Терминальный результат исходного исполнителя подтверждается
по выданной попытке и точному сохранённому ответу. Для подтверждения отмены
исполнитель также сверяет исходные метаданные и точную запись отмены.
[Результат попытки](../../../internal/repo/kaname/pg/operation_execution_result.go),
[подтверждение отмены исполнителем](../../../internal/repo/kaname/pg/operation_execution_cancel_result.go)

### Публичная отмена

1. [Публичный слушатель](../../../cmd/kaname/grpc_register.go) подключает
   `OperationService`. Обработчик Corelib вызывает `CancelOwned` один раз
   с владельцем из контекста. Kaname передаёт типизированный
   `Unavailable` клиенту gRPC с текстом `operation cancellation unavailable`.
   Внутренний слушатель предоставляет администратору `ListIamOperations`
   в пределах его полномочий. Вызов публичного `Cancel` там получает
   `Unimplemented`. [Публичный обработчик](../../../internal/apps/kaname/shared/public_operations.go)
2. На каждой реплике `CancelOwned` пропускает по одному вызову с тем же
   ID до проверки сессии и получения соединения из пула. Другие ID не ждут
   этой очереди. Порядок между репликами задаёт PostgreSQL. Запрос
   сверяет подтверждённого пользователя с автором исходного допуска.
   Служебный принципал и чужой ID получают такой же `NotFound`, как
   отсутствующий ID. [Проверка автора и локальная очередь](../../../internal/repo/kaname/pg/operation_owner.go)
3. После получения соединения `CancelOwned` открывает транзакцию
   `READ COMMITTED`, задаёт локальный `lock_timeout` на каждое ожидание
   блокировки не более 100 мс с сохранением меньшего ненулевого значения
   и блокирует строку операции. Затем проверяет и удерживает исходную
   область аккаунта, где она требуется. `UPDATE` повторяет проверку
   автора, живой сессии, области и инкарнации. Строку протокола берёт
   с `FOR SHARE SKIP LOCKED` для текущего экземпляра, линии primary и
   поколения операции. Ожидание в локальной очереди и получение соединения
   идут до установки лимита. [Граница ожидания](../../../internal/repo/kaname/pg/operation_cancel_wait.go),
   [очередь до получения соединения](../../../internal/repo/kaname/pg/operation_cancel_admission_integration_test.go),
   [возврат соединения при истечении ожидания](../../../internal/repo/kaname/pg/operation_cancel_wait_integration_test.go)
4. Если `UPDATE` не изменил ни одной строки, запрос перечитывает точный
   исход под блокировкой операции. Потеря видимости даёт `NotFound`.
   Если операция всё ещё допускает отмену, но поколение протокола
   недоступно для изменения, результатом будет `Unavailable`, как и
   при исчерпании ожидания блокировки. Повтор уже подтверждённой отмены
   возвращает квитанцию с тем же ID, `done=true` и `Canceled`.
   Подтверждённый эффект и другие состояния, закрытые для отмены,
   дают `FailedPrecondition`. При исчезновении аккаунта отдельно
   проверяется точный допуск и эффект удаления для автора с глобальной
   областью доступа. [Ветвление CancelOwned](../../../internal/repo/kaname/pg/operation_owner.go),
   [проверка занятого поколения и повтора](../../../internal/repo/kaname/pg/operation_cancel_protocol_integration_test.go)
5. При изменении строки `CancelOwned` сохраняет для сверки полный XID,
   версии строк операции и допуска, экземпляр, поколение, линию primary
   и привязку протокола. При неопределённом COMMIT закрывает исходное
   соединение до чтения из пула, в том числе при пуле из одного соединения.
   Другой backend PostgreSQL должен увидеть точную запись отмены и статус
   `committed` у того же XID в том же подтверждённом поколении. При
   доказанном откате или невозможности подтвердить фиксацию RPC возвращает
   `Unavailable`. Следующий вызов снова читает точный исход того же ID.
   [Сверка COMMIT отмены](../../../internal/repo/kaname/pg/operation_cancel_commit.go),
   [проверка потери ответа и другого backend](../../../internal/repo/kaname/pg/operation_cancel_commit_integration_test.go)
6. Для отмены и фонового восстановления при смене primary действует
   [общая проверка исхода](../../../internal/repo/kaname/pg/operation_commit_witness.go).
   Единственная квитанция передачи связывает исходного писателя с текущим
   по поколению, привязке, timeline и времени запуска. При закрытии
   источника и записи позиции WAL время запуска должно совпасть.
   Завершение изолированной передачи после перезапуска сохраняет операцию,
   но оставляет ответ на прежний COMMIT неизвестным.
   [Проверка перезапуска](../../../cmd/migrator/operation_transfer_restart_integration_test.go)

Сценарии для пользователя перечислены в [компоненте операций](../components/10-operations.md#отмена).

### Фоновое восстановление

- [`startLROReconciler`](../../../cmd/kaname/recovery.go) запускается на
  каждой реплике. Первый проход начинается сразу, следующий через
  5 секунд после конца предыдущего. Бюджет прохода составляет 3 секунды
  и до 128 попыток выбора. [`RecoverOperation`](../../../internal/repo/kaname/pg/operation_recovery.go)
  берёт одну доступную запись на primary с `SKIP LOCKED`, проверяет поколение
  протокола и перечитывает запись под блокировкой в свежем снимке.
- Если после выбора операции строка протокола занята или поколение
  сменилось, `RecoverOperation` сразу
  освобождает блокировку. Курсор сохраняет прежнюю позицию, фиксации и
  зачёта результата нет. Проход останавливается с причиной
  `protocol_unavailable`. Счётчик
  `kaname_lro_reconcile_protocol_unavailable_total` учитывает такие
  остановки без меток. Следующий проход начинается через 5 секунд.
  [Метрики восстановления](../../../internal/observability/metrics/lro_recorder.go)
- Истёкшая попытка с доказанным отсутствием эффекта завершается ошибкой
  прерывания. Подтверждённый эффект `E` даёт краткую квитанцию. Более
  поздняя редакция ресурса для этого не используется. Старое доказательство
  рождения проверяется по точному допуску и связанной с ним инкарнации.
  Неизвестный тип, нечитаемые метаданные, противоречивые записи и
  историческая операция без доказательства остаются незавершёнными
  с отметкой для разбора.
- При подтверждённом отказе PostgreSQL для выбранной строки обработчик
  продолжает со следующей пары срока и ID. Классификация берёт стабильное
  значение `SeverityUnlocalized`, а при его отсутствии использует
  `Severity`. Продолжение требует подтверждённого отката и подходящего
  SQLSTATE. Верхнюю границу по времени задаёт БД при первом таком отказе.
  После окончания диапазона следующий опрос возвращается к началу.
  Позиция хранится в памяти реплики. Её потеря может вызвать повторную
  проверку строки. [Проверка локализованных ошибок](../../../internal/repo/kaname/pg/operation_recovery_severity_test.go)
- При неопределённом COMMIT восстановления исходное соединение закрывается
  до чтения с другого backend. Сверяются статус `committed` исходного XID,
  версии строк и подтверждённое поколение primary. При потере соединения
  без подтверждения исхода проход прекращается, следующий проход снова
  сверяет БД. Счётчики завершения учитывают только подтверждённые записи.
  [Сверка COMMIT восстановления](../../../internal/repo/kaname/pg/operation_recovery_commit.go)
- Срок и проверка попытки не распространяются на отдельные фоновые очереди.
  Доставка аудита, почты и reconcile получает собственное обязательство в
  транзакции эффекта. Её подтверждение не завершает исходную LRO.
- Подтверждённый `cutoff` для combined Revoke относится только к первой фазе.
  Retry должен исходить из неизменяемого долга того же допуска и не повторять
  cutoff. Завершение или частичный отказ должны сохранять исходное действие.
  Состояние отсечки пользователя само по себе не доказывает её владельца.
- При проверке полноты карта используется вместе с проверкой дескрипторов,
  регистрации на слушателях, мест допуска, запуска, транзакционных записей,
  отмены и подхвата. Проверка AST учитывает порядок записи подтверждения и
  COMMIT, аргумент или получатель вызова для транзакции, обработку ошибки
  и ветку выполнения. Отдельно сверяются передача ошибок из callback,
  транзакции чтения снимков, истечение привязки и две фазы отзыва.
- Для закрытого SQL-писателя карта проверяет тело
  `kaname.record_operation_effect_v1` в миграции допуска. Обе команды
  сверяют ID и UUID попытки. Захват строки предшествует проверке срока
  по часам БД, а уже завершённый ответ принимается по версии строки
  из той же транзакции. Отрицательные контроли изменяют исходный Go или
  SQL и пропускают изменённый текст через ту же проверку. Гонки, порядок
  блокировок и отказ COMMIT проверяются на PostgreSQL по L02–L07.
