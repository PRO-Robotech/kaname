# 03. User

## Назначение

**User** описывает человека на платформе. Участие в каждом аккаунте
описывает отдельное членство (`Membership`). Личность создаёт служба.
Регистрация создаёт субъект (`external_id`,
`domain.NewOwnLaneSubject`), способ входа и второй фактор хранятся у неё же
(`login_methods`, `UserService.ResetSecondFactor`). Строка `users` несёт то, что
нужно для авторизации и audit'а: `external_id`, `email`, `display_name`,
`account_id`, `invite_status`.

Особенность: **публичный** `UserService` НЕ имеет метода `Create` — пользователи
создаются ТОЛЬКО двумя путями:

1. **Self-signup** — регистрация полосы входа (`POST /iam/v1/auth/register`,
   `internal/apps/kaname/api/registration`): одной транзакцией заводятся личность,
   личный Account и проект, строка способа входа и сессия.
2. **Приглашение** через `MembershipService.Create`. Для нового адреса администратор создаёт строку PENDING с
   `external_id=""`; письмо приглашения ставится в `invite_mail_outbox` той же
   транзакцией и уходит нашим отправителем (ссылки-предъявителя оно не несёт;
   решение Р24 приёмки ID-MAIL-1); приглашённый регистрируется на тот же адрес, и
   строка активируется в исходе подтверждения адреса (kaname#456) — тогда же
   заполняется `external_id`.
   Повторно письмо шлёт `UserService.ResendInvite`; оба глагола — под одним
   ограничением частоты на адрес (`invite.mail-rate-limit`, списывается
   писателем очереди).

**Use-cases:**
- Mirror identity для AccessBinding (`subject_type=user`, `subject_id=usr_*`).
- Audit-trail: principal в operations / audit_outbox.
- Invite-flow для tenant-onboarding'a (admin приглашает по email).

**Ограничения:**
- `external_id` immutable (изменение → identity-mismatch).
- `account_id` immutable.
- Создавать User напрямую нельзя — только регистрацией либо через создание членства.

## Доменная модель

| Поле           | Тип              | Обязательное | Immutable | Описание                                                            |
|----------------|------------------|--------------|-----------|---------------------------------------------------------------------|
| `id`           | `UserID`         | да           | да        | `usr<17-char>`. Длина 20.                                           |
| `account_id`   | `AccountID`      | да           | **да**    | FK → `accounts(id)`.                                                |
| `external_id`  | `ExternalSubject`| зависит от status | **да** | субъект личности, отчеканенный полосой входа. PENDING → "", ACTIVE/BLOCKED → non-empty. |
| `email`        | `Email`          | да           | нет       | `^[^\s@]+@[^\s@]+\.[^\s@]+$`, ≤254.                                 |
| `display_name` | `DisplayName`    | нет          | нет       | len 1..128.                                                          |
| `invite_status`| `InviteStatus`   | да           | нет       | `PENDING | ACTIVE | BLOCKED`. Меняется ТОЛЬКО действиями `Block`/`Unblock`, НЕ через `Update`. |
| `invited_by`   | `UserID`         | нет          | да        | Кто пригласил (для PENDING). "" если self-signup.                   |
| `created_at`   | `time.Time`      | да (server)  | да        | UTC.                                                                |

**DB CHECK `users_invite_status_consistency`:**
```
PENDING ⇔ external_id = '';  ACTIVE/BLOCKED ⇔ external_id <> ''
```

**Partial UNIQUE:** `users_account_external_id_unique ON (account_id, external_id) WHERE external_id <> ''`.

**ID prefix:** `usr`.
**DB table:** `kaname.users` (`CREATE TABLE kaname.users` в `0001_initial.sql`).

**FK contract:**

```
accounts(id) ──RESTRICT── users.account_id
users(id) ──RESTRICT── accounts.owner_user_id  (circular at bootstrap — см. раздел «Подробности реализации»)
users(id) ──RESTRICT── access_bindings.subject_id (когда subject_type='user')
```

## Sequence diagram — Invite-flow

```mermaid
sequenceDiagram
    autonumber
    participant Admin as Tenant admin
    participant GW as api-gateway
    participant IAM as kaname :9090
    participant DB as Postgres
    participant Invitee as Invitee inbox

    Admin->>GW: POST /iam/v1/memberships<br/>{"accountId":"acc","email":"bob@x","projectId":"prj_...","roleId":"rol_..."}
    GW->>IAM: gRPC MembershipService.Create
    IAM->>IAM: AntiAnonymous + Validate (email)
    IAM->>DB: INSERT INTO operations
    IAM->>DB: BEGIN
    IAM->>DB: INSERT INTO users (status=PENDING, external_id='', invited_by=$admin)
    IAM->>DB: INSERT INTO memberships (user_id, account_id)
    IAM->>DB: INSERT INTO access_bindings (subject=user:usr_pending, role_id, scope=project)
    IAM->>DB: INSERT INTO fga_outbox (role-tuple + hierarchy)
    IAM->>DB: INSERT INTO invite_mail_windows (окно адресата, списание) + INSERT INTO invite_mail_outbox
    IAM->>DB: COMMIT
    IAM-->>Invitee: письмо приглашения (дренаж очереди, наш отправитель)
    IAM-->>GW: Operation
    GW-->>Admin: 200 {id:"iop_..."}

    Note over Invitee,DB: ─── ASYNC: invitee регистрируется на адрес из письма ───
    Invitee->>GW: POST /iam/v1/auth/register {email:"bob@x", password}
    GW->>IAM: полоса входа (mTLS) — регистрация
    IAM->>DB: BEGIN; строка способа входа + письмо подтверждения адреса; COMMIT
    Invitee->>GW: подтверждение адреса (код из письма)
    GW->>IAM: исход подтверждения
    IAM->>DB: UPDATE users SET external_id=$own_subject, status=ACTIVE WHERE id=usr_pending AND status=PENDING
    IAM-->>GW: сессия
    GW-->>Invitee: Set-Cookie session ; 302 → tenant-UI
```

## Sequence diagram — регистрация (self-signup bootstrap)

```mermaid
sequenceDiagram
    autonumber
    participant User as Browser
    participant GW as api-gateway
    participant IAM as kaname (полоса входа)
    participant DB as Postgres

    User->>GW: POST /iam/v1/auth/register {email, password}
    GW->>IAM: полоса входа (mTLS) — регистрация
    Note over IAM,DB: одна транзакция — все следствия
    IAM->>DB: BEGIN
    IAM->>DB: INSERT users (status=ACTIVE, external_id=$own_subject, email)
    IAM->>DB: INSERT accounts (owner_user_id=$new_user)
    IAM->>DB: INSERT projects (account_id=$new_account, name='default')
    IAM->>DB: INSERT access_bindings (subject=$user, role=account-admin)
    IAM->>DB: INSERT fga_outbox (owner + hierarchy + role)
    IAM->>DB: INSERT login_methods; сессия; письмо подтверждения адреса
    IAM->>DB: COMMIT
    IAM-->>GW: сессия
```

## API surface

### Public gRPC (порт 9090)

| RPC      | Sync/Async | Описание                                              |
|----------|------------|-------------------------------------------------------|
| `Get`    | sync       | Получает User по id.                                  |
| `List`   | sync       | Список (filter by `account_id`).                      |
| `MembershipService.Create` | async      | Создаёт членство по адресу. При необходимости выдаёт роль на проекте и ставит письмо в очередь. |
| `ResendInvite` | async | Письмо приглашения ещё раз невыкупленному; то же право и ограничение частоты, что у `MembershipService.Create`. |
| `Update` | async      | Единственное mutable-поле — `labels`.                 |
| `Delete` | async      | Удаление. RESTRICT-FK если есть AccessBinding.        |
| `Block`  | async      | Участие в Account'е запрещено. Идемпотентно по состоянию; `v_update` + порог повышенной аутентификации. |
| `Unblock`| async      | Участие разрешено снова. Та же форма и то же право.   |
| ~~`Create`~~ | — | **Намеренно отсутствует.** Используйте создание членства или регистрацию. |

### Internal gRPC (порт 9091)

| RPC                    | Описание                                                    |
|------------------------|-------------------------------------------------------------|
| `Get`                  | Admin Get.                                                  |

Глагола заведения личности по внешнему удостоверению на internal-полосе больше
нет (kaname#929, приёмка `active-identity-has-a-way-in.md`, AWI-09): вызывающего
у него не осталось, а сам он производил личность `ACTIVE` без способа входа.

### REST mapping

| HTTP    | Path                              | gRPC mapping              |
|---------|-----------------------------------|----------------------------|
| GET     | `/iam/v1/users/{userId}`          | `UserService.Get`         |
| GET     | `/iam/v1/users`                   | `UserService.List`        |
| POST    | `/iam/v1/memberships`            | `MembershipService.Create`      |
| PATCH   | `/iam/v1/users/{userId}`          | `UserService.Update`      |
| DELETE  | `/iam/v1/users/{userId}`          | `UserService.Delete`      |
| POST    | `/iam/v1/users/{userId}:block`    | `UserService.Block`       |
| POST    | `/iam/v1/users/{userId}:unblock`  | `UserService.Unblock`     |
| POST    | `/iam/v1/users/{userId}:resetSecondFactor` | `UserService.ResetSecondFactor` |
| POST    | `/iam/v1/users/{userId}:resetAccessKeys` | `UserService.ResetAccessKeys` |

## Административный запрет участию (`:block` / `:unblock`)

**Предмет — СТРОКА ЧЛЕНСТВА, а не человек.** `users` — строка на пару (личность,
Account); одна личность держит по строке на каждый Account. Запрет принадлежит тому
Account'у, который его наложил, и администратор Account A не выключает человека в
Account B.

**Инвариант схемы, который важно знать оператору:** миграция 0011 держит
глобальный частичный UNIQUE по `external_id` среди `ACTIVE`-строк — «одна
действующая строка на личность». Поэтому набор строк личности это одно действующее
членство плюс сколько угодно запрещённых, и запрет действующего членства лишает
личность единственной действующей строки: аутентификация прекращается везде. Это
следствие инварианта схемы, а не области действия записи.

Следствие для снятия: снять запрет со второй строки, когда у личности уже есть
действующая, **нельзя** — `ALREADY_EXISTS` («User with external_id already
exists»). Сначала запретите действующее членство, потом возвращайте нужное.

**Почему действие, а не поле `Update`.** У пустой `update_mask` семантика полной
замены объекта, а enum в proto3 неотличим от незаданного: клиент, не приславший
поле, запретил бы участие каждому, кого коснулся. У действия маски нет. Плюс это
СОБЫТИЕ, и след обязан уметь это сказать: `iam.user.blocked` / `iam.user.unblocked`
(не `iam.user.updated` с полем внутри). `invite_status` в `update_mask` → 400 с
текстом, называющим действия.

**Идемпотентно по состоянию, а не по переходу**: запрет уже запрещённого — успех.
След пишется и на повторе: кто-то с правом попросил.

**Кто вправе** — `identity_suspender` на `iam_user`, то есть администратор владеющего
Account'а (`super_admin: admin from account`) и, каскадом, администратор облака.
Обычный участник этого права на своей строке не держит, поэтому снять запрет с себя
нельзя — и это осознанно: восстановление пароля блокировку не снимает
(самостоятельное действие не отменяет административное). Порог повышенной
аутентификации — интерактивный; машинный принципал от него освобождён.

**Что НЕ делает.** Уже выданный access-токен доживает свой срок. Немедленно
прекращается ВЫДАЧА нового — на каждой двери (вход полосой входа, выдача
персонального токена, резолв субъекта на краю). Отсечка живых сессий
(`user_token_revocations`) здесь не применяется намеренно: её область — вся
личность, и она обрубила бы сессии там, где личность активна законно. Для «выгнать
человека целиком» есть `ForceLogout`.

**PENDING не блокируется и не разблокируется** → `FAILED_PRECONDITION`
«User \<id\> is not active». У приглашения нет подтверждённой личности (DB-CHECK
`users_invite_status_consistency`), а перевод приглашённого в действующего — это
активация в исходе подтверждения адреса, свой путь. Приглашение отзывают, а не разблокируют.

## Конфигурация

Ручки приглашения: срок строки `invite.ttl`, ограничение частоты писем
`invite.mail-rate-limit.{max-per-window,window}` и отправитель письма `invite-mail.*`
(умолчания — `internal/apps/kaname/config/defaults.go`). Ручек под API внешнего
поставщика личности нет: клиент к нему удалён (шапка
`internal/apps/kaname/api/user/invite.go`), и приглашённый активирует строку
собственной регистрацией.

## Как пользоваться

### Создание членства (curl)

```bash
# Создает PENDING-User в Account acc_xxx с role rol_viewer на project prj_yyy.
curl -X POST http://localhost:18080/iam/v1/memberships \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "account_id":"acc_xxx",
    "email":"bob@example.com",
    "role_id":"rol_viewer",
    "project_id":"prj_yyy"
  }'
# → {"id":"iop_..."}
```

### Get / List

```bash
curl http://localhost:18080/iam/v1/users/usr_xxx -H "Authorization: Bearer $TOKEN"
curl "http://localhost:18080/iam/v1/users?account_id=acc_xxx" -H "Authorization: Bearer $TOKEN"
```

### Типичные ошибки

| Сценарий                                  | gRPC code             | HTTP | Текст                                          |
|-------------------------------------------|------------------------|------|------------------------------------------------|
| Email невалиден                           | `INVALID_ARGUMENT`     | 400  | `Illegal argument email: invalid format`       |
| Delete user, на которого ссылается binding| `FAILED_PRECONDITION`  | 400  | `user is referenced by access_bindings`        |
| Update с `externalId` (через internal)    | `INVALID_ARGUMENT`     | 400  | `externalId is immutable after User.Create`    |
| Update с `inviteStatus` в маске           | `INVALID_ARGUMENT`     | 400  | `inviteStatus is not updatable; use UserService.Block / UserService.Unblock` |
| Block/Unblock на PENDING-приглашении      | `FAILED_PRECONDITION`  | 400  | `User <id> is not active`                      |
| Block/Unblock по отсутствующему id        | `NOT_FOUND`            | 404  | `User <id> not found`                          |
| Unblock, когда у личности уже есть ACTIVE | `ALREADY_EXISTS`       | 409  | `User with external_id already exists`         |

## Как воспроизвести локально

Команды запускаются **от корня репозитория**.

```bash
make -C deploy dev-up
kubectl -n kacho port-forward svc/api-gateway 18080:8080 &

./services/iam/tests/newman/scripts/run.sh --service iam-user

# psql:
make -C deploy psql SVC=iam
# > SELECT id, account_id, email, invite_status, external_id FROM kaname.users LIMIT 10;

# Integration: invite-flow + активация приглашения.
go test -short -count=1 -timeout 120s \
  -run "TestUser|TestUpsertInviteGrant|TestInvite" \
  ./services/iam/internal/repo/kaname/pg/...
```

## Подробности реализации

- **Use-cases:** `internal/apps/kaname/api/user/` (`get.go`, `list.go`, `delete.go`,
  `invite.go`, `mirror_tx.go`, `set_blocked.go`, `update.go`, `audit.go`).
- **Handler:** `internal/apps/kaname/api/user/handler.go` (public и internal —
  `InternalHandler` в том же файле, только `Get`). Глагола приёма исхода
  восстановления от прежнего поставщика у internal-полосы больше нет (kaname#564):
  восстановление доступа ведёт полоса входа,
  `internal/apps/kaname/api/humansession/recovery_complete.go`.
- **Repo:** `internal/repo/kaname/pg/user_repo.go` + `user_pool_repo.go`.
- **Bootstrap path:** `BootstrapPersonalResourcesTx` (`mirror_tx.go`) создает
  User + Account + Project + AccessBindings в транзакции вызывающего —
  регистрации либо активации приглашения, — минуя per-resource `CreateUseCase`.
  FGA tuples — все в одном `fga_outbox` batch.
- **Invite-flow:** `users.invited_by` хранит admin'а; подтверждение адреса
  приглашённым (`ActivateInviteOnVerificationTx`) переводит PENDING-row → ACTIVE
  с `external_id`, отчеканенным полосой входа.
- **DB:** таблица `users` со столбцами `id, account_id, external_id, email,
  display_name, invite_status, invited_by, created_at`.
- **Indexes:** PK `users_pkey(id)`; partial UNIQUE `users_account_external_id_unique`
  `WHERE external_id <> ''`; UNIQUE `users_account_email_unique(account_id, lower(email))`;
  UNIQUE `users_identity_email_uniq(lower(email))`, INDEX `users_email_idx(lower(email))`, partial `users_email_pending_idx`,
  `users_active_external_id_idx`.
- **CHECK:** `users_invite_status_consistency` (PENDING ⇔ external_id='').

## Gotchas / известные ограничения

- Повторный `MembershipService.Create` для того же адреса и аккаунта
  сохраняет ID членства. Пока приглашение в состоянии `PENDING`, служба
  проверяет право продления и применяет ограничение частоты писем.
  Для повторной отправки без продления срока есть `UserService.ResendInvite`.
- **Bootstrap circular FK** — Account.owner_user_id → users(id); first User
  создается ДО Account (within-tx INSERT users → INSERT accounts с
  owner_user_id=just-created). Postgres допускает forward-ref внутри одной TX.
- Индекс `users_identity_email_uniq` обеспечивает уникальность адреса без
  учёта регистра. Приглашение в другой аккаунт создаёт второе членство
  того же пользователя. При одновременной регистрации и приглашении
  сверяйте ID пользователя по итоговой строке членства.

## Связанные компоненты

- [`01-account.md`](01-account.md) — Account создается вместе с первым User'ом.
- [`08-access-binding.md`](08-access-binding.md) — bindings на `subject_type=user`.

## Ссылки на код

- `internal/domain/user.go`
- `internal/apps/kaname/api/user/`
- `internal/repo/kaname/pg/user_repo.go`, `user_pool_repo.go`
- `internal/migrations/0001_initial.sql` (таблица пользователей)
- `tests/newman/cases/iam-user.py`
