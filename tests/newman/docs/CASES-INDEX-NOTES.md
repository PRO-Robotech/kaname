# kaname — CASES-INDEX

Каталог Newman включает модули `cases/*.py` и `cases/owned/*.py`.
Первые генерирует `scripts/gen.py`. Коллекцию FULL из `owned/` проверяет
`scripts/case-logic-census.py` через тот же генератор. Этот файл —
производный каталог. Его порождает и сверяет с деревом `scripts/validate-cases.py`
(обход источника использует тот же загрузчик, что и генерация коллекций).

**Что держит сверщик.** Каталог содержит каждый ID из модулей генератора.
Итог, число кейсов по модулям и список ID сверяются побайтно с результатом
генерации. Повторные ID и пустой обход дают ошибку. Для исчезнувшего из PR ID
нужна запись в `RETIRED-CASES.json` со ссылкой на Go-тест или снятый RPC.

**Чего сверщик НЕ держит.** Он не судит СМЫСЛ записи: что против
идентификатора написана правда, машинно не решается. Перечень ниже назван
поимённо и пересчитан, но описания у каждого кейса нет — оно живёт в шапке
своего модуля и в самом кейсе. Это сказано вслух, чтобы «каталог зелёный»
не читалось шире сделанного.

Каждый ID приведён целиком, чтобы по нему можно было найти сценарий
в исходном модуле, отчёте Newman и журнале снятия.

## Сверка повторов #656

Из корня репозитория запустите
`python3 -B tests/newman/scripts/case-logic-census.py --require-clean`.
С ключом `--json` отчёт содержит координаты каждого запроса, сопоставления
с Go и назначения для #655. Ведомость `scripts/case-logic-evidence.json`
собрана по исходникам Kaname. Основания сохранения записаны по коллекциям.
Для частичных совпадений отдельно указаны строки утверждений и оставшийся
предмет публичной проверки. Решение по конкретному кейсу имеет приоритет.

Доля дублей равна числу действующих кейсов с вердиктом `duplicate`,
делённому на число всех действующих кейсов. Повторные запросы внутри кейса
и несколько назначений маршрутов не увеличивают его вес. Для `partial`
остаются отдельные публичные проверки. Если есть непроверенные кейсы,
маршруты без сверки или незавершённые переносы в Go, доля остаётся
неопределённой и `--require-clean` возвращает ошибку. Изменение проверенной
коллекции требует повторной сверки. Живые вызовы подтверждают отчёты #655.

В #656 сняты повторные анонимные запросы. Для каждой строки в Newman остался
живой вызов с проверкой HTTP 401 и кода 16 в JSON. В Go те же два утверждения
и выбор RPC проверяет [TestAnonymousCallerHTTPMapping](../../../internal/restfront/anonymous_caller_test.go).
Имена подтестов совпадают со снятыми ID. Для IBT-10 указан отдельный шаг.

| Снятый кейс | Оставшийся вызов |
| --- | --- |
| `IAM-ACC-GT-AUTHZ-ANON-DENY` | `AUTHZ-ACCT-GT-OWN-ANON` |
| `IAM-ACC-LS-AUTHZ-ANON-DENY` | `AUTHZ-ACCT-LS-ANON` |
| `IAM-GRP-CR-AUTHZ-ANON-DENY` | `AUTHZ-GRP-CR-A-ANON` |
| `IAM-GRP-DL-AUTHZ-ANON-DENY` | `AUTHZ-GRP-DL-A-ANON` |
| `IAM-GRP-LS-AUTHZ-ANON-DENY` | `AUTHZ-GRP-LS-A-ANON` |
| `IAM-PRJ-CR-AUTHZ-ANON-DENY` | `AUTHZ-PRJ-CR-A-ANON` |
| `IAM-PRJ-DL-AUTHZ-ANON-DENY` | `AUTHZ-PRJ-DL-A-ANON` |
| `IAM-PRJ-GT-AUTHZ-ANON-DENY` | `AUTHZ-PRJ-GT-A1-ANON` |
| `IAM-PRJ-LS-AUTHZ-ANON-DENY` | `AUTHZ-PRJ-LS-A-ANON` |
| `IAM-PRJ-UP-AUTHZ-ANON-DENY` | `AUTHZ-PRJ-UP-A1-ANON` |
| `IAM-ROL-LS-AUTHZ-ANON` | `AUTHZ-ROLE-LS-ANON` |
| `IAM-SVA-CR-AUTHZ-ANON-DENY` | `AUTHZ-SA-CR-A-ANON` |
| `IAM-SVA-DL-AUTHZ-ANON-DENY` | `AUTHZ-SA-DL-A-ANON` |
| `IAM-SVA-LS-AUTHZ-ANON-DENY` | `AUTHZ-SA-LS-A-ANON` |
| `IAM-USR-GT-AUTHZ-ANON-DENY` | `AUTHZ-USR-GT-A-ANON` |
| `IAM-USR-LS-AUTHZ-ANON-DENY` | `AUTHZ-USR-LS-A-ANON` |
| `IAM-WAI-GT-AUTHZ-ANON-DENY` | `IBT-10-ONLY-FACADE-ISSUED-RS256-IS-ACCEPTED` · `anonymous-is-rejected` |

## `cases/authz-deny.py`

> Case-set authz-deny для kaname.

## `cases/authz-failclosed.py`

> Case-set authz-failclosed — отказ, когда вердикта взять неоткуда.

## `cases/basic-access-token.py`

> Case-set basic-access-token — БАЗОВЫЙ ТОКЕН ДОСТУПА (задача kacho#1142).

## `cases/docker-lane-credential-kind.py`

> Case-set docker-lane-credential-kind — ДОКЕР-ПОЛОСА ПРИНИМАЕТ ОДИН ВИД (kacho#1143).

## `cases/iam-access-binding-account-scope.py`

> Case-set: «выдачи субъекта в названном аккаунте» одним вызовом (задача kacho#1737).

## `cases/iam-access-binding-include-revoked.py`

> Case-set: флаг `includeRevoked` — на КАЖДОЙ поверхности, которая его принимает.

## `cases/iam-access-binding-revocation-reason.py`

> Case-set: причина отзыва выдачи на крае (`AccessBinding.revocationReason`).

## `cases/iam-access-binding-redesign.py`

> Case-set для AccessBindingService — IAM-1 REDESIGN (authz-core: scope+target+revoke).

> В #656 снят `IAM-ACB-RD-LS-PAGESIZE-OVER-NEG`. Для `pageSize=2000`
> [TestAccessBindingListPageSizeHTTPMapping](../../../internal/restfront/access_binding_page_size_test.go)
> проверяет HTTP 400, код 3, поле и описание диапазона. Тот же отказ при `-1`
> и ответ 200 при `1000` остаются в `IAM-ACB-RD-LS-PAGESIZE-NEGATIVE-VALUE-NEG`.

## `cases/iam-account-redesign.py`

> Case-set для AccountService + ProjectService — IAM-1 REDESIGN (tenancy-tree).

## `cases/iam-account.py`

> В #656 для `IAM-ACC-CR-NEG-OWNER-MISSING` остаётся
> `IAM-ACC-RD-CR-OWNER-INBODY-ATTACKER-NEG` с тем же переданным владельцем.
> HTTP 400, код 3, причину и отсутствие ID операции проверяет также
> [TestAccountCreateOwnerInBodyHTTPMapping](../../../internal/restfront/account_create_validation_test.go).

> Case-set для AccountService.

## `cases/iam-authz-grant-check-propagation.py`

> Atomic grant→FGA-Check propagation regression suite.

## `cases/iam-flat-authz-vbc.py`

> Case-set for the flat verb-bearing authz model (iam) — black-box

## `cases/iam-grant-delegation.py`

> Case-set: делегирование права выдавать на собственном фронте службы (GD-E1…GD-E5).

## `cases/iam-group.py`

> Case-set для GroupService + member management.

## `cases/iam-invite-grant-fga.py`

> RC-1 — anchor-grant FGA materialization (e2e, black-box) — GREEN BY THE RIGHT REASON.

## `cases/iam-invite-resend.py`

> Повторная отправка письма приглашения — UserService.ResendInvite (приёмка ID-MAIL-1, §10 п. 9; MAIL-36, MAIL-37, MAIL-38, MAIL-25).

## `cases/iam-list-visibility.py`

> Case-set iam-list-visibility — страница списка есть страница ВИДИМОГО (задача kacho#645).

## `cases/iam-membership-create.py`

> Case-set создания членства (kaname#181; IAM-ID-1 §4 S3.2, сценарии -01/-02/-05).

## `cases/iam-membership-mine.py`

> Case-set СВОЕГО списка членств (IAM-ID-2, стадия S2; kaname#206).

## `cases/iam-membership-read.py`

> Чтение членства (IAM-ID-2, стадия S1) и профиля по его идентификатору (IAM-ID-1-31, стадия S3.1).

## `cases/iam-permission-catalog.py`

> Case-set: PermissionCatalogService.ListPermissionCatalog.

## `cases/iam-project.py`

> Case-set для ProjectService.

>
> Публичную проверку снятого `IAM-PRJ-CR-NEG-NAME-DUP` сохраняет
> `IAM-PRJ-RD-CR-DUP-NAME-PER-ACCOUNT`. Сервис принимает второй Create в том же
> аккаунте. При чтении этой операции кейс проверяет код 6 и полный текст ошибки.
> Тот же сценарий проверяет успешный Create с таким именем в другом аккаунте.
> Go-тест читает сохранённую операцию по её ID и проверяет, что исходная запись
> сохранила ID и описание, а второй проект не появился.
> [Сценарий Newman](../cases/iam-account-redesign.py) ·
> [Go-тест](../../../internal/apps/kaname/api/project/create_duplicate_name_integration_test.go)

## `cases/iam-rbac-rules-labels.py`

> RBAC rules model — black-box matchLabels suite.

## `cases/iam-rbac-scope-grant.py`

> RBAC explicit model — black-box FGA Check matrix.

## `cases/iam-rbac-subjects.py`

> RBAC rules model — black-box subjects[] / ExpandAccess / ListByRole suite.

## `cases/iam-read-authz-vget.py`

> Case-set для read-authz v_get (iam) — black-box через api-gateway.

## `cases/iam-role-redesign.py`

> Case-set для RoleService — IAM-1 REDESIGN (authz-core: definitionTier + catalog).

## `cases/iam-role.py`

> В #656 проверки `IAM-ROLE-F52-PERMS-REJECTED` и `IAM-ROL-CR-NEG-PERMISSIONS-REJECTED`
> сохраняет `IAM-ROL-RD-CR-PERMISSIONS-INPUT-REJECT-NEG`. Для `IAM-ROL-CR-RULES-EMPTY-DENY`
> остаётся `IAM-ROL-RD-CR-EMPTY-RULES-REJECT-NEG`, для `IAM-ROL-CR-NEG-BOTH-SCOPES` —
> `IAM-ROL-RD-CR-LEGACY-BOTH-SCOPES-XOR-NEG`. Запросы того же администратора
> проверяют HTTP 400, код 3 и точный текст отказа. Те же ответы проверяет
> [TestRoleCreateValidationHTTPMapping](../../../internal/restfront/role_create_validation_test.go).
>
> Вместо `IAM-ROL-LS-BVA-PAGESIZE-MAX` тот же GET с `pageSize=1000` в
> `IAM-ROL-RD-LS-CANONICAL-CATALOG-OK` проверяет HTTP 200 и содержимое ответа.
> [TestRoleListMaxPageSizeHTTP](../../../internal/apps/kaname/api/role/list_page_size_http_test.go)
> проверяет HTTP 200 на верхней границе.

> Case-set для RoleService.

## `cases/iam-service-account.py`

> Case-set для ServiceAccountService.

## `cases/iam-subject-privileges-read.py`

> Case-set чтения ПРИВИЛЕГИЙ названного субъекта чёрным ящиком (задача kacho#1438).

## `cases/iam-system-class-subjects.py`

> Case-set: «аноним» и «вошедший» — системный класс субъекта привязки прав.

## `cases/iam-system-grant-visibility.py`

> Case-set: встроенный доступ платформы ВИДЕН на поверхности выдач.

## `cases/iam-token-facade-conformance.py`

> Case-set: iam is the SINGLE FACADE to the token signer (#59, Phase C).

## `cases/iam-user.py`

> Case-set для UserService.

## `cases/iam-whoami.py`

> Case-set для AuthorizeService.WhoAmI.

## `cases/label-revoke-iam.py`

> IAM-native label clear via updateMask=labels — revokes ARM_LABELS grant (e2e, black-box).

## `cases/rbac-subject-channel-equivalence.py`

> RBAC explicit model — subject-channel equivalence black-box suite.

## `cases/rbac-visibility-set.py`

> RBAC explicit model — exact-set visibility invariants black-box suite.

## `cases/kaname-authorization-code.py`

> `IAM-AUTHCODE-BVA-STATE-AT-FLOOR` повторял вход и положительный контроль
> `authorize-state-22-control` из `IAM-AUTHCODE-NEG-STATE-BELOW-FLOOR`.
> [TestLINEA1_30_StateAtOrAboveFloorIssuesCode](../../../cmd/kaname/ceremony_authorize_integration_test.go)
> проверяет 302, цель, единственный непустой code, единственный исходный
> state и отсутствие error. Шаги формы и входа дополнительно проверяют
> [TestLane_F3_35 и TestLane_F3_01](../../../internal/handler/loginlanehttp/handler_test.go).

> Церемония `authorization_code` нашими силами (приёмка LINE-A-1, kaname#423):
> точка авторизации и полосы `authorization_code`/`refresh_token` поверхности
> выдачи службы; человек входит полосой входа, выданный токен принимает
> собственный публичный фронт. Адресуется `iamRegistryTokenBaseUrl`,
> `loginLaneBaseUrl` и `ownRestBaseUrl`; конфиденциальных клиентов набор не
> заводит, а читает посеянными (`oauthClient*`, `oauthOtherClient*`,
> `oauthRedirectUri*`). Непосеянный ключ — «условие не создано» помеченным
> утверждением. Коллекцию запускает задание `chart-own` в части `entry`
> процесса `e2e-newman.yml`.

## `cases/kaname-login-lane.py`

> Вместо `IAM-LOGINLANE-NEG-WRONG-PASSWORD` те же четыре утверждения
> проверяет шаг `f02-wrong-password` в `IAM-LOGINLANE-NEG-REFUSAL-ONE-FOR-ALL`
> с положительным контролем. Для HTTP 401, кода 16, текста и отсутствия
> Set-Cookie есть [проверка обработчика](../../../internal/handler/loginlanehttp/handler_test.go).
> [Проверка службы](../../../internal/apps/kaname/api/humansession/usecase_test.go)
> `TestLogin_F3_02_OneRefusalForEveryCause` различает причины отказа.

> Полоса входа паролем и наша сессия (Ф3, kacho#1269): собственный слушатель
> формы службы, поднимается только посадкой `own` и допускает ровно край по SAN
> клиентского листа. Адресуется `loginLaneBaseUrl`; на автономном стенде посадки
> `external` переменная пуста ПО ПОСАДКЕ, и каждый шаг уходит в «условие не
> создано» помеченным утверждением — не в зелёное и не в красное. Гоняет набор
> задание `chart-own` процесса `e2e-newman.yml`: стенд чарта посадки `own` с
> листом края и посевом человека (`stand-chart.sh`, `seed_login_lane.py`), а
> «Дано» PWV-01/02 — посевом хранимых значений (`seed_stored_value.py`), «Дано»
> FP-12 (личность без пароля с ключом) — посевом `seed_key_person.py` той же
> подкоманды; провенанс и числа замеров — `docs/RESULTS.md`, разделы о полосе
> входа паролем.

## `cases/kaname-recovery-lane.py`

> Восстановление доступа кодом по почте (Ф5, kacho#1271): два глагола на том же
> слушателе формы, что вход. Адресуется `loginLaneBaseUrl`; на автономном стенде
> посадки `external` переменная пуста ПО ПОСАДКЕ — «условие не создано». Код
> завершения набор берёт из письма у приёмника писем стенда (`standMailboxUrl`,
> дверь `GET /codes`), людей заводит сам — регистрацией и подтверждением адреса.
> Гоняет набор задание `chart-own` процесса `e2e-newman.yml` тем же вызовом
> прогонщика, что набор входа, после него. Блокировку личности (Ф5-17, Ф5-25)
> зовёт надзор облака стенда — своего человека с `system_admin` и вторым
> фактором кладёт посев церемонии (kaname#468); его предъявитель кейс куёт сам.
> Окна частоты запроса кода (Ф5-26, Ф5-27) и возраст неотправленного письма
> (Ф5-14) кейсы читают клетками слушателя метрик процесса (`standMetricsUrl`);
> величины окон и адресата с заполненным окном приглашения кладёт посев
> `seed_mail_pace.py`, задержку приёма — дверь `POST /hold` приёмника писем.
> Полоса «личность без способа входа» (Ф5-29…32, Ф5-34; AWI-12; kaname#468)
> идёт по личностям `ACTIVE` без единого способа входа в форме «после переноса» —
> их кладёт посев `seed_wayless_person.py`: продукт такую личность не производит.
> Молчащий почтовый узел (Ф5-12) — дверь `POST /silence` приёмника писем стенда.

## `cases/kaname-registration.py`

> Регистрация нашей полосой (Ф4, kacho#1270): глагол `POST /iam/v1/auth/register`
> собственного слушателя формы и сессия, которую он выдаёт. Адресуется
> `loginLaneBaseUrl`; человека набор заводит сам — адрес свой у прогона, домен
> берётся у адреса человека посева, сам человек посева не трогается. На
> автономном стенде посадки `external` переменная пуста ПО ПОСАДКЕ — «условие не
> создано». Гоняет набор задание `chart-own` процесса `e2e-newman.yml` тем же
> вызовом прогонщика, что вход и второй фактор, последним.

## `cases/kaname-access-keys.py`

> Ключи доступа (Ф7, kaname#268, приёмка `access-keys-are-ours.md` ред. 15):
> шесть глаголов `AccessKeyService` на собственном фронте службы
> (`ownRestBaseUrl`) — церемония регистрации, перечень, снятие, испытание
> предъявления и утверждение. Аутентификатор подставной, в песочнице
> прогонщика: RSA 2048 (`RS256`) подписью `BigInt`, CBOR вручную, аттестация
> `none`. Людей набор заводит сам регистрацией и подтверждает адрес кодом из
> письма (`standMailboxUrl`); токен человека — нашей церемонией (вход → код →
> обмен) через `loginLaneBaseUrl` и `iamRegistryTokenBaseUrl` с клиентом посева
> церемонии. Имя доверяющей стороны, перечни происхождений и алгоритмов и
> потолок ключей набор берёт из `deploy/values.prod.yaml` при генерации.
> Гоняет набор задание `chart-own` процесса `e2e-newman.yml` тем же вызовом
> прогонщика, последним.
>
> Вход без пароля ключом доступа (Ф13, kaname#643, приёмка
> `passwordless-login-with-access-key.md`): два глагола полосы формы
> (`access-key/begin`, `access-key/login`) на `loginLaneBaseUrl` тем же
> подставным аутентификатором; единый отказ входа сверяется побайтово с отказом
> неверному паролю. «Личность без пароля» кладёт посев стенда
> (`seed_key_person.py`, приставка `f13Person`); код по времени — функцией набора
> второго фактора, разбором его модуля.
>
> Способ уровня «2» заводится и снимается сессией «2» (kaname#747, приёмка
> `level-two-is-enrolled-at-level-two.md`): люди набора, заводящие первый ключ,
> сперва заводят код и входят паролем с кодом; кейсы `*-KN747-*` — сценарии
> KN747-01…11, -13…16: регистрация и снятие ключа и заведение кода у человека с
> ключом из сессии «1» — указание повысить уровень (`401`, код 16, вызов с
> `acr_values="2"`), из сессии «2» — проходят; восстановление доступа обходного
> пути к ключу не даёт; свежесть судится после уровня. «Дано» KN747-15/16
> (сессии старше окна свежести) заводит ПЕРВЫЙ кейс модуля, исход судится в
> конце — окно выжидает весь набор.


> Сброс способов входа администратором облака (kaname#925): LMR-01, LMR-03…05
> приёмки `cloud-administrator-resets-login-methods.md` ред. 5 и Ф12-30 приёмки
> второго фактора — на собственном фронте службы; администратор облака — надзор
> облака посева церемонии стенда чарта, распорядители и посторонний — свои люди
> кейса с кодом по времени.

## `cases/kaname-address-verification.py`

> Подтверждение адреса и положение подтверждения (kaname#456, приёмка
> `access-beyond-login-needs-a-verified-address.md`, позиции уровня E): сессия
> человека с неподтверждённым адресом, что ей доступно, запрос письма и
> предъявление кода — на том же слушателе формы, что вход. Адресуется
> `loginLaneBaseUrl`, код письма читает у приёмника писем стенда
> (`standMailboxUrl`, `GET /codes`); людей набор заводит сам регистрацией.
> Отсутствие письма судит барьер — письмо, законно запрошенное тем же человеком
> позже (письма одному человеку уходят в порядке постановки), а интервал между
> письмами ждёт по `Retry-After` ответа службы. На автономном стенде посадки
> `external` переменная пуста ПО ПОСАДКЕ — «условие не создано». Гоняет набор
> задание `chart-own` процесса `e2e-newman.yml` тем же вызовом прогонщика,
> последним. Свои сессии (kaname#634, OS-16) — перечень, выход из выбранной и
> из всех, кроме текущей, — живут здесь же: им нужен тот же свежий человек с
> подтверждённым адресом; служба стенда без этих путей (404) — «условие не
> создано».


> Текст отказа, называющий снимающий его шаг (EV-14), и позиции регистрации Ф4,
> наблюдаемые снимком «кто я» и чтениями фронта под токеном нашей церемонии
> (Ф4-01, Ф4-11…13, Ф4-21…23, Ф4-26; kaname#925).

## `cases/kaname-email-change.py`

> Смена адреса почты с подтверждением с нового адреса (kaname#635, приёмка
> `email-change-is-confirmed-from-the-new-address.md`, позиции уровня E EC-25…EC-27 и EC-35):
> запрос смены и предъявление кода на том же слушателе формы, что вход. Адресуется
> `loginLaneBaseUrl`, коды писем читает у приёмника писем стенда (`standMailboxUrl`,
> `GET /codes`); людей набор заводит сам регистрацией и подтверждением адреса.
> Отсутствие письма на занятый адрес судит барьер — письмо, законно запрошенное тем
> же человеком позже; интервал ждёт по `Retry-After` ответа службы, несвежесть сессии —
> по окну свежести профиля. EC-35 (редакция 3, kaname#770): у человека с кодом по
> времени сессия «1» получает указание повысить уровень, после повышения кодом
> следующей ступени тот же запрос проходит. Без посадки `own` либо приёмника писем —
> «условие не создано». Гоняет набор задание `chart-own` процесса `e2e-newman.yml` тем же вызовом
> прогонщика.

## `cases/kaname-second-factor.py`

> Второй фактор (Ф12, kacho#1281): шесть глаголов семейства на том же слушателе
> формы, что вход, и поле `secondFactor` формы входа. Адресуется `loginLaneBaseUrl`;
> на автономном стенде посадки `external` переменная пуста ПО ПОСАДКЕ — «условие
> не создано». Код по времени вычисляет посев из `secret` ответа `enroll`;
> последний принятый шаг набор держит сам, и код, которому в окне ±1 ещё нет
> ступени старше принятой, ждёт её опросом признака формы с настоящей паузой.
> Кейсы идут одним человеком посева по состояниям строки: нет → `pending` →
> `active` → снят. Гоняет набор задание `chart-own` процесса `e2e-newman.yml` тем
> же вызовом прогонщика, что вход и восстановление, последним (kaname#417);
> утверждения набора значений удостоверений не печатают — держит
> `scripts/second_factor_assertion_values_test.py`. Пять последних кейсов
> (Ф12-19, Ф12-31, Ф12-32, Ф12-46 и кейс окна профиля) заводят своих людей —
> регистрацией, подтверждением адреса кодом из письма (`standMailboxUrl`) и
> заведением фактора, — и человека посева не трогают. Последний ждёт окна
> профиля (`addressWindow`, `selfServiceFreshness`) одним ожиданием на четыре
> ветви (kaname#480): Ф12-31 (г), Ф12-09, Ф12-10, отказ по свежести Ф12-32 и
> Ф12-04 (а).

## `cases/kaname-cluster-admins.py`

> Публичный близнец `ClusterService` — администраторы кластера на публичной
> поверхности (kaname#661, приёмка ADM-CA): те же сценарии, то же право
> `system_admin` на синглтоне кластера и тот же порог, что у внутренней службы;
> каждый отказ — в паре с близнецом, отличающимся одним фактом.

## `cases/kaname-own-rest-front.py`

> Собственный REST-фронт службы (KAN-REST-1): два сокета, а не один с разбором
> пути. Адресуется ОТДЕЛЬНЫМИ переменными окружения — край платформы и
> собственный фронт суть разные поверхности, и одно значение на обе сделало бы
> вердикт прогона функцией того, чей стенд поднят.
>
> Код 5 различителем здесь НЕ является: промах маршрутизатора и сокрытие
> существования несут его оба. Различает текст, и каждое отрицание идёт в паре с
> положительным контролем на том же фронте и тем же путём на соседнем.

## `cases/iam-service-account-creator.py`

## `cases/iam-role-rights-stay-named.py`

ESC-E1…E4 приёмки role-rights-stay-within-what-is-named, редакция 4.

## `cases/registry-installation-rid08.py`

Полные публичные последствия шести фаз RID08 в том же native-мире; состояние и токен выдаёт владеющий integration-производитель. Каждый кейс обязателен для общей приёмки.

## `cases/registry-installation-rid02.py`

Публичные снимки до и после перестановки осей в тех же S1/S2 мирах; полные страницы и Get сверяются с независимым primary-снимком.

## `cases/registry-installation-rid09.py`

Публичные снимки до и после preflight для всех четырёх ошибок, обоих порядков манифестов и законных близнецов; каталог, роли, SA, группы, членства, привязки и доверенности сверяются с primary.

## `cases/registry-installation-rid10.py`

Публичное состояние после частичного применения, восстановления и в независимых законных близнецах. Полная история доверенности, выдачи и операций сверяется с primary; операции читает их настоящий создатель.

## `cases/registry-installation-rid07.py`

> Публичное наблюдение конфликтующих и совпадающих осей до и после повторного применения в S1/S2.

## `cases/registry-installation-rid12.py`

> Публичное наблюдение закрытой формы, пределов осей, отсутствующей и пустой доверенности, а также перестановки осей.

## `cases/registry-installation-rid01.py`

> Публичные последствия чистой установки, точных личностей, обновления токена и отказа с истёкшим ключом.

## `cases/registry-installation-rid03.py`

> Выдача через установленную доверенность: реальные ACT и независимые VERIFY в S1/S2, отказы вне осей и разрешённые близнецы.

## `cases/registry-installation-rid04.py`

> Materialized creator retirement, real I refusal, O-only full census, explicit O recovery and same public request twin. Native fullserve/admin boundaries are integration-only.

## `cases/registry-installation-rid05.py`

> OriginalC deletion, distinct nativeC2, oldcredential401, active-referenceDeleteguard/revoke-only twin and explicit recovery. Startup/admin remainnativeintegration boundaries.

## `cases/registry-installation-rid06.py`

## `cases/registry-installation-rid11.py`

Same 62 native RID11 worlds; 124 BEFORE/AFTER + 4 same-C-live checkpoints. Startup/fault evidence remains integration-only. Only 12 literal negative AFTER phases request normal shared issuance; all other requests use the owned public front.
