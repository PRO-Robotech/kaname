// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"time"

	"github.com/spf13/viper"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
)

// RegisterDefaults sets default values for every config key (defaults are
// kept in one place rather than in struct-tags).
//
// DB / port / SSL values match kacho-vpc so both services deploy uniformly
// through kacho-deploy. ENV-prefix is `KANAME` (vs `KACHO_VPC`), default
// DB-name is `kaname`.
func RegisterDefaults(v *viper.Viper) {
	v.SetDefault("authority-protocol.participation", "legacy")
	v.SetDefault("authority-protocol.full-semantics", false)
	// logger
	v.SetDefault("logger.level", "INFO")

	// api-server
	v.SetDefault("api-server.endpoint", "tcp://0.0.0.0:9090")
	v.SetDefault("api-server.internal-endpoint", "tcp://0.0.0.0:9091")
	v.SetDefault("api-server.graceful-shutdown", 10*time.Second)
	// Собственные REST-фронты службы. Умолчание ПУСТОЕ и это решение, а не
	// недосмотр: адрес, приходящий умолчанием, непуст всегда — профиль,
	// умолчавший о ребре, поднимал бы его молча. Ключ при этом объявлен, иначе
	// окружение его не разрешит и ручка станет необъявляемой.
	v.SetDefault("api-server.rest-endpoint", "")
	v.SetDefault("api-server.internal-rest-endpoint", "")
	// Полоса входа паролем (Ф3): адреса нет — слушатель не поднимается; под
	// `own` это отказ старта, а не молчаливая посадка без входа.
	v.SetDefault("api-server.login-lane-endpoint", "")
	// Prometheus /metrics HTTP listener — separate cluster-internal port (never
	// the public tenant gRPC surface). Override via KANAME_API_SERVER__METRICS_ENDPOINT.
	v.SetDefault("api-server.metrics-endpoint", "tcp://0.0.0.0:9095")
	// Посадка потока изменений. Умолчания стоят здесь, а не в общем сервере:
	// фундамент отвергает нулевые намеренно — величину посадки, которую никто не
	// выбирал, он принимать не вправе, и тогда её обязан назвать тот, кто ставит.
	v.SetDefault("api-server.subscription.max-streams", 64)
	v.SetDefault("api-server.subscription.stream-budget", 30*time.Minute)
	v.SetDefault("api-server.subscription.idle-poll", 5*time.Second)
	// Docker Registry v2 `/iam/token` auth-server HTTP listener — a SEPARATE,
	// external-reachable plaintext port (ingress-terminated TLS), distinct from
	// the metrics (:9095) and key-set (:9097) listeners. Issuer/service/TTL shape
	// the minted identity-JWT and must match the data-plane's advertised Bearer
	// realm. Override via KANAME_API_SERVER__REGISTRY_TOKEN__{ENDPOINT,ISSUER,SERVICE,TTL}.
	v.SetDefault("api-server.registry-token.endpoint", "tcp://0.0.0.0:9096")
	// The public challenge realm is supplied by the installation.
	// `api-server.registry-token.service` УМОЛЧАНИЯ НЕ ИМЕЕТ намеренно — имя
	// службы реестра объявляет посадка ОДИН раз на обе стороны полосы
	// (`global.kacho.registry.serviceAud`), см. registry_token.go. Незаданное
	// при поднятом слушателе отвергается стражем старта.
	v.SetDefault("api-server.registry-token.ttl", 5*time.Minute)
	// ОКНО ПЕРЕХОДА kacho#1143 — ПУСТО, ТО ЕСТЬ ЗАКРЫТО. Умолчание объявляется здесь
	// ЯВНО, хотя пустая строка и есть нулевое значение поля: viper связывает с
	// переменной окружения только те ключи, о которых знает, и ключ без
	// объявленного умолчания даёт документированную ручку БЕЗ ЧИТАТЕЛЯ —
	// оператор её задаёт, а исход загрузки не меняется. Держит это
	// TestDocumentedEnvName_KeyMaterialWindowUntil.
	// ENV: KANAME_API_SERVER__REGISTRY_TOKEN__KEY_MATERIAL_WINDOW_UNTIL
	v.SetDefault("api-server.registry-token.key-material-window-until", "")
	// ПУБЛИЧНЫЙ ПРИНЦИПАЛ АНОНИМНОГО ЧТЕНИЯ (kaname#495) — ПУСТО, ТО ЕСТЬ
	// АНОНИМНЫЙ ПОТОК ВЫКЛЮЧЕН. Умолчание объявлено явно по той же причине, что
	// у окна выше: без него переменная окружения до поля не доехала бы.
	// ENV: KANAME_API_SERVER__REGISTRY_TOKEN__ANONYMOUS_CLIENT_ID
	v.SetDefault("api-server.registry-token.anonymous-client-id", "")
	// ТЕМП АНОНИМНОЙ ВЫДАЧИ НА ИСТОЧНИК (kaname#928) — НОЛЬ, ТО ЕСТЬ НЕ ОБЪЯВЛЕН.
	// Число за оператора не выбирается, как у темпа соседних точек поверхности
	// выдачи: при включённом анонимном потоке нулевой отвергается стражем
	// старта. Умолчание объявлено ради привязки переменной окружения.
	// ENV: KANAME_API_SERVER__REGISTRY_TOKEN__ANONYMOUS_PER_SOURCE_PER_SEC
	v.SetDefault("api-server.registry-token.anonymous-per-source-per-sec", 0)
	// ДОВЕРЕННЫЙ ПЕРЕСЫЛЬЩИК ТОЧКИ АНОНИМНОЙ ВЫДАЧИ (kaname#930) — ПУСТО, ТО ЕСТЬ
	// НЕ ОБЪЯВЛЕН. Доверие к пересылке за оператора не выбирается: при
	// включённом анонимном потоке пустое отвергается стражем старта. Умолчание
	// объявлено ради привязки переменной окружения.
	// ENV: KANAME_API_SERVER__REGISTRY_TOKEN__ANONYMOUS_FORWARDER_SAN
	v.SetDefault("api-server.registry-token.anonymous-forwarder-san", "")
	// Cluster-INTERNAL listener of the verification KEY SET — a SEPARATE port
	// (default `tcp://0.0.0.0:9097`), served ONLY on the kaname-internal Service
	// (never external, ban #6) over one-way server-TLS. It publishes ONE record
	// (cmd/kaname/serve.go, jwksproxyhttp.NewBinding): our own key set at
	// `authn.token-signing.key-set-path` — the signer of every token we mint. The
	// previous issuer's mirror record left with that issuer (kaname#361), and the
	// binding refuses a second record at start.
	// Override via KANAME_API_SERVER__JWKS_PROXY__ENDPOINT.
	v.SetDefault("api-server.jwks-proxy.endpoint", "tcp://0.0.0.0:9097")

	// api-server.rate-limit — ВЕЛИЧИНЫ ДОПУСКА обоих слушателей, на вызывающего.
	//
	// # Зачем ключи объявлены здесь, если ни одного числа тут нет
	//
	// Имена переменных окружения этой службы не встречаются в коде литералами —
	// viper выводит их из ПУТИ КЛЮЧА и разрешает переменную только для ключа,
	// который уже знает. Знает он его по умолчанию либо по привязке; ключ,
	// объявленный одним лишь тегом структуры, читается ФАЙЛОМ (`Unmarshal` идёт по
	// тегам) и переменной — НЕТ. До этих восьми строк ручка принималась профилем и
	// не читалась процессом.
	//
	// Для службы, поставляемой ОТДЕЛЬНО от платформы, переменная окружения и есть
	// путь профиля: чарта монорепо у такой установки нет. Значит недосягаемость
	// ручки здесь равна её отсутствию.
	//
	// # Почему НОЛЬ — не «разумное значение, подставленное за оператора»
	//
	// Ноль здесь не величина, а ОБЪЯВЛЕННОЕ ТРЕТЬЕ СОСТОЯНИЕ: «посадка молчит».
	// Разрешает его не эта строка, а `AdmissionKnobs.Resolve`, и разрешает полом
	// платформы — `PlatformPublicAdmission` (чтений 100/с, мутаций 20/с, всплеск
	// ×5, одновременных 16) и `PlatformInternalAdmission` (1000/500/×5/256).
	// Молчащий оператор получает не отсутствие предела, а названный предел, и
	// композиционный корень печатает его в журнал с пометкой `from_posture=false`.
	//
	// Поэтому объявление ключей НЕ МЕНЯЕТ ИСХОДА при пустом окружении, и это
	// утверждается пробой, а не обещанием: законный близнец
	// `TestAdmissionKnobsSilentEnvTakesThePlatformFloor` требует пола на пустом
	// вводе и был зелёным ДО этих строк ровно так же, как после.
	//
	// # Что теперь достижимо и чего не было
	//
	// Отказ старта на ЧАСТИЧНОМ наборе. Он обещан комментарием структуры настроек
	// и исполнялся только файлом: неизвестный виперу ключ давал пустой набор, то
	// есть законное молчание, — и самый опасный вход (назвал темп, забыл
	// одновременность) проходил молча, оставляя процесс на полу платформы, пока
	// оператор считал предел выставленным.
	//
	// ENV: KANAME_API_SERVER__RATE_LIMIT__{PUBLIC,INTERNAL}__{READ_PER_SEC,
	// MUTATION_PER_SEC,BURST_FACTOR,IN_FLIGHT}
	v.SetDefault("api-server.rate-limit.public.read-per-sec", 0.0)
	v.SetDefault("api-server.rate-limit.public.mutation-per-sec", 0.0)
	v.SetDefault("api-server.rate-limit.public.burst-factor", 0.0)
	v.SetDefault("api-server.rate-limit.public.in-flight", 0)
	v.SetDefault("api-server.rate-limit.internal.read-per-sec", 0.0)
	v.SetDefault("api-server.rate-limit.internal.mutation-per-sec", 0.0)
	v.SetDefault("api-server.rate-limit.internal.burst-factor", 0.0)
	v.SetDefault("api-server.rate-limit.internal.in-flight", 0)
	// api-server.rest-limits — потолки тела и одновременности собственного
	// публичного REST-фронта (kaname#990). Умолчания — потолки, а не их снятие;
	// числа и их цена — в шапке rest_limits.go.
	//
	// ENV: KANAME_API_SERVER__REST_LIMITS__{MAX_BODY_BYTES,MAX_IN_FLIGHT}
	v.SetDefault("api-server.rest-limits.max-body-bytes", DefaultRESTMaxBodyBytes)
	v.SetDefault("api-server.rest-limits.max-in-flight", DefaultRESTMaxInFlight)

	// retention — фоновая уборка таблиц, чей рост задаёт внешний (задача kacho#1292).
	//
	// Порогов здесь НЕТ: они вычисляются из `pkg/tokenpolicy` реестром уборки —
	// настраиваемый порог развели бы с предикатом читателя молча.
	//
	// Интервал: верхняя граница числа строк = темп × (срок строки + интервал);
	// при сроке до часа пять минут добавляют к ней около 8 %, то есть величина
	// не определяющая и выбрана по стоимости прогона.
	// ENV: KANAME_RETENTION__INTERVAL
	v.SetDefault("retention.interval", 5*time.Minute)
	// Партия — длина одного оператора DELETE. Величина того же рода уже живёт в
	// дереве у уборщика края (`gateway/internal/idempotencypg`), менять её без
	// замера незачем.
	// ENV: KANAME_RETENTION__BATCH
	v.SetDefault("retention.batch", 1000)
	// Потолок партий за проход. Одна партия за тик даёт скорость догона
	// «партия / интервал», и при более высоком темпе записи уборщик не догонит
	// НИКОГДА, оставаясь зелёным по всякой проверке «вызвался ли». Двадцать
	// партий по тысяче за пять минут — 240 тыс. строк в час на предмет, при
	// длительности прохода, ограниченной сверху.
	// ENV: KANAME_RETENTION__MAX_BATCHES_PER_PASS
	v.SetDefault("retention.max-batches-per-pass", 20)

	// repository
	v.SetDefault("repository.postgres.url", "postgres://iam@localhost:5432/kaname")
	v.SetDefault("repository.postgres.slave-url", "")
	v.SetDefault("repository.postgres.max-conns", 0)
	// Optional separate role LOGIN; pool size 0 inherits the verified primary cap.
	v.SetDefault("repository.postgres.role-writer.user", "")
	v.SetDefault("repository.postgres.role-writer.password-from-env", "")
	v.SetDefault("repository.postgres.role-writer.max-conns", 0)
	// Одна реплика — минимальная посадка, которая вообще работает. Ноль здесь
	// означал бы «не проверять»: произведение обратилось бы в ноль и прошло бы
	// любую проверку.
	v.SetDefault("repository.postgres.replica-budget", 1)
	v.SetDefault("repository.postgres.ssl-mode", "disable")
	v.SetDefault("repository.postgres.password-from-env", "KANAME_DB_PASSWORD")

	// authz — кто принимает решение о доступе.
	//
	// ЗДЕСЬ БЫЛО ДВЕ РУЧКИ — обе про выбор между движком и своей формой, и обе
	// пережили свой предмет: движка больше нет, вердикт считается только в своей
	// базе, выбирать не из чего. Ручка, у которой ноль читателей, — объявленное
	// без предмета: следующий читатель принимает её за переключатель и строит на
	// ней вывод, а она не меняет ничего.
	//
	// Отдельная цена была у второй: срок ожидания сверки составлял 50 мс при
	// бюджете чтения 30 мс, то есть механизм, решений не принимавший, был вправе
	// задержать ответ дольше всего бюджета операции (kacho#751). Он снят вместе с тем,
	// что сверял, — а не «настроен покороче».

	// authn
	// Safe-by-default (prod-readiness F14): an un-configured binary fails CLOSED
	// (production = anonymous → PermissionDenied), never dev (anonymous → full
	// access). Local fixtures / the newman stand opt INTO dev explicitly via
	// KANAME_AUTH_MODE=dev (values.dev.yaml carries mode: dev).
	v.SetDefault("authn.mode", "production")
	// AuthN core — configurable domain + the provider token hop. Secrets are
	// resolved from env so they don't sit in YAML/ConfigMap.
	//
	// authn.domain — УМОЛЧАНИЯ НЕТ НАМЕРЕННО (задача kacho#2127).
	//
	// Из него выводится клеймо АДРЕСАТА, уезжающее в каждом выпущенном
	// удостоверении и читаемое всяким, кто токен разбирает. Подставленное
	// построением доменное имя делает это клеймо решением, принятым за
	// оператора, — и принимается оно молча: посадка выглядит настроенной, а
	// удостоверения адресованы не туда.
	//
	// Величина, которую построение подставляет молча, предметом стража быть не
	// может: он зелен при любом входе, потому что незаданной она не бывает.
	// Умолчание живёт в ПРОФИЛЕ — чарт объявляет его из `kacho.domain`, где его
	// видно тому, кто профиль читает.
	//
	// Строки `SetDefault` для этого ключа быть не должно: она и есть то самое
	// умолчание в коде. Свойство держит проба TestDomainHasNoCompiledInDefault.
	// Ключ привязан к окружению явно (load.go) — без этого `AutomaticEnv` не
	// разрешил бы переменную вовсе.
	v.SetDefault("authn.jwks-encryption-key-hex", "")
	v.SetDefault("authn.jwks-encryption-key-hex-env", "KANAME_JWKS_ENC_KEY")
	// Второй фактор (Ф12, kacho#1281): свой перечень ключей обёртки — те же
	// две половины, что у соседней ручки; окно свежести правки своих данных —
	// без умолчания (нулевая длительность доезжает до стража незаданной).
	v.SetDefault("authn.second-factor-encryption-key-hex", "")
	v.SetDefault("authn.second-factor-encryption-key-hex-env", "KANAME_SECOND_FACTOR_ENC_KEY")
	v.SetDefault("authn.self-service-freshness", time.Duration(0))
	// Своя чеканка токенов (задача kacho#897). Умолчание задано ТОЛЬКО у величины,
	// у которой оно осмысленно: путь нашей записи набора. У издателя и
	// алгоритма умолчаний НЕТ — подпись умолчанием была бы решением, принятым
	// за оператора. Срок ключа регистрируется ВЫРОЖДЕННЫМ (#321): это политика
	// ротации, решение установки, и незаданная она обязана доехать до стража
	// незаданной — подставленная здесь, она делала бы страж зелёным при любом
	// входе. Регистрация нужна затем, чтобы переменная окружения разрешалась.
	v.SetDefault("authn.token-signing.enabled", false)
	v.SetDefault("authn.token-signing.issuer", "")
	v.SetDefault("authn.token-signing.algorithm", "")
	v.SetDefault("authn.token-signing.allowed-algorithms", "")
	v.SetDefault("authn.token-signing.key-set-path", defaultKeySetPath)
	v.SetDefault("authn.token-signing.key-lifetime", time.Duration(0))

	// Приём предъявленного удостоверения (kacho#2077). Умолчания ПУСТЫЕ намеренно:
	// «выключено» — единственное безопасное состояние, а адресат и окно отзыва
	// заданными по умолчанию быть не могут. Величина, которую построение
	// подставляет молча, предметом стража быть не может: он зелен при любом
	// входе. Регистрация ключа здесь нужна и для того, чтобы переменная
	// окружения вообще разрешалась — `AutomaticEnv` резолвит её только для
	// ключа, который випер уже знает.
	v.SetDefault("authn.presented-credential.enabled", false)
	v.SetDefault("authn.presented-credential.audience", "")
	v.SetDefault("authn.presented-credential.revocation-cache-ttl", "0s")
	// Токен-эндпоинт платформы (задача kacho#898). Умолчаний у его величин НЕТ ни
	// у одной — все они ВЫРОЖДЕННЫЕ, и это решение, а не пропуск (#112).
	//
	// Здесь стояли «15m» и 64 KiB, и объяснялись они тем, что описывают НАШ
	// расход и ничего не разрешают. Довод неверен в обе стороны. Потолок тела
	// и срок токена объявляют ГРАНИЦУ: незаданный потолок означает «читаем,
	// сколько пришлют», незаданный срок — «решим за оператора, сколько живёт
	// выданное им удостоверение». И, что важнее, страж старта их уже требовал —
	// но ветвь его не исполнялась НИ РАЗУ: величина, которую подставляет
	// построение, незаданной не бывает, и страж зелен при любом входе. Сценарий
	// приёмки F2-43 («страж отвергает пуск при незаданном потолке тела»)
	// продуктом не исполнялся.
	//
	// Ключи остаются ЗАРЕГИСТРИРОВАННЫМИ с вырожденным значением: `AutomaticEnv`
	// резолвит переменную только для ключа, который випер уже знает, и снятие
	// регистрации закрыло бы оператору запасной путь настройки молча.
	v.SetDefault("authn.client-token.enabled", false)
	v.SetDefault("authn.client-token.allowed-audiences", "")
	v.SetDefault("authn.client-token.default-audience", "")
	v.SetDefault("authn.client-token.token-ttl", "0s")
	v.SetDefault("authn.client-token.body-ceiling", 0)
	// Темп эндпоинта (kaname#315) — та же дисциплина: нулевое умолчание держит
	// ключ разрешимым из окружения, а незаданная величина доезжает до стража
	// нулём и отвергает пуск.
	v.SetDefault("authn.client-token.exchanges-per-client-per-sec", 0)
	v.SetDefault("authn.client-token.in-flight-ceiling", 0)
	v.SetDefault("authn.client-token.failed-proofs-per-source", 0)
	v.SetDefault("authn.client-token.failed-proof-window", "0s")
	v.SetDefault("authn.client-token.authorize-per-source-per-sec", 0)
	v.SetDefault("authn.client-token.authorize-in-flight-ceiling", 0)
	v.SetDefault("authn.client-token.workload-federation-exchange-enabled", false)
	v.SetDefault("authn.client-token.workload-federation-registration-disabled", false)
	v.SetDefault("authn.client-token.inline-federation-issuance-disabled-accounts", "")
	// SA-key одноразовый private_key_pem отдаётся только в op.response; клиент
	// поллит Operation.Get, чтобы его забрать. Затирание выдерживает это окно,
	// иначе клиент проигрывает гонку и получает ПУСТОЕ поле (затирание очищает
	// поле, а не подставляет метку — метки нет). Override —
	// KANAME_SAKEY_REDACT_GRACE (или KANAME_AUTHN__SAKEY_REDACT_GRACE).
	v.SetDefault("authn.sakey-redact-grace", 120*time.Second)
	// User-токен: одноразовый private_key_pem отдаётся только в op.response; клиент
	// поллит Operation.Get, чтобы его забрать. Grace-окно выдерживает это окно.
	// Override — KANAME_USERTOKEN_REDACT_GRACE.
	v.SetDefault("authn.usertoken-redact-grace", 120*time.Second)
	// SA-key lifetime discipline. A service-account key IS the machine's
	// credential, and machine principals are exempt from step-up (a machine has
	// no second factor) — "exempt" is only defensible while the credential is
	// bounded in time. So the omitted-ttl_seconds case resolves to a finite
	// default instead of "never expires", and requests carry an inclusive
	// ceiling. Overrides: KANAME_SAKEY_DEFAULT_TTL / KANAME_SAKEY_MAX_TTL.
	// Окно вердикта СОБСТВЕННОЙ ДВЕРИ iam. Пять секунд — то же число, что у
	// остальных площадок платформы (`pkg/authz.RevocationPolicy`), и выбрано оно
	// однородностью, а не удобством: окно отзыва у владельца модели не имеет
	// причин быть шире, чем у тех, кто спрашивает его же.
	v.SetDefault("authz.cache-ttl", 5*time.Second)
	v.SetDefault("authn.sakey-default-ttl", 90*24*time.Hour)

	// ── Фоновые задания ────────────────────────────────────────────────────
	//
	// Снятие истёкших удостоверений (задача kacho#1264). Умолчания названы вместе с
	// основанием, а не выбраны: интервал — из точности относительно отсрочки
	// (час даёт около четырёх процентов от суток); отсрочка — продуктовое
	// решение о НАБЛЮДАЕМОСТИ (человек, у которого доступ перестал работать
	// ночью, приходит утром и обязан увидеть ПРИЧИНУ — истёкшую строку в
	// перечне, — а не пустоту); партия ограничивает длительность транзакции.
	//
	// Включено ПО УМОЛЧАНИЮ: гигиена истёкших была обязанностью арендатора
	// ровно потому, что платформа её не делала, и выключенное по умолчанию
	// умолчание оставило бы её там же.
	v.SetDefault("jobs.expired-credential-reclaim.enabled", true)
	v.SetDefault("jobs.expired-credential-reclaim.interval", time.Hour)
	v.SetDefault("jobs.expired-credential-reclaim.grace", tokenpolicy.ExpiredCredentialReclaimGrace)
	v.SetDefault("jobs.expired-credential-reclaim.batch-size", 200)
	v.SetDefault("jobs.expired-credential-reclaim.dry-run", false)

	v.SetDefault("authn.sakey-max-ttl", 365*24*time.Hour)
	// Per-client access_token_lifespan of the SA-key client REGISTRATION at the
	// previous external issuer. No reader since kaname#362 — the registration is
	// gone; the lifetime of our tokens is authn.client-token.token-ttl. Kept while
	// the platform chart emits it (see the field comment in config.go).
	// Override: KANAME_SAKEY_ACCESS_TOKEN_TTL.
	v.SetDefault("authn.sakey-access-token-ttl", time.Duration(0))
	// Sender-constrained (RFC 9449) requirement on the SA-key client REGISTRATION
	// at the previous external issuer. No reader since kaname#362; the start guard
	// (validateMachineTokenBinding) refuses it where it would be believed.
	// Default false. Override: KANAME_SAKEY_BIND_DPOP.
	v.SetDefault("authn.sakey-bind-dpop", false)
	// bootstrap-mint — the cluster-admin token mint (#58). The signing key lives
	// in a k8s Secret, referenced BY ENV NAME here (never inlined in YAML). The
	// caller allow-list defaults to EMPTY = nobody may mint: the mint has no
	// default caller, so an operator must name the client-certificate SPIFFE SANs
	// explicitly (and an ENABLED mint with an empty list refuses to boot in
	// production — validate.go). Override —
	// KANAME_AUTHN__BOOTSTRAP_MINT__ALLOWED_CLIENT_SANS (comma-separated).
	v.SetDefault("authn.bootstrap-mint.signing-key-env", "KANAME_BOOTSTRAP_SA_PRIVATE_KEY_PEM")
	v.SetDefault("authn.bootstrap-mint.allowed-client-sans", []string{})

	// invite-mail — величины НАШЕГО отправителя письма приглашения (приёмка
	// ID-MAIL-1, Р23/Р25). Умолчания есть РОВНО У ДВУХ величин, и обе — про
	// ограниченность, а не про адрес: незаданный предел означал бы бесконечное
	// ожидание, незаданное число повторов — бесконечный повтор, то есть ровно те
	// дефекты, которые эти величины и снимают.
	//
	// У УЗЛА, АДРЕСА ОТПРАВИТЕЛЯ И УДОСТОВЕРЕНИЯ УМОЛЧАНИЙ НЕТ, и это решение
	// (Р3): величина, которую построение подставляет молча, предметом стража быть
	// не может — он зелен при любом входе, потому что незаданной она не бывает.
	// Пустой узел даёт наблюдаемый исход «настройка» на каждой попытке, а не
	// тихую отправку в никуда.
	//
	// Посадка полосы по умолчанию — шифрованная; незащищённой полосы разбор не
	// производит ни при каком входе (ban #16).
	// Override: KANAME_INVITE_MAIL__RELAY, __FROM, __FROM_NAME,
	// __USERNAME_ENV, __PASSWORD_ENV, __TLS_MODE, __CA_BUNDLE_FILE, __LOGIN_URL,
	// __ATTEMPT_TIMEOUT, __MAX_ATTEMPTS.
	// invite — величины ПРИГЛАШЕНИЯ как нашей сущности (приёмка ID-MAIL-1,
	// §10 п. 22). Умолчание объявлено НУЛЁМ, а не величиной: настоящее умолчание
	// живёт у ручки (`InviteConfig.TTLOrDefault`), где его читает и страж старта,
	// и потребитель. Второе объявление той же величины разошлось бы с первым
	// молча — и разошлось бы там, где расхождение не видно: на молчащем профиле.
	//
	// Ключ объявлен ЗДЕСЬ, потому что без объявления переменная окружения
	// `KANAME_INVITE__TTL` не связывается вовсе: viper связывает то, что знает.
	v.SetDefault("invite.ttl", time.Duration(0))
	// invite.mail-rate-limit — ограничение частоты писем на адрес (ID-MAIL-1,
	// Р14, MAIL-42/43). Умолчание объявлено ЗДЕСЬ и положительно: молчащий
	// профиль ограничение не снимает, а явный ноль доезжает до поля нулём и
	// отвергается стражем — значения «без ограничения» у ручки нет.
	// Override: KANAME_INVITE__MAIL_RATE_LIMIT__MAX_PER_WINDOW, __WINDOW.
	v.SetDefault("invite.mail-rate-limit.max-per-window", DefaultInviteMailPerWindow)
	v.SetDefault("invite.mail-rate-limit.window", DefaultInviteMailWindow)

	v.SetDefault("invite-mail.relay", "")
	v.SetDefault("invite-mail.from", "")
	v.SetDefault("invite-mail.from-name", "")
	v.SetDefault("invite-mail.username-env", "")
	v.SetDefault("invite-mail.password-env", "")
	v.SetDefault("invite-mail.tls-mode", "starttls")
	v.SetDefault("invite-mail.ca-bundle-file", "")
	v.SetDefault("invite-mail.login-url", "")
	v.SetDefault("invite-mail.attempt-timeout", defaultInviteMailAttemptTimeout)
	v.SetDefault("invite-mail.max-attempts", defaultInviteMailMaxAttempts)

	// The external relations engine, the gateway-internal drainer, Enterprise SSO,
	// Governance, Federation/CAEP/ComplianceReport/Notify and the dead healthcheck
	// placeholder were all removed from this YAML (dead config). The drainer is
	// configured from KANAME_* env vars in the composition root; the engine no
	// longer exists at all, so it is configured nowhere. The
	// Prometheus metrics listener default is set above (api-server.metrics-endpoint).
}
