// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// client_token.go — настройка токен-эндпоинта платформы и его страж старта
// (задача kacho#898, приёмка F2 §9.1 п. 1, 9).
//
// # Почему у эндпоинта выдачи страж строже, чем у обычной поверхности
//
// Каждая величина здесь невидима на положительном пути. Незаданный перечень
// адресатов означает «выдаём токен, адресованный чему угодно»; незаданный
// потолок тела — «читаем сколько прислали»; выключенная своя чеканка —
// «выпускать нечем». Ни одно из этих состояний не проявляется отказом: запрос
// проходит, токен выдаётся, клиент доволен, — и ломается у потребителя либо не
// ломается вовсе, оставаясь дырой.
//
// # Асимметрия цены
//
// Слишком строгая настройка даёт отказ В СТАРТЕ — видимый сразу, с именем
// настройки в тексте, читаемый оператором. Слишком слабая даёт выданный не тому
// токен, не видимый никогда. Поэтому на каждой развилке здесь выбрано
// отвергать.
package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"go.uber.org/multierr"
)

// ClientTokenConfig — токен-эндпоинт платформы: приём вида выдачи «учётные
// данные клиента» с аутентификацией подписанным утверждением.
type ClientTokenConfig struct {
	// Enabled — включён ли эндпоинт. Пока выключен, его настройки не
	// требуются: страж, требующий того, чем не пользуются, — отказ в старте
	// без предмета.
	Enabled bool `mapstructure:"enabled"`
	// AllowedAudiences — объявленный перечень адресатов платформы, через
	// запятую. Считаются ЭЛЕМЕНТЫ, а не длина строки: одинокая запятая непуста
	// по длине и пуста по существу.
	//
	// Это ВНЕШНЯЯ граница выдачи — перечень поверхностей, которым платформа
	// вообще чеканит удостоверения.
	//
	// Прежняя редакция утверждала, что сверка идёт с этим перечнем «и ничем
	// больше, потому что колонки адресатов у клиентов в схеме нет». Колонка
	// есть (задача kacho#1136), и сужение поверх этого перечня действует. Внешней
	// границей перечень при этом быть не перестал: сужение работает внутри
	// него и никогда его не расширяет.
	AllowedAudiences string `mapstructure:"allowed-audiences"`
	// DefaultAudience — адресат, когда запрос его не назвал.
	DefaultAudience string `mapstructure:"default-audience"`
	// TokenTTL — обычный срок выпускаемого токена. Он же верхняя граница:
	// остаток срока клиента укорачивает его, но никогда не удлиняет.
	TokenTTL time.Duration `mapstructure:"token-ttl"`
	// BodyCeiling — потолок тела запроса в байтах. Ноль означал бы «без
	// потолка», поэтому объявляется числом и проверяется стражем.
	BodyCeiling int64 `mapstructure:"body-ceiling"`
	// ExchangesPerClientPerSec — темп обменов в секунду на идентификатор
	// клиента, НА ПРОЦЕСС (kaname#315). Судится по заявленному идентификатору
	// до обращения к реестру; тратят его только принятые предъявления. Запас —
	// одна секунда темпа. Несколько реплик дают клиенту до «темп × число
	// реплик»: величина объявляется в расчёте на реплику.
	ExchangesPerClientPerSec int `mapstructure:"exchanges-per-client-per-sec"`
	// InFlightCeiling — потолок одновременных обменов, НА ПРОЦЕСС (kaname#315),
	// все четыре вида выдачи (ось П1). Обмен сверх потолка отвергается до
	// проверки ответом 503, а не ждёт места.
	InFlightCeiling int `mapstructure:"in-flight-ceiling"`
	// FailedProofsPerSource и FailedProofWindow — ось П3: неудавшихся
	// доказательств клиента за скользящее окно на источник, НА ПРОЦЕСС. Считается
	// отказ доказательства клиента, а не всякий отказ обмена (приёмка
	// ceremony-pace-is-named-by-number.md, Р5); источник — по правилу адреса
	// поверхности выдачи (Р7). Превышение — 429 со сроком до момента, когда в
	// окне останется предел минус один отказ.
	FailedProofsPerSource int           `mapstructure:"failed-proofs-per-source"`
	FailedProofWindow     time.Duration `mapstructure:"failed-proof-window"`
	// AuthorizePerSourcePerSec — ось П4: запросов авторизации в секунду на
	// источник, НА ПРОЦЕСС. Нужна собранной церемонии ([AuthNConfig.CeremonyAssembled]).
	AuthorizePerSourcePerSec int `mapstructure:"authorize-per-source-per-sec"`
	// AuthorizeInFlightCeiling — ось П5: потолок одновременных запросов
	// авторизации, НА ПРОЦЕСС, свой — не общий с потолком обменов. Нужна
	// собранной церемонии.
	AuthorizeInFlightCeiling int `mapstructure:"authorize-in-flight-ceiling"`
	// WorkloadFederationExchangeEnabled — флаг включения полосы RFC 8693
	// workload token exchange (Р4, kaname#1186). Управляет синхронно и
	// маршрутизацией POST /iam/v1/token, и публикацией grant_type в discovery.
	WorkloadFederationExchangeEnabled bool `mapstructure:"workload-federation-exchange-enabled"`

	// WorkloadFederationRegistrationDisabled stops new WORKLOAD provider registrations
	// through both IdentityProvider.Create and Account.Update.
	WorkloadFederationRegistrationDisabled bool `mapstructure:"workload-federation-registration-disabled"`

	// InlineFederationIssuanceDisabledAccounts lists the accounts that have moved off RFC 7523.
	InlineFederationIssuanceDisabledAccounts string `mapstructure:"inline-federation-issuance-disabled-accounts"`
}

// CeremonyAssembled — собрана ли собственная церемония OAuth: включён
// токен-эндпоинт платформы.
//
// Прежде условием была ещё и посадка `own`; посадка у службы одна (kaname#363),
// и из конъюнкции осталась одна половина. Предикат остаётся ЕДИНСТВЕННЫМ и
// именованным: его спрашивают сборка церемонии в композиционном корне, страж
// величин точки авторизации и страж режима слушателя выдачи. Три одинаково
// написанных условия разошлись бы молча, и страж требовал бы величину там, где
// её никто не читает, — либо не требовал бы там, где читают.
func (a AuthNConfig) CeremonyAssembled() bool {
	return a.ClientToken.Enabled
}

// ValidateCeremonyPace — страж величин точки авторизации (П4, П5): при
// собранной церемонии обе обязаны быть заданы положительным числом. Без
// церемонии точки авторизации нет, и величины не требуются.
func (a AuthNConfig) ValidateCeremonyPace() error {
	if !a.CeremonyAssembled() {
		return nil
	}
	var errs error
	c := a.ClientToken
	if c.AuthorizePerSourcePerSec <= 0 {
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.authorize-per-source-per-sec must be declared as a positive number of "+
				"authorization requests per second per source, per replica, while the own ceremony is on "+
				"(got %d) — zero means «no pace»", c.AuthorizePerSourcePerSec))
	}
	if c.AuthorizeInFlightCeiling <= 0 {
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.authorize-in-flight-ceiling must be declared as a positive number of "+
				"concurrent authorization requests, per replica, while the own ceremony is on (got %d) — "+
				"zero means «no ceiling»", c.AuthorizeInFlightCeiling))
	}
	return errs
}

// MaxWorkloadFederationRevocationCacheTTL is the E03/R4 upper bound (2s) on
// positive revocation confirmation freshness required before enabling R4
// workload token-exchange and discovery (kaname#1186, ADR-0005).
const MaxWorkloadFederationRevocationCacheTTL = 2 * time.Second

// ValidateWorkloadFederationReadiness enforces the prerequisite gates before
// enabling RFC 8693 workload token-exchange and advertising it in OAuth
// discovery (kaname#1185, kaname#1186, ADR-0005):
//   - client-token endpoint and own token-signing must be enabled;
//   - when presented-credential reception is enabled, its positive revocation
//     cache TTL MUST stay within the E03/R4 2s freshness ceiling (refusing 30s
//     legacy profiles from silently widening R4 revocation windows).
func (a AuthNConfig) ValidateWorkloadFederationReadiness() error {
	if !a.ClientToken.WorkloadFederationExchangeEnabled {
		return nil
	}
	var errs error
	if !a.ClientToken.Enabled {
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.workload-federation-exchange-enabled is true while authn.client-token.enabled is false — "+
				"RFC 8693 token-exchange requires the platform token endpoint"))
	}
	if !a.TokenSigning.Enabled {
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.workload-federation-exchange-enabled is true while authn.token-signing.enabled is false — "+
				"RFC 8693 token-exchange requires own token signing"))
	}
	if a.PresentedCredential.Enabled {
		ttl := a.PresentedCredential.RevocationCacheTTL
		if ttl <= 0 || ttl > MaxWorkloadFederationRevocationCacheTTL {
			errs = multierr.Append(errs, fmt.Errorf(
				"authn.presented-credential.revocation-cache-ttl=%s exceeds the R4/E03 freshness ceiling %s while "+
					"authn.client-token.workload-federation-exchange-enabled is true — narrow revocation-cache-ttl to <= %s "+
					"(e.g. deploy/values.prod.r4.yaml) before enabling R4 token-exchange and discovery",
				ttl, MaxWorkloadFederationRevocationCacheTTL, MaxWorkloadFederationRevocationCacheTTL))
		}
	}
	return errs
}

// AudienceList возвращает перечень адресатов платформы, считая ЭЛЕМЕНТЫ.
//
// Тот же предикат исполняет страж и вызывающий: два места об одном предмете
// разошлись бы ровно на вырожденном значении, и разошлись бы молча.
func (c ClientTokenConfig) AudienceList() []string {
	return ParseCommaList(c.AllowedAudiences)
}

func (c ClientTokenConfig) InlineIssuanceDisabledAccountList() []string {
	return ParseCommaList(c.InlineFederationIssuanceDisabledAccounts)
}

// Validate — страж старта токен-эндпоинта.
//
// Принимает настройку своей чеканки ПАРАМЕТРОМ, а не читает её из корня: две
// величины связаны по существу (эндпоинт выпускает нашим подписантом и
// объявляет нашего издателя ожидаемым адресатом утверждения), и связь обязана
// проверяться там, где она есть, а не там, где о ней помнят.
//
// Каждое сообщение называет НАСТРОЙКУ и правило; ни одно не называет значения
// секрета — текст отказа читает оператор, а не предъявитель.
//
// # ПЕРЕЧЕНЬ ВЕЛИЧИН ЭНДПОИНТА, ТРЕБУЕМЫХ ПРИ СТАРТЕ, — ВОСЕМЬ (#112, #315)
//
// перечень адресатов платформы · адресат по умолчанию · срок выдаваемого
// токена · потолок тела запроса · темп обменов на идентификатор клиента ·
// потолок одновременных обменов · отказов доказательства на источник · окно
// этих отказов.
//
// Первые четыре названы врезкой о фазе F2 в правиле безопасности корпуса;
// четыре величины темпа добавлены задачей kaname#315 под той же дисциплиной —
// нулевое умолчание в загрузчике и отказ старта при незаданной. Две величины
// точки авторизации требует не этот страж, а [AuthNConfig.ValidateCeremonyPace]:
// их условие — собранная церемония, а не включённый эндпоинт.
//
// До задачи #112 требование было ОБЪЯВЛЕНО и не исполнялось у двух величин F2 —
// срока выдаваемого токена и потолка тела запроса: загрузчик подставлял им
// значение умолчанием, незаданными они не бывали, и ветвь стража не исполнялась
// ни разу. Сценарий приёмки F2-43 («страж старта отвергает пуск при незаданном
// потолке тела») продуктом не исполнялся.
//
// Прочее, что перечисляет приёмка F2 в п. 11, принадлежит не эндпоинту выдачи, а
// проверке ПРЕДЪЯВЛЕННОГО утверждения, и держится в других местах: перечень
// допустимых алгоритмов — стражем своей чеканки; потолок длительности
// утверждения и допуск часов настройками не являются вовсе (объявлены числом в
// одном месте и приезжают в сборку параметром), поэтому незаданными быть не
// могут, а поданные — судятся сборкой проверяющего.
//
// Связи с соседними настройками (поднят ли слушатель, включена ли своя чеканка,
// объявлен ли издатель) в этот перечень не входят: это не величины эндпоинта, а
// его предпосылки.
func (c ClientTokenConfig) Validate(signing TokenSigningConfig, hostListenAddress string) error {
	if !c.Enabled {
		return nil
	}
	var errs error
	for _, accountID := range c.InlineIssuanceDisabledAccountList() {
		if !domain.IsAccountID(accountID) {
			errs = multierr.Append(errs, fmt.Errorf("authn.client-token.inline-federation-issuance-disabled-accounts contains an invalid account ID %q", accountID))
		}
	}

	// Эндпоинт живёт на УЖЕ ОБЪЯВЛЕННОЙ внешне досягаемой поверхности выдачи, а
	// не заводит свою: вид выдачи задан формой запроса, а не нашим выбором
	// порта, и второй слушатель об одном предмете разошёлся бы с первым в
	// периметре, посадке TLS и профиле развёртывания.
	//
	// Отсюда требование: слушатель, на котором эндпоинт монтируется, обязан
	// быть поднят. Иначе эндпоинт объявлен включённым и не обслуживается —
	// состояние, неотличимое от исправного до первого запроса клиента.
	if strings.TrimSpace(hostListenAddress) == "" {
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.enabled is set while api-server.registry-token.endpoint declares no "+
				"listener — the endpoint is mounted on that surface, and there would be nowhere to serve it"))
	}

	// Эндпоинт выпускает НАШИМ подписантом и объявляет НАШЕГО издателя
	// единственной принимаемой формой адресата утверждения. Обе величины живут
	// у своей чеканки, поэтому обе требуются здесь.
	if !signing.Enabled {
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.enabled is set while authn.token-signing.enabled is not — "+
				"the endpoint mints with our own signer, and there would be nothing to mint with"))
	}
	if strings.TrimSpace(signing.Issuer) == "" {
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.token-signing.issuer is empty while authn.client-token.enabled is set — "+
				"the issuer identifier is the only accepted form of the assertion audience, "+
				"and an unset one means «any audience is ours»"))
	}

	audiences := c.AudienceList()
	if len(audiences) == 0 {
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.allowed-audiences has no elements (got %q) — an empty list means "+
				"«issue a token addressed to anything», and the requested audience is checked "+
				"against this list and nothing else", c.AllowedAudiences))
	}
	def := strings.TrimSpace(c.DefaultAudience)
	if def == "" {
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.default-audience is empty — a request that names no audience "+
				"would get a token addressed to nothing"))
	} else if len(audiences) > 0 && !containsExactly(audiences, def) {
		// Умолчание вне перечня отвергалось бы собственной проверкой, и глагол
		// не работал бы НИ ПРИ КАКОМ входе — при том что обе половины
		// настройки по отдельности выглядят разумными.
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.default-audience %q is outside authn.client-token.allowed-audiences %q — "+
				"the default would be refused by our own check", c.DefaultAudience, c.AllowedAudiences))
	}

	switch {
	case c.TokenTTL <= 0:
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.token-ttl must be declared as a positive number (got %s)", c.TokenTTL))
	case c.TokenTTL > tokenpolicy.MaxTokenTTL:
		// Срок сверх потолка не урезается на выпуске: молчаливое урезание
		// сделало бы величину неизвестной тому, кто её настраивал, и
		// арифметика отсрочки снятия ключа перестала бы сходиться.
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.token-ttl is %s, above the declared platform ceiling %s",
			c.TokenTTL, tokenpolicy.MaxTokenTTL))
	}

	if c.BodyCeiling <= 0 {
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.body-ceiling must be declared as a positive number of bytes "+
				"(got %d) — zero means «no ceiling», and the endpoint would read whatever arrives",
			c.BodyCeiling))
	}

	// Темп (kaname#315). Ноль у обеих величин означал бы «без ограничения», и
	// предел, выбранный за оператора, он не увидел бы и не пересмотрел.
	if c.ExchangesPerClientPerSec <= 0 {
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.exchanges-per-client-per-sec must be declared as a positive number "+
				"of exchanges per second per client identifier, per replica (got %d) — zero means «no pace»",
			c.ExchangesPerClientPerSec))
	}
	if c.InFlightCeiling <= 0 {
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.in-flight-ceiling must be declared as a positive number of concurrent "+
				"exchanges, per replica (got %d) — zero means «no ceiling»",
			c.InFlightCeiling))
	}
	// Окно отказов доказательства на источник (П3): обе половины обязательны —
	// предел без окна и окно без предела не ограничивают ничего.
	if c.FailedProofsPerSource <= 0 {
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.failed-proofs-per-source must be declared as a positive number of failed "+
				"client proofs per source within the window, per replica (got %d) — zero means «no limit»",
			c.FailedProofsPerSource))
	}
	if c.FailedProofWindow <= 0 {
		errs = multierr.Append(errs, fmt.Errorf(
			"authn.client-token.failed-proof-window must be declared as a positive duration (got %s) — "+
				"zero means «no window»", c.FailedProofWindow))
	}
	return errs
}

// containsExactly — простое сравнение строк, без нормализации.
//
// Адресат — часть контракта токена, и «почти тот же» адресат есть другой
// адресат: нормализация здесь расширила бы принимаемое множество молча.
func containsExactly(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
