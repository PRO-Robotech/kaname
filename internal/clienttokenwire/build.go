// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package clienttokenwire — сборка токен-эндпоинта платформы (задача kacho#898,
// приёмка F2 §9.1 п. 11).
//
// # Зачем отдельный пакет сборки
//
// Эндпоинт состоит из пяти частей, и четыре из них при полусобранной провязке
// выглядят исправными: проверяющий без потолка длительности принимает
// утверждение с любым сроком; выдача без перечня адресатов выдаёт токен,
// адресованный чему угодно; чтение реестра без предела времени висит на
// неотвечающем соседе, пока не кончатся горутины; выдача без читателя отсечки
// отзыва-всех не отличает «отсечек нет» от «спросить некого». Ни одно из
// четырёх не проявляется отказом на положительном пути.
//
// Поэтому сборка — ОДНО место и ОДИН отказ: неполная провязка не поднимает
// сервис. Отказ в старте виден оператору сразу и называет величину; отказ на
// первом принятом чужом утверждении не виден никогда.
//
// # Почему величины приезжают ПАРАМЕТРОМ, а не читаются здесь
//
// Потолок длительности утверждения и допуск расхождения часов объявлены числом
// ровно в одном месте — `pkg/tokenpolicy`. Читай их сборка сама, страж стал бы
// тождественно истинным: константа не бывает незаданной. Приезжая параметром,
// они становятся тем, что подал композиционный корень, — и это уже проверяемо.
package clienttokenwire

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/client_token"
	"github.com/PRO-Robotech/kaname/internal/clientassertion"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/exchangepace"
	"github.com/PRO-Robotech/kaname/internal/failurewindow"
	"github.com/PRO-Robotech/kaname/internal/handler/clienttokenhttp"
	"github.com/PRO-Robotech/kaname/internal/oauthquota"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/revocationpolicy"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

// BuildConfig — вход сборки. Каждая величина обязательна.
type BuildConfig struct {
	// Logger — журнал исходов. Наружу все отказы аутентификации неразличимы,
	// поэтому различимость живёт здесь и в счётчиках.
	Logger *slog.Logger
	// ExpectedAudience — идентификатор НАШЕГО издателя: единственная
	// принимаемая форма адресата утверждения.
	ExpectedAudience string
	// AssertionLifetimeCeiling — потолок разницы «срок − момент выпуска» на
	// полосе аутентификации клиента.
	AssertionLifetimeCeiling time.Duration
	// FederatedLifetimeCeiling — тот же потолок на федеративной полосе, где
	// утверждение подписал внешний издатель (kacho#1124). Отдельная величина, а не
	// та же: внешний издатель выпускает своей нагрузке токен со своим сроком.
	FederatedLifetimeCeiling time.Duration
	// ClockSkew — допуск расхождения часов, на обе стороны.
	ClockSkew time.Duration
	// Clock — источник времени. Вход, а не окружение.
	Clock func() time.Time
	// AllowedAudiences — объявленный перечень адресатов платформы.
	AllowedAudiences []string
	// DefaultAudience — адресат, когда запрос его не назвал.
	DefaultAudience string
	// PersonalTokenAudience and PersonalTokens configure the issuance record
	// for UserToken JWTs addressed to IAM.
	PersonalTokenAudience string
	PersonalTokens        client_token.PersonalTokenRecorder
	// TokenTTL — обычный срок выпускаемого токена.
	TokenTTL time.Duration
	// BodyCeiling — потолок тела запроса.
	BodyCeiling int64
	// Ceremony — полосы церемонии OAuth на этом эндпоинте; nil — церемония на
	// посадке не собрана (см. `clienttokenhttp.Config.Ceremony`).
	Ceremony clienttokenhttp.CeremonyLane
	// PeerTimeout — предел времени КАЖДОГО внешнего вызова этого пути: чтения
	// реестра, допуска однократности, чтения отсечки и записи выпуска.
	//
	// Обязателен, а не «разумное умолчание»: неотвечающий сосед без предела
	// вешает горутину навсегда, и горутины копятся до исчерпания процесса —
	// то есть отказ приходит не туда, где причина.
	PeerTimeout time.Duration
	// Quotas binds the endpoint to PostgreSQL in production. Local fixtures
	// can omit it and supply an in-process clock.
	Quotas *oauthquota.Store
	// ExchangesPerClientPerSec — темп обменов в секунду на идентификатор
	// клиента (kaname#315). Судится проверяющим по заявленному
	// идентификатору ДО реестра; тратят его только принятые предъявления.
	ExchangesPerClientPerSec int
	// InFlightCeiling — потолок одновременных обменов на процесс, все четыре
	// вида выдачи (П1, kaname#315).
	InFlightCeiling int
	// FailedProofsPerSource и FailedProofWindow — ось П3: неудавшихся
	// доказательств клиента за скользящее окно на источник.
	FailedProofsPerSource int
	FailedProofWindow     time.Duration
	// Source — адрес источника запроса по правилу Р7 (`issuingsource`): ключ
	// П3. Обязателен — без него окну нечем ключеваться.
	Source func(*http.Request) string
	// WorkloadExchangeEnabled включает полосу RFC 8693 workload token exchange
	// при сборке из пула (FromPool). При false grant_type выключен.
	WorkloadExchangeEnabled bool
	// WorkloadExchange — готовая полоса RFC 8693 (опциональна; nil = выключена).
	WorkloadExchange clienttokenhttp.WorkloadExchangeLane
	// InlineIssuanceDisabledAccounts names accounts that have completed migration from RFC 7523.
	InlineIssuanceDisabledAccounts []string
}

// New собирает эндпоинт из уже готовых портов.
//
// Разделено с провязкой от пула намеренно: сборка — то место, где живёт отказ,
// и она обязана проверяться без базы. Проверка, которой нужна база, гоняется
// реже, а страж обязан гоняться всегда.
func New(
	cfg BuildConfig,
	clients clientassertion.ClientResolver,
	issuers clientassertion.TrustedIssuerResolver,
	replay clientassertion.ReplayGuard,
	signer client_token.Signer,
	claims client_token.ClaimSource,
	revocations client_token.RevocationLookup,
) (*clienttokenhttp.Handler, error) {
	verifier, issue, err := Prepare(cfg, clients, issuers, replay, signer, claims, revocations)
	if err != nil {
		return nil, err
	}
	failedProofs, err := failedProofWindow(cfg)
	if err != nil {
		return nil, err
	}

	h, err := clienttokenhttp.NewHandler(clienttokenhttp.Config{
		BodyCeiling:      cfg.BodyCeiling,
		InFlightCeiling:  cfg.InFlightCeiling,
		FailedProofs:     failedProofs,
		Source:           cfg.Source,
		Logger:           cfg.Logger,
		Ceremony:         cfg.Ceremony,
		WorkloadExchange: cfg.WorkloadExchange,
	}, verifier, issue)
	if err != nil {
		return nil, fmt.Errorf("clienttokenwire: endpoint: %w", err)
	}
	return h, nil
}

// Prepare строит общий проверяющий доказательства и издатель без открытия слушателя.
// Повторы, отзыв, ограничение частоты и сроки каждого вызова совпадают с New.
func Prepare(cfg BuildConfig, clients clientassertion.ClientResolver,
	issuers clientassertion.TrustedIssuerResolver, replay clientassertion.ReplayGuard,
	signer client_token.Signer, claims client_token.ClaimSource,
	revocations client_token.RevocationLookup,
) (*clientassertion.Verifier, *client_token.UseCase, error) {
	if cfg.PeerTimeout <= 0 {
		return nil, nil, fmt.Errorf("clienttokenwire: per-call timeout must be declared as a positive number " +
			"(got none) — an external call without its own deadline hangs on an unresponsive peer forever")
	}
	if strings.TrimSpace(cfg.ExpectedAudience) == "" {
		return nil, nil, fmt.Errorf("clienttokenwire: expected assertion audience is required " +
			"(empty means 'accept any audience')")
	}
	if clients == nil {
		return nil, nil, fmt.Errorf("clienttokenwire: client resolver is required")
	}
	if issuers == nil {
		// Перечень доверенных издателей — не «дополнительная возможность»:
		// эндпоинт объявляет федеративную выдачу, и без перечня она отвергала
		// бы всякое утверждение молча.
		return nil, nil, fmt.Errorf("clienttokenwire: trusted issuer resolver is required")
	}
	if replay == nil {
		return nil, nil, fmt.Errorf("clienttokenwire: replay guard is required")
	}
	if revocations == nil {
		// Отсечка отзыва-всех владельца — не «дополнительная проверка»: без
		// читателя выдача не отличала бы «отсечек нет» от «спросить некого».
		return nil, nil, fmt.Errorf("clienttokenwire: revoke-all cutoff reader is required")
	}
	if cfg.InFlightCeiling <= 0 {
		return nil, nil, fmt.Errorf("clienttokenwire: in-flight exchange ceiling must be declared as a positive number "+
			"(got %d) — zero means «no ceiling»", cfg.InFlightCeiling)
	}

	if cfg.Source == nil {
		return nil, nil, fmt.Errorf("clienttokenwire: source address rule is required — the failed-proof window " +
			"per source would have nothing to key by")
	}

	// Темп строится ЗДЕСЬ, одним экземпляром на эндпоинт: обе полосы
	// проверяющего списывают из него, и второй экземпляр удвоил бы темп.
	pace, err := exchangePace(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("clienttokenwire: pace: %w", err)
	}
	// Окно П3 — тоже одно на эндпоинт: его делят все четыре вида выдачи.
	_, err = failedProofWindow(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("clienttokenwire: failed-proof window per source: %w", err)
	}

	verifier, err := clientassertion.New(clientassertion.Policy{
		ExpectedAudience:     cfg.ExpectedAudience,
		MaxLifetime:          cfg.AssertionLifetimeCeiling,
		MaxFederatedLifetime: cfg.FederatedLifetimeCeiling,
		ClockSkew:            cfg.ClockSkew,
		Clock:                cfg.Clock,
	},
		WithDeadlineResolver(clients, cfg.PeerTimeout),
		WithDeadlineIssuers(issuers, cfg.PeerTimeout),
		WithDeadlineReplay(replay, cfg.PeerTimeout),
		pace)
	if err != nil {
		return nil, nil, fmt.Errorf("clienttokenwire: verifier: %w", err)
	}

	// Та же обёртка, что ставит сборка полос хука (`revocationpolicy`), с
	// объявленным пределом на вызов: одно чтение одной строки несёт один
	// предел на любой полосе (полоса базового секрета читает ту же строку
	// в одном операторе со своей и несёт ту же величину пределом
	// оператора).
	cutoffs, err := revocationpolicy.WithDeadline(revocations, cfg.PeerTimeout)
	if err != nil {
		return nil, nil, fmt.Errorf("clienttokenwire: revoke-all cutoff reader: %w", err)
	}
	personalTokens := cfg.PersonalTokens
	if personalTokens != nil {
		personalTokens = deadlinePersonalTokens{inner: personalTokens, timeout: cfg.PeerTimeout}
	}
	issue, err := client_token.New(client_token.Config{
		AllowedAudiences:               cfg.AllowedAudiences,
		DefaultAudience:                cfg.DefaultAudience,
		TokenTTL:                       cfg.TokenTTL,
		Clock:                          cfg.Clock,
		PersonalTokenAudience:          cfg.PersonalTokenAudience,
		PersonalTokens:                 personalTokens,
		InlineIssuanceDisabledAccounts: cfg.InlineIssuanceDisabledAccounts,
	},
		signer, claims, cutoffs)
	if err != nil {
		return nil, nil, fmt.Errorf("clienttokenwire: issuance: %w", err)
	}

	return verifier, issue, nil
}

func exchangePace(cfg BuildConfig) (clientassertion.ExchangePace, error) {
	if cfg.Quotas != nil {
		return cfg.Quotas.ClientPace(cfg.ExchangesPerClientPerSec)
	}
	return exchangepace.New(cfg.ExchangesPerClientPerSec, cfg.Clock)
}

func failedProofWindow(cfg BuildConfig) (clienttokenhttp.FailedProofWindow, error) {
	if cfg.Quotas != nil {
		return cfg.Quotas.FailedProofs(cfg.FailedProofsPerSource, cfg.FailedProofWindow)
	}
	return failurewindow.New(cfg.FailedProofsPerSource, cfg.FailedProofWindow, cfg.Clock)
}

// FromPool собирает эндпоинт от пула: реестр, хранилище однократности,
// читатель отсечки отзыва-всех и запись персонального выпуска берутся из своей базы.
//
// Читатель отсечки — адаптер ТОГО ЖЕ типа, что у полос хука
// (`kanamepg.NewSessionRevocationsAdapter`), но свой экземпляр над тем же пулом:
// эндпоинт собирается и там, где хуков поставщика нет. Одинаковость ответа
// полос держит не общий экземпляр, а три вещи, общие по построению: одна строка
// и один запрос к ней (тип адаптера), один предел времени на вызов (обёртка
// [revocationpolicy.WithDeadline] с объявленным пределом корня) и одно правило
// вердикта (`revocationpolicy.AtIssuance`).
func FromPool(
	pool *pgxpool.Pool,
	cfg BuildConfig,
	signer client_token.Signer,
	claims client_token.ClaimSource,
) (*clienttokenhttp.Handler, error) {
	if pool == nil {
		return nil, fmt.Errorf("clienttokenwire: pool is required")
	}
	cfg.PersonalTokens = kanamepg.NewPersonalTokenIssuanceRepo(pool)
	if cfg.WorkloadExchangeEnabled && cfg.WorkloadExchange == nil {
		if cfg.PeerTimeout <= 0 {
			return nil, fmt.Errorf("clienttokenwire: per-call timeout must be declared as a positive number for workload exchange")
		}
		wfPace, err := exchangePace(cfg)
		if err != nil {
			return nil, fmt.Errorf("clienttokenwire: workload exchange pace: %w", err)
		}
		wfStore := deadlineWorkloadRepo{
			inner:   kanamepg.NewWorkloadFederationRepo(pool),
			timeout: cfg.PeerTimeout,
		}
		wfVerifier, err := workloadfed.NewVerifier(workloadfed.VerifierConfig{
			OwnIssuer:         cfg.ExpectedAudience,
			ReservedAudiences: cfg.AllowedAudiences,
			ClockSkew:         cfg.ClockSkew,
			Clock:             cfg.Clock,
			Store:             wfStore,
			Pace:              wfPace,
		})
		if err != nil {
			return nil, fmt.Errorf("clienttokenwire: workload verifier: %w", err)
		}
		wfExchange, err := client_token.NewWorkloadExchange(client_token.WorkloadExchangeConfig{
			AllowedAudiences: cfg.AllowedAudiences,
			TokenTTL:         cfg.TokenTTL,
			Clock:            cfg.Clock,
		}, wfVerifier, signer, claims, wfStore)
		if err != nil {
			return nil, fmt.Errorf("clienttokenwire: workload exchange: %w", err)
		}
		cfg.WorkloadExchange = wfExchange
	}
	return New(cfg,
		kanamepg.NewAssertionClientRepo(pool),
		kanamepg.NewTrustedIssuerRepo(pool),
		kanamepg.NewClientAssertionReplayRepo(pool),
		signer, claims,
		kanamepg.NewSessionRevocationsAdapter(pool))
}

type deadlineWorkloadRepo struct {
	inner   *kanamepg.WorkloadFederationRepo
	timeout time.Duration
}

func (d deadlineWorkloadRepo) ResolveExchangeCandidate(ctx context.Context, assertionAudience, kid string) (workloadfed.ExchangeCandidate, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	return d.inner.ResolveExchangeCandidate(ctx, assertionAudience, kid)
}

func (d deadlineWorkloadRepo) ResolveBindingForExchange(ctx context.Context, providerID, subject, keyID, thumbprint string) (workloadfed.ExchangeBindingResolution, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	return d.inner.ResolveBindingForExchange(ctx, providerID, subject, keyID, thumbprint)
}

func (d deadlineWorkloadRepo) ConfirmExchangeAndAudit(ctx context.Context, req workloadfed.ConfirmExchangeRequest) error {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	return d.inner.ConfirmExchangeAndAudit(ctx, req)
}

// ── предел времени на каждом внешнем вызове ─────────────────────────────────

type deadlinePersonalTokens struct {
	inner   client_token.PersonalTokenRecorder
	timeout time.Duration
}

func (d deadlinePersonalTokens) RecordPersonalToken(ctx context.Context, jti, userID, clientID string, issuedAt, expiresAt time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	return d.inner.RecordPersonalToken(ctx, jti, userID, clientID, issuedAt, expiresAt)
}

// deadlineResolver — чтение реестра со СВОИМ пределом времени.
type deadlineResolver struct {
	inner   clientassertion.ClientResolver
	timeout time.Duration
}

// WithDeadlineResolver оборачивает чтение реестра собственным пределом.
//
// Обёртка, а не предел у вызывающего: вызывающих у порта больше одного, и
// предел, выставленный у каждого по отдельности, у одного из них рано или
// поздно не появится — молча, потому что отсутствие предела выглядит как его
// наличие ровно до того дня, когда сосед перестаёт отвечать.
func WithDeadlineResolver(inner clientassertion.ClientResolver, timeout time.Duration) clientassertion.ClientResolver {
	return deadlineResolver{inner: inner, timeout: timeout}
}

func (d deadlineResolver) ResolveAssertionClient(ctx context.Context, clientID string) (domain.AssertionClient, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	return d.inner.ResolveAssertionClient(ctx, clientID)
}

// deadlineIssuers — чтение перечня доверенных издателей со СВОИМ пределом.
type deadlineIssuers struct {
	inner   clientassertion.TrustedIssuerResolver
	timeout time.Duration
}

// WithDeadlineIssuers оборачивает чтение перечня собственным пределом.
//
// Тот же довод, что у чтения реестра: перечень лежит на пути АУТЕНТИФИКАЦИИ, и
// чтение без предела вешает горутину на неотвечающей базе — отказ приходит не
// туда, где причина.
func WithDeadlineIssuers(
	inner clientassertion.TrustedIssuerResolver, timeout time.Duration,
) clientassertion.TrustedIssuerResolver {
	return deadlineIssuers{inner: inner, timeout: timeout}
}

func (d deadlineIssuers) ResolveTrustedIssuer(ctx context.Context, issuer, subject string) (
	domain.TrustedIssuer, domain.AssertionClient, error,
) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	return d.inner.ResolveTrustedIssuer(ctx, issuer, subject)
}

// deadlineReplay — допуск однократности со СВОИМ пределом времени.
type deadlineReplay struct {
	inner   clientassertion.ReplayGuard
	timeout time.Duration
}

// WithDeadlineReplay оборачивает допуск однократности собственным пределом.
func WithDeadlineReplay(inner clientassertion.ReplayGuard, timeout time.Duration) clientassertion.ReplayGuard {
	return deadlineReplay{inner: inner, timeout: timeout}
}

func (d deadlineReplay) Redeem(ctx context.Context, clientID, assertionID string, expiresAt time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	return d.inner.Redeem(ctx, clientID, assertionID, expiresAt)
}
