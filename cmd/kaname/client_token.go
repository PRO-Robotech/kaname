// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// client_token.go — приземление токен-эндпоинта платформы на живой путь выдачи
// (задача kacho#898, приёмка F2 §9.1 п. 11).
//
// # Почему это отдельный файл композиционного корня
//
// Эндпоинт собирает пять частей, и у каждой свой отказ: проверяющий
// утверждение, реестр, способный к утверждению, хранилище однократности,
// читатель отсечки отзыва-всех и выдача нашим подписантом. Собранные в теле
// общего пуска, они растворяются среди двух десятков соседних провязок, и
// первая же неполная из них проходит обзор незамеченной.
//
// # Что здесь ГЛАВНОЕ
//
// Эндпоинт получает ПРОИЗВОДСТВЕННОГО вызывающего. Проверяющий без него
// выглядит исправным ровно потому, что его пробы зелены: они подают ему то, что
// он умеет разобрать. Живой путь подаёт то, что присылает клиент.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/clienttokenwire"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/handler/clienttokenhttp"
	"github.com/PRO-Robotech/kaname/internal/handler/tokenintrospecthttp"
	"github.com/PRO-Robotech/kaname/internal/issuingsource"
	"github.com/PRO-Robotech/kaname/internal/oauthquota"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

// validateWorkloadFederationRuntimeReadiness enforces all runtime prerequisites
// before activating RFC 8693 workload token-exchange or advertising it in OAuth
// discovery (kaname#1185, kaname#1186, ADR-0005).
func validateWorkloadFederationRuntimeReadiness(
	cfg config.Config,
	hasTrustStore bool,
	introspectMaxAge time.Duration,
) error {
	if !cfg.AuthN.ClientToken.WorkloadFederationExchangeEnabled {
		return nil
	}
	if err := cfg.AuthN.ValidateWorkloadFederationReadiness(); err != nil {
		return fmt.Errorf("workload federation readiness: %w", err)
	}
	if !hasTrustStore {
		return fmt.Errorf("workload federation readiness: trust management store (kaname#1185) is not wired")
	}
	if introspectMaxAge <= 0 || introspectMaxAge > workloadfed.MaxR4FreshnessWindow {
		return fmt.Errorf("workload federation readiness: introspection max positive confirmation age %s exceeds E03/R4 ceiling %s",
			introspectMaxAge, workloadfed.MaxR4FreshnessWindow)
	}
	return nil
}

// credentialLanePeerTimeout — предел времени ОДНОГО внешнего вызова на полосах
// удостоверений: выдачи токена, предъявления базового секрета, заведения и
// восстановления человека.
//
// Назван здесь потому, что эти полосы собираются в этом корне: две величины в
// двух местах — то, как они расходятся. Предмет предела — чтение реестра,
// допуск однократности и чтение отсечки отзыва-всех на токен-эндпоинте;
// обращение авторитета о базовом секрете к базе, в котором для строки человека
// читается та же отсечка (`basic_credential_lane.go` — глаголы внутреннего
// слушателя; `serve.go` — полоса докер-реестра); и правило выдачи церемонии
// (`ceremony.go`). Полос хука внешнего поставщика, прежде названных здесь же,
// больше нет (kaname#363). Все идут в свою базу, и все обязаны кончаться отказом, а не ожиданием; чтение
// отсечки — одно и то же на всех полосах и потому несёт один предел —
// обёрткой читателя там, где отсечка читается отдельным запросом, и пределом
// оператора там, где она читается в одном операторе со строкой удостоверения.
const credentialLanePeerTimeout = 3 * time.Second

// buildClientTokenEndpoint собирает токен-эндпоинт платформы.
//
// Возвращает nil, nil, когда эндпоинт выключен: выключенный контур — законное
// состояние, а не полусобранная зависимость. Всякий иной неполный вход —
// ОШИБКА, и она отказывает в старте.
func buildClientTokenEndpoint(
	pool *pgxpool.Pool,
	cfg config.Config,
	signer *tokensigner.Signer,
	logger *slog.Logger,
	ceremony *ceremonySurface,
	source *issuingsource.Rule,
	quotas *oauthquota.Store,
) (*clienttokenhttp.Handler, error) {
	if !cfg.AuthN.ClientToken.Enabled {
		return nil, nil
	}
	if signer == nil {
		// Страж настройки это уже требует; здесь — вторая, структурная
		// половина того же требования: выпускать нечем.
		return nil, fmt.Errorf("client token endpoint is enabled but our signer is not wired")
	}
	if source == nil {
		// Правило адреса источника — ключ оси П3; без него окно отказов
		// ключевалось бы ничем.
		return nil, fmt.Errorf("client token endpoint is enabled but the source address rule is not wired")
	}
	if err := validateWorkloadFederationRuntimeReadiness(cfg, pool != nil, tokenintrospecthttp.DefaultMaxPositiveConfirmationAge); err != nil {
		return nil, err
	}

	// Состав утверждений собирают ТЕ ЖЕ функции, что и на пути обратного
	// вызова, и ТА ЖЕ сборка, что у прочих полос нашей чеканки: перечень и
	// правила объявлены один раз (token_claims.go), и правка любого из них
	// доезжает до всех сторон by construction.
	claims := newAssertionClaimsComposer(pool, cfg)

	// Полосы церемонии (`authorization_code`, `refresh_token`) — на ЭТОМ же
	// эндпоинте, когда церемония собрана (`ceremony.go`). nil-указатель в
	// интерфейс не кладётся: пустой интерфейс и есть «церемонии нет».
	var ceremonyLane clienttokenhttp.CeremonyLane
	if ceremony != nil && ceremony.Token != nil {
		ceremonyLane = ceremony.Token
	}

	// Отсечку отзыва-всех владельца сборка от пула читает адаптером ТОГО ЖЕ
	// типа, что у авторитета о базовом секрете, — своим экземпляром над тем же
	// пулом. Одинаковость ответа полос держат строка и запрос к ней (тип адаптера),
	// предел на вызов (та же обёртка и тот же credentialLanePeerTimeout) и
	// правило вердикта (`revocationpolicy`), а не общий экземпляр.
	build := clientTokenBuildConfig(cfg, signer.Issuer(), logger, ceremonyLane, source.TokenPoint)
	build.Quotas = quotas
	return clienttokenwire.FromPool(pool, build, signer, claims)
}

// clientTokenBuildConfig — перевод настройки в вход сборки эндпоинта.
//
// Отделён от провязки пула затем, чтобы переход «настройка → сборка» судился
// без базы: величина, которую страж требует и корень не передаёт, оставляет
// обе стороны зелёными по своим пробам (kaname#315).
func clientTokenBuildConfig(cfg config.Config, issuer string, logger *slog.Logger, ceremony clienttokenhttp.CeremonyLane, source func(*http.Request) string) clienttokenwire.BuildConfig {
	return clienttokenwire.BuildConfig{
		Logger: logger,
		// Ожидаемый адресат утверждения — идентификатор НАШЕГО издателя, а не
		// адрес эндпоинта: у адреса форм несколько, у издателя одна.
		ExpectedAudience: issuer,
		// Величины объявлены числом ровно в одном месте и приезжают сюда
		// параметром: сборка обязана отличать поданную величину от неподанной,
		// а константа незаданной не бывает.
		AssertionLifetimeCeiling: tokenpolicy.MaxAssertionLifetime,
		FederatedLifetimeCeiling: tokenpolicy.MaxFederatedAssertionLifetime,
		ClockSkew:                tokenpolicy.ClockSkew,
		Clock:                    time.Now,
		AllowedAudiences:         cfg.AuthN.ClientToken.AudienceList(),
		DefaultAudience:          cfg.AuthN.ClientToken.DefaultAudience,
		PersonalTokenAudience:    cfg.AuthN.PresentedCredential.Audience,
		TokenTTL:                 cfg.AuthN.ClientToken.TokenTTL,
		BodyCeiling:              cfg.AuthN.ClientToken.BodyCeiling,
		PeerTimeout:              credentialLanePeerTimeout,
		Ceremony:                 ceremony,
		// Темп (kaname#315, П1–П3): величины объявляет профиль, страж старта их
		// требует при включённом эндпоинте.
		ExchangesPerClientPerSec: cfg.AuthN.ClientToken.ExchangesPerClientPerSec,
		InFlightCeiling:          cfg.AuthN.ClientToken.InFlightCeiling,
		FailedProofsPerSource:    cfg.AuthN.ClientToken.FailedProofsPerSource,
		FailedProofWindow:        cfg.AuthN.ClientToken.FailedProofWindow,
		// Ключ П3 — правило адреса источника поверхности выдачи (Р7), одно на
		// обе точки.
		Source: source,
		// Флаг полосы RFC 8693 workload token exchange (Р4, kaname#1186).
		WorkloadExchangeEnabled:        cfg.AuthN.ClientToken.WorkloadFederationExchangeEnabled,
		InlineIssuanceDisabledAccounts: cfg.AuthN.ClientToken.InlineIssuanceDisabledAccountList(),
	}
}

// clientTokenOutcomeReader — переходник от переписи обработчика к читателю
// величин.
//
// Живёт в корне, а не в одном из двух пакетов: обработчик не знает реестра
// величин, а реестр не знает типа исхода. Перевод — работа того, кто знает обоих.
func clientTokenOutcomeReader(h *clienttokenhttp.Handler) func() map[string]uint64 {
	return func() map[string]uint64 {
		census := h.Outcomes()
		out := make(map[string]uint64, len(census))
		for outcome, count := range census {
			out[string(outcome)] = count
		}
		return out
	}
}

// ownClientAdapter — чтение строки реестра по НАШЕМУ идентификатору.
//
// Отдельный адаптер, а не расширение прежних: те резолвят по зеркальному
// значению, и один порт с двумя разными вопросами рано или поздно получает не
// тот.
type ownClientAdapter struct {
	userClients *kanamepg.UserOAuthClientRepo
	saClients   *kanamepg.SAOAuthClientRepo
}

func (a *ownClientAdapter) GetUserToken(ctx context.Context, id domain.UserOAuthClientID) (domain.UserOAuthClient, error) {
	return a.userClients.Get(ctx, id)
}

func (a *ownClientAdapter) GetSAKey(ctx context.Context, id domain.SAOAuthClientID) (domain.ServiceAccountOAuthClient, error) {
	return a.saClients.Get(ctx, id)
}
