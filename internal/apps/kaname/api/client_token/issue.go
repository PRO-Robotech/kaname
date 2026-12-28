// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package client_token — выдача токена по учётным данным клиента, чья личность
// доказана подписанным утверждением (задача kacho#898, приёмка F2 §9.1 п. 5, 7).
//
// # Что здесь решается, а что уже решено выше
//
// К моменту входа сюда клиент УЖЕ аутентифицирован: подпись сошлась с ключом из
// реестра, утверждение однократно, время в границах. Здесь решается другое —
// ВЫДАВАТЬ ЛИ ЕМУ, и это отдельный вопрос: аутентифицированный клиент может
// быть истёкшим, его владелец — снятым, а владелец-человек — вышедшим отовсюду
// после того, как ключ был выдан (kaname#379). Последнее судит то же правило,
// что и полоса хука (`revocationpolicy`), а не своя копия.
//
// # Почему срок выданного токена ограничен остатком срока клиента
//
// Отзыв обязан действовать и на предъявлении, иначе он не отзыв, а «больше не
// выдаём». Для истечения КЛИЕНТА читатель на пути каждого запроса стоил бы
// обращения к реестру ради величины, известной в момент выдачи. Ограничение
// срока токена остатком срока клиента даёт то же свойство ценой ОДНОГО
// вычисления при выдаче: токенов, переживших клиента, не существует by
// construction, и читать на предъявлении нечего.
//
// Цена названа и она не нулевая: клиент, которому осталось меньше обычного
// срока токена, получает УКОРОЧЕННЫЙ токен и обязан быть к этому готов. Это
// сказано на странице документации, потому что иначе он узнает об этом
// укороченным токеном, который примет за сбой.
package client_token

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/audiencepolicy"
	"github.com/PRO-Robotech/kaname/internal/clientassertion"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/revocationpolicy"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
)

// Signer — порт подписанта. Определён здесь, у вызывающего.
type Signer interface {
	Sign(ctx context.Context, req tokensigner.Request) (tokensigner.Token, error)
	Issuer() string
}

// ClaimSource — порт ОДНОГО объявления состава утверждений.
//
// Порт, а не прямая зависимость на службу обогащения: состав обязан быть один
// на оба пути выдачи, и порт делает это требованием к вызывающему, а не
// надеждой на то, что он подставит нужное.
type ClaimSource interface {
	ClaimsForAssertionClient(ctx context.Context, client domain.AssertionClient, hookCtx service.TokenHookContext) (map[string]any, service.ResolvedPrincipal, error)
}

// RevocationLookup — порт отсечки отзыва-всех человека. Определён здесь, у
// вызывающего, и по форме совпадает с портом полос хука дословно: все полосы
// читают одну строку адаптером одного типа под одной обёрткой предела
// (`revocationpolicy.WithDeadline`), и совпадение формы — требование к
// композиционному корню, а не совпадение имён.
//
// Эта полоса отсечку только читает — на выдаче, тем же правилом, что полоса
// хука, — и судит ЛЮБУЮ записанную отсечку владельца, каким бы действием,
// выводящим человека отовсюду, она ни была записана. Перечня писателей здесь
// нет намеренно: строка одна, а число путей, её пишущих, меняется с продуктом.
type RevocationLookup interface {
	// UserRevokedBefore — отсечка человека и признак её наличия. Ошибка не
	// сворачивается в «отсечки нет».
	UserRevokedBefore(ctx context.Context, userID string) (time.Time, bool, error)
	// PersonMarks — отметка подтверждения адреса владельца-человека
	// (kaname#456, Р5): второй вопрос того же правила.
	PersonMarks(ctx context.Context, ids []string) (map[string]bool, error)
}

// PersonalTokenRecorder binds a signed IAM issuance to the verified owner and
// client. The forwarded read path can use the binding without the bearer.
type PersonalTokenRecorder interface {
	RecordPersonalToken(ctx context.Context, jti, userID, clientID string, issuedAt, expiresAt time.Time) error
}

// Config — объявленная настройка выдачи.
type Config struct {
	// AllowedAudiences — объявленный конфигурацией перечень адресатов
	// платформы. Пустой означал бы «любой», поэтому он обязателен.
	//
	// Это ВНЕШНЯЯ граница выдачи: перечень поверхностей, которым платформа
	// вообще чеканит удостоверения. Он объявлен посадкой, и расширить его
	// заказчик ключа не может ничем.
	//
	// Прежняя редакция этого комментария говорила, что сверка идёт с ЭТИМ
	// перечнем «и ничем больше, потому что колонки адресатов у клиентов в схеме
	// нет». Колонка теперь есть (задача kacho#1136), и сужение поверх этого перечня
	// действует — см. `resolveAudience`. Внешней границей перечень при этом
	// быть не перестал: сужение работает внутри него.
	AllowedAudiences []string
	// DefaultAudience — адресат, когда запрос его не назвал.
	DefaultAudience string
	// TokenTTL — обычный срок выпускаемого токена.
	TokenTTL time.Duration
	// Clock — источник времени. Вход, а не окружение.
	Clock func() time.Time
	// PersonalTokenAudience is the IAM reader's audience. A UserToken JWT for
	// this audience must have a committed issuance record before it is returned.
	PersonalTokenAudience string
	PersonalTokens        PersonalTokenRecorder
	// InlineIssuanceDisabledAccounts stops new RFC 7523 tokens for these account IDs.
	InlineIssuanceDisabledAccounts []string
}

// Input — вход выдачи.
type Input struct {
	// Client — строка реестра, чью личность доказало утверждение.
	Client domain.AssertionClient
	// InlineFederated is set by the jwt-bearer grant handler after authenticating the assertion.
	InlineFederated bool
	// RequestedAudience — адресат ИЗ ЗАПРОСА. Никогда из предъявленного
	// утверждения: адресат утверждения — это идентификатор нашего издателя, и
	// перенос его в адресат выданного токена дал бы токен, адресованный нам
	// самим. Положительный путь при этом работает: токен выпускается, подпись
	// верна, клиент доволен, — а ломается у ПОТРЕБИТЕЛЯ, через несколько шагов
	// после места ошибки.
	RequestedAudience []string
	// Scope — запрошенная область.
	Scope string
	// Confirmation — привязка к ключу ВЛАДЕЛЬЦА, взятая из предъявленного при
	// выдаче доказательства владения. Никогда из ключа утверждения: это разные
	// ключи, и совпадение их — частный случай, на котором свойство не
	// измеряется.
	Confirmation *tokensigner.Confirmation
}

// Output — выпущенный токен в форме, которую понимает стандартный клиент.
type Output struct {
	AccessToken string
	TokenType   string
	ExpiresIn   int
	Scope       string
}

// UseCase — выдача по учётным данным клиента.
type UseCase struct {
	cfg         Config
	signer      Signer
	claims      ClaimSource
	revocations RevocationLookup
}

// New строит выдачу. Неполная настройка — отказ построения.
func New(cfg Config, signer Signer, claims ClaimSource, revocations RevocationLookup) (*UseCase, error) {
	switch {
	case len(cfg.AllowedAudiences) == 0:
		return nil, fmt.Errorf("client_token: allowed audiences must be declared (empty means 'any')")
	case strings.TrimSpace(cfg.DefaultAudience) == "":
		return nil, fmt.Errorf("client_token: default audience is required")
	case cfg.TokenTTL <= 0:
		return nil, fmt.Errorf("client_token: token lifetime must be declared as a positive number")
	case cfg.TokenTTL > tokenpolicy.MaxTokenTTL:
		return nil, fmt.Errorf("client_token: token lifetime %s exceeds the platform ceiling %s",
			cfg.TokenTTL, tokenpolicy.MaxTokenTTL)
	case cfg.Clock == nil:
		return nil, fmt.Errorf("client_token: clock is required (time source is an input, not the environment)")
	case signer == nil:
		return nil, fmt.Errorf("client_token: signer is required")
	case claims == nil:
		return nil, fmt.Errorf("client_token: claim source is required")
	case cfg.PersonalTokenAudience != "" && cfg.PersonalTokens == nil:
		return nil, fmt.Errorf("client_token: personal token issuance recorder is required for the IAM audience")
	case revocations == nil:
		// Отказ ПОСТРОЕНИЯ, а не выдача без отсечки: «читатель не провязан» и
		// «отсечек нет» неразличимы на положительном пути и различаются ровно
		// в тот день, когда человека выводят отовсюду.
		return nil, fmt.Errorf("client_token: revoke-all cutoff reader is required")
	}
	// Объявленный по умолчанию адресат обязан входить в объявленный перечень:
	// иначе умолчание отвергалось бы собственной проверкой, и глагол не
	// работал бы НИ ПРИ КАКОМ входе — при том что обе половины настройки по
	// отдельности выглядят разумными.
	if !allowed(cfg.AllowedAudiences, cfg.DefaultAudience) {
		return nil, fmt.Errorf("client_token: default audience %q is not in the declared list", cfg.DefaultAudience)
	}
	return &UseCase{cfg: cfg, signer: signer, claims: claims, revocations: revocations}, nil
}

// Issue выпускает токен.
//
// Исход отказа возвращается ВМЕСТЕ с ошибкой и принадлежит тому же закрытому
// словарю, что исходы аутентификации: перечень исходов есть перечень счётчиков,
// и исход без счётчика делает мёртвый контроль невидимым.
func (u *UseCase) Issue(ctx context.Context, in Input) (Output, clientassertion.Outcome, error) {
	now := u.cfg.Clock().UTC()

	// (1) Владелец. Не-`ACTIVE` — это ДВА значения словаря, и оба ведут сюда.
	if !in.Client.OwnerActive {
		return Output{}, clientassertion.OutcomeOwnerNotActive,
			fmt.Errorf("client_token: owner of client %s is not active", in.Client.ID)
	}

	// (2) Срок клиента. Незаданный означает «бессрочно» — законное состояние
	// схемы, а не «истёк в начале эпохи».
	ttl := u.cfg.TokenTTL
	if in.Client.ExpiresAt != 0 {
		remaining := time.Unix(in.Client.ExpiresAt, 0).UTC().Sub(now)
		if remaining <= 0 {
			return Output{}, clientassertion.OutcomeClientExpired,
				fmt.Errorf("client_token: client %s has expired", in.Client.ID)
		}
		if remaining < ttl {
			// Ровно до остатка, без запаса. Всякий запас здесь — «грация»,
			// округление вверх, «плюс минута» — воскрешает состояние, которое
			// эта строка и объявляет несуществующим: токен, переживший
			// клиента. Проба утверждает НЕРАВЕНСТВО, а не прилагательное,
			// именно поэтому.
			ttl = remaining
		}
	}

	// (3) Адресат — ИЗ ЗАПРОСА, в пределах объявленного ПОСАДКОЙ перечня,
	// сужённого тем, что объявил при выдаче сам КЛЮЧ (задача kacho#1136).
	audience, err := u.resolveAudience(in.Client, in.RequestedAudience)
	if err != nil {
		return Output{}, clientassertion.OutcomeAudienceNotAllowed, err
	}

	// (4) Состав утверждений — из ОДНОГО объявления, тем же кодом, что у
	// прочих полос собственной выдачи.
	claims, principal, err := u.claims.ClaimsForAssertionClient(ctx, in.Client, service.TokenHookContext{
		CnfJkt:     confirmationJKT(in.Confirmation),
		CnfX5tS256: confirmationX5T(in.Confirmation),
	})
	if err != nil {
		return Output{}, clientassertion.OutcomeIssuanceFailed, fmt.Errorf("client_token: claims: %w", err)
	}
	if in.InlineFederated && len(u.cfg.InlineIssuanceDisabledAccounts) != 0 {
		accountID, _ := claims[domain.ClaimAccountID].(string)
		if principal.Kind != service.PrincipalServiceAccount || accountID == "" {
			return Output{}, clientassertion.OutcomeIssuanceFailed, fmt.Errorf("client_token: account for INLINE issuance is unavailable")
		}
		if slices.Contains(u.cfg.InlineIssuanceDisabledAccounts, accountID) {
			return Output{}, clientassertion.OutcomeInlineIssuanceDisabled, fmt.Errorf("client_token: INLINE issuance is disabled for this account")
		}
	}
	recordPersonal := in.Client.Kind == domain.AssertionClientUser &&
		u.cfg.PersonalTokenAudience != "" && allowed(audience, u.cfg.PersonalTokenAudience)
	if recordPersonal {
		_, hasMachineKey := claims[domain.ClaimSAKeyID]
		if principal.Kind != service.PrincipalUser || principal.UserID == "" || principal.UserID != in.Client.OwnerID ||
			domain.UserOAuthClientID(in.Client.ID).Validate() != nil || claims[domain.ClaimPrincipalType] != string(domain.SubjectTypeUser) ||
			claims[domain.ClaimPrincipalID] != principal.UserID || claims[domain.ClaimUserOAuthClientID] != in.Client.ID || hasMachineKey {
			return Output{}, clientassertion.OutcomeIssuanceFailed, fmt.Errorf("client_token: personal token claims do not match the authenticated client and owner")
		}
	}

	// (5) Отсечка отзыва-всех владельца — ТЕМ ЖЕ правилом, что на полосе хука
	// (`revocationpolicy`), по принципалу, который разрешило объявление
	// состава: по идентификатору человека в таблицах этой службы и по моменту
	// выдачи ключа. Сессии у этой полосы нет, поэтому момент сессии не
	// подаётся: якорь — выдача ключа, и только она.
	//
	// После состава и ДО подписи: принципал известен только после состава, а
	// подписанный и затем выброшенный токен — уже выпущенный токен.
	cutoff, outcome, err := u.weighCutoff(ctx, in.Client, principal)
	if err != nil {
		return Output{}, outcome, err
	}

	subject := principal.UserID
	if subject == "" {
		subject = in.Client.OwnerID
	}

	// Граница срока клиента — ВХОД подписанта, а не только пересчёт в срок:
	// момент выпуска ставит общий источник (kaname#589), а остаток выше считан
	// часами этой реплики. Без границы токен пережил бы клиента ровно на
	// расхождение этих двух часов.
	var notAfter time.Time
	if in.Client.ExpiresAt != 0 {
		notAfter = time.Unix(in.Client.ExpiresAt, 0).UTC()
	}
	tok, err := u.signer.Sign(ctx, tokensigner.Request{
		Subject:   subject,
		Audience:  audience,
		TokenType: tokenpolicy.TokenTypeAccess,
		TTL:       ttl,
		NotAfter:  notAfter,
		// `iat` — строго позже отсечки, по которой судила выдача (kaname#684):
		// ключ, выданный после отсечки в ту же секунду, иначе получил бы токен,
		// отвергнутый первым предъявлением.
		IssuedAfter:  cutoff,
		Confirmation: in.Confirmation,
		Claims:       claims,
	})
	if err != nil {
		return Output{}, clientassertion.OutcomeIssuanceFailed, fmt.Errorf("client_token: sign: %w", err)
	}
	if recordPersonal {
		if tok.Token == "" || tok.JTI == "" || tok.IssuedAt.IsZero() || !tok.ExpiresAt.After(tok.IssuedAt) {
			return Output{}, clientassertion.OutcomeIssuanceFailed, fmt.Errorf("client_token: personal token signer returned an incomplete issuance")
		}
		if err := u.cfg.PersonalTokens.RecordPersonalToken(ctx, tok.JTI, principal.UserID, in.Client.ID, tok.IssuedAt, tok.ExpiresAt); err != nil {
			return Output{}, clientassertion.OutcomeIssuanceFailed, fmt.Errorf("client_token: record personal token issuance: %w", err)
		}
	}

	return Output{
		AccessToken: tok.Token,
		TokenType:   "Bearer",
		ExpiresIn:   int(tok.ExpiresAt.Sub(tok.IssuedAt).Seconds()),
		Scope:       in.Scope,
	}, clientassertion.OutcomeAccepted, nil
}

// weighCutoff отдаёт отказ, когда отсечка отзыва-всех владельца запрещает
// выдачу, и стоящую отсечку — когда не запрещает (нулевая — отсечки нет): по
// ней подписант кладёт `iat` строго позже неё (kaname#684).
//
// Исходы три и все три — значения закрытого словаря со своим счётчиком:
// «выдавать», «владелец вышел отовсюду» и «спросить не удалось». Третий —
// отказ, а не выдача: правило авторитетно и закрывается на неизвестном. Вердикт,
// которого развилка не называет, — тоже отказ: словарь закрыт.
func (u *UseCase) weighCutoff(
	ctx context.Context, client domain.AssertionClient, principal service.ResolvedPrincipal,
) (time.Time, clientassertion.Outcome, error) {
	verdict, cutoff, err := revocationpolicy.AtIssuance(ctx, u.revocations, principal, time.Time{})
	switch verdict {
	case revocationpolicy.Allowed:
		return cutoff, "", nil
	case revocationpolicy.Revoked:
		return time.Time{}, clientassertion.OutcomeOwnerRevoked,
			fmt.Errorf("client_token: owner of client %s is logged out of everything no earlier than the key was issued", client.ID)
	case revocationpolicy.Unverified:
		return time.Time{}, clientassertion.OutcomeOwnerUnverified,
			fmt.Errorf("client_token: owner of client %s has not verified the email address", client.ID)
	case revocationpolicy.Undecidable:
		return time.Time{}, clientassertion.OutcomeRevocationCheckFailed,
			fmt.Errorf("client_token: revoke-all cutoff of the owner of client %s: %w", client.ID, err)
	default:
		return time.Time{}, clientassertion.OutcomeRevocationCheckFailed,
			fmt.Errorf("client_token: revoke-all verdict %q is outside the closed dictionary", verdict)
	}
}

// resolveAudience выбирает адресат выпускаемого токена.
//
// Решение принимает ОДИН предикат на все полосы выдачи (`audiencepolicy`), а не
// копия здесь: полос две, и пока предикат жил копией у одной, вторая чеканила
// адресату из запроса. Две копии разошлись бы снова и разошлись бы молча —
// неверна не полоса, неверна их РАЗНИЦА (задача kacho#1184).
//
// Отказы двух границ РАЗЛИЧАЮТСЯ ТЕКСТОМ — не наружу (там ответ единый), а в
// журнале: «посадка такого адресата не объявляла» и «ключ выдавался не под этот
// адресат» чинятся в разных местах и разными людьми.
func (u *UseCase) resolveAudience(client domain.AssertionClient, requested []string) ([]string, error) {
	out, err := audiencepolicy.Resolve(audiencepolicy.Scope{
		Landing:  u.cfg.AllowedAudiences,
		Default:  u.cfg.DefaultAudience,
		Declared: client.DeclaredAudiences,
		Subject:  client.ID,
	}, requested)
	if err != nil {
		return nil, fmt.Errorf("client_token: %w", err)
	}
	return out, nil
}

// allowed — членство в перечне. Тем же предикатом, что исполняет выбор
// адресата: два сравнения одного предмета разошлись бы на вырожденном значении.
func allowed(list []string, want string) bool { return audiencepolicy.Contains(list, want) }

func confirmationJKT(c *tokensigner.Confirmation) string {
	if c == nil {
		return ""
	}
	return c.JKT
}

func confirmationX5T(c *tokensigner.Confirmation) string {
	if c == nil {
		return ""
	}
	return c.X5TS256
}
