// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package tokenintrospecthttp — авторитет отзыва НАШИХ токенов на
// cluster-внутреннем слушателе (задача kacho#897).
//
// # Зачем он существует
//
// Контроль, действующий на ВЫДАЧЕ и не действующий на ПРЕДЪЯВЛЕНИИ, отзывом не
// является: он лишь не выдаёт нового, а предъявленное продолжает проходить до
// истечения срока. Это состояние не сходится само — в отличие от задержки
// распространения, — и потому окно отзыва равнялось бы сроку токена, а не
// сроку, который мы выбрали.
//
// Отсюда: у поверхности, принимающей наш токен, есть читатель отзыва НА ПУТИ
// ЗАПРОСА, и спрашивает он нас. Мы — единственные, кто знает про наши токены:
// прежний провайдер о них не знает by construction, поэтому вопрос ему был бы
// вопросом не про тот предмет.
//
// # Форма ответа выбрана стандартной намеренно
//
// Ответ — тот же документ, которого ждёт всякий, кто умеет спрашивать про
// действительность токена (RFC 7662): `{"active": true|false}`. Своя форма
// заставила бы переписывать каждого спрашивающего и сделала бы будущее решение
// о поверхности решением о переписывании.
//
// # Что этот авторитет НЕ делает
//
// Он не рассказывает, ЧЕМ токен негоден. Наружу уходит суждение, подробность —
// в журнал: различение подсказывало бы предъявителю, какая половина неверна.
package tokenintrospecthttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/PRO-Robotech/corelib/httpbody"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/publishedkey"
	"github.com/PRO-Robotech/kaname/internal/tokenrevocation"
)

// IntrospectPath — путь авторитета на cluster-внутреннем слушателе.
//
// Внутренний по решению, а не по привычке: он принимает предъявленный токен, а
// значит доступен всякому, кто такой токен добыл. Наружу его не выставляем.
const IntrospectPath = "/internal/tokens/introspect"

// maxTokenBytes — потолок принимаемого тела. Компактная подпись нашего токена
// на порядок меньше; потолок стоит, чтобы неограниченное чтение не было
// способом занять процесс.
const maxTokenBytes = 16 << 10

// KeySetSource — источник публикуемого набора: тем же набором, что отдаётся
// потребителям, проверяется и подпись здесь. Один источник, а не второй, —
// иначе авторитет судил бы по другим ключам, чем проверяющий.
type KeySetSource interface {
	PublishedSet(ctx context.Context) ([]domain.PublishedKey, error)
}

// RevocationReader — хранилище отзывов: отсечки по ключам и принадлежность
// выпуска семейству.
//
// ТОТ ЖЕ порт, что у правила (`tokenrevocation.Reader`), а не своя копия:
// копия с одной половиной порта собиралась бы, отвечая только об отсечках, и
// авторитет — место, куда край идёт на пути запроса за нашим токеном, —
// принимал бы выпуск отозванного семейства до его срока (kaname#319).
type RevocationReader = tokenrevocation.Reader

// Config — настройка авторитета.
type Config struct {
	// Issuer — наш издатель. Токен, объявляющий другого, этому авторитету не
	// принадлежит, и он про него не судит.
	Issuer      string
	Keys        KeySetSource
	Revocations RevocationReader
	Clock       func() time.Time
	Logger      *slog.Logger
	// RequireClientCert — принимать вопрос ТОЛЬКО от пира, предъявившего
	// проверенный сертификат.
	//
	// Обязательно на всяком поднятом стенде, и вот почему это не педантизм.
	// Соседняя поверхность того же слушателя — набор проверочных ключей —
	// намеренно не требует ничего: на проводе только публичный материал, и
	// потребитель обязан оставаться origin-agnostic. У ЭТОЙ поверхности
	// предмет другой: ей ПРИСЫЛАЮТ предъявленный токен. Обоснование снятия
	// authN, выданное набору ключей, сюда не распространяется, и молчаливое
	// пользование им было бы тем самым запрещённым допущением «внутреннее —
	// значит доверенное».
	//
	// Транспорт при этом сертификат лишь ЗАПРАШИВАЕТ (иначе набор ключей стал
	// бы недоступен потребителю без сертификата), поэтому отказывать обязан
	// сам обработчик — считать, что за него это сделал транспорт, нельзя.
	RequireClientCert bool
	// MaxPositiveConfirmationAge bounds the upper freshness horizon `fresh_until`
	// returned to downstream introspection caches (E03 / R4 budget: <= 2s;
	// defaults to 2s when <= 0; ADR-0003).
	MaxPositiveConfirmationAge time.Duration
}

// DefaultMaxPositiveConfirmationAge is the E03/R4 positive confirmation age
// ceiling communicated to edge caches via `fresh_until`.
const DefaultMaxPositiveConfirmationAge = 2 * time.Second

// Stats — величины по каждому исходу. «Ноль отказов за всё время жизни»
// обязано быть отличимо от «контроль не исполнялся».
type Stats struct {
	Active      uint64
	Inactive    uint64
	Unavailable uint64
}

// Handler — авторитет отзыва.
type Handler struct {
	cfg    Config
	logger *slog.Logger

	active      atomic.Uint64
	inactive    atomic.Uint64
	unavailable atomic.Uint64
}

// NewHandler — построитель.
func NewHandler(cfg Config) *Handler {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.MaxPositiveConfirmationAge <= 0 {
		cfg.MaxPositiveConfirmationAge = DefaultMaxPositiveConfirmationAge
	}
	return &Handler{cfg: cfg, logger: logger}
}

// Stats возвращает величины.
func (h *Handler) Stats() Stats {
	return Stats{Active: h.active.Load(), Inactive: h.inactive.Load(), Unavailable: h.unavailable.Load()}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.cfg.RequireClientCert && !clientCertVerified(r) {
		// Наружу — опознавательное слово и ничего сверх: спрашивающий без
		// сертификата не обязан узнать, существует ли токен, о котором он
		// собирался спросить.
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "client_certificate_required"})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
		return
	}
	// Потолок — в pkg/httpbody, единственной в дереве реализации; вместе с ней
	// приезжает слой «объявленная длина сверх потолка», которого здесь не было.
	if httpbody.Cap(w, r, maxTokenBytes) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "payload_too_large"})
		return
	}
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	raw := strings.TrimSpace(r.PostFormValue("token"))
	if raw == "" {
		// Отсутствующий обязательный параметр — отказ ФОРМЫ, а не суждение о
		// токене: суждения о токене, которого не прислали, не бывает.
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}

	verdict, expUnix, freshUntil, err := h.judge(r.Context(), raw)
	if err != nil {
		// Недоступность источника НЕ ЕСТЬ «да» и не есть «нет»: авторитет
		// отвечает отказом, по которому спрашивающий закрывается сам.
		h.unavailable.Add(1)
		h.logger.Error("token introspection could not be answered (fail-closed)",
			slog.Uint64("unavailable_total", h.unavailable.Load()),
			slog.String("err", err.Error()))
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "introspection_unavailable"})
		return
	}
	if verdict {
		h.active.Add(1)
		body := map[string]any{
			"active":      true,
			"fresh_until": freshUntil.UTC().Format(time.RFC3339Nano),
		}
		if expUnix > 0 {
			body["exp"] = expUnix
		}
		writeJSON(w, http.StatusOK, body)
		return
	}
	h.inactive.Add(1)
	writeJSON(w, http.StatusOK, map[string]any{"active": false})
}

// judge отвечает, действителен ли предъявленный токен, вместе с его exp и
// верхней границей свежести положительного подтверждения (fresh_until).
//
// Возвращаемая ошибка означает «ответить не смогли», и это ТРЕТИЙ исход,
// отличный от обоих суждений: смешать его с «недействителен» значило бы
// сделать сбой базы неотличимым от отзыва.
func (h *Handler) judge(ctx context.Context, raw string) (bool, int64, time.Time, error) {
	keys, err := h.cfg.Keys.PublishedSet(ctx)
	if err != nil {
		return false, 0, time.Time{}, fmt.Errorf("key set: %w", err)
	}

	claims := jwt.MapClaims{}
	parser := jwt.NewParser(
		// Алгоритм берётся из ЗАКРЫТОГО словаря; «без подписи» отвергается
		// разбором, а не отдельной веткой, которую можно забыть.
		jwt.WithValidMethods(tokenpolicy.Algorithms()),
		// Обязательность срока включается ЯВНО: разбор, не встретив срока, не
		// возразит сам ни в одной известной библиотеке.
		jwt.WithExpirationRequired(),
		jwt.WithIssuer(h.cfg.Issuer),
		jwt.WithLeeway(tokenpolicy.ClockSkew),
		jwt.WithTimeFunc(h.cfg.Clock),
	)
	// Ключ проверки выбирает правило набора (`publishedkey`) — то же, что у
	// читателя предъявленного: форма `kid`, ключ по `kid`, алгоритм,
	// закреплённый за ключом (заголовок его только СВЕРЯЕТ), параметры,
	// помеченные обязательными к пониманию (RFC 7515 §4.1.11; непомеченные
	// незнакомые игнорируются, RFC 7519, EID 8060), открытая половина.
	tok, err := publishedkey.Parse(parser, raw, claims, publishedkey.SetLookup(keys))
	if errors.Is(err, publishedkey.ErrUnavailable) {
		// Ключ ИЗ НАШЕГО набора не разобрался — наша поломка, а не суждение о
		// токене: спрашивающий получает отказ, по которому закрывается сам, а
		// ряд «ответить не смогли» растёт вместо ряда «недействителен».
		return false, 0, time.Time{}, fmt.Errorf("key set: %w", err)
	}
	if err != nil || !tok.Valid {
		// Токен, за который поручиться нельзя, недействителен. Это СУЖДЕНИЕ,
		// а не сбой: спрашивающий получил ответ.
		return false, 0, time.Time{}, nil
	}

	sub, _ := claims["sub"].(string)
	if sub == "" {
		return false, 0, time.Time{}, nil
	}

	readAt := h.cfg.Clock().UTC()

	// Правило отзыва — ОДНО на обе поверхности, объявленное в своём пакете.
	//
	// Ключей отсечки несколько, и это не несколько механизмов, а несколько ключей
	// у одного: отзыв КЛИЕНТА — снятие ключа, которым клиент себя
	// аутентифицирует, — обязан снимать и уже выданные ИМ токены. Вторая копия
	// правила разошлась бы молча и разошлась бы там, где расхождение не видно.
	//
	// Токен без отметки выпуска правило считает отозванным: он не сопоставим ни с
	// какой отсечкой, и принять его значило бы завести материал, который отозвать
	// нечем.
	//
	// Отзыв СЕМЕЙСТВА выпуска правило судит тем же вызовом (kaname#319): край
	// спрашивает о нашем токене ровно здесь, и отдельного вопроса о семействе он
	// не задаёт.
	revoked, err := tokenrevocation.Revoked(ctx, h.cfg.Revocations, claims)
	if err != nil {
		// Недоступность источника отсечек НЕ ЕСТЬ «не отозван»: это третий
		// исход, и спрашивающий закрывается сам.
		return false, 0, time.Time{}, fmt.Errorf("revocations: %w", err)
	}
	if revoked {
		return false, 0, time.Time{}, nil
	}
	freshUntil := readAt.Add(h.cfg.MaxPositiveConfirmationAge)
	var expUnix int64
	if exp, err := claims.GetExpirationTime(); err == nil && exp != nil {
		expUnix = exp.Time.UTC().Unix()
		if exp.Time.UTC().Before(freshUntil) {
			freshUntil = exp.Time.UTC()
		}
	}
	return true, expUnix, freshUntil, nil
}

// clientCertVerified отвечает, предъявил ли пир сертификат, ПРОВЕРЕННЫЙ
// транспортом. Читается именно проверенная цепочка, а не сырой список
// предъявленного: непроверенный сертификат — это заявление пира о себе, и
// принимать его за личность значило бы завести контроль, который не отказывает.
func clientCertVerified(r *http.Request) bool {
	return r.TLS != nil && len(r.TLS.VerifiedChains) > 0
}

func writeJSON(w http.ResponseWriter, code int, body map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

// DeclaredDeviations — обязательные проверки, которых интроспекция НЕ исполняет,
// вместе с причиной. Пустая причина не засчитывается: отступление без неё
// неотличимо от пропуска.
//
// Обе причины — про РАЗНИЦУ ВОПРОСА, а не про очередь работ. Интроспекция
// отвечает о состоянии токена У ЕГО ИЗДАТЕЛЯ («выпущен нами, подписан, не
// истёк, не отозван»), а не о пригодности токена ДЛЯ ЗАДАЮЩЕГО ВОПРОС. Адресат
// и тип — свойства поверхности предъявления, и проверяет их та поверхность, где
// токен предъявлен: край и проверяющий реестра исполняют обе.
func (h *Handler) DeclaredDeviations() []tokenpolicy.Deviation {
	return []tokenpolicy.Deviation{
		{
			Check: tokenpolicy.CheckAudience,
			Reason: "интроспекция сообщает состояние токена у издателя, а не его " +
				"пригодность для спрашивающего: адресата проверяет поверхность " +
				"предъявления, у которой он свой",
		},
		{
			Check: tokenpolicy.CheckTokenType,
			Reason: "по той же причине: тип объявляет, для какой поверхности токен " +
				"выпущен, и сверяет его та поверхность, а не издатель",
		},
	}
}

// DeclaredChecks возвращает состав проверок ЭТОГО проверяющего.
//
// Объявление существует затем, чтобы его можно было СВЕРИТЬ с единым перечнем
// (`tokenpolicy.MandatoryChecks`), а не читать три реализации глазами. Запись,
// которой проверяющий не исполняет, отсюда нельзя: тогда объявление станет
// вторым местом об одном предмете, и разойдётся оно молча.
func (h *Handler) DeclaredChecks() []tokenpolicy.Check {
	return []tokenpolicy.Check{
		tokenpolicy.CheckAlgorithmAllowed,
		tokenpolicy.CheckKeyID,
		tokenpolicy.CheckSignature,
		tokenpolicy.CheckKeyBoundAlgorithm,
		tokenpolicy.CheckIssuer,
		tokenpolicy.CheckExpiry,
		tokenpolicy.CheckNotBefore,
		tokenpolicy.CheckCriticalHeaders,
		tokenpolicy.CheckRevocation,
	}
}
