// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package humansession

// recovery_request.go — ЗАПРОС КОДА ВОССТАНОВЛЕНИЯ (Ф5-01, Ф5-02, Ф5-09; Р1,
// Р2, Р3, Р9; kaname#458 Р2): кому код выдаётся — правило одно, формулировка
// одна: «Код восстановления выдаётся на подтверждённый адрес; на
// неподтверждённый — личности `ACTIVE` без способа входа (предъявление кода
// подтверждает адрес и заводит первый пароль) и записи с паролем в состоянии
// `ACTIVE` либо `PENDING` (предъявление кода подтверждает адрес и заменяет
// пароль; второй фактор, ключи доступа и личные токены записи остаются на ней,
// а запись без них переходит к владельцу ящика со снятием всего, чем в неё
// входили прежде); строке `BLOCKED` и приглашению без пароля неподтверждённый
// адрес кода не даёт». Код чеканится со сроком нашей настройки, и письмо ложится в
// НАШУ очередь своим видом события — той же транзакцией, что строка кода.
// Ответ вызывающему один при любом исходе и постановки не ждёт (Р2): исход
// различим только клеткой счётчика.
//
// # Порядок внутри запроса — несущий
//
//	форма → ЧТЕНИЕ адреса (одно, обе полосы) → запись запроса → ответ; работа полосы «адрес
//	есть» — вытеснить прежние коды, записать код и намерение — уходит
//	диспетчером ВНЕ пути ответа
//
// Заблокированная личность код получает (Ф1-59): отказ она встретит на
// предъявлении, тем же текстом, что на входе; ответ на запрос — как у всех.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
)

// recoveryCodeIDPrefix — приставка идентификатора потока восстановления в
// дефисном каноне. Наружу не адресуется; в платформенный каталог не входит.
const recoveryCodeIDPrefix = "rcv"

// RequestRecoveryInput — форма запроса.
type RequestRecoveryInput struct {
	Email string
	// Source — адрес источника, как его прислал допущенный вызывающий.
	Source string
}

// RequestRecoveryUseCase — запрос кода.
type RequestRecoveryUseCase struct {
	store      Store
	codeTTL    time.Duration
	dispatch   Dispatcher
	queue      RecoveryQueue
	wake       chan struct{}
	sources    SourcePacer
	sourcePace SourcePace
	mailLimit  outboxtypes.InviteMailRateLimit
	observer   Observer
	now        func() time.Time
	logger     *slog.Logger
}

// RequestRecoveryDeps — зависимости; срок кода — величина настройки без
// умолчания (Ф5-06): нулевой — отказ построения.
//
// Пределы запроса (kaname#456) обязательны: окно обращений источника —
// для запроса о ЛЮБОМ адресе, окно писем адресата — тем же оператором, что
// ставит письмо. Ни один не меняет ответа вызывающему.
type RequestRecoveryDeps struct {
	Store      Store
	CodeTTL    time.Duration
	Dispatcher Dispatcher
	Queue      RecoveryQueue
	Sources    SourcePacer
	SourcePace SourcePace
	MailLimit  outboxtypes.InviteMailRateLimit
	Observer   Observer
	Now        func() time.Time
	Logger     *slog.Logger
}

// NewRequestRecoveryUseCase — построение с проверкой зависимостей.
func NewRequestRecoveryUseCase(d RequestRecoveryDeps) (*RequestRecoveryUseCase, error) {
	switch {
	case d.Store == nil:
		return nil, fmt.Errorf("recovery request: session store required")
	case d.CodeTTL <= 0:
		return nil, fmt.Errorf("recovery request: recovery code ttl must be positive")
	case d.Dispatcher == nil && d.Queue == nil:
		return nil, fmt.Errorf("recovery request: dispatcher required")
	case d.Dispatcher != nil && d.Queue != nil:
		return nil, fmt.Errorf("recovery request: select one dispatcher")
	case d.Sources == nil:
		return nil, fmt.Errorf("recovery request: source pacer required")
	case d.MailLimit.MaxPerWindow <= 0 || d.MailLimit.Window <= 0:
		return nil, fmt.Errorf("recovery request: letter window of the recipient must be declared")
	}
	if err := d.SourcePace.Validate(); err != nil {
		return nil, fmt.Errorf("recovery request: %w", err)
	}
	if d.Observer == nil {
		d.Observer = NopObserver{}
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	return &RequestRecoveryUseCase{
		store: d.Store, codeTTL: d.CodeTTL, dispatch: d.Dispatcher, sources: d.Sources, sourcePace: d.SourcePace,
		queue: d.Queue, wake: make(chan struct{}, 1),
		mailLimit: d.MailLimit, observer: d.Observer, now: d.Now, logger: d.Logger,
	}, nil
}

// Execute — запрос кода. Ошибка возвращается ТОЛЬКО на отказ формы и на
// недоступность хранилища при чтении; исход самого запроса наружу не выходит.
func (uc *RequestRecoveryUseCase) Execute(ctx context.Context, in RequestRecoveryInput) error {
	addressKey := AddressKey(in.Email)
	if addressKey == "" {
		return FieldRequired("email")
	}
	// Окно обращений источника — для запроса о ЛЮБОМ адресе и ДО чтения
	// адреса (kaname#456): полное окно отвечает тем же ответом, что всякий
	// запрос, и цена обеих полос чтения этим не различается.
	if src := strings.TrimSpace(in.Source); src != "" {
		admitted, perr := uc.sources.ChargeSource(ctx, SourceLaneRecoveryRequest, src, uc.now().UTC(), uc.sourcePace)
		if perr != nil {
			uc.observer.RecoveryRequestObserved(RecoveryRequestStoreFailed)
			return ErrStoreUnavailable
		}
		if !admitted {
			uc.observer.RecoveryRequestObserved(RecoveryRequestSourcePaced)
			return nil
		}
	}
	target, found, err := uc.store.RecoveryTarget(ctx, domain.Email(addressKey))
	if err != nil {
		uc.observer.RecoveryRequestObserved(RecoveryRequestStoreFailed)
		return ErrStoreUnavailable
	}
	if uc.queue != nil {
		return uc.persist(ctx, addressKey, target, found)
	}
	switch {
	case !found:
		uc.observer.RecoveryRequestObserved(RecoveryRequestNoRow)
		return nil
	case !target.EmailVerified && !unverifiedMayRecover(target):
		// Неподтверждённый адрес строки `BLOCKED` и приглашения без пароля кода
		// не даёт (kaname#458, Р2): блокировку снимает распорядитель (Ф5-32), а
		// путь владельца ящика к приглашению — регистрация (Ф4 Р6). Ответ тот же.
		uc.observer.RecoveryRequestObserved(RecoveryRequestUnverified)
		return nil
	}
	issuedAt := uc.now().UTC()
	// Постановка — ВНЕ пути ответа (Р2). Чеканка тоже там: код никому не нужен
	// раньше письма, а её стоимость — часть той же работы.
	uc.dispatch.Dispatch(ctx, func(ctx context.Context) {
		uc.mintAndEnqueue(ctx, target.User, issuedAt)
	})
	return nil
}

// mintAndEnqueue — чеканка, вытеснение прежних кодов, строка кода и намерение
// письма ОДНОЙ транзакцией (Ф5-09).
func (uc *RequestRecoveryUseCase) mintAndEnqueue(ctx context.Context, user domain.User, issuedAt time.Time) {
	value, err := domain.NewRecoveryCodeValue()
	if err != nil {
		uc.observer.RecoveryRequestObserved(RecoveryRequestStoreFailed)
		uc.logger.Error("recovery request: code not minted", "err", err.Error(), "user_id", string(user.ID))
		return
	}
	code := domain.RecoveryCode{
		ID: domain.RecoveryCodeID(ids.NewHyphenID(recoveryCodeIDPrefix)), UserID: user.ID, Digest: value.Digest(),
		IssuedAt: issuedAt, ExpiresAt: issuedAt.Add(uc.codeTTL),
	}
	if err := uc.write(ctx, user, code, value); err != nil {
		if errors.Is(err, ErrLetterWindowFull) {
			// Окно писем адресата полно: письма нет, ответ вызывающему тот же.
			uc.observer.RecoveryRequestObserved(RecoveryRequestRecipientPaced)
			return
		}
		if errors.Is(err, ErrRecoveryAddressMoved) {
			// Адрес на момент записи личности уже не принадлежит (Р4): тот же
			// случай, что у полосы чтения, — адреса нет ни у кого (Д3).
			uc.observer.RecoveryRequestObserved(RecoveryRequestNoRow)
			return
		}
		uc.observer.RecoveryRequestObserved(RecoveryRequestStoreFailed)
		uc.logger.Error("recovery request: code and letter not recorded", "err", err.Error(), "user_id", string(user.ID))
		return
	}
	uc.observer.RecoveryRequestObserved(RecoveryRequestQueued)
}

// write — одна транзакция записи (Ф5-09), открытая замком писателя
// нескольких сессий на строке личности (`Store.SessionSetWriter`,
// `FOR NO KEY UPDATE`): строка личности берётся РАНЬШЕ строк кода (kaname#770)
// и сила замка СОВМЕСТИМА ЛИШЬ С КЛЮЧЕВЫМ (kaname#776).
//
// Почему не ключевой замок (`PersonWriter`, `FOR KEY SHARE`), стоявший здесь
// до kaname#776: он совместим сам с собой и одновременных запросов одной
// личности не упорядочивал — каждый снимал коды своим снимком, не видя кода
// соседа, и живых кодов оставалось больше одного (RCL-02). Этот замок
// конфликтует сам с собой, поэтому запросы одной личности идут по одному, и
// снятие кодов следующего видит код предыдущего; запросы РАЗНЫХ личностей
// друг друга не ждут — замок на строке своей личности (Р2). С исходом смены
// адреса и удалением личности (`FOR UPDATE`) он конфликтует так же, как
// прежний, и ждёт их, ещё ничего не держа: порядок «личность → коды» не
// меняется. Цена — ожидание выдачи входа той же личности (её захват
// `FOR SHARE`) на время этой короткой транзакции.
//
// Адрес письма судится этой же транзакцией после замка (`EmitRecoveryMail`,
// Р4): смена адреса, зафиксированная до замка, видна оператору проверки, а
// пришедшая позже ждёт фиксации запроса и снимает его код сама.
func (uc *RequestRecoveryUseCase) write(ctx context.Context, user domain.User, code domain.RecoveryCode, value domain.RecoveryCodeValue) error {
	w, err := uc.store.SessionSetWriter(ctx, user.ID)
	if err != nil {
		return err
	}
	defer func() { _ = w.Rollback(ctx) }()
	if err := uc.issue(ctx, w, user, code, value, uc.codeTTL); err != nil {
		return err
	}
	return w.Commit(ctx)
}

func (uc *RequestRecoveryUseCase) issue(ctx context.Context, w RecoveryIssuer, user domain.User, code domain.RecoveryCode, value domain.RecoveryCodeValue, remaining time.Duration) error {
	if _, err := w.SupersedeRecoveryCodes(ctx, user.ID); err != nil {
		return err
	}
	if err := w.InsertRecoveryCode(ctx, code); err != nil {
		return err
	}
	if err := w.EmitRecoveryMail(ctx, RecoveryMailIntent{
		UserID: user.ID, AccountID: user.AccountID, To: string(user.Email), Code: value, ValidFor: remaining, ExpiresAt: code.ExpiresAt,
		Limit: uc.mailLimit,
	}); err != nil {
		return err
	}
	return nil
}

// unverifiedMayRecover — получает ли код НЕПОДТВЕРЖДЁННЫЙ адрес (kaname#458,
// Р2): действующая личность — с паролем либо без (без него — Ф5 Р9: «без
// способа входа» судится строкой пароля); строка `PENDING` — только с паролем,
// то есть приглашение, на которое уже зарегистрировались. Строка `BLOCKED` и
// приглашение без пароля кода не получают (Ф5-32, Ф4 Р6).
//
// Код выдаётся владельцу ящика, а не держателю записи: письмо уходит на адрес,
// и предъявление кода доказывает владение ящиком. У записи с паролем
// предъявление передаёт её владельцу ящика (`recovery_complete.go`, ветвь
// перехода).
func unverifiedMayRecover(t RecoveryTarget) bool {
	switch t.User.InviteStatus {
	case domain.InviteStatusActive:
		return true
	case domain.InviteStatusPending:
		return t.HasPassword
	default:
		return false
	}
}
