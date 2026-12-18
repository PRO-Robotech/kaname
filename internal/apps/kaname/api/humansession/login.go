// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package humansession

// login.go — ВХОД ПАРОЛЕМ (Ф3-01…05, Ф3-24, Ф3-28…30, Ф3-43; Р2, Р10, Р13).
//
// # Порядок внутри входа — несущий
//
//	частота (обе оси) → [отсчёт огибающей] → строка адреса → ПРОВЕРКА ПАРОЛЯ
//	(всегда, даже когда адреса нет: полоса «адреса нет» занимает ту же
//	ёмкость проверяющего — PWV-15.4) → допуск класса в огибающую → сверка
//	второго фактора (всегда, когда предъявлен — Ф12) → блокировка → исход
//	поля `secondFactor` → выдача одним исходом (первой её операцией — захват
//	строки личности и отсечка, прочитанная после него: вход, накрытый
//	отсечкой, сессии не выдаёт — kaname#385; затем сверка проверенного
//	материала с хранимым: материал, заменённый либо снятый к моменту захвата,
//	сессии не выдаёт — kaname#458, Р5) → переписывание материала
//	отдельной записью (не смена пароля — ID-PW-1 Р5) → [ожидание потолка
//	огибающей]
//
// Отказ — ОДИН на все причины (Ф1 Р3): «адреса нет», «пароль не тот»,
// «заблокирована», «накрыт отсечкой», исходы проверяющего — наружу уходит
// один и тот же ErrAuthenticationFailed; причина различима только приёмником
// (Ф3-48).
//
// # Время исхода — огибающая по потолку (Ф3-31, Ф1-48; решение kaname#188)
//
// Всякий исход, наступивший ПОСЛЕ ворот частоты, уходит не раньше потолка
// огибающей — калиброванной стоимости самого дорогого класса среди лежащих в
// хранилище и класса ручки (`passwordverify.Envelope`). Успех, «пароль не
// тот», «адреса нет», «материала нет», «заблокирована», «накрыт отсечкой»,
// негодный материал, исчерпание ёмкости, отказ хранилища — все стоят
// одинаково, и класс хранимого значения по времени невидим by construction.
// Ветви второго фактора (Ф12) — холостая и настоящая сверка кода, «не
// заведён», «не сошёлся», «повторён», «недоступен», отказ формы предъявления —
// лежат внутри той же полосы после ворот и ждут того же потолка: исход поля
// `secondFactor` не различим по времени ни от исхода пароля, ни между собой.
// Ждёт ПОЛОСА, а не проверяющий: место ёмкости отпущено до ожидания.
//
// Вне огибающей ровно два исхода, у каждого СВОЙ ответ, отличимый кодом и не
// говорящий о личности ничего: отказ формы (поле не заполнено) и отказ по
// частоте. Задержка на них сделала бы шторм попыток дороже нам, не постороннему.
//
// Класс вычисленного исхода («совпал», «не совпал») ДОПУСКАЕТСЯ в огибающую до
// ожидания: значение, положенное мимо нашего процесса, приносит класс, которого
// перепись старта не видела, и первый же вход по нему поднимает потолок — окно
// оракула равно одному обращению, а не времени до перезапуска.
//
// # Второй фактор во входе (Ф12 Р5, Ф12-11…14, Ф12-13)
//
// Поле `secondFactor` необязательно: без него вход даёт «1». С ним код
// сверяется ВСЕГДА после пароля — тем же путём и при несошедшемся пароле, и
// у личности без фактора (холостая сверка). Исход поля наружу не выходит
// НИ ДО, НИ ПОСЛЕ совпавшего пароля: «не сошёлся», «повторён», «потреблён»
// и «не заведён» — тот же один отказ входа и та же попытка (Ф12-13 «е»
// редакции 8, kaname#257); своим ответом отличимы только недоступность
// материала и ёмкость — исходы нашей стороны, не факт о личности. Запись
// (принятый шаг, потреблённый код) — только при ПОЛНОМ успехе, в транзакции
// выдачи сессии.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/loginmethod"
	"github.com/PRO-Robotech/kaname/internal/assurance"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/passwordverify"
	"github.com/PRO-Robotech/kaname/internal/revocationpolicy"
)

// UserDirectory — чтение человека по адресу (порт над репозиторием зеркала).
type UserDirectory interface {
	// UserByEmail — NOT_FOUND, если адреса нет.
	UserByEmail(ctx context.Context, email domain.Email) (domain.User, error)
}

// Verifier — проверяющий пароля Ф2 (порт по существующему типу).
type Verifier interface {
	// Verify — исход проверки; ошибка — только конец вызова до места
	// вычисления (контекст вызывающего), исходом она не является.
	Verify(ctx context.Context, stored domain.LoginVerifier, presented string) (passwordverify.Result, error)
	MeetsDeclared(stored domain.LoginVerifier, declared passwordverify.Declared) (bool, error)
}

// Hasher — хешер вновь заводимых значений.
type Hasher interface {
	Hash(password string) (domain.LoginVerifier, error)
	Declared() passwordverify.Declared
}

// TimingEnvelope — огибающая по потолку (порт по существующему типу
// `passwordverify.Envelope`).
type TimingEnvelope interface {
	// Floor — потолок: раньше него ни один исход после ворот частоты не уходит.
	Floor() time.Duration
	// Admit — класс вычисленного исхода входит в огибающую; известный —
	// поиск по ключу, новый — калибровка с подъёмом потолка.
	Admit(ctx context.Context, class domain.PasswordCostClass, trigger passwordverify.EnvelopeTrigger) (passwordverify.Admission, error)
}

// LoginInput — форма входа. Форму (поля, лишние поля) судит транспорт; сюда
// приходят значения.
type LoginInput struct {
	Email    string
	Password string
	// Source — адрес источника, как его прислал допущенный вызывающий (Р10).
	Source string
	// SecondFactor — предъявление кода второго фактора (Ф12 Р5); nil — без
	// него, сессия уровня «1».
	SecondFactor *SecondFactorPresentation
	// Client — описание клиента выдающего запроса (kaname#634, Р3): идёт в
	// запись выдаваемой сессии и больше никуда.
	Client domain.ClientDescription
}

// SessionView — то, что глагол отдаёт транспорту для ответа (Ф3-01).
type SessionView struct {
	User          domain.User
	Session       domain.HumanSession
	EmailVerified bool
}

// LoginOutput — исход успешного входа: состав ответа и носитель.
type LoginOutput struct {
	View   SessionView
	Bearer domain.SessionBearer
}

// LoginUseCase — вход паролем.
type LoginUseCase struct {
	store    Store
	users    UserDirectory
	methods  loginmethod.Store
	verifier Verifier
	hasher   Hasher
	limits   Limits
	ttl      time.Duration
	observer Observer
	now      func() time.Time
	// clock — ОБЩИЙ для всех реплик источник момента сессии (kaname#589);
	// now остаётся часами процесса для счёта попыток и окон частоты.
	clock     revocationpolicy.Clock
	logger    *slog.Logger
	gate      attemptGate
	rewriteOn bool
	envelope  TimingEnvelope
	// factor — сверка кода второго фактора теми же портами, что глаголы Ф12.
	factor presenter
}

// LoginDeps — зависимости входа; все обязательны, кроме наблюдателя и журнала.
type LoginDeps struct {
	Store    Store
	Users    UserDirectory
	Methods  loginmethod.Store
	Verifier Verifier
	Hasher   Hasher
	Limits   Limits
	TTL      time.Duration
	Observer Observer
	Now      func() time.Time
	// CutoffClock — источник момента аутентификации выдаваемой сессии: тот же,
	// что ставит отсечку отзыва-всех (kaname#589). Обязателен.
	CutoffClock revocationpolicy.Clock
	Logger      *slog.Logger
	Envelope    TimingEnvelope
	// TOTP и Sets — проверяющие второго фактора (Ф12 Р5, Р6): поле
	// `secondFactor` без них не судится, поэтому оба обязательны.
	TOTP TOTPVerifier
	Sets SetVerifier
}

// NewLoginUseCase — построение с проверкой зависимостей: полоса без любой из
// них не собирается, а не деградирует молча.
func NewLoginUseCase(d LoginDeps) (*LoginUseCase, error) {
	switch {
	case d.Store == nil:
		return nil, fmt.Errorf("login: session store required")
	case d.Users == nil:
		return nil, fmt.Errorf("login: user directory required")
	case d.Methods == nil:
		return nil, fmt.Errorf("login: login method store required")
	case d.Verifier == nil:
		return nil, fmt.Errorf("login: password verifier required")
	case d.Hasher == nil:
		return nil, fmt.Errorf("login: password hasher required")
	case d.TTL <= 0:
		return nil, fmt.Errorf("login: session ttl must be positive")
	case d.Envelope == nil:
		return nil, fmt.Errorf("login: timing envelope required — полоса без огибающей отвечает временем проверки, а оно называет класс хранимого значения")
	case d.TOTP == nil:
		return nil, fmt.Errorf("login: totp verifier required")
	case d.Sets == nil:
		return nil, fmt.Errorf("login: backup code set verifier required")
	case d.CutoffClock == nil:
		return nil, fmt.Errorf("login: %w", errNoCutoffClock)
	}
	if err := d.Limits.Validate(); err != nil {
		return nil, err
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
	return &LoginUseCase{
		store: d.Store, users: d.Users, methods: d.Methods, verifier: d.Verifier, hasher: d.Hasher,
		limits: d.Limits, ttl: d.TTL, observer: d.Observer, now: d.Now, clock: d.CutoffClock, logger: d.Logger,
		gate: attemptGate{store: d.Store, limits: d.Limits, now: d.Now, observer: d.Observer}, rewriteOn: true,
		envelope: d.Envelope,
		factor: presenter{deps: SecondFactorDeps{
			Store: d.Store, Methods: d.Methods, TOTP: d.TOTP, Sets: d.Sets, Observer: d.Observer, Now: d.Now, Logger: d.Logger,
		}},
	}, nil
}

// Execute — вход.
func (uc *LoginUseCase) Execute(ctx context.Context, in LoginInput) (LoginOutput, error) {
	addressKey := AddressKey(in.Email)
	if addressKey == "" {
		return LoginOutput{}, FieldRequired("email")
	}
	if in.Password == "" {
		return LoginOutput{}, FieldRequired("password")
	}

	// (1) Частота — до всего: отказ по частоте не занимает проверяющего и не
	// считается попыткой.
	if hit, err := uc.gate.check(ctx, addressKey, in.Source); err != nil {
		uc.observer.LoginObserved(LoginOutcomeStoreFailed)
		return LoginOutput{}, ErrStoreUnavailable
	} else if hit != nil {
		uc.observer.LoginObserved(LoginOutcomeRateLimited)
		uc.observer.RateLimitObserved(hit.Scope)
		return LoginOutput{}, hit
	}

	// Отсчёт огибающей — с этого момента: всё ниже уходит не раньше потолка.
	// Часы — монотонные часы процесса, а не порт времени полосы: порт
	// подставляют пробы, а ожидание обязано быть настоящим.
	started := time.Now()
	out, err := uc.admitted(ctx, in, addressKey)
	holdUntil(ctx, started, uc.envelope.Floor())
	return out, err
}

// holdUntil — дождаться потолка огибающей от момента started; отмена
// контекста вызывающего снимает ожидание — ответа, которого никто не ждёт,
// не бывает.
func holdUntil(ctx context.Context, started time.Time, floor time.Duration) {
	remaining := floor - time.Since(started)
	if remaining <= 0 {
		return
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// admitted — вход после ворот частоты: всё, что здесь, — под огибающей.
func (uc *LoginUseCase) admitted(ctx context.Context, in LoginInput, addressKey string) (LoginOutput, error) {
	// (2) Строка адреса и материал. Отсутствие того или другого — нулевой
	// материал, который проверяющий сверит с занятой ёмкостью (PWV-15.4).
	user, found, err := uc.lookup(ctx, addressKey)
	if err != nil {
		uc.observer.LoginObserved(LoginOutcomeStoreFailed)
		return LoginOutput{}, ErrStoreUnavailable
	}
	var stored domain.LoginVerifier
	if found {
		m, merr := uc.methods.Get(ctx, user.ID, domain.LoginMethodPassword)
		switch {
		case merr == nil:
			stored = m.Verifier
		case errors.Is(merr, iamerr.ErrNotFound):
			// материала нет — законное состояние, проверяющий ответит своим исходом
		default:
			uc.observer.LoginObserved(LoginOutcomeStoreFailed)
			return LoginOutput{}, ErrStoreUnavailable
		}
	}

	// (3) Проверка — всегда.
	res, verr := uc.verifier.Verify(ctx, stored, in.Password)
	if verr != nil {
		// Вызов кончился раньше, чем проверке досталось место вычисления:
		// проверка не состоялась — как при исчерпании ёмкости, попыткой это
		// не считается (PWV-15.3), наружу — тот же отказ (kaname#892).
		uc.observer.LoginObserved(LoginOutcomeCapacity)
		return LoginOutput{}, ErrAuthenticationFailed
	}
	now := uc.now().UTC()
	uc.admitClass(ctx, res)

	// (3а) Второй фактор — тоже всегда, тем же путём (Ф12-13 «б», «ж»; Ф12-33):
	// у отсутствующей личности и у личности без фактора сверка холостая.
	var factor *preparedPresentation
	if in.SecondFactor != nil {
		pr, perr := uc.factor.prepare(ctx, user.ID, *in.SecondFactor)
		if perr != nil {
			var fe *FieldError
			if errors.As(perr, &fe) {
				return LoginOutput{}, perr
			}
			uc.observer.LoginObserved(LoginOutcomeStoreFailed)
			return LoginOutput{}, ErrStoreUnavailable
		}
		factor = &pr
	}

	switch res.Outcome {
	case passwordverify.OutcomeMatched:
		// проходим дальше
	case passwordverify.OutcomeCapacityExhausted:
		// Преходящий исход: попыткой не считается (PWV-15.3), наружу — тот же
		// отказ.
		uc.observer.LoginObserved(LoginOutcomeCapacity)
		return LoginOutput{}, ErrAuthenticationFailed
	default:
		return LoginOutput{}, uc.refuse(ctx, res.Outcome, found, addressKey, in.Source, now, factor)
	}

	// (4) Блокировка — после проверки, чтобы полоса «заблокирована» стоила то
	// же, что «пароль не тот» (Ф1-05, Ф1-48).
	// Приглашённый, зарегистрировавшийся адресом приглашения (строка PENDING
	// со способом входа), ко входу допускается — в положение подтверждения
	// (kaname#456, Р11 п. 1); заблокированный — нет.
	if !found || !user.InviteStatus.MaySignInToOwnLane() {
		outcome := LoginOutcomeNoRow
		if found {
			outcome = LoginOutcomeBlocked
		}
		return LoginOutput{}, uc.refuseWith(ctx, outcome, addressKey, in.Source, now, factor)
	}

	// (4а) Пароль сошёлся — решается исход поля `secondFactor`: недоступность
	// и ёмкость — своим отказом и не попыткой; несовпадение и «не заведён» —
	// тот же один отказ и попытка; совпадение решается ПОД транзакцией выдачи.
	if factor != nil && factor.verdict != verdictMatched {
		return LoginOutput{}, uc.refuseSecondFactor(ctx, *factor, settledPresentation{verdict: factor.verdict, outcome: factor.outcome}, addressKey, in.Source, now)
	}

	// (5) Выдача — одним исходом: захват строки личности и её отсечка, запись,
	// память, сброс счёта, событие. Отказы транзакции выдачи уходят отсюда —
	// под огибающей и до переписывания материала.
	out, settled, outcome := uc.issue(ctx, user, stored, factor, in.Client)
	switch outcome {
	case issueDone:
	case issueMaterialReplaced:
		// Проверенный материал заменён либо снят к моменту захвата строки
		// личности (kaname#458, Р5): тот же отказ, что неверный материал, и та
		// же попытка — предъявленное больше не материал этой записи.
		return LoginOutput{}, uc.refuseWith(ctx, LoginOutcomeMismatched, addressKey, in.Source, now, factor)
	case issueBeforeCutoff:
		// Накрыт отсечкой (Р3): тот же один отказ, попыткой не считается —
		// удостоверение предъявлено верно; своя клетка; следа нет.
		uc.observer.LoginObserved(LoginOutcomeBeforeCutoff)
		return LoginOutput{}, ErrAuthenticationFailed
	case issueNoRow:
		// Личность удалена после чтения адреса (Р4, исход 3): так же, как адрес
		// без строки — тот же один отказ и попытка. Транзакция выдачи к этому
		// моменту закрыта, и попытка пишется своей.
		return LoginOutput{}, uc.refuseWith(ctx, LoginOutcomeNoRow, addressKey, in.Source, now, factor)
	default:
		// issueFailed (Р4, исход 4 и всякая ошибка транзакции выдачи): закрыт
		// ответом «не выполнено», транзакция откачена целиком.
		uc.observer.LoginObserved(LoginOutcomeStoreFailed)
		return LoginOutput{}, ErrStoreUnavailable
	}
	if factor != nil && settled.verdict != verdictMatched {
		// Второй из двух одновременных (повтор) либо набор не открылся под замком.
		return LoginOutput{}, uc.refuseSecondFactor(ctx, *factor, settled, addressKey, in.Source, now)
	}
	if factor != nil {
		uc.factor.observe(*factor, settled)
	}
	uc.observer.LoginObserved(LoginOutcomeIssued)

	// (6) Переписывание материала при успешной проверке (Ф3-43) — ОТДЕЛЬНОЙ
	// записью после «совпал»: отказ записи входа не пересматривает.
	uc.rewriteIfNeeded(ctx, user, stored, res, in.Password)
	return out, nil
}

// admitClass — класс вычисленного исхода входит в огибающую (повод «чтение»).
// Только исходы, у которых класс ЕСТЬ: «совпал» и «не совпал» — разобранное
// значение внутри потолка. «Материала нет» вычисляется против выравнивающего
// значения класса ручки, допущенного при старте; наши отказы проверяющего
// класса не несут. Отказ допуска — наша сторона: исход входа он не меняет,
// потолок остаётся прежним, следующий вход по классу попробует снова.
func (uc *LoginUseCase) admitClass(ctx context.Context, res passwordverify.Result) {
	if res.Outcome != passwordverify.OutcomeMatched && res.Outcome != passwordverify.OutcomeMismatched {
		return
	}
	class := domain.PasswordCostClass{Format: res.Format, Params: res.Params}
	if _, err := uc.envelope.Admit(ctx, class, passwordverify.EnvelopeTriggerRead); err != nil {
		uc.logger.Error("login: cost class read from the store could not be admitted into the timing envelope — our side, not the caller's input",
			"class", class.Key(), "err", err.Error())
	}
}

func (uc *LoginUseCase) lookup(ctx context.Context, addressKey string) (domain.User, bool, error) {
	user, err := uc.users.UserByEmail(ctx, domain.Email(addressKey))
	if errors.Is(err, iamerr.ErrNotFound) {
		return domain.User{}, false, nil
	}
	if err != nil {
		return domain.User{}, false, err
	}
	return user, true, nil
}

// refuse — отказ по исходу проверяющего: попытка считается на всех исходах,
// кроме преходящего.
func (uc *LoginUseCase) refuse(ctx context.Context, outcome passwordverify.Outcome, found bool, addressKey, source string, now time.Time, factor *preparedPresentation) error {
	observed := LoginOutcomeMismatched
	switch {
	case outcome == passwordverify.OutcomeMaterialMissing && !found:
		observed = LoginOutcomeNoRow
	case outcome == passwordverify.OutcomeMaterialMissing:
		observed = LoginOutcomeMaterialNone
	case outcome.IsOurError():
		observed = LoginOutcomeVerifierIssue
		uc.logger.Error("login: stored password material could not be checked — our data, not the caller's input",
			"outcome", string(outcome))
	}
	return uc.refuseWith(ctx, observed, addressKey, source, now, factor)
}

// refuseWith — отказ с записью попытки. Предъявленный код при несошедшемся
// пароле проходит вторую половину сверки БЕЗ записи (Ф12-13 «б», «ж»): исход
// наружу не выходит и в клетки предъявления не идёт — пароль его не открыл.
func (uc *LoginUseCase) refuseWith(ctx context.Context, observed LoginOutcome, addressKey, source string, now time.Time, factor *preparedPresentation) error {
	uc.observer.LoginObserved(observed)
	w, err := uc.store.Writer(ctx)
	if err != nil {
		uc.observer.LoginObserved(LoginOutcomeStoreFailed)
		return ErrAuthenticationFailed
	}
	defer func() { _ = w.Rollback(ctx) }()
	if factor != nil {
		if _, serr := uc.factor.settle(ctx, w, *factor, false); serr != nil {
			uc.observer.LoginObserved(LoginOutcomeStoreFailed)
			return ErrAuthenticationFailed
		}
	}
	if err := recordFailure(ctx, w, addressKey, source, now); err != nil {
		uc.observer.LoginObserved(LoginOutcomeStoreFailed)
		return ErrAuthenticationFailed
	}
	if err := w.Commit(ctx); err != nil {
		uc.observer.LoginObserved(LoginOutcomeStoreFailed)
	}
	return ErrAuthenticationFailed
}

// refuseSecondFactor — отказ по полю `secondFactor` после совпавшего пароля
// (Р5, Р7): «не сошёлся» и «повторён» — попытка и тот же один отказ;
// «недоступен», «ёмкость» — своим исходом, без попытки.
//
// «Не заведён» на ВХОДЕ — тот же один отказ входа и та же попытка (Ф12-13
// «е», Р4, Р7 редакции 8; kaname#257): токен состояния здесь называл бы
// совпавший пароль всякому, кто приложил код к попытке, — а без фактора
// всякая свежезарегистрированная личность; попытка считается, иначе то же
// называл бы темп окна частоты. Различимость — клеткой исходов входа и
// журналом; клетка отказов второго фактора считает отказы под сессией и на
// входе не растёт (`observe` для этого вердикта не зовётся). Токен состояния
// остаётся у глаголов под живой сессией и у сброса администратором облака.
func (uc *LoginUseCase) refuseSecondFactor(ctx context.Context, pr preparedPresentation, st settledPresentation, addressKey, source string, now time.Time) error {
	if st.verdict == verdictNotEnrolled {
		return uc.refuseWith(ctx, LoginOutcomeSecondFactorNotEnrolled, addressKey, source, now, nil)
	}
	uc.factor.observe(pr, st)
	if !countsAsAttempt(st.verdict) {
		uc.observer.LoginObserved(LoginOutcomeSecondFactorRefused)
		return refusalOf(st.verdict)
	}
	return uc.refuseWith(ctx, LoginOutcomeSecondFactorRefused, addressKey, source, now, nil)
}

// issueOutcome — исход транзакции выдачи входа. Перечень закрыт, «прочего»
// нет; нулевое значение — «не исполнилась», так что путь, забывший назвать
// исход, закрывает вход отказом «не выполнено», а не выдачей.
type issueOutcome int

const (
	// issueFailed — хранилище не ответило: захват строки личности (Р4, исход 4)
	// либо любая другая операция транзакции. Непрочитанная отсечка не
	// считается ни отсутствующей, ни накрывающей.
	issueFailed issueOutcome = iota
	// issueDone — транзакция дошла до своего конца: сессия выдана, либо сверка
	// второго фактора под замком решила иначе (вердикт — в settled).
	issueDone
	// issueBeforeCutoff — момент входа не позже стоящей отсечки личности:
	// вход накрыт (Р1), выдачи нет (Р3).
	issueBeforeCutoff
	// issueNoRow — строки личности нет при захвате: личность удалена между
	// чтением адреса и захватом (Р4, исход 3).
	issueNoRow
	// issueMaterialReplaced — материал, сверенный проверяющим до транзакции,
	// к моменту захвата строки личности заменён либо снят (kaname#458, Р5):
	// смена пароля, завершение восстановления, переход записи к владельцу ящика.
	issueMaterialReplaced
)

// issue — выдача одним исходом; с кодом второго фактора — его запись (Р5:
// принятый шаг, потреблённый элемент) в той же транзакции, ДО выдачи, и
// проигравший гонку повтор выдачи не получает.
//
// # Захват строки личности — первой операцией (kaname#385, Р4)
//
// Сразу после открытия транзакция берёт строку личности (`LockPersonForLogin`,
// `FOR SHARE`) и получает её отсечку, прочитанную ПОСЛЕ захвата. Первой — раньше
// записи второго фактора и вставки записи сессии: так у выдачи и у удаления
// личности один порядок «личность → строки фактора», а принудительный выход,
// пришедший внутрь открытой выдачи, ждёт её фиксации и снимает выданное.
// Выдача, пришедшая к стоящему выходу, ждёт его фиксации и судит его отсечку.
//
// # Момент входа — в разрешении хранилища (Р1)
//
// m — показание ОБЩЕГО для всех реплик источника (kaname#589), взятое до
// открытия транзакции и усечённое до микросекунды: хранилище держит оба
// момента до микросекунды, и край судит пару в его разрешении. Одно и то же m
// сравнивается с отсечкой и уходит в выдачу. Вход накрыт ⟺ m не позже
// отсечки — граница включающая, как у края («годна ⟺ строго позже»).
//
// # Материал — сверяется с хранимым ПОСЛЕ захвата (kaname#458, Р5)
//
// Проверяющий сверил пароль с материалом, прочитанным до транзакции. Между
// этим чтением и захватом строки личности материал мог смениться: смена
// пароля, завершение восстановления, переход записи к владельцу ящика — все
// они пишут материал транзакцией, держащей строку личности замком писателя
// нескольких сессий. Захват выдачи с этим замком конфликтует, поэтому строка
// способа входа, прочитанная после захвата соединением этой транзакции, — то,
// что зафиксировано к моменту выдачи. Материал не тот (сверка постоянного
// времени, `LoginVerifier.SameMaterial`) либо строки нет — тот же отказ, что
// неверный материал, и сессии нет. Отсечка этого не заменяет: она судит МОМЕНТ
// входа, и вход, прочитавший момент позже отсечки, она не накрывает.
//
// Ни один отказ транзакцию выдачи не фиксирует: `defer Rollback` откатывает её
// целиком, вместе с записью второго фактора, если она уже сделана (отказ
// хранилища после неё). Отказ по отсечке, «строки нет» и замена материала
// приходят раньше неё.
func (uc *LoginUseCase) issue(ctx context.Context, user domain.User, stored domain.LoginVerifier, factor *preparedPresentation,
	client domain.ClientDescription,
) (LoginOutput, settledPresentation, issueOutcome) {
	var settled settledPresentation
	// Момент сессии — из общего источника (kaname#589), до транзакции выдачи.
	m, err := sharedMoment(ctx, uc.clock, uc.logger, "login")
	if err != nil {
		return LoginOutput{}, settled, issueFailed
	}
	// Заведённое читается ДО открытия транзакции: оба адаптера делят один пул,
	// и чтение изнутри открытой транзакции дало бы вложенный захват соединения.
	enrolled, enrolledKnown := enrollmentBeforeWrite(ctx, uc.methods, uc.logger, user.ID)
	// Строка личности — ПЕРВОЙ, до строки способа входа (kaname#382): сверка
	// кода берёт строку фактора, а вставка сессии — личность проверкой
	// внешнего ключа; в обратном порядке вход шёл навстречу удалению личности.
	// Первой её берёт захват (`LockPersonForLogin`) — первый оператор этой
	// транзакции, и второго замка той же строки при открытии (`PersonWriter`)
	// у выдачи нет: он взял бы личность РАНЬШЕ захвата, и удаление, пришедшее
	// между открытием и захватом, ждало бы выдачу вместо того, чтобы захват
	// встретил «строки нет» (Р4, исход 3; KN-OVL-09/3 краснел 6 раундов из 6 —
	// вход 200 вместо отказа).
	w, err := uc.store.Writer(ctx)
	if err != nil {
		return LoginOutput{}, settled, issueFailed
	}
	defer func() { _ = w.Rollback(ctx) }()
	cutoff, hasCutoff, err := w.LockPersonForLogin(ctx, user.ID)
	switch {
	case errors.Is(err, iamerr.ErrNotFound):
		return LoginOutput{}, settled, issueNoRow
	case err != nil:
		return LoginOutput{}, settled, issueFailed
	case hasCutoff && !m.After(cutoff):
		return LoginOutput{}, settled, issueBeforeCutoff
	}
	current, err := w.LoginMethod(ctx, user.ID, domain.LoginMethodPassword)
	switch {
	case errors.Is(err, iamerr.ErrNotFound):
		return LoginOutput{}, settled, issueMaterialReplaced
	case err != nil:
		return LoginOutput{}, settled, issueFailed
	case !current.Verifier.SameMaterial(stored):
		return LoginOutput{}, settled, issueMaterialReplaced
	}
	methods := []string{assurance.MethodPassword.String()}
	if factor != nil {
		settled, err = uc.factor.settle(ctx, w, *factor, true)
		if err != nil {
			return LoginOutput{}, settled, issueFailed
		}
		if settled.verdict != verdictMatched {
			return LoginOutput{}, settled, issueDone
		}
		methods = withMethod(methods, factor.method)
	}
	s, bearer, err := IssueSession(ctx, w, IssueInput{
		User:      user,
		Presented: presentationsOf(methods),
		At:        m,
		TTL:       uc.ttl,
		EmitAudit: true,
		Client:    client,
	})
	if err != nil {
		return LoginOutput{}, settled, issueFailed
	}
	// Счёт по адресу обнуляет вход, ЗАВЕРШЁННЫЙ до уровня всех заведённых у
	// личности факторов (Ф12 Р7 ред. 11, Ф3 Р10 ред. 11): вход паролём при
	// заведённом факторе выдаёт сессию «1» — успех, но не завершённый вход.
	if err := resetFailuresOnCompletedLogin(ctx, w, completedLogin{
		Enrolled: enrolled, EnrolledKnown: enrolledKnown,
		AddressKey: AddressKey(string(user.Email)), Level: s.AssuranceLevel,
	}); err != nil {
		return LoginOutput{}, settled, issueFailed
	}
	if err := w.Commit(ctx); err != nil {
		return LoginOutput{}, settled, issueFailed
	}
	_, verified, err := uc.methods.EmailVerification(ctx, user.ID)
	if err != nil {
		// Сессия уже выдана; подтверждённость — поле ответа, и его источник не
		// ответил: честнее сказать «не подтверждён», чем не ответить вовсе.
		uc.logger.Error("login: e-mail verification state unreadable after issue", "err", err.Error())
		verified = false
	}
	return LoginOutput{View: SessionView{User: user, Session: s, EmailVerified: verified}, Bearer: bearer}, settled, issueDone
}

// rewriteIfNeeded — Ф3-43 / ID-PW-1 PWV-08…11, 18, 19. Не смена пароля:
// следствий Ф1 Р4 не вызывает (прочие сессии не трогает, отсечки не пишет).
func (uc *LoginUseCase) rewriteIfNeeded(ctx context.Context, user domain.User, stored domain.LoginVerifier, res passwordverify.Result, password string) {
	if !uc.rewriteOn || stored.IsZero() {
		return
	}
	meets, err := uc.verifier.MeetsDeclared(stored, uc.hasher.Declared())
	if err != nil {
		uc.observer.RewriteObserved(RewriteSkippedUnjudgeable)
		return
	}
	if meets {
		uc.observer.RewriteObserved(RewriteNotNeeded)
		return
	}
	// Границы PWV-19: значение формата A сверяет ТОЛЬКО первые 72 байта и
	// обрывается на нулевом байте; переписанное новым форматом сузило бы
	// множество паролей, которые входили. Пароль в 72 байта (наибольшая длина,
	// которую строит библиотека) и пароль с нулевым байтом не переписываются, и
	// каждое непереписывание сосчитано по причине.
	if res.Format == domain.PasswordHashFormatBcrypt {
		if len(password) >= 72 {
			uc.observer.RewriteObserved(RewriteSkippedLong72)
			return
		}
		if strings.ContainsRune(password, 0) {
			uc.observer.RewriteObserved(RewriteSkippedNulByte)
			return
		}
	}
	fresh, err := uc.hasher.Hash(password)
	if err != nil {
		uc.observer.RewriteObserved(RewriteWriteFailed)
		uc.logger.Error("login: rewrite of the stored material did not happen — hasher refused", "err", err.Error())
		return
	}
	w, err := uc.store.Writer(ctx)
	if err != nil {
		uc.observer.RewriteObserved(RewriteWriteFailed)
		return
	}
	defer func() { _ = w.Rollback(ctx) }()
	// A password change, recovery or a second login can commit after
	// issue released the person lock. Never overwrite its result.
	replaced, err := w.RewritePasswordVerifier(ctx, user.ID, stored, fresh)
	if err != nil {
		uc.observer.RewriteObserved(RewriteWriteFailed)
		uc.logger.Error("login: rewrite of the stored material did not happen — store refused; next login retries", "err", err.Error())
		return
	}
	if !replaced {
		uc.observer.RewriteObserved(RewriteSkippedStale)
		return
	}
	if err := w.Commit(ctx); err != nil {
		uc.observer.RewriteObserved(RewriteWriteFailed)
		return
	}
	uc.observer.RewriteObserved(RewriteDone)
}
