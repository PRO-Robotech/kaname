// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package registration

// register.go — РЕГИСТРАЦИЯ ПАРОЛЕМ: четыре следствия одним исходом (Ф4-01…05, Р8),
// единый отказ (Ф4-11…13), приглашённый той же полосой (Ф4-23, Ф4-24).
//
// # Порядок внутри глагола — несущий
//
//	форма (поля) → правило пароля (Ф1-32, ДО транзакции) → ХЕШ (всегда до
//	транзакции: занятый и свободный адрес стоят одинаково — Р7) → ОДНА
//	транзакция: зеркало → строка адреса → строка сессии → фиксация (потолок
//	темпа решается триггером на фиксации — Р5) → выдача сессии клиенту.
//	Сверка новой привязки владельца ставится в очередь в той же транзакции.
//
// Занятость адреса судит ключ базы внутри транзакции, а не проверка перед ней
// (ban #10): две одновременные регистрации дают ровно одно `ACTIVE` (Ф1-62).
//
// # Отказ — ОДИН (Р3)
//
// «Адрес занят», «приглашение уже активировано», «приглашение истекло»,
// «потолок темпа исчерпан» — наружу уходит один `ErrRefused`; причина
// различима только клеткой счётчика. Отказ хранилища — `ErrStoreUnavailable`:
// глагол не выполнен, состояние не изменено.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/assurance"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/revocationpolicy"
)

// Ф4-14. Занятость видна уже при INSERT, исчерпание темпа — при COMMIT.
// На PostgreSQL подготовка занимала около 40 мс, а запись — от 4 до 47 мс.
// Выравниваем весь ответ. Если хеширование или очередь затянулись, сохраняем
// запас для самой транзакции. Эти границы не ограничивают время работы БД.
const (
	refusalFloor                 = 150 * time.Millisecond
	writeRefusalFloor            = 100 * time.Millisecond
	slowRegistrationLogThreshold = time.Second
)

// actorSelfService — актор аудита: человек заводит себя сам, субъекта у него
// до записи нет; то же значение пишет провизион-хук без принципала.
const actorSelfService = "system"

// Input — форма регистрации. Форму (поля, лишние поля) судит транспорт; сюда
// приходят значения.
type Input struct {
	Email    string
	Password string
	// Source — адрес источника, как его прислал допущенный вызывающий.
	Source string
	// Client — описание клиента запроса регистрации (kaname#634, Р3): идёт в
	// запись выдаваемой сессии и больше никуда.
	Client domain.ClientDescription
}

// Output — исход успешной регистрации: состав ответа, носитель, лёг ли способ
// входа на строку приглашения (kaname#456, Р11 п. 1: приглашение регистрация
// не активирует — его активирует подтверждение адреса).
type Output struct {
	View    humansession.SessionView
	Bearer  domain.SessionBearer
	Invited bool
}

// Deps — зависимости глагола; наблюдатель, журнал и часы процесса могут
// использовать значения по умолчанию.
type Deps struct {
	// RequirePreparedWrite запрещает сборку full режима без callback capability.
	RequirePreparedWrite bool
	Store                Store
	Rule                 PasswordJudge
	Hasher               humansession.Hasher
	Lane                 Lane
	TTL                  time.Duration
	Observer             Observer
	// Letter — пять величин подтверждения адреса (kaname#456, Р7, Р9): письмо
	// подтверждения ставится той же транзакцией, что заводит человека.
	Letter humansession.VerificationPace
	// Sources / SourcePace — окно регистраций одного источника: списывается ДО
	// транзакции одним оператором; сверх окна — единый отказ, ни строки
	// человека, ни письма.
	Sources    humansession.SourcePacer
	SourcePace humansession.SourcePace
	Now        func() time.Time
	// CutoffClock — источник момента аутентификации выдаваемой сессии: тот
	// же, что ставит отсечку отзыва-всех (kaname#589). Обязателен: полоса без
	// выдачи сессии не собирается (Р4), значит и без источника её момента.
	CutoffClock revocationpolicy.Clock
	Logger      *slog.Logger
}

// RegisterUseCase — регистрация паролем.
type RegisterUseCase struct {
	store      Store
	rule       PasswordJudge
	hasher     humansession.Hasher
	lane       Lane
	ttl        time.Duration
	observer   Observer
	letter     humansession.VerificationPace
	sources    humansession.SourcePacer
	sourcePace humansession.SourcePace
	now        func() time.Time
	clock      revocationpolicy.Clock
	logger     *slog.Logger
}

// NewRegisterUseCase — построение с проверкой зависимостей и ПОЛОСЫ: глагол
// собирается только для полосы, объявившей все три следствия (Р4). Полоса без
// выдачи сессии не собирается — и гейт дерева называет её раньше, в CI.
func NewRegisterUseCase(d Deps) (*RegisterUseCase, error) {
	if d.RequirePreparedWrite {
		if _, ok := d.Store.(PreparedStore); !ok {
			return nil, fmt.Errorf("admission: prepared write capability required")
		}
	}
	switch {
	case d.Store == nil:
		return nil, fmt.Errorf("registration: store required")
	case d.Rule == nil:
		return nil, fmt.Errorf("registration: password rule required")
	case d.Hasher == nil:
		return nil, fmt.Errorf("registration: password hasher required")
	case d.TTL <= 0:
		return nil, fmt.Errorf("registration: session ttl must be positive")
	case d.Lane.Name == "":
		return nil, fmt.Errorf("registration: lane must be named")
	case d.Sources == nil:
		return nil, fmt.Errorf("registration: source pacer required — registration sends a letter, and its pace per source is not optional")
	case d.CutoffClock == nil:
		return nil, fmt.Errorf("registration: shared clock required — the session it issues is judged against the revoke-all cutoff")
	}
	if err := d.Letter.Validate(); err != nil {
		return nil, fmt.Errorf("registration: %w", err)
	}
	if err := d.SourcePace.Validate(); err != nil {
		return nil, fmt.Errorf("registration: %w", err)
	}
	for _, c := range Consequences() {
		if !d.Lane.Produces(c) {
			return nil, fmt.Errorf("registration: lane %q does not declare consequence %q — every lane "+
				"ends the same way (Ф1-24); declare it in registration.Lanes", d.Lane.Name, c)
		}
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
	return &RegisterUseCase{
		store: d.Store, rule: d.Rule, hasher: d.Hasher, lane: d.Lane, ttl: d.TTL,
		observer: d.Observer, letter: d.Letter, sources: d.Sources,
		sourcePace: d.SourcePace, now: d.Now, clock: d.CutoffClock, logger: d.Logger,
	}, nil
}

// Execute — регистрация.
func (uc *RegisterUseCase) Execute(ctx context.Context, in Input) (out Output, result error) {
	started := time.Now()
	var measurement *kaname.RegistrationTiming
	var diagnosticErr error
	var writeStarted time.Time
	detailedTiming := uc.logger.Enabled(ctx, slog.LevelDebug)
	if detailedTiming || uc.logger.Enabled(ctx, slog.LevelInfo) {
		ctx, measurement = kaname.WithRegistrationTiming(ctx)
		defer func() {
			elapsed := time.Since(started)
			level, selection := slog.LevelInfo, "slow"
			if detailedTiming {
				level, selection = slog.LevelDebug, "all"
			} else if elapsed < slowRegistrationLogThreshold {
				return
			}
			attrs := []slog.Attr{
				slog.String("selection", selection),
				slog.Int64("total_ns", elapsed.Nanoseconds()),
				slog.String("outcome", registrationTimingOutcome(ctx, out, result, diagnosticErr, measurement)),
				slog.Any("timing", measurement),
			}
			if !writeStarted.IsZero() {
				attrs = append(attrs, slog.Int64("before_write_ns", writeStarted.Sub(started).Nanoseconds()))
			}
			uc.logger.LogAttrs(ctx, level, "registration timing", attrs...)
		}()
	}
	addressKey := humansession.AddressKey(in.Email)
	if addressKey == "" {
		return Output{}, humansession.FieldRequired("email")
	}
	if in.Password == "" {
		return Output{}, humansession.FieldRequired("password")
	}
	email := domain.Email(addressKey)
	if err := email.Validate(); err != nil {
		return Output{}, &humansession.FieldError{Field: "email", Rule: "invalid format"}
	}
	// (1) Правило пароля — одно на три полосы, ДО транзакции и до хеша: отказ
	// называет поле и правило (Ф1-32) и состояния не меняет.
	if err := uc.rule.Judge(ctx, addressKey, in.Password); err != nil {
		uc.observer.RegistrationObserved(uc.lane.Name, OutcomeRefusedPassword)
		return Output{}, namedByThisForm(err)
	}
	// (2) Хеш — ВСЕГДА до транзакции: занятый адрес и свободный стоят одинаково
	// (Р7). Отказ хешера — наш, не вызывающего.
	finishHash := kaname.MeasureRegistrationPhase(ctx, kaname.RegistrationPasswordHash)
	verifier, err := uc.hasher.Hash(in.Password)
	finishHash()
	if err != nil {
		diagnosticErr = err
		uc.logger.Error("registration: password material could not be produced — our hasher, not the caller's input",
			"err", err.Error())
		uc.observer.RegistrationObserved(uc.lane.Name, OutcomeStoreFailed)
		return Output{}, humansession.ErrStoreUnavailable
	}
	now := uc.now().UTC()

	// (2а) Окно регистраций источника — ДО транзакции, одним оператором
	// (kaname#456): регистрация ставит письмо на адрес, который назвал
	// вызывающий без удостоверения, и число таких писем с одного источника
	// ограничено. Сверх окна — тот же единый отказ, без строки человека и без
	// письма. Источник не назван — ось не спрашивается: на живом проводе адрес
	// ставит край всегда (форма оси источника полосы входа).
	if src := strings.TrimSpace(in.Source); src != "" {
		finishCharge := kaname.MeasureRegistrationPhase(ctx, kaname.RegistrationSourceWindow)
		admitted, perr := uc.sources.ChargeSource(ctx, humansession.SourceLaneRegistration, src, now, uc.sourcePace)
		finishCharge()
		if perr != nil {
			diagnosticErr = perr
			uc.logger.Error("registration: source window not charged — store refused", "err", perr.Error())
			uc.observer.RegistrationObserved(uc.lane.Name, OutcomeStoreFailed)
			return Output{}, humansession.ErrStoreUnavailable
		}
		if !admitted {
			uc.observer.RegistrationObserved(uc.lane.Name, OutcomeRefusedSource)
			return Output{}, ErrRefused
		}
	}

	// Момент выдаваемой сессии — из общего источника (kaname#589), до
	// транзакции: источник читается своим соединением.
	finishClock := kaname.MeasureRegistrationPhase(ctx, kaname.RegistrationSharedClock)
	at, err := revocationpolicy.Moment(ctx, uc.clock)
	finishClock()
	if err != nil {
		diagnosticErr = err
		uc.logger.ErrorContext(ctx, "registration: shared moment unavailable",
			"step", "shared-moment", "class", revocationpolicy.MomentFailureClass(err))
		uc.observer.RegistrationObserved(uc.lane.Name, OutcomeStoreFailed)
		return Output{}, humansession.ErrStoreUnavailable
	}
	at = at.Truncate(time.Microsecond)

	// (3) Одна транзакция трёх следствий — в объявленном порядке полосы.
	var (
		mirror          MirrorResult
		session         domain.HumanSession
		bearer          domain.SessionBearer
		sessionMaterial humansession.SessionMaterial
		letterMaterial  humansession.VerificationLetterMaterial
	)
	externalID := domain.NewOwnLaneSubject()
	candidateID := domain.UserID(ids.NewID(domain.PrefixUser))
	writeStarted = time.Now()
	writeCtx := kaname.WithRegistrationCandidate(ctx, kaname.RegistrationCandidate{
		UserID: candidateID, Email: email, ExternalID: externalID,
	})
	err = runRegistrationWrite(writeCtx, uc.store, func(ctx context.Context, w Writer) error {
		finishApply := kaname.MeasureRegistrationPhase(ctx, kaname.RegistrationApply)
		defer finishApply()
		mirror, session, bearer = MirrorResult{}, domain.HumanSession{}, domain.SessionBearer{}
		for _, c := range Consequences() {
			if !uc.lane.Produces(c) {
				continue
			}
			switch c {
			case ConsequenceMirror:
				mirror, err = w.Mirror(ctx, MirrorInput{
					Email: email, ExternalID: externalID,
					CandidateUserID: candidateID, Actor: actorSelfService,
				})
			case ConsequenceAddress:
				err = w.InsertLoginMethod(ctx, domain.LoginMethod{
					UserID: mirror.User.ID, Kind: domain.LoginMethodPassword, Verifier: verifier,
					State: domain.LoginMethodStateActive,
				})
			case ConsequenceSession:
				session, bearer, err = humansession.IssueSessionPrepared(ctx, w, humansession.IssueInput{
					User:      mirror.User,
					Presented: []assurance.Presentation{assurance.PasswordPresented()},
					At:        at,
					TTL:       uc.ttl,
					// Своё событие — ниже; выдача его не дублирует (Ф3-47).
					EmitAudit: false,
					Client:    in.Client,
				}, &sessionMaterial)
				if err == nil {
					err = w.EmitAudit(ctx, outboxtypes.AuditEvent{
						EventType:       AuditUserRegistered,
						TenantAccountID: string(mirror.User.AccountID),
						// Без адреса и без имени (гейт `audit_payload_pii`): субъект
						// назван неизменяемым идентификатором.
						Payload: map[string]any{
							"user_id":    string(mirror.User.ID),
							"session_id": string(session.ID),
							"lane":       uc.lane.Name,
							"invited":    mirror.Invited,
						},
					})
				}
				// Письмо подтверждения — ТОЙ ЖЕ транзакцией, что заводит человека
				// (kaname#456, Р9): зарегистрирован ⟹ письмо поставлено. Письмо
				// регистрации идёт в счёт предела писем.
				if err == nil {
					var refusal humansession.LetterRefusal
					refusal, err = humansession.EnqueuePreparedVerificationLetter(ctx, w, mirror.User, now, uc.letter, &letterMaterial)
					if err == nil && refusal.Refused {
						err = fmt.Errorf("registration: verification letter refused by its pace for a person just registered")
					}
				}
			}
			if err != nil {
				return err
			}
		}
		if mirror.OwnerBindingID != "" {
			return w.EnqueueOwnerBindingReconcile(ctx, mirror.OwnerBindingID)
		}
		return nil
	})
	if err != nil {
		diagnosticErr = err
		outcome := uc.refuse(err)
		// Только после завершения всех попыток и освобождения соединения.
		if errors.Is(outcome, ErrRefused) {
			waitForRefusal(ctx, started, writeStarted)
		}
		return Output{}, outcome
	}

	outcome := OutcomeIssued
	if mirror.Invited {
		outcome = OutcomeIssuedInvited
	}
	uc.observer.RegistrationObserved(uc.lane.Name, outcome)
	return Output{
		// Адрес только что заведён и подтверждён быть не может (Ф1-20).
		View:    humansession.SessionView{User: mirror.User, Session: session, EmailVerified: false},
		Bearer:  bearer,
		Invited: mirror.Invited,
	}, nil
}

func registrationTimingOutcome(ctx context.Context, out Output, result, cause error, timing *kaname.RegistrationTiming) string {
	if result == nil {
		if out.View.Session.ID == "" {
			return "interrupted"
		}
		if out.Invited {
			return "issued_invited"
		}
		return "issued"
	}
	var field *humansession.FieldError
	switch {
	case timing.LastCommitUnconfirmed():
		return "commit_unconfirmed"
	case errors.Is(result, ErrRefused):
		return "refused"
	case errors.As(result, &field):
		return "invalid"
	case errors.Is(cause, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded:
		return "deadline"
	case errors.Is(cause, context.Canceled) || ctx.Err() == context.Canceled:
		return "cancelled"
	case errors.Is(result, iamerr.ErrAborted):
		return "conflict"
	default:
		return "store_error"
	}
}

// registrationPasswordField — имя поля пароля в форме регистрации. Правило одно
// на три полосы и называет поле формы смены пароля; отказ обязан называть поле
// ТОЙ формы, которую заполнял вызывающий (Ф1-32), поэтому имя переводится
// здесь, а второе правило не заводится.
const registrationPasswordField = "password"

func namedByThisForm(err error) error {
	var fe *humansession.FieldError
	if errors.As(err, &fe) && fe.Field == "newPassword" {
		return &humansession.FieldError{Field: registrationPasswordField, Rule: fe.Rule}
	}
	return err
}

// refuse — отказ по сентинелу адаптера: единый отказ регистрации (Р3) либо
// недоступность. Причина — только в клетке счётчика.
//
// Классификация идёт ПО МЕСТУ, а не по одному сентинелу: нарушение уникальности
// из записи ЛИЧНОГО аккаунта (`ErrPersonalAccountNameUnavailable`, вложено в
// `ErrAlreadyExists`) — НЕВЫПОЛНЕНИЕ, а не занятость адреса, поэтому проверяется
// ПЕРВЫМ, до общего `ErrAlreadyExists`. Иначе тот же 23505 из системно-выбранного
// имени ушёл бы в единый отказ занятости (400) и солгал бы о свободном адресе (Р9,
// Р3).
func (uc *RegisterUseCase) refuse(err error) error {
	switch {
	case errors.Is(err, iamerr.ErrPersonalAccountNameUnavailable):
		uc.logger.Error("registration: not performed — personal account name could not be allocated; state unchanged",
			"err", err.Error())
		uc.observer.RegistrationObserved(uc.lane.Name, OutcomeStoreFailed)
		return humansession.ErrStoreUnavailable
	case errors.Is(err, iamerr.ErrAlreadyExists):
		uc.observer.RegistrationObserved(uc.lane.Name, OutcomeRefusedOccupied)
		return ErrRefused
	case errors.Is(err, iamerr.ErrInviteExpired):
		uc.observer.RegistrationObserved(uc.lane.Name, OutcomeRefusedInviteExpired)
		return ErrRefused
	case errors.Is(err, iamerr.ErrQuotaRateExceeded):
		uc.observer.RegistrationObserved(uc.lane.Name, OutcomeRefusedRate)
		return ErrRefused
	default:
		uc.logger.Error("registration: not performed — store refused; state unchanged", "err", err.Error())
		uc.observer.RegistrationObserved(uc.lane.Name, OutcomeStoreFailed)
		return humansession.AdmissionWriteFailure(err)
	}
}

func waitForRefusal(ctx context.Context, started, writeStarted time.Time) {
	remaining := max(time.Until(started.Add(refusalFloor)), time.Until(writeStarted.Add(writeRefusalFloor)))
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
