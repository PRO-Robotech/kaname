// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// register_test.go — глагол регистрации на подставных портах: порядок внутри
// транзакции, единый отказ (Р3), исполнение объявленных следствий (Р4),
// хеширование ДО транзакции (Р7 — половина, которую держит устройство глагола).
package registration_test

import (
	"bytes"
	"context"
	"encoding/json"
	stderrors "errors"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	"github.com/PRO-Robotech/kaname/internal/passwordverify"
	"github.com/PRO-Robotech/kaname/internal/testsupport/momentclock"
)

var unitBase = time.Date(2026, 9, 17, 10, 0, 0, 0, time.UTC)

// floorHasher — ручка «что писать» на полу записи argon2id (64 МиБ · 3 · 4):
// единственный записываемый формат; bcrypt продукт только читает.
func floorHasher() passwordverify.Declared {
	return passwordverify.Declared{Format: domain.PasswordHashFormatArgon2id,
		Params: map[domain.PasswordHashCostParam]uint32{
			domain.CostParamArgon2Memory: 65536, domain.CostParamArgon2Iterations: 3, domain.CostParamArgon2Parallelism: 4}}
}

// recorder — журнал шагов харнесса: кто и когда позван.
type recorder struct{ steps []string }

func (r *recorder) record(s string) { r.steps = append(r.steps, s) }

// unitStore — подставное хранилище: один writer на обращение, шаги в журнал.
type unitStore struct {
	rec         *recorder
	writerErr   error
	mirrorErr   error
	methodErr   error
	sessionErr  error
	commitErr   error
	commitDelay time.Duration
	writers     []*unitWriter
}

func (s *unitStore) Writer(context.Context) (registration.Writer, error) {
	s.rec.record("writer")
	if s.writerErr != nil {
		return nil, s.writerErr
	}
	w := &unitWriter{store: s}
	s.writers = append(s.writers, w)
	return w, nil
}

type unitWriter struct {
	humansession.Writer // не зовётся сверх названных ниже — nil-паника выдаст неучтённый вызов
	store               *unitStore
	committed, rolled   bool
	bindings            []domain.AccessBindingID
	sessions            []domain.HumanSession
	audits              []outboxtypes.AuditEvent
	methods             []domain.LoginMethod
	codes               []domain.VerificationCode
	letters             []humansession.VerificationMailIntent
}

// Величины проб глагола: письмо подтверждения — профиль продукта; окно
// источника — пропускающее всё (предмет проб пакета — не темп источника).
var (
	unitLetterPace = humansession.VerificationPace{
		CodeTTL: 30 * time.Minute, Attempts: 5, Interval: 60 * time.Second, Limit: 5, Window: 24 * time.Hour,
	}
	unitSourcePace = humansession.SourcePace{Limit: 1, Window: time.Hour}
)

// admitEverySource — окно источника, пропускающее всякое обращение: темп
// источника судят пробы полосы над базой.
type admitEverySource struct{}

func (admitEverySource) ChargeSource(context.Context, humansession.SourceLane, string, time.Time, humansession.SourcePace) (bool, error) {
	return true, nil
}

func (w *unitWriter) Mirror(_ context.Context, in registration.MirrorInput) (registration.MirrorResult, error) {
	w.store.rec.record("mirror")
	if w.store.mirrorErr != nil {
		return registration.MirrorResult{}, w.store.mirrorErr
	}
	return registration.MirrorResult{
		User: domain.User{
			ID: "usr-1", AccountID: "acc-1", ExternalID: in.ExternalID, Email: in.Email,
			DisplayName: "Ann", InviteStatus: domain.InviteStatusActive,
		},
		OwnerBindingID: "acb-owner",
	}, nil
}

func (w *unitWriter) InsertLoginMethod(_ context.Context, m domain.LoginMethod) error {
	w.store.rec.record("login-method")
	if w.store.methodErr != nil {
		return w.store.methodErr
	}
	w.methods = append(w.methods, m)
	return nil
}

func (w *unitWriter) EnqueueOwnerBindingReconcile(_ context.Context, id domain.AccessBindingID) error {
	w.store.rec.record("owner-binding-work")
	w.bindings = append(w.bindings, id)
	return nil
}

func (w *unitWriter) InsertSession(_ context.Context, s domain.HumanSession, _ domain.BearerDigest) error {
	w.store.rec.record("session")
	if w.store.sessionErr != nil {
		return w.store.sessionErr
	}
	w.sessions = append(w.sessions, s)
	return nil
}

func (w *unitWriter) RememberFirstAuthentication(context.Context, domain.UserID, time.Time) error {
	w.store.rec.record("first-auth")
	return nil
}

func (w *unitWriter) EmitAudit(_ context.Context, ev outboxtypes.AuditEvent) error {
	w.store.rec.record("audit:" + ev.EventType)
	w.audits = append(w.audits, ev)
	return nil
}

// Письмо подтверждения (kaname#456, Р9) — той же транзакцией, что заводит
// человека: три шага одного производителя письма.
func (w *unitWriter) SupersedeVerificationCodes(context.Context, domain.UserID, time.Time) (int, error) {
	w.store.rec.record("letter-supersede")
	return 0, nil
}

func (w *unitWriter) InsertVerificationCodePaced(_ context.Context, c domain.VerificationCode, _ humansession.VerificationPace) (humansession.LetterRefusal, error) {
	w.store.rec.record("letter-code")
	w.codes = append(w.codes, c)
	return humansession.LetterRefusal{}, nil
}

func (w *unitWriter) EmitVerificationMail(_ context.Context, in humansession.VerificationMailIntent) error {
	w.store.rec.record("letter-mail")
	w.letters = append(w.letters, in)
	return nil
}

func (w *unitWriter) Commit(context.Context) error {
	w.store.rec.record("commit")
	time.Sleep(w.store.commitDelay)
	if w.store.commitErr != nil {
		return w.store.commitErr
	}
	w.committed = true
	return nil
}

func (w *unitWriter) Rollback(context.Context) error {
	w.store.rec.record("rollback")
	w.rolled = true
	return nil
}

// recordingHasher — хешер, пишущий шаг: порядок «хеш → транзакция» несущий.
type recordingHasher struct {
	rec   *recorder
	inner *passwordverify.Hasher
}

func (h *recordingHasher) Hash(p string) (domain.LoginVerifier, error) {
	h.rec.record("hash")
	return h.inner.Hash(p)
}

func (h *recordingHasher) Declared() passwordverify.Declared { return h.inner.Declared() }

type unitObserver struct{ seen map[registration.Outcome]int }

func (o *unitObserver) RegistrationObserved(_ string, x registration.Outcome) {
	if o.seen == nil {
		o.seen = map[registration.Outcome]int{}
	}
	o.seen[x]++
}

type unit struct {
	rec   *recorder
	store *unitStore
	obs   *unitObserver
	uc    *registration.RegisterUseCase
}

func newUnit(t *testing.T, mut func(*unitStore)) *unit {
	t.Helper()
	return newUnitWithLogger(t, mut, slog.New(slog.DiscardHandler))
}

func newUnitWithLogger(t *testing.T, mut func(*unitStore), logger *slog.Logger) *unit {
	t.Helper()
	rec := &recorder{}
	store := &unitStore{rec: rec}
	if mut != nil {
		mut(store)
	}
	inner, err := passwordverify.NewHasher(floorHasher())
	require.NoError(t, err)
	rule, err := humansession.NewPasswordRule(12, nil, humansession.NopObserver{}, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	lane, ok := registration.LaneByName(registration.LanePassword)
	require.True(t, ok)
	obs := &unitObserver{}
	uc, err := registration.NewRegisterUseCase(registration.Deps{
		CutoffClock: momentclock.Func(func() time.Time { return unitBase }),
		Store:       store, Rule: rule, Hasher: &recordingHasher{rec: rec, inner: inner}, Lane: lane,
		TTL: 24 * time.Hour, Observer: obs, Now: func() time.Time { return unitBase },
		Logger: logger,
		Letter: unitLetterPace, Sources: admitEverySource{}, SourcePace: unitSourcePace,
	})
	require.NoError(t, err)
	return &unit{rec: rec, store: store, obs: obs, uc: uc}
}

func (u *unit) register(t *testing.T, email string) (registration.Output, error) {
	t.Helper()
	return u.uc.Execute(context.Background(), registration.Input{Email: email, Password: goodPassword, Source: "203.0.113.7"})
}

func TestRegistrationTimingSelectionOmitsRequestData(t *testing.T) {
	const address = "timing-fixture@example.invalid"
	for _, tc := range []struct {
		name      string
		level     slog.Level
		delay     time.Duration
		selection string
	}{
		{name: "fast at info", level: slog.LevelInfo, delay: 999 * time.Millisecond},
		{name: "slow at info", level: slog.LevelInfo, delay: time.Second, selection: "slow"},
		{name: "fast at debug", level: slog.LevelDebug, selection: "all"},
		{name: "slow at warn", level: slog.LevelWarn, delay: time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var log bytes.Buffer
				logger := slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: tc.level}))
				u := newUnitWithLogger(t, func(s *unitStore) { s.commitDelay = tc.delay }, logger)
				out, err := u.register(t, address)
				require.NoError(t, err)
				if tc.selection == "" {
					require.Empty(t, log.String())
					return
				}
				require.Less(t, log.Len(), 4096)
				for _, value := range []string{address, goodPassword, "203.0.113.7", string(out.View.User.ID), out.Bearer.CookieValue()} {
					require.NotContains(t, log.String(), value)
				}
				var entry struct {
					Message     string `json:"msg"`
					Selection   string `json:"selection"`
					Outcome     string `json:"outcome"`
					Total       int64  `json:"total_ns"`
					BeforeWrite *int64 `json:"before_write_ns"`
					Timing      struct {
						PreparationNS map[string]int64 `json:"preparation_ns"`
					} `json:"timing"`
				}
				require.NoError(t, json.Unmarshal(log.Bytes(), &entry))
				require.Equal(t, "registration timing", entry.Message)
				require.Equal(t, tc.selection, entry.Selection)
				require.Equal(t, "issued", entry.Outcome)
				require.Equal(t, tc.delay.Nanoseconds(), entry.Total)
				require.NotNil(t, entry.BeforeWrite)
				require.LessOrEqual(t, *entry.BeforeWrite, entry.Total)
				require.Len(t, entry.Timing.PreparationNS, 3)
				for _, phase := range []string{"password_hash", "source_window", "shared_clock"} {
					require.Contains(t, entry.Timing.PreparationNS, phase)
				}
			})
		})
	}
}

// TestRegister_F4_01_ThreeConsequencesInOneWriterInDeclaredOrder — один writer,
// следствия в объявленном порядке, сессия последней, фиксация одна.
func TestRegister_F4_01_ThreeConsequencesInOneWriterInDeclaredOrder(t *testing.T) {
	u := newUnit(t, nil)
	out, err := u.register(t, "Ann@Example.Invalid")
	require.NoError(t, err)
	require.Equal(t, []string{"hash", "writer", "mirror", "login-method", "session", "first-auth",
		"audit:" + registration.AuditUserRegistered, "letter-supersede", "letter-code", "letter-mail", "owner-binding-work", "commit", "rollback"}, u.rec.steps,
		"хеш до транзакции; один writer; зеркало → адрес → сессия → письмо подтверждения (kaname#456, Р9); откат после фиксации — no-op")
	require.Len(t, u.store.writers, 1)
	w := u.store.writers[0]
	require.True(t, w.committed)
	require.Len(t, w.methods, 1)
	require.Equal(t, domain.LoginMethodPassword, w.methods[0].Kind)
	require.Equal(t, domain.UserID("usr-1"), w.methods[0].UserID)
	require.Len(t, w.sessions, 1)
	require.Equal(t, unitBase, w.sessions[0].AuthenticatedAt)
	require.Equal(t, unitBase.Add(24*time.Hour), w.sessions[0].ExpiresAt)
	require.Equal(t, []string{"password"}, w.sessions[0].PresentedMethods)
	require.NotEmpty(t, out.Bearer.CookieValue())
	require.Equal(t, w.sessions[0].ID, out.View.Session.ID)
	require.Equal(t, "ann@example.invalid", string(out.View.User.Email), "адрес нормализован ключом")
	require.True(t, out.View.User.ExternalID.IsOwnLane(), "идентичность отчеканена нашей полосой")
	require.False(t, out.View.EmailVerified)
	require.Equal(t, 1, u.obs.seen[registration.OutcomeIssued])
	// Событие регистрации — без адреса и имени (гейт `audit_payload_pii`).
	require.Len(t, w.audits, 1)
	require.Equal(t, "usr-1", w.audits[0].Payload["user_id"])
	require.Equal(t, registration.LanePassword, w.audits[0].Payload["lane"])
	require.NotContains(t, w.audits[0].Payload, "email")
}

// TestRegister_F4_11_12_OccupiedAndRateAreOneRefusal — занятость адреса (ключ
// зеркала) и потолок темпа (отказ на фиксации) отвечают ОДНИМ отказом: тот же
// сентинел, тот же текст; причина различима только клеткой счётчика (Р3).
func TestRegister_F4_11_12_OccupiedAndRateAreOneRefusal(t *testing.T) {
	occupied := newUnit(t, func(s *unitStore) { s.mirrorErr = iamerr.Wrapf(iamerr.ErrAlreadyExists, "users email") })
	_, errOccupied := occupied.register(t, "ann@example.invalid")
	require.ErrorIs(t, errOccupied, registration.ErrRefused)
	require.True(t, occupied.store.writers[0].rolled)
	require.False(t, occupied.store.writers[0].committed)

	rate := newUnit(t, func(s *unitStore) { s.commitErr = iamerr.Wrapf(iamerr.ErrQuotaRateExceeded, "window full") })
	_, errRate := rate.register(t, "ann@example.invalid")
	require.ErrorIs(t, errRate, registration.ErrRefused)

	require.Equal(t, errOccupied.Error(), errRate.Error(), "тело отказа побайтово равно")
	require.Equal(t, registration.TextRegistrationRefused, errRate.Error())
	require.Equal(t, 1, occupied.obs.seen[registration.OutcomeRefusedOccupied])
	require.Equal(t, 1, rate.obs.seen[registration.OutcomeRefusedRate])
	// Внесённый отказ хранилища — не отказ регистрации, а недоступность.
	broken := newUnit(t, func(s *unitStore) { s.sessionErr = stderrors.New("boom") })
	_, err := broken.register(t, "ann@example.invalid")
	require.ErrorIs(t, err, humansession.ErrStoreUnavailable)
	require.Equal(t, 1, broken.obs.seen[registration.OutcomeStoreFailed])
}

// TestRegister_F1_32_PasswordRuleRefusalNamesTheFieldBeforeAnyWrite — правило
// пароля зовётся до транзакции; отказ называет поле и правило (осознанное
// исключение из единого отказа — Р3).
func TestRegister_F1_32_PasswordRuleRefusalNamesTheFieldBeforeAnyWrite(t *testing.T) {
	u := newUnit(t, nil)
	_, err := u.register(t, "ann@example.invalid")
	require.NoError(t, err)
	u2 := newUnit(t, nil)
	_, err = u2.uc.Execute(context.Background(), registration.Input{Email: "ann@example.invalid", Password: "short"})
	var fe *humansession.FieldError
	require.ErrorAs(t, err, &fe)
	require.Equal(t, "password", fe.Field)
	require.Empty(t, u2.rec.steps, "до транзакции и до хеша дело не дошло")
	require.Equal(t, 1, u2.obs.seen[registration.OutcomeRefusedPassword])

	for _, tc := range []struct{ email, password, field string }{
		{"", goodPassword, "email"},
		{"not-an-address", goodPassword, "email"},
		{"ann@example.invalid", "", "password"},
	} {
		u3 := newUnit(t, nil)
		_, err := u3.uc.Execute(context.Background(), registration.Input{Email: tc.email, Password: tc.password})
		require.ErrorAs(t, err, &fe, "%+v", tc)
		require.Equal(t, tc.field, fe.Field)
		require.Empty(t, u3.rec.steps)
	}
}

// TestRegister_R4_LaneMustDeclareEveryConsequence — глагол собирается ТОЛЬКО
// для полосы, объявившей все три следствия: отсутствующее названо по имени;
// положительный контроль — полоса объявления собирается.
func TestRegister_R4_LaneMustDeclareEveryConsequence(t *testing.T) {
	deps := func(lane registration.Lane) registration.Deps {
		inner, _ := passwordverify.NewHasher(floorHasher())
		rule, _ := humansession.NewPasswordRule(12, nil, humansession.NopObserver{}, slog.New(slog.DiscardHandler))
		return registration.Deps{
			CutoffClock: momentclock.Func(time.Now), Store: &unitStore{rec: &recorder{}}, Rule: rule, Hasher: inner, Lane: lane, TTL: time.Hour,
			Letter: unitLetterPace, Sources: admitEverySource{}, SourcePace: unitSourcePace}
	}
	full, ok := registration.LaneByName(registration.LanePassword)
	require.True(t, ok)
	_, err := registration.NewRegisterUseCase(deps(full))
	require.NoError(t, err, "полоса объявления собирается")

	partial := registration.Lane{Name: "probe", Consequences: []registration.Consequence{registration.ConsequenceMirror, registration.ConsequenceAddress}}
	_, err = registration.NewRegisterUseCase(deps(partial))
	require.Error(t, err)
	require.Contains(t, err.Error(), "probe")
	require.Contains(t, err.Error(), string(registration.ConsequenceSession))

	_, err = registration.NewRegisterUseCase(deps(registration.Lane{}))
	require.Error(t, err, "полоса без имени не собирается")
}

// Проверяем момент ответа с виртуальными часами. В живой пробе с PostgreSQL
// та же ранняя ветвь проходит на десятки миллисекунд быстрее поздней.
func TestRegister_F4_14_OnlyWriteRefusalsShareADeadline(t *testing.T) {
	const floor = 150 * time.Millisecond
	for _, tc := range []struct {
		name                     string
		mirror, commit           error
		delay, cancelAfter, want time.Duration
		outcome                  error
	}{
		{"occupied", iamerr.ErrAlreadyExists, nil, 0, 0, floor, registration.ErrRefused},
		{"expired", iamerr.ErrInviteExpired, nil, 0, 0, floor, registration.ErrRefused},
		{"rate", nil, iamerr.ErrQuotaRateExceeded, 35 * time.Millisecond, 0, floor, registration.ErrRefused},
		{"slow", nil, iamerr.ErrQuotaRateExceeded, 2 * floor, 0, 2 * floor, registration.ErrRefused},
		{"canceled", iamerr.ErrAlreadyExists, nil, 0, 10 * time.Millisecond, 10 * time.Millisecond, registration.ErrRefused},
		{"failed", nil, stderrors.New("write failed"), 0, 0, 0, humansession.ErrStoreUnavailable},
		{"issued", nil, nil, 0, 0, 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				u := newUnit(t, func(s *unitStore) { s.mirrorErr = tc.mirror; s.commitErr = tc.commit; s.commitDelay = tc.delay })
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.cancelAfter > 0 {
					time.AfterFunc(tc.cancelAfter, cancel)
				}
				start := time.Now()
				_, err := u.uc.Execute(ctx, registration.Input{Email: "clock@example.invalid", Password: goodPassword})
				elapsed := time.Since(start)
				require.ErrorIs(t, err, tc.outcome)
				require.Equal(t, tc.want, elapsed)
			})
		})
	}
}
