// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package humansession_test

// fake_store_test.go — дублёр хранилища для проб вариантов использования.
// НЕ снисходительнее настоящего: семантика операций та же, что у адаптера
// (снятие — отметка; замещение — только существующей строки; счёт — по оси и
// окну); подставные отказы — по имени операции, чтобы проба «одним исходом»
// могла уронить любую из записей.
//
// # Работа базы — тоже семантика
//
// Каждый метод повторяет у адаптера не только исход, но и РАБОТУ: вход,
// который адаптер отвергает аргументом, не доходя до базы, дублёр отвергает тем
// же классом отказа и без обхода; дошедший до базы — считает один оператор
// (`trips`). Порядок в каждом методе поэтому один: отказы аргументом адаптера →
// оператор (`trip`) → подставной отказ → семантика. Число читают журнал работы
// хранилища (`recording_store_test.go`) и замок равенства работы полос отказа;
// что дублёр на осях полос отвечает и работает как адаптер, держит сверка с
// настоящим адаптером над Postgres (`store_double_parity_integration_test.go`).

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/corelib/pagetoken"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/assurance"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
)

type fakeRow struct {
	totpStepUpAt time.Time
	s            domain.HumanSession
	digest       domain.BearerDigest
	ended        *time.Time
	reason       string
	// seq — порядок вставки: у адаптера порядок выдачи несёт `created_at`
	// базы, у дублёра — счётчик (`SessionsOf` сортирует по нему, затем по id).
	seq int64
}

type fakeFailure struct {
	scope humansession.FailureScope
	key   string
	at    time.Time
}

type fakeCutoff struct {
	at     time.Time
	reason string
	actor  domain.UserID
}

type fakeStore struct {
	mu        sync.Mutex
	rows      map[domain.HumanSessionID]*fakeRow
	users     map[domain.UserID]domain.User
	verified  map[domain.UserID]bool
	first     map[domain.UserID]time.Time
	failures  []fakeFailure
	cutoffs   map[domain.UserID]fakeCutoff
	verifiers map[domain.UserID]domain.LoginVerifier
	// factors — строки второго фактора (Ф12): вид → строка; пароль живёт в
	// verifiers, как прежде. Семантика операторов — та же, что у адаптера.
	factors map[domain.UserID]map[domain.LoginMethodKind]*domain.LoginMethod
	audit   []outboxtypes.AuditEvent
	// Восстановление доступа (Ф5): коды, письма, журнал завершений.
	codes       map[domain.RecoveryCodeID]*domain.RecoveryCode
	mail        []humansession.RecoveryMailIntent
	completions map[string]domain.RecoveryCompletion
	// failOn — имя операции, на которой Writer отказывает (подставной отказ
	// порта); "" — не отказывает. "writer" — отказ открыть транзакцию;
	// "resolve" — отказ чтения.
	failOn string
	// touched — точки отказа, которые прогон СПРОСИЛ (`failsAt`): глагол,
	// не спросивший точку, отказать на ней не может, и проба сбоя хранилища
	// (store_unavailable_cells_test.go) судит только спрошенные. Свой замок —
	// точки спрашиваются и под f.mu, и без него.
	touchedMu sync.Mutex
	touched   map[string]bool
	// opened — каждая открытая транзакция, в порядке открытия: чем она открыта
	// и чьи записи сессии в ней сняты — часть утверждений о порядке замков.
	opened []*fakeWriter
	// trips — операторы базы, которые исполнил бы адаптер (шапка файла).
	trips atomic.Int64
	// mailWindow — окна писем восстановления по адресату (kaname#456).
	mailWindow map[string]int
	// openPath — отметка открытого пути восстановления (kaname#608): ставит
	// её только перенос, снимает только завершение восстановления.
	openPath map[domain.UserID]bool
	// keys — у кого заведена строка ключа доступа (ось «заведено», Ф13).
	keys map[domain.UserID]bool
	// keyListUnreadable — чтение перечня ключей портом `loginmethod.Store`
	// отвечает ошибкой при исправных прочих чтениях и записях (kaname#747,
	// §3.7 приёмки: фикстура KN747-17, -18). Отдельный переключатель, а не
	// точка `failOn`: та роняет и чтение писателя, чей отказ судят другие пробы.
	keyListUnreadable bool
	// accessKeyRows — строки ключей доступа: чья строка (kaname#669). Держит их
	// замок выдачи входа ключом `HoldAccessKeyForLogin` — той же семантикой,
	// что адаптер: строка чужой личности и снятая неразличимы.
	accessKeyRows map[domain.AccessKeyID]domain.UserID
	// inserted — счётчик вставок записей сессии (`fakeRow.seq`).
	inserted int64
	// inviteGone — приглашения, истёкшие либо снятые так, как их судит оператор
	// активации адаптера (kaname#458, Р6).
	inviteGone map[domain.UserID]bool
	// userTokens — у кого есть строка личного токена (kaname#458, Р3 п. 2).
	userTokens map[domain.UserID]bool
}

// trip — один оператор базы: обращение, дошедшее до неё.
func (f *fakeStore) trip() { f.trips.Add(1) }

// cutBySubjectCutoff — запись отсечена отсечкой своей личности правилом края и
// адаптера (`sessionCutOffBySubjectSQL`): момент аутентификации НЕ позже
// отсечки. Вызывается под f.mu.
func (f *fakeStore) cutBySubjectCutoff(s domain.HumanSession) bool {
	c, ok := f.cutoffs[s.UserID]
	return ok && !s.AuthenticatedAt.After(c.at)
}

// tripCount — операторов базы с начала жизни дублёра.
func (f *fakeStore) tripCount() int64 { return f.trips.Load() }

// errFakeArg — отказ аргументом в форме адаптера: класс INVALID_ARGUMENT, базы
// обращение не касается.
func errFakeArg(text string) error { return iamerr.Wrapf(iamerr.ErrInvalidArg, "%s", text) }

var errFakePort = errors.New("fake store: port failure")

func newFakeStore() *fakeStore {
	return &fakeStore{
		rows: map[domain.HumanSessionID]*fakeRow{}, users: map[domain.UserID]domain.User{},
		verified: map[domain.UserID]bool{}, first: map[domain.UserID]time.Time{},
		cutoffs: map[domain.UserID]fakeCutoff{}, verifiers: map[domain.UserID]domain.LoginVerifier{},
		factors: map[domain.UserID]map[domain.LoginMethodKind]*domain.LoginMethod{},
		codes:   map[domain.RecoveryCodeID]*domain.RecoveryCode{}, completions: map[string]domain.RecoveryCompletion{},
		openPath:      map[domain.UserID]bool{},
		keys:          map[domain.UserID]bool{},
		accessKeyRows: map[domain.AccessKeyID]domain.UserID{},
		userTokens:    map[domain.UserID]bool{},
	}
}

func (f *fakeStore) Resolve(_ context.Context, digest domain.BearerDigest, now time.Time) (humansession.Resolved, humansession.NoSessionReason, error) {
	if digest == "" {
		// Адаптер: пустой свёртке строки не бывает — ответ без обхода базы.
		return humansession.Resolved{}, humansession.NoSessionUnknown, nil
	}
	f.trip()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failsAt("resolve") {
		return humansession.Resolved{}, "", errFakePort
	}
	for _, r := range f.rows {
		if r.digest != digest {
			continue
		}
		switch {
		case r.ended != nil:
			return humansession.Resolved{}, humansession.NoSessionEnded, nil
		case r.s.Expired(now):
			return humansession.Resolved{}, humansession.NoSessionExpired, nil
		case f.users[r.s.UserID].InviteStatus != domain.InviteStatusActive:
			return humansession.Resolved{}, humansession.NoSessionBlocked, nil
		}
		return humansession.Resolved{Session: r.s, User: f.users[r.s.UserID], EmailVerified: f.verified[r.s.UserID]}, humansession.SessionFound, nil
	}
	return humansession.Resolved{}, humansession.NoSessionUnknown, nil
}

// SessionsOf — живые записи личности страницей (kaname#634): отказы
// аргументом адаптера — до оператора; порядок — вставка (seq), затем id.
// Отсечку личности судит, как адаптер (kaname#681): запись, аутентифицированная
// НЕ позже отсечки, живой не показывается — до предела страницы.
func (f *fakeStore) SessionsOf(_ context.Context, userID domain.UserID, now time.Time, size int32, token string) ([]domain.HumanSession, string, error) {
	if size < 0 || size > 1000 {
		return nil, "", errFakeArg("page_size must be in [0..1000] (0 means default)")
	}
	limit := int(size)
	if limit == 0 {
		limit = 50
	}
	after := int64(0)
	if token != "" {
		c, ok := pagetoken.Decode(token)
		if !ok || c == nil {
			return nil, "", errFakeArg("Illegal argument pageToken: malformed")
		}
		after = c.CreatedAt.UnixMicro()
	}
	f.trip()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failsAt("list") {
		return nil, "", errFakePort
	}
	var rows []*fakeRow
	for _, r := range f.rows {
		if r.s.UserID == userID && r.ended == nil && !r.s.Expired(now) && r.seq > after && !f.cutBySubjectCutoff(r.s) {
			rows = append(rows, r)
		}
	}
	slices.SortFunc(rows, func(a, b *fakeRow) int { return int(a.seq - b.seq) })
	next := ""
	if len(rows) > limit {
		last := rows[limit-1]
		next = pagetoken.Encode(pagetoken.Cursor{CreatedAt: time.UnixMicro(last.seq).UTC(), ID: string(last.s.ID)})
		rows = rows[:limit]
	}
	out := make([]domain.HumanSession, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.s)
	}
	return out, next, nil
}

func (f *fakeStore) CountFailures(_ context.Context, scope humansession.FailureScope, key string, since time.Time) (int, error) {
	f.trip()
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, x := range f.failures {
		if x.scope == scope && x.key == key && x.at.After(since) {
			n++
		}
	}
	return n, nil
}

func (f *fakeStore) OldestFailureSince(_ context.Context, scope humansession.FailureScope, key string, since time.Time) (time.Time, bool, error) {
	f.trip()
	f.mu.Lock()
	defer f.mu.Unlock()
	var oldest time.Time
	found := false
	for _, x := range f.failures {
		if x.scope == scope && x.key == key && x.at.After(since) && (!found || x.at.Before(oldest)) {
			oldest, found = x.at, true
		}
	}
	return oldest, found, nil
}

func (f *fakeStore) FirstAuthentication(_ context.Context, userID domain.UserID) (time.Time, bool, error) {
	f.trip()
	return f.firstAuthentication(userID)
}

// firstAuthentication — чтение памяти первой аутентификации; оператор считает
// вызывающий (пул либо транзакция — оператор один).
func (f *fakeStore) firstAuthentication(userID domain.UserID) (time.Time, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	at, ok := f.first[userID]
	return at, ok, nil
}

func (f *fakeStore) Writer(context.Context) (humansession.Writer, error) {
	w, err := f.open("")
	if err != nil {
		return nil, err
	}
	return w, nil
}

// SessionSetWriter — транзакция, открытая ДЕРЖАЩЕЙ строку личности. Замков
// дублёр не моделирует — ни ожиданий, ни взаимных блокировок: он запоминает,
// чьей строкой транзакция открыта, до первого её оператора, и повторяет РАБОТУ
// адаптера — открытие и оператор замка строки личности; у пустой личности
// оператор исполняется так же, но держать нечего (`holdPersonForSessionSet`).
func (f *fakeStore) SessionSetWriter(_ context.Context, userID domain.UserID) (humansession.Writer, error) {
	w, err := f.open(userID)
	if err != nil {
		return nil, err
	}
	if err := w.holdPerson(userID); err != nil {
		return nil, err
	}
	return w, nil
}

// PersonWriter — транзакция, открытая ключевым замком строки личности
// (kaname#382). Замков дублёр не моделирует; он повторяет РАБОТУ адаптера —
// открытие и оператор замка строки личности, исполняемый и у пустой личности
// (`holdPersonForKey`), — и запоминает, чью строку транзакция держит.
func (f *fakeStore) PersonWriter(_ context.Context, userID domain.UserID) (humansession.Writer, error) {
	w, err := f.open("")
	if err != nil {
		return nil, err
	}
	if err := w.holdPersonForKey(userID); err != nil {
		return nil, err
	}
	return w, nil
}

// EnrollmentWriter — транзакция глагола, решающего по заведённому
// (kaname#770): строка личности замком сильнее писателя нескольких сессий.
// Замков дублёр не моделирует; он повторяет РАБОТУ адаптера — открытие и
// оператор замка строки личности — и запоминает, чью строку транзакция держит.
func (f *fakeStore) EnrollmentWriter(_ context.Context, userID domain.UserID) (humansession.Writer, error) {
	w, err := f.open(userID)
	if err != nil {
		return nil, err
	}
	if err := w.holdPerson(userID); err != nil {
		return nil, err
	}
	return w, nil
}

func (f *fakeStore) open(lockedFor domain.UserID) (*fakeWriter, error) {
	f.trip()
	if f.failsAt("writer") {
		return nil, errFakePort
	}
	w := &fakeWriter{store: f, lockedFor: lockedFor}
	f.mu.Lock()
	f.opened = append(f.opened, w)
	f.mu.Unlock()
	return w, nil
}

// fakeWriter — транзакция дублёра: записи копятся и применяются на Commit;
// Rollback их сбрасывает. Отказ по имени операции — на самой операции.
// Закрытая транзакция (зафиксирована либо откачена) откат базе не шлёт, как у
// адаптера.
type fakeWriter struct {
	store  *fakeStore
	ops    []func()
	closed bool
	// lockedFor — личность, чьей строкой транзакция открыта (`SessionSetWriter`);
	// пусто — открыта `Writer`.
	lockedFor domain.UserID
	// endedOthersOf — чьи записи сессии сняты `EndOtherSessions`, по вызову.
	endedOthersOf []domain.UserID
	// holds — личность, чью строку транзакция уже держит (у адаптера —
	// `humanSessionWriter.person`): строку другой личности транзакция не берёт.
	holds domain.UserID
	// sessionSet — строка держится замком писателя нескольких сессий, а не
	// только ключевым (у адаптера — `humanSessionWriter.sessionSet`): у
	// ключевого замка дверь снятия исполняет оператор подъёма, у сильного —
	// нет.
	sessionSet bool
}

// errFakeSecondPerson — вторая личность в транзакции, уже держащей строку
// первой: у адаптера отказ класса INTERNAL без обращения к базе.
func errFakeSecondPerson() error {
	return iamerr.Wrapf(iamerr.ErrInternal,
		"human session writer: the transaction already holds another person and cannot serialize on a second one")
}

// holdPerson — оператор замка строки личности, если транзакция её ещё не
// держит (`holdPersonForSessionSet`): пустая личность — оператор есть, отметки
// нет.
func (w *fakeWriter) holdPerson(userID domain.UserID) error {
	if w.holds != "" && w.holds != userID {
		return errFakeSecondPerson()
	}
	if w.sessionSet && w.holds == userID {
		return nil
	}
	w.store.trip()
	if userID != "" {
		w.holds, w.sessionSet = userID, true
	}
	return nil
}

// holdPersonForKey — оператор ключевого замка строки личности
// (`holdPersonForKey` адаптера): пустая личность — оператор есть, отметки нет.
func (w *fakeWriter) holdPersonForKey(userID domain.UserID) error {
	if w.holds != "" && w.holds != userID {
		return iamerr.Wrapf(iamerr.ErrInternal,
			"human session writer: the transaction already holds another person and cannot hold a second one")
	}
	w.store.trip()
	if userID != "" {
		w.holds = userID
	}
	return nil
}

func (w *fakeWriter) fail(op string) error {
	if w.store.failsAt(op) {
		return errFakePort
	}
	return nil
}

// failsAt — отказывает ли дублёр на точке op; точка отмечается спрошенной.
func (f *fakeStore) failsAt(op string) bool {
	f.touchedMu.Lock()
	if f.touched == nil {
		f.touched = map[string]bool{}
	}
	f.touched[op] = true
	f.touchedMu.Unlock()
	return f.failOn == op
}

// touchedPoints — спрошенные точки отказа с начала жизни дублёра (либо с
// последнего сброса).
func (f *fakeStore) touchedPoints() map[string]bool {
	f.touchedMu.Lock()
	defer f.touchedMu.Unlock()
	out := make(map[string]bool, len(f.touched))
	for k := range f.touched {
		out[k] = true
	}
	return out
}

// resetTouched — забыть спрошенные точки: прогон судится отдельно от подготовки.
func (f *fakeStore) resetTouched() {
	f.touchedMu.Lock()
	defer f.touchedMu.Unlock()
	f.touched = nil
}

func (w *fakeWriter) InsertSession(_ context.Context, s domain.HumanSession, digest domain.BearerDigest) error {
	if err := s.Validate(); err != nil {
		return errFakeArg(err.Error())
	}
	if digest == "" {
		return errFakeArg("Illegal argument human_session.bearer_digest: required")
	}
	w.store.trip()
	if err := w.fail("insert"); err != nil {
		return err
	}
	w.ops = append(w.ops, func() {
		w.store.inserted++
		w.store.rows[s.ID] = &fakeRow{s: s, digest: digest, seq: w.store.inserted}
	})
	return nil
}

func (w *fakeWriter) RememberFirstAuthentication(_ context.Context, userID domain.UserID, at time.Time) error {
	if userID == "" || at.IsZero() {
		return errFakeArg("Illegal argument first_authentication: user_id and moment required")
	}
	w.store.trip()
	if err := w.fail("remember"); err != nil {
		return err
	}
	w.ops = append(w.ops, func() {
		if cur, ok := w.store.first[userID]; !ok || at.Before(cur) {
			w.store.first[userID] = at
		}
	})
	return nil
}

func (w *fakeWriter) FirstAuthentication(_ context.Context, userID domain.UserID) (time.Time, bool, error) {
	w.store.trip()
	return w.store.firstAuthentication(userID)
}

// EndSession — снятие одной записи и, если снята, отзыв выданного в ней
// (`revokeFamiliesOfSessionsTx`, kaname#313): у адаптера это второй оператор.
func (w *fakeWriter) EndSession(_ context.Context, id domain.HumanSessionID, at time.Time, reason string) (bool, error) {
	w.store.trip()
	if err := w.fail("end"); err != nil {
		return false, err
	}
	r, ok := w.store.rows[id]
	if !ok || r.ended != nil {
		return false, nil
	}
	w.store.trip()
	w.ops = append(w.ops, func() { r.ended = &at; r.reason = reason })
	return true, nil
}

func (w *fakeWriter) EndOtherSessions(_ context.Context, userID domain.UserID, keep domain.HumanSessionID, at time.Time, reason string) (int, error) {
	// Работа — как у адаптера: строка личности, если транзакция её ещё не
	// держит (kaname#340), оператор снятия и, если снято хоть что-то, отзыв
	// выданного в снятых записях (kaname#313).
	if err := w.holdPerson(userID); err != nil {
		return 0, err
	}
	w.store.trip()
	w.endedOthersOf = append(w.endedOthersOf, userID)
	if err := w.fail("end-others"); err != nil {
		return 0, err
	}
	n := 0
	for id, r := range w.store.rows {
		if r.s.UserID == userID && id != keep && r.ended == nil {
			n++
			row := r
			w.ops = append(w.ops, func() { row.ended = &at; row.reason = reason })
		}
	}
	if n > 0 {
		w.store.trip()
	}
	return n, nil
}

// EndOwnSession — снятие ОДНОЙ живой записи личности (kaname#634): условие на
// субъекта, живость и срок — у оператора, как у адаптера; снята — второй
// оператор (отзыв выданного в ней).
func (w *fakeWriter) EndOwnSession(_ context.Context, userID domain.UserID, target domain.HumanSessionID, now time.Time, reason string) (bool, error) {
	if target == "" {
		return false, errFakeArg("Illegal argument human_session.id: required")
	}
	if err := w.holdPerson(userID); err != nil {
		return false, err
	}
	w.store.trip()
	if err := w.fail("end-own"); err != nil {
		return false, err
	}
	r, ok := w.store.rows[target]
	if !ok || r.s.UserID != userID || r.ended != nil || r.s.Expired(now) {
		return false, nil
	}
	w.store.trip()
	w.ops = append(w.ops, func() { r.ended = &now; r.reason = reason })
	return true, nil
}

// EndOtherLiveSessions — прочие ЖИВЫЕ записи личности, кроме keep (kaname#634);
// снятые идентификаторы — в порядке id.
func (w *fakeWriter) EndOtherLiveSessions(_ context.Context, userID domain.UserID, keep domain.HumanSessionID, now time.Time, reason string) ([]domain.HumanSessionID, error) {
	if err := w.holdPerson(userID); err != nil {
		return nil, err
	}
	w.store.trip()
	if err := w.fail("end-others-live"); err != nil {
		return nil, err
	}
	var ended []domain.HumanSessionID
	for id, r := range w.store.rows {
		if r.s.UserID == userID && id != keep && r.ended == nil && !r.s.Expired(now) {
			ended = append(ended, id)
			row := r
			w.ops = append(w.ops, func() { row.ended = &now; row.reason = reason })
		}
	}
	slices.Sort(ended)
	if len(ended) > 0 {
		w.store.trip()
	}
	return ended, nil
}

// SessionLive — жива ли запись личности на now (kaname#634): чтение после замка.
func (w *fakeWriter) SessionLive(_ context.Context, userID domain.UserID, id domain.HumanSessionID, now time.Time) (bool, error) {
	w.store.trip()
	if err := w.fail("live"); err != nil {
		return false, err
	}
	r, ok := w.store.rows[id]
	return ok && r.s.UserID == userID && r.ended == nil && !r.s.Expired(now), nil
}

func (w *fakeWriter) RotateBearer(_ context.Context, id domain.HumanSessionID, digest domain.BearerDigest, presentedAt time.Time) error {
	if digest == "" {
		return errFakeArg("Illegal argument human_session.bearer_digest: required")
	}
	w.store.trip()
	if err := w.fail("rotate"); err != nil {
		return err
	}
	r, ok := w.store.rows[id]
	if !ok || r.ended != nil {
		return iamerr.Wrapf(iamerr.ErrNotFound, "HumanSession %s not found", id)
	}
	w.ops = append(w.ops, func() { r.digest = digest; r.s.LastPresentedAt = presentedAt })
	return nil
}

// PresentInSession — предъявление способа внутри сессии (Ф12): множество,
// уровень, носитель и момент — одной записью на живой строке. Контракт
// адаптера исполняется ТЕМ ЖЕ правилом: условие на прежний уровень (кандидат
// ниже записанного запись не понижает — kaname#343), множество накапливается,
// ответ — то, что легло.
func (w *fakeWriter) PresentInSession(_ context.Context, id domain.HumanSessionID, methods []string, candidate string, digest domain.BearerDigest, presentedAt humansession.PresentationTime) (humansession.PresentedRecord, error) {
	if digest == "" {
		return humansession.PresentedRecord{}, errFakeArg("Illegal argument human_session.bearer_digest: required")
	}
	if len(methods) == 0 {
		return humansession.PresentedRecord{}, errFakeArg("Illegal argument human_session.presented_methods: required")
	}
	w.store.trip()
	if err := w.fail("present"); err != nil {
		return humansession.PresentedRecord{}, err
	}
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	r, ok := w.store.rows[id]
	if !ok || r.ended != nil {
		return humansession.PresentedRecord{}, iamerr.Wrapf(iamerr.ErrNotFound, "HumanSession %s not found", id)
	}
	merged := append([]string(nil), r.s.PresentedMethods...)
	for _, m := range methods {
		if !slices.Contains(merged, m) {
			merged = append(merged, m)
		}
	}
	level := r.s.AssuranceLevel
	if fakeLevelRank(candidate) > fakeLevelRank(level) {
		level = candidate
	}
	w.ops = append(w.ops, func() {
		if cur, ok := w.store.rows[id]; ok && cur.ended == nil {
			cur.s.PresentedMethods = merged
			cur.s.AssuranceLevel = level
			cur.s.LastPresentedAt = presentedAt.At
			switch presentedAt.TOTP {
			case humansession.ConfirmTOTPStepUp:
				cur.totpStepUpAt = presentedAt.At
			case humansession.ForgetTOTPTime:
				cur.totpStepUpAt = time.Time{}
			}
			cur.digest = digest
		}
	})
	return humansession.PresentedRecord{Methods: merged, Level: level}, nil
}

// fakeLevelRank — позиция ступени в перечне оси, как у оператора адаптера.
func fakeLevelRank(l string) int { return slices.Index([]string{"1", "2", "3"}, l) }

// AccessKeyEnrolled — строка ключа у личности (ось «заведено», Ф13).
func (w *fakeWriter) AccessKeyEnrolled(_ context.Context, userID domain.UserID) (bool, error) {
	if userID == "" {
		return false, errFakeArg("Illegal argument user_id: required")
	}
	w.store.trip()
	if err := w.fail("access-key-enrolled"); err != nil {
		return false, err
	}
	if w.store.keyListUnreadable {
		return false, errFakePort
	}
	return w.store.keys[userID], nil
}

func (w *fakeWriter) UpsertCutoff(_ context.Context, u domain.UserTokenRevocation, revokedBy domain.UserID) error {
	if err := u.Validate(); err != nil {
		return errFakeArg(err.Error())
	}
	// Две записи одной двери (`upsertSubjectCutoff`, kaname#313): строка
	// отсечки субъекта и отсечка выпущенного — два оператора.
	w.store.trip()
	if err := w.fail("cutoff"); err != nil {
		return err
	}
	w.store.trip()
	w.ops = append(w.ops, func() {
		cur, ok := w.store.cutoffs[u.UserID]
		if !ok || !u.RevokeBefore.Before(cur.at) {
			w.store.cutoffs[u.UserID] = fakeCutoff{at: u.RevokeBefore, reason: u.Reason, actor: revokedBy}
		}
	})
	return nil
}

// LockPersonForLogin — захват строки личности транзакцией выдачи входа
// (kaname#385, Р4) в той форме, в какой его объявляют пробы границы входа с
// принудительным выходом: отсечка отвечается из ТОГО ЖЕ состояния, которое
// пишет `UpsertCutoff` дублёра; строки личности нет — NOT_FOUND; отсечки нет —
// отдельный ответ, а не нулевой момент. Замков дублёр не моделирует (шапка
// `SessionSetWriter`); работа — оператор захвата и, если строка есть, оператор
// чтения отсечки.
func (w *fakeWriter) LockPersonForLogin(_ context.Context, userID domain.UserID) (time.Time, bool, error) {
	if userID == "" {
		return time.Time{}, false, errFakeArg("Illegal argument user_id: required")
	}
	w.store.trip()
	if err := w.fail("lock-person"); err != nil {
		return time.Time{}, false, err
	}
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	if _, ok := w.store.users[userID]; !ok {
		return time.Time{}, false, iamerr.Wrapf(iamerr.ErrNotFound, "User %s not found", userID)
	}
	// У адаптера захват отмечает личность транзакции (`person`): строку
	// ключа после него берёт `HoldAccessKeyForLogin`, без него — отказ.
	w.holds = userID
	w.store.trip()
	c, ok := w.store.cutoffs[userID]
	if !ok {
		return time.Time{}, false, nil
	}
	return c.at, true, nil
}

// HoldAccessKeyForLogin — строка ключа под замком выдачи входа (kaname#669):
// без захвата этой личности в той же транзакции — отказ без обхода базы, как у
// адаптера; строки нет либо она чужая — NOT_FOUND.
func (w *fakeWriter) HoldAccessKeyForLogin(_ context.Context, userID domain.UserID, keyID domain.AccessKeyID) error {
	switch {
	case userID == "":
		return errFakeArg("Illegal argument user_id: required")
	case keyID == "":
		return errFakeArg("Illegal argument access_key_id: required")
	case w.holds != userID:
		return iamerr.Wrapf(iamerr.ErrInternal,
			"human session writer: the access key is held only after the person row of the same transaction")
	}
	w.store.trip()
	if err := w.fail("hold-access-key"); err != nil {
		return err
	}
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	if owner, ok := w.store.accessKeyRows[keyID]; !ok || owner != userID {
		return iamerr.Wrapf(iamerr.ErrNotFound, "AccessKey %s not found", keyID)
	}
	return nil
}

func (w *fakeWriter) RewritePasswordVerifier(_ context.Context, user domain.UserID, expected, next domain.LoginVerifier) (bool, error) {
	if user == "" || expected.IsZero() || next.IsZero() {
		return false, errFakeArg("Illegal argument login_method: user, checked and replacing material required")
	}
	w.store.trip()
	if err := w.fail("replace"); err != nil {
		return false, err
	}
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	if !w.store.verifiers[user].SameMaterial(expected) {
		return false, nil
	}
	w.ops = append(w.ops, func() {
		if w.store.verifiers[user].SameMaterial(expected) {
			w.store.verifiers[user] = next
		}
	})
	return true, nil
}

func (w *fakeWriter) ReplaceLoginVerifier(_ context.Context, m domain.LoginMethod) (bool, error) {
	if err := m.Validate(); err != nil {
		return false, errFakeArg(err.Error())
	}
	w.store.trip()
	if err := w.fail("replace"); err != nil {
		return false, err
	}
	if _, ok := w.store.verifiers[m.UserID]; !ok {
		return false, nil
	}
	w.ops = append(w.ops, func() { w.store.verifiers[m.UserID] = m.Verifier })
	return true, nil
}

// EnrollLoginMethod — заведение строки «пароль» (A7 Р3): строка есть —
// enrolled=false, как нарушение ключа «человек, вид» у адаптера.
func (w *fakeWriter) EnrollLoginMethod(_ context.Context, m domain.LoginMethod) (bool, error) {
	if err := m.Validate(); err != nil {
		return false, errFakeArg(err.Error())
	}
	w.store.trip()
	if err := w.fail("enroll-method"); err != nil {
		return false, err
	}
	w.store.mu.Lock()
	_, exists := w.store.verifiers[m.UserID]
	w.store.mu.Unlock()
	if m.Kind != domain.LoginMethodPassword {
		return false, errFakeArg("Illegal argument login_method: the double enrolls only the password row")
	}
	if exists {
		return false, nil
	}
	w.ops = append(w.ops, func() { w.store.verifiers[m.UserID] = m.Verifier })
	return true, nil
}

// PutLoginVerifier — «заменить либо завести» одним оператором (Ф5-34), как у
// адаптера: вид — только пароль, отказ по имени "put-verifier".
func (w *fakeWriter) PutLoginVerifier(_ context.Context, m domain.LoginMethod) (bool, error) {
	if err := m.Validate(); err != nil {
		return false, errFakeArg(err.Error())
	}
	if m.Kind != domain.LoginMethodPassword || m.State != domain.LoginMethodStateActive {
		return false, errFakeArg("Illegal argument login_method: only an active password row is put by recovery")
	}
	w.store.trip()
	if err := w.fail("put-verifier"); err != nil {
		return false, err
	}
	_, exists := w.store.verifiers[m.UserID]
	w.ops = append(w.ops, func() { w.store.verifiers[m.UserID] = m.Verifier })
	return !exists, nil
}

// MarkEmailVerified — сверка адреса и отметка одним оператором, как у адаптера
// (`markEmailVerifiedSQL`): адрес не тот либо личности нет — marked=false;
// отказ по имени "mark-verified".
func (w *fakeWriter) MarkEmailVerified(_ context.Context, userID domain.UserID, email domain.Email, at time.Time) (bool, error) {
	if userID == "" || at.IsZero() {
		return false, errFakeArg("Illegal argument email_verified_at: user and moment required")
	}
	w.store.trip()
	if err := w.fail("mark-verified"); err != nil {
		return false, err
	}
	u, ok := w.store.users[userID]
	if !ok || humansession.AddressKey(string(u.Email)) != humansession.AddressKey(string(email)) {
		return false, nil
	}
	w.ops = append(w.ops, func() { w.store.verified[userID] = true })
	return true, nil
}

// CloseRecoveryPath — снятие отметки открытого пути одним оператором; отказ
// по имени "close-path".
func (w *fakeWriter) CloseRecoveryPath(_ context.Context, userID domain.UserID) error {
	if userID == "" {
		return errFakeArg("Illegal argument user_id: required")
	}
	w.store.trip()
	if err := w.fail("close-path"); err != nil {
		return err
	}
	w.ops = append(w.ops, func() { delete(w.store.openPath, userID) })
	return nil
}

// LoginMethod — то же чтение, что `fakeMethods.Get`, транзакцией дублёра;
// отказ по имени "login-method". Пустую личность и вид вне словаря адаптер
// отвергает аргументом, до базы (`getLoginMethod`).
func (w *fakeWriter) LoginMethod(ctx context.Context, userID domain.UserID, kind domain.LoginMethodKind) (domain.LoginMethod, error) {
	if userID == "" {
		return domain.LoginMethod{}, errFakeArg("Illegal argument login_method.user_id: required")
	}
	if err := kind.Validate(); err != nil {
		return domain.LoginMethod{}, errFakeArg(err.Error())
	}
	w.store.trip()
	if err := w.fail("login-method"); err != nil {
		return domain.LoginMethod{}, err
	}
	return fakeMethods{w.store}.Get(ctx, userID, kind)
}

func (w *fakeWriter) RecordFailure(_ context.Context, scope humansession.FailureScope, key string, at time.Time) error {
	if key == "" {
		return errFakeArg("Illegal argument login_failure.key: required")
	}
	w.store.trip()
	if err := w.fail("record-failure"); err != nil {
		return err
	}
	w.ops = append(w.ops, func() { w.store.failures = append(w.store.failures, fakeFailure{scope: scope, key: key, at: at}) })
	return nil
}

func (w *fakeWriter) ResetFailures(_ context.Context, scope humansession.FailureScope, key string) error {
	w.store.trip()
	if err := w.fail("reset-failures"); err != nil {
		return err
	}
	w.ops = append(w.ops, func() {
		kept := w.store.failures[:0]
		for _, x := range w.store.failures {
			if !(x.scope == scope && x.key == key) {
				kept = append(kept, x)
			}
		}
		w.store.failures = kept
	})
	return nil
}

func (w *fakeWriter) EmitAudit(_ context.Context, ev outboxtypes.AuditEvent) error {
	if ev.EventType == "" {
		// Адаптер: отказ записи события — без класса словаря, до базы.
		return errors.New("emit audit_outbox: event_type required")
	}
	w.store.trip()
	if err := w.fail("audit"); err != nil {
		return err
	}
	w.ops = append(w.ops, func() { w.store.audit = append(w.store.audit, ev) })
	return nil
}

// errFakeTxClosed — фиксация закрытой транзакции: у адаптера отказ без класса
// словаря и без обращения к базе.
var errFakeTxClosed = errors.New("fake store: tx is closed")

// Commit — фиксация закрывает транзакцию и при отказе: так закрывает её и
// соединение адаптера.
func (w *fakeWriter) Commit(context.Context) error {
	if w.closed {
		return errFakeTxClosed
	}
	w.store.trip()
	w.closed = true
	if err := w.fail("commit"); err != nil {
		return err
	}
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	for _, op := range w.ops {
		op()
	}
	return nil
}

// Rollback — у закрытой транзакции ничего не делает и базе ничего не шлёт.
func (w *fakeWriter) Rollback(context.Context) error {
	if w.closed {
		return nil
	}
	w.store.trip()
	w.closed = true
	w.ops = nil
	return nil
}

// --- второй фактор (Ф12): семантика операторов адаптера, не снисходительнее ---

func (w *fakeWriter) factorRow(userID domain.UserID, kind domain.LoginMethodKind) (*domain.LoginMethod, bool) {
	row, ok := w.store.factors[userID][kind]
	return row, ok
}

func (w *fakeWriter) putFactor(m domain.LoginMethod) {
	if w.store.factors[m.UserID] == nil {
		w.store.factors[m.UserID] = map[domain.LoginMethodKind]*domain.LoginMethod{}
	}
	row := m
	w.store.factors[m.UserID][m.Kind] = &row
}

func (w *fakeWriter) UpsertPendingTOTP(_ context.Context, m domain.LoginMethod) (bool, error) {
	if err := m.Validate(); err != nil {
		return false, errFakeArg(err.Error())
	}
	if m.Kind != domain.LoginMethodTOTP || m.State != domain.LoginMethodStatePending || m.CreatedAt.IsZero() {
		return false, errFakeArg("Illegal argument login_method: enrollment row must be a pending totp row with its moment")
	}
	w.store.trip()
	if err := w.fail("enroll"); err != nil {
		return false, err
	}
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	if row, ok := w.factorRow(m.UserID, domain.LoginMethodTOTP); ok && row.State == domain.LoginMethodStateActive {
		return false, nil
	}
	w.ops = append(w.ops, func() { w.putFactor(m) })
	return true, nil
}

func (w *fakeWriter) ActivateTOTP(_ context.Context, userID domain.UserID, pendingSince time.Time, step int64, at time.Time) (bool, error) {
	if userID == "" || pendingSince.IsZero() || at.IsZero() {
		return false, errFakeArg("Illegal argument login_method: user, enrollment moment and confirmation moment required")
	}
	w.store.trip()
	if err := w.fail("activate"); err != nil {
		return false, err
	}
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	row, ok := w.factorRow(userID, domain.LoginMethodTOTP)
	if !ok || row.State != domain.LoginMethodStatePending || !row.CreatedAt.Equal(pendingSince) {
		return false, nil
	}
	w.ops = append(w.ops, func() {
		if cur, ok := w.factorRow(userID, domain.LoginMethodTOTP); ok && cur.State == domain.LoginMethodStatePending && cur.CreatedAt.Equal(pendingSince) {
			cur.State, cur.AcceptedStep, cur.StepAccepted, cur.CreatedAt = domain.LoginMethodStateActive, step, true, at
		}
	})
	return true, nil
}

func (w *fakeWriter) ReplaceLookupSet(_ context.Context, m domain.LoginMethod) error {
	if err := m.Validate(); err != nil {
		return errFakeArg(err.Error())
	}
	if m.Kind != domain.LoginMethodLookupSecret || m.CreatedAt.IsZero() {
		return errFakeArg("Illegal argument login_method: lookup set row must be a lookup_secret row with its moment")
	}
	w.store.trip()
	if err := w.fail("replace-set"); err != nil {
		return err
	}
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	w.ops = append(w.ops, func() { w.putFactor(m) })
	return nil
}

func (w *fakeWriter) LockLookupSet(_ context.Context, userID domain.UserID) (domain.LoginMethod, bool, error) {
	if userID == "" {
		return domain.LoginMethod{}, false, errFakeArg("Illegal argument login_method.user_id: required")
	}
	w.store.trip()
	if err := w.fail("lock-set"); err != nil {
		return domain.LoginMethod{}, false, err
	}
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	row, ok := w.factorRow(userID, domain.LoginMethodLookupSecret)
	if !ok {
		return domain.LoginMethod{}, false, nil
	}
	return *row, true, nil
}

func (w *fakeWriter) ConsumeLookupElement(_ context.Context, userID domain.UserID, element string, at time.Time) (bool, error) {
	if userID == "" || element == "" || strings.ContainsRune(element, ',') {
		return false, errFakeArg("Illegal argument lookup element: required and without a separator")
	}
	if at.IsZero() {
		return false, errFakeArg("Illegal argument lookup element: moment of use required")
	}
	w.store.trip()
	if err := w.fail("consume"); err != nil {
		return false, err
	}
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	row, ok := w.factorRow(userID, domain.LoginMethodLookupSecret)
	if !ok || !strings.Contains(row.Verifier.Reveal(), ","+element+",") {
		return false, nil
	}
	w.ops = append(w.ops, func() {
		cur, ok := w.factorRow(userID, domain.LoginMethodLookupSecret)
		if !ok {
			return
		}
		v, err := domain.NewLoginVerifier(strings.Replace(cur.Verifier.Reveal(), ","+element+",", ",", 1))
		if err == nil {
			cur.Verifier = v
		}
		cur.LastUsedAt, cur.LastUsed = at, true
	})
	return true, nil
}

func (w *fakeWriter) RecordAcceptedStep(_ context.Context, userID domain.UserID, step int64, at time.Time) (bool, error) {
	if userID == "" {
		return false, errFakeArg("Illegal argument login_method.user_id: required")
	}
	if at.IsZero() {
		return false, errFakeArg("Illegal argument login_method: moment of use required")
	}
	w.store.trip()
	if err := w.fail("record-step"); err != nil {
		return false, err
	}
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	row, ok := w.factorRow(userID, domain.LoginMethodTOTP)
	if !ok || row.State != domain.LoginMethodStateActive || (row.StepAccepted && row.AcceptedStep >= step) {
		return false, nil
	}
	w.ops = append(w.ops, func() {
		if cur, ok := w.factorRow(userID, domain.LoginMethodTOTP); ok && cur.State == domain.LoginMethodStateActive && (!cur.StepAccepted || cur.AcceptedStep < step) {
			cur.AcceptedStep, cur.StepAccepted = step, true
			cur.LastUsedAt, cur.LastUsed = at, true
		}
	})
	return true, nil
}

// AdvanceSignCount — сдвиг счётчика ключа ЭТОЙ транзакцией (kaname#827):
// одним оператором, как адаптер; счётчика дублёр не ведёт, и ответ — «строка
// ключа есть». Строки нет — ноль строк, как у адаптера.
func (w *fakeWriter) AdvanceSignCount(_ context.Context, id domain.AccessKeyID, _, _ uint32, _ time.Time) (bool, error) {
	w.store.trip()
	if err := w.fail("advance-sign-count"); err != nil {
		return false, err
	}
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	_, ok := w.store.accessKeyRows[id]
	return ok, nil
}

func (w *fakeWriter) RemoveSecondFactor(_ context.Context, userID domain.UserID) (bool, error) {
	if userID == "" {
		return false, errFakeArg("Illegal argument login_method.user_id: required")
	}
	w.store.trip()
	if err := w.fail("remove-factor"); err != nil {
		return false, err
	}
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	row, ok := w.factorRow(userID, domain.LoginMethodTOTP)
	if !ok || row.State != domain.LoginMethodStateActive {
		return false, nil
	}
	w.ops = append(w.ops, func() {
		delete(w.store.factors[userID], domain.LoginMethodTOTP)
		delete(w.store.factors[userID], domain.LoginMethodLookupSecret)
	})
	return true, nil
}

// Дублёры соседних портов.

type fakeUsers struct{ store *fakeStore }

func (d fakeUsers) UserByEmail(_ context.Context, email domain.Email) (domain.User, error) {
	for _, u := range d.store.users {
		if humansession.AddressKey(string(u.Email)) == humansession.AddressKey(string(email)) {
			return u, nil
		}
	}
	return domain.User{}, iamerr.Wrapf(iamerr.ErrNotFound, "User with this email not found")
}

type fakeMethods struct{ store *fakeStore }

func (m fakeMethods) Create(_ context.Context, lm domain.LoginMethod) (domain.LoginMethod, error) {
	m.store.verifiers[lm.UserID] = lm.Verifier
	return lm, nil
}

func (m fakeMethods) Get(_ context.Context, userID domain.UserID, kind domain.LoginMethodKind) (domain.LoginMethod, error) {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	if kind != domain.LoginMethodPassword {
		if row, ok := m.store.factors[userID][kind]; ok {
			return *row, nil
		}
		return domain.LoginMethod{}, iamerr.Wrapf(iamerr.ErrNotFound, "Login method %s of user %s not found", kind, userID)
	}
	v, ok := m.store.verifiers[userID]
	if !ok {
		return domain.LoginMethod{}, iamerr.Wrapf(iamerr.ErrNotFound, "Login method %s of user %s not found", kind, userID)
	}
	return domain.LoginMethod{UserID: userID, Kind: kind, Verifier: v, State: domain.LoginMethodStateActive}, nil
}

func (m fakeMethods) MarkEmailVerified(_ context.Context, userID domain.UserID, _ domain.Email, _ time.Time) error {
	m.store.verified[userID] = true
	return nil
}

// AccessKeyEnrolled — порт `loginmethod.Store` (ось «заведено», Ф13).
func (m fakeMethods) AccessKeyEnrolled(_ context.Context, userID domain.UserID) (bool, error) {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	if m.store.keyListUnreadable {
		return false, errFakePort
	}
	return m.store.keys[userID], nil
}

func (m fakeMethods) EmailVerification(_ context.Context, userID domain.UserID) (time.Time, bool, error) {
	if m.store.verified[userID] {
		return time.Unix(1, 0), true, nil
	}
	return time.Time{}, false, nil
}

// countingObserver — приёмник, считающий клетки.
type countingObserver struct {
	mu     sync.Mutex
	login  map[humansession.LoginOutcome]int
	noSess map[humansession.NoSessionReason]int
	rate   map[humansession.FailureScope]int
	breach map[humansession.BreachCheckOutcome]int
	rewrit map[humansession.RewriteOutcome]int
	form   map[humansession.FormRefusal]int
	logout int
	// Восстановление доступа (Ф5).
	recoveryRequest    map[humansession.RecoveryRequestOutcome]int
	recoveryCompletion map[humansession.RecoveryCompletionOutcome]int
	// sourceUnknown — вопросов о частоте без адреса источника.
	sourceUnknown int
	// Второй фактор (Ф12): предъявления по способу × исходу, отказы по причине,
	// события.
	sfPresent  map[string]int
	sfRefusals map[humansession.SecondFactorRefusal]int
	sfEvents   map[humansession.SecondFactorEvent]int
	// Вход ключом (Ф13): исходы по причине.
	akLogin map[humansession.AccessKeyLoginOutcome]int
	// storeFailures — сбои хранилища у глаголов своих данных (kaname#691).
	storeFailures map[humansession.StoreFailureVerb]int
	// Ветвь ключа повышения (kaname#827): исходы и сигнал клонирования.
	akStepUp    map[humansession.AccessKeyLoginOutcome]int
	regressions int
}

func newCountingObserver() *countingObserver {
	return &countingObserver{
		login: map[humansession.LoginOutcome]int{}, noSess: map[humansession.NoSessionReason]int{},
		rate: map[humansession.FailureScope]int{}, breach: map[humansession.BreachCheckOutcome]int{},
		rewrit: map[humansession.RewriteOutcome]int{}, form: map[humansession.FormRefusal]int{},
		recoveryRequest:    map[humansession.RecoveryRequestOutcome]int{},
		recoveryCompletion: map[humansession.RecoveryCompletionOutcome]int{},
		sfPresent:          map[string]int{},
		sfRefusals:         map[humansession.SecondFactorRefusal]int{},
		sfEvents:           map[humansession.SecondFactorEvent]int{},
		akLogin:            map[humansession.AccessKeyLoginOutcome]int{},
		storeFailures:      map[humansession.StoreFailureVerb]int{},
		akStepUp:           map[humansession.AccessKeyLoginOutcome]int{},
	}
}

func (o *countingObserver) StepUpAccessKeyObserved(x humansession.AccessKeyLoginOutcome) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.akStepUp[x]++
}

func (o *countingObserver) SignCountRegressionObserved() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.regressions++
}

func (o *countingObserver) StoreFailureObserved(x humansession.StoreFailureVerb) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.storeFailures[x]++
}

func (o *countingObserver) SecondFactorPresentationObserved(m assurance.Method, x humansession.PresentationOutcome) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sfPresent[m.String()+"/"+string(x)]++
}
func (o *countingObserver) SecondFactorRefusalObserved(x humansession.SecondFactorRefusal) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sfRefusals[x]++
}
func (o *countingObserver) AccessKeyLoginObserved(x humansession.AccessKeyLoginOutcome) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.akLogin[x]++
}

func (o *countingObserver) SecondFactorEventObserved(x humansession.SecondFactorEvent) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sfEvents[x]++
}

func (o *countingObserver) LoginObserved(x humansession.LoginOutcome) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.login[x]++
}
func (o *countingObserver) NoSessionObserved(x humansession.NoSessionReason) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.noSess[x]++
}
func (o *countingObserver) FormRefusalObserved(x humansession.FormRefusal) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.form[x]++
}
func (o *countingObserver) SourceUnknownObserved() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sourceUnknown++
}
func (o *countingObserver) RateLimitObserved(x humansession.FailureScope) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.rate[x]++
}
func (o *countingObserver) BreachCheckObserved(x humansession.BreachCheckOutcome) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.breach[x]++
}
func (o *countingObserver) LogoutStoreFailureObserved() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.logout++
}
func (o *countingObserver) RewriteObserved(x humansession.RewriteOutcome) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.rewrit[x]++
}
