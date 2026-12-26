// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/handler/loginlanehttp"
	"github.com/PRO-Robotech/kaname/internal/keywrap"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	"github.com/PRO-Robotech/kaname/internal/passwordverify"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	"github.com/PRO-Robotech/kaname/internal/totpverify"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

const personalB4OldPassword = "correct-horse-battery-staple-9"
const personalB4NewPassword = "different-correct-horse-battery-7"
const personalB4Source = "192.0.2.84"

type personalB4Verb struct {
	loginlanehttp.Lane
	verify  *humansession.ConfirmVerificationUseCase
	recover *humansession.CompleteRecoveryUseCase
}

func (v personalB4Verb) ConfirmEmailVerification(ctx context.Context, in humansession.ConfirmVerificationInput) (humansession.ConfirmVerificationOutput, error) {
	return v.verify.Execute(ctx, in)
}
func (v personalB4Verb) CompleteRecovery(ctx context.Context, in humansession.CompleteRecoveryInput) (humansession.CompleteRecoveryOutput, error) {
	return v.recover.Execute(ctx, in)
}

type personalB4Input struct {
	user         domain.User
	started      registration.Output
	code, codeID string
	otherBearer  domain.SessionBearer
	recovery     bool
	hasher       *passwordverify.Hasher
	rule         *humansession.PasswordRule
}

func (f personalB4Input) table() string {
	if f.recovery {
		return "kaname.recovery_codes"
	}
	return "kaname.email_verification_codes"
}

func (f personalB4Input) handler(t *testing.T, r protocolRig, seat *kanamepg.Repository) http.Handler {
	t.Helper()
	p := personalBootstrapAdmission(t, r, seat)
	store := kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(p)
	sessions := kanamepg.NewHumanSessionRepo(r.runtime)
	verify, err := humansession.NewConfirmVerificationUseCase(humansession.VerificationDeps{
		RequirePreparedWrite: true,
		Logger:               slog.New(slog.DiscardHandler),
		Store:                admissionVerificationStore{sessions, store},
		Pace:                 admissionPace(),
	})
	require.NoError(t, err)
	recovery, err := kanamepg.NewRecoveryCompletionStore(r.runtime, userapp.ActivateInviteForLane)
	require.NoError(t, err)
	complete, err := humansession.NewCompleteRecoveryUseCase(humansession.CompleteRecoveryDeps{
		RequirePreparedWrite: true, Store: sessions, Completion: recovery.WithHumanAdmissionParticipant(p), Hasher: f.hasher, Rule: f.rule,
		Logger: slog.New(slog.DiscardHandler),
		Limits: humansession.Limits{AddressAttempts: 50, AddressWindow: time.Hour, SourceAttempts: 500, SourceWindow: time.Hour},
		TTL:    24 * time.Hour, CutoffClock: kanamepg.NewSharedClock(r.runtime),
	})
	require.NoError(t, err)
	modules, err := moduleidentity.Parse([]string{"kacho/kacho-api-gateway=edge"})
	require.NoError(t, err)
	h, err := loginlanehttp.New(loginlanehttp.Config{
		SessionTTL: 24 * time.Hour, TrustDomain: grpcsrv.NewTrustDomain("b4.test"),
		Modules: modules, Logger: slog.New(slog.DiscardHandler),
	}, personalB4Verb{verify: verify, recover: complete})
	require.NoError(t, err)
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		// The loopback test isolates the output transport. Supply the already
		// verified gateway identity at the handler boundary.
		q.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{
			URIs: []*url.URL{{Scheme: "spiffe", Host: "b4.test", Path: "/ns/kacho/sa/kacho-api-gateway"}},
		}}}}
		h.ServeHTTP(w, q)
	})
}

func (f personalB4Input) request(t *testing.T, ctx context.Context, base string, address domain.Email, bearer domain.SessionBearer) *http.Request {
	t.Helper()
	form, err := humansession.NewFormContext()
	require.NoError(t, err)
	kind := domain.FormVerifyEmailConfirm
	path := loginlanehttp.PathVerifyEmailConfirm
	body := map[string]string{"code": f.code}
	if f.recovery {
		kind, path = domain.FormRecoveryComplete, loginlanehttp.PathRecoveryComplete
		body["email"], body["newPassword"] = string(address), personalB4NewPassword
	}
	body["csrfToken"] = humansession.FormToken(form, kind)
	payload, err := json.Marshal(body)
	require.NoError(t, err)
	q, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(payload))
	require.NoError(t, err)
	q.Header.Set("Content-Type", "application/json")
	q.Header.Set(loginlanehttp.HeaderForwardedFor, personalB4Source)
	q.AddCookie(&http.Cookie{Name: loginlanehttp.CookieForm, Value: form})
	q.AddCookie(&http.Cookie{Name: loginlanehttp.CookieSession, Value: bearer.CookieValue()})
	return q
}

func preparePersonalB4(t *testing.T, r protocolRig, seat *kanamepg.Repository, user domain.User, recovery bool) personalB4Input {
	t.Helper()
	store := personalBootstrapRegistrationStore(t, r, seat)
	registrar, hasher, rule := admissionRegistrar(t, r, regStore{inner: store})
	out := startPersonalDeliveryInvite(t, r, registrar, user)
	f := personalB4Input{user: user, started: out, recovery: recovery, hasher: hasher, rule: rule}
	mail := invite_mail_outbox.EventVerificationSend
	if recovery {
		sessions := kanamepg.NewHumanSessionRepo(r.runtime)
		request, err := humansession.NewRequestRecoveryUseCase(humansession.RequestRecoveryDeps{
			Store: sessions, CodeTTL: 30 * time.Minute, Dispatcher: humansession.SyncDispatcher{},
			Sources: sessions, SourcePace: humansession.SourcePace{Limit: 10000, Window: time.Hour},
			MailLimit: outboxtypes.InviteMailRateLimit{MaxPerWindow: 20, Window: time.Hour},
		})
		require.NoError(t, err)
		require.NoError(t, request.Execute(r.ctx, humansession.RequestRecoveryInput{Email: string(user.Email)}))
		mail = invite_mail_outbox.EventRecoverySend
	}
	f.code = admissionLetter(t, r, user.ID, mail)
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT id FROM "+f.table()+" WHERE user_id=$1 AND consumed_at IS NULL", user.ID).Scan(&f.codeID))
	f.otherBearer = personalB4AdditionalSession(t, r, out.View.Session)
	return f
}

func personalB4AdditionalSession(t *testing.T, r protocolRig, template domain.HumanSession) domain.SessionBearer {
	t.Helper()
	session := template
	session.ID = domain.HumanSessionID(ids.NewID("hss"))
	bearer, err := domain.NewSessionBearer()
	require.NoError(t, err)
	writer, err := kanamepg.NewHumanSessionRepo(r.runtime).Writer(r.ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(context.WithoutCancel(r.ctx)) }()
	require.NoError(t, writer.InsertSession(r.ctx, session, bearer.Digest()))
	require.NoError(t, writer.Commit(r.ctx))
	return bearer
}

type personalB4CommitState struct {
	pid     uint32
	effects bool
	err     error
}

type personalB4Trace struct {
	mode         string
	input        personalB4Input
	entered      chan personalB4CommitState
	release      chan struct{}
	read, lost   chan struct{}
	armed        atomic.Bool
	commits      atomic.Int32
	dialFault    atomic.Bool
	finished     chan pgx.TraceQueryEndData
	clockError   *pgconn.PgError
	clockEntered chan personalB4ClockState
	clockRelease chan struct{}
	ctx          context.Context
}

type personalB4CommitKey struct{}
type personalB4ClockKey struct{}

func (f *personalB4Trace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if (f.mode == "invite-expired" || f.clockEntered != nil) &&
		strings.Contains(q.SQL, "kaname.authority_personal_bootstrap_clock_v1(") {
		if f.clockEntered != nil {
			f.holdClock(ctx, conn)
		}
		return context.WithValue(ctx, personalB4ClockKey{}, true)
	}
	if !f.armed.Load() || !strings.EqualFold(q.SQL, "commit") {
		return ctx
	}
	f.commits.Add(1)
	state := personalB4CommitState{pid: conn.PgConn().PID()}
	state.err = conn.QueryRow(ctx, `SELECT
		EXISTS(SELECT FROM kaname.users WHERE id=$1 AND invite_status='ACTIVE' AND email_verified_at IS NOT NULL)
		AND EXISTS(SELECT FROM `+f.input.table()+` WHERE id=$2 AND consumed_at IS NOT NULL)
		AND EXISTS(SELECT FROM kaname.accounts WHERE owner_user_id=$1)
		AND (SELECT count(*) FROM kaname.audit_outbox WHERE
		    (event_type=$3 AND event_payload->>'user_id'=$1)
		    OR (event_type='iam.user.updated' AND event_payload->>'resource_id'=$1 AND event_payload->>'actor'=$1)
		    OR (event_type='iam.access_binding.granted' AND event_payload->>'subject_id'=$1 AND event_payload->>'actor'=$1))=3`,
		f.input.user.ID, f.input.codeID, f.input.auditKind()).Scan(&state.effects)
	f.entered <- state
	select {
	case <-f.release:
	case <-ctx.Done():
	}
	if f.mode == "late-commit-refusal" {
		// The duplicate rows are legal until the real COMMIT. Keep the test
		// constraint off the signed tables and out of every other session.
		_, err := conn.PgConn().Exec(ctx, `CREATE TEMP TABLE b4_deferred(checkpoint int UNIQUE DEFERRABLE INITIALLY DEFERRED) ON COMMIT DROP;
			INSERT INTO b4_deferred VALUES (1),(1)`).ReadAll()
		if err != nil {
			f.finished <- pgx.TraceQueryEndData{Err: err}
		}
	}
	if f.mode == "commit-reply-lost" {
		f.dialFault.Store(true)
	}
	return context.WithValue(ctx, personalB4CommitKey{}, true)
}

func (f *personalB4Trace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	if ctx.Value(personalB4CommitKey{}) != nil {
		f.finished <- q
	}
	if ctx.Value(personalB4ClockKey{}) != nil {
		errors.As(q.Err, &f.clockError)
	}
}

// The first read after sending COMMIT is stopped before reading any bytes.
// A second PostgreSQL connection proves the committed effect before the
// fault closes the original socket in place of the missing server reply.
type personalB4Conn struct {
	net.Conn
	fault *personalB4Trace
}

func (c personalB4Conn) Read(p []byte) (int, error) {
	f := c.fault
	if !f.dialFault.CompareAndSwap(true, false) {
		return c.Conn.Read(p)
	}
	close(f.read)
	select {
	case <-f.lost:
	case <-f.ctx.Done():
	}
	_ = c.Conn.Close()
	return 0, io.ErrUnexpectedEOF
}

func (f personalB4Input) auditKind() string {
	if f.recovery {
		return humansession.AuditRecoveryCompleted
	}
	return humansession.AuditEmailVerified
}

func personalB4Runtime(t *testing.T, r protocolRig, trace *personalB4Trace) protocolRig {
	t.Helper()
	cfg := r.runtime.Config()
	cfg.MaxConns = 1
	if trace != nil {
		cfg.ConnConfig.Tracer = trace
		dial := cfg.ConnConfig.DialFunc
		cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return personalB4Conn{Conn: conn, fault: trace}, nil
		}
	}
	pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	r.runtime, r.repo = pool, kanamepg.New(pool, nil)
	return r
}

type personalB4Case struct {
	name     string
	recovery bool
	user     domain.User
}

func TestEnrolledPersonalBootstrapCommitOutcomes(t *testing.T) {
	var cases []personalB4Case
	for _, recovery := range []bool{false, true} {
		for _, name := range []string{"cancel-after-local-effects", "late-commit-refusal", "commit-reply-lost", "client-reply-lost",
			"invite-expired", "code-expired", "address-changed", "other-person", "invite-expires-at-clock", "code-expires-at-clock", "same-expiry-at-clock", "both-expired-at-clock"} {
			cases = append(cases, personalB4Case{name: name, recovery: recovery})
		}
	}
	var unrelated domain.User
	stage := migrationStage{source: migrations.FS, version: 20261227063000}
	w, seat, seatPool := personalBootstrapTestRig(t, "active", false, func(r protocolRig, owner *kanamepg.Repository) {
		inviter := bindingPublicOwner(t, r)
		writer, err := owner.Writer(r.ctx)
		require.NoError(t, err)
		defer policyFixtureRollback(writer)
		for i := range cases {
			cases[i].user = seedPersonalDeliveryInvite(t, r.ctx, writer, r.a, inviter)
		}
		var foreignInviter string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, r.b).Scan(&foreignInviter))
		unrelated = seedPersonalDeliveryInvite(t, r.ctx, writer, r.b, foreignInviter)
		require.NoError(t, writer.Commit(r.ctx))
	}, stage)
	fixtureBase := context.WithoutCancel(w.ctx)
	w.r = bindingFunctionalRequestRig(t, w.r, fixtureBase)
	w.ctx = w.r.ctx
	historicalMigrationProvider(t, w.r, stage)
	var version int
	require.NoError(t, w.r.runtime.QueryRow(w.ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version))
	require.Equal(t, 16, version/10000)
	foreign := w.r
	foreign.a = w.r.b
	foreignAudit := auditEvent(t, foreign, 984)
	store := personalBootstrapRegistrationStore(t, w.r, seat)
	registrar, _, _ := admissionRegistrar(t, w.r, regStore{inner: store})
	other := startPersonalDeliveryInvite(t, w.r, registrar, unrelated)
	foreignWork := personalB4UnrelatedWork(t, w.r, foreignAudit, unrelated.ID)

	for _, tc := range cases {
		lane := "verification/"
		if tc.recovery {
			lane = "recovery/"
		}
		t.Run(lane+tc.name, func(t *testing.T) {
			r := bindingFunctionalRequestRig(t, w.r, fixtureBase)
			runPersonalB4(t, r, seat, tc, other)
			require.True(t, foreignWork == personalB4UnrelatedWork(t, r, foreignAudit, unrelated.ID),
				"another subject's audit and mail must retain their original identifiers, payload and delivery state")
			authorityWaitReleased(t, seatPool)
		})
	}
}

func runPersonalB4(t *testing.T, base protocolRig, seat *kanamepg.Repository, tc personalB4Case, other registration.Output) {
	t.Helper()
	observer := personalB4Runtime(t, base, nil)
	world := sevenCRUDPublicWorld{r: observer, ctx: observer.ctx}
	f := preparePersonalB4(t, observer, seat, tc.user, tc.recovery)
	replay := f.handler(t, observer, seat)
	switch tc.name {
	case "invite-expires-at-clock", "code-expires-at-clock", "same-expiry-at-clock", "both-expired-at-clock":
		personalB4CrossExpiry(t, world, seat, f, tc.name)
		return
	case "invite-expired", "code-expired", "address-changed", "other-person":
		var trace *personalB4Trace
		probe := replay
		if tc.name == "invite-expired" {
			trace = &personalB4Trace{mode: tc.name}
			probe = f.handler(t, personalB4Runtime(t, base, trace), seat)
		}
		personalB4Negative(t, world, probe, f, tc.name, other, trace)
		return
	}
	ctx, cancel := context.WithTimeout(base.ctx, 15*time.Second)
	defer cancel()
	trace := &personalB4Trace{
		mode: tc.name, input: f, ctx: ctx,
		entered: make(chan personalB4CommitState, 3), finished: make(chan pgx.TraceQueryEndData, 4),
		release: make(chan struct{}), read: make(chan struct{}), lost: make(chan struct{}),
	}
	writer := personalB4Runtime(t, base, trace)
	handler := f.handler(t, writer, seat)
	before := personalB4Snapshot(t, world)
	queued := countRegistrationBindingWork(t, observer.ctx, observer.admin)
	mail := personalB4Mail(t, observer, f.user.ID)
	original := personalB4Session(t, world.r, f.started.Bearer)
	address := f.user.Email

	served := make(chan *httptest.ResponseRecorder, 1)
	client := make(chan error, 1)
	if tc.name == "client-reply-lost" {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			reply := httptest.NewRecorder()
			handler.ServeHTTP(reply, q)
			served <- reply
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		}))
		defer server.Close()
		q := f.request(t, ctx, server.URL, address, f.started.Bearer)
		trace.armed.Store(true)
		go func() {
			reply, err := server.Client().Do(q)
			if reply != nil {
				_ = reply.Body.Close()
			}
			client <- err
		}()
	} else {
		q := f.request(t, ctx, "http://b4.test", address, f.started.Bearer)
		trace.armed.Store(true)
		go func() {
			reply := httptest.NewRecorder()
			handler.ServeHTTP(reply, q)
			served <- reply
		}()
	}
	var local personalB4CommitState
	select {
	case local = <-trace.entered:
	case early := <-served:
		t.Fatalf("handler returned HTTP %d before the target COMMIT", early.Code)
	case <-ctx.Done():
		t.Fatal("handler did not reach the target COMMIT")
	}
	require.NoError(t, local.err)
	require.True(t, local.effects)
	requirePersonalDeliveryLock(t, base, local.pid, "audit_outbox", "RowExclusiveLock")
	requirePersonalDeliveryLock(t, base, local.pid, "invite_mail_outbox", "RowExclusiveLock")
	requirePersonalB4Frontier(t, base, local.pid)
	require.True(t, before == personalB4Snapshot(t, world), "local changes must be invisible before COMMIT")

	if tc.name == "cancel-after-local-effects" {
		cancel()
	}
	close(trace.release)
	var settled personalB4Effect
	if tc.name == "commit-reply-lost" {
		select {
		case <-trace.read:
		case <-ctx.Done():
			t.Fatal("the transport did not reach the PostgreSQL COMMIT reply")
		}
		require.Eventually(t, func() bool {
			var committed bool
			return observer.admin.QueryRow(ctx, "SELECT consumed_at IS NOT NULL FROM "+f.table()+" WHERE id=$1", f.codeID).Scan(&committed) == nil && committed
		}, 5*time.Second, 10*time.Millisecond, "a separate connection must positively see this code's COMMIT before the reply is lost")
		settled = requirePersonalB4Committed(t, world, f, original)
		close(trace.lost)
	}
	var reply *httptest.ResponseRecorder
	select {
	case reply = <-served:
	case <-base.ctx.Done():
		t.Fatal("handler did not return from the injected fault")
	case <-time.After(10 * time.Second):
		t.Fatal("handler did not return its result")
	}
	var commit pgx.TraceQueryEndData
	select {
	case commit = <-trace.finished:
	case <-time.After(5 * time.Second):
		t.Fatal("the target COMMIT had no traced result")
	}
	require.EqualValues(t, 1, trace.commits.Load(), "one execution must not repeat the application")
	failure := tc.name == "cancel-after-local-effects" || tc.name == "late-commit-refusal"
	if failure {
		if tc.name == "late-commit-refusal" {
			requireAccessDefinitionSQLState(t, commit.Err, "23505")
		} else {
			require.Error(t, commit.Err)
		}
		personalB4Refusal(t, reply, f.code, http.StatusServiceUnavailable, humansession.TextRequestNotPerformed)
		require.True(t, before == personalB4Snapshot(t, world), "no local effect may survive the unsuccessful COMMIT")
		// This is a new request following independent proof of the rollback.
		reply = personalB4Serve(t, observer.ctx, replay, f, address, f.started.Bearer)
		require.Equal(t, http.StatusOK, reply.Code)
		settled = requirePersonalB4Committed(t, world, f, original)
		requirePersonalB4IssuedCookie(t, observer, f, settled, reply)
	} else if tc.name == "commit-reply-lost" {
		require.Error(t, commit.Err)
		personalB4Refusal(t, reply, f.code, http.StatusServiceUnavailable, humansession.TextRequestNotPerformed)
		require.True(t, settled == requirePersonalB4Committed(t, world, f, original), "withheld COMMIT reply cannot alter the fixed result")
	} else {
		require.NoError(t, commit.Err)
		require.Equal(t, "COMMIT", commit.CommandTag.String())
		require.Equal(t, http.StatusOK, reply.Code)
		select {
		case err := <-client:
			require.True(t, errors.Is(err, io.EOF), "the client must lose the HTTP response after the handler's success")
		case <-ctx.Done():
			t.Fatal("client did not observe the lost response")
		}
		settled = requirePersonalB4Committed(t, world, f, original)
		requirePersonalB4IssuedCookie(t, observer, f, settled, reply)
	}
	require.True(t, mail == personalB4Mail(t, observer, f.user.ID), "activation neither creates nor acknowledges mail")
	require.Equal(t, queued+1, countRegistrationBindingWork(t, observer.ctx, observer.admin))
	committed := personalB4Snapshot(t, world)
	attempts := personalB4Failures(t, observer, address, f.user.ID)
	reply = personalB4Serve(t, observer.ctx, replay, f, address, f.started.Bearer)
	personalB4Refusal(t, reply, f.code, http.StatusUnauthorized, f.badCodeText())
	require.True(t, committed == personalB4Snapshot(t, world), "a request to another replica with the original input must not reapply it")
	after := personalB4Failures(t, observer, address, f.user.ID)
	var charge [3]int
	if f.recovery {
		charge = [3]int{1, 1, 0}
	}
	require.Equal(t, charge, [3]int{after[0] - attempts[0], after[1] - attempts[1], after[2] - attempts[2]})
	personalB4Login(t, observer, f, settled)

	// Complete the original obligation on a different pool after the replay.
	// The worker cannot rely on the original HTTP response or process.
	peer := registrationBindingWorkPeer(t, base, "gen1-enrolled")
	binding := domain.AccessBindingID(settled.binding)
	actor, project := "user:"+string(f.user.ID), "project:"+settled.project
	startRegistrationBindingWorker(t, peer.ctx, peer.runtime, bindingStageEngine(t, peer, nil),
		kanamepg.NewReconcileAdapter(peer.runtime, rolePolicyCatalog(t, peer)), "invitation-peer")
	waitForRegistrationBindingWork(t, observer.ctx, observer.runtime, binding, "invitation-peer")
	for _, relation := range []string{"v_get", "admin"} {
		require.True(t, ledgerHasTuple(t, observer.ctx, observer.runtime, binding, actor, relation, project))
	}
	require.Equal(t, queued+1, countRegistrationBindingWork(t, observer.ctx, observer.admin))
	authorityWaitReleased(t, writer.runtime)
	authorityWaitReleased(t, observer.runtime)
}

func personalB4Serve(t *testing.T, ctx context.Context, h http.Handler, f personalB4Input, address domain.Email, bearer domain.SessionBearer) *httptest.ResponseRecorder {
	t.Helper()
	reply := httptest.NewRecorder()
	h.ServeHTTP(reply, f.request(t, ctx, "http://b4.test", address, bearer))
	return reply
}

func personalB4Refusal(t *testing.T, r *httptest.ResponseRecorder, code string, httpStatus int, message string) {
	t.Helper()
	require.Equal(t, httpStatus, r.Code)
	require.Empty(t, r.Header().Values("Set-Cookie"))
	var refusal struct {
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &refusal))
	require.True(t, refusal.Message == message, "unexpected public refusal message")
	body := r.Body.String()
	require.True(t, !strings.Contains(body, code) && !strings.Contains(body, "SQLSTATE") &&
		!strings.Contains(body, "b4_deferred") && !strings.Contains(body, "bearer"), "refusal disclosed internal or one-time material")
}

func (f personalB4Input) badCodeText() string {
	if f.recovery {
		return humansession.TextAccessNotRestored
	}
	return humansession.TextAuthenticationFailed
}

// Only the two delivery queues change their reservation mode. Check the
// original decision inputs against the actual locks of the stopped writer.
func requirePersonalB4Frontier(t *testing.T, r protocolRig, pid uint32) {
	t.Helper()
	required := strings.Fields(`
		access_binding_emitted_tuples access_binding_subjects access_binding_target_members
		access_bindings access_key_challenges account_admission_rate_limits accounts
		authority_binding_epoch authority_policy_carrier_pending authority_policy_epoch
		authority_role_access_label_rule catalog_module catalog_resource catalog_verb
		cluster_admin_grants clusters email_verification_codes fga_outbox grant_delegations
		group_members groups human_first_authentications human_sessions identity_admission_windows
		identity_journal invite_mail_windows issued_account_ids issued_user_ids login_failures
		memberships minted_token_revocations object_project_binding own_ceilings
		producer_source_receipt project_resource_quotas projects public_read_publication
		recovery_codes recovery_completions registration_account_writer_assignment
		registration_account_writer_switch registration_legacy_cluster_writer_identity relation_fact
		resource_journal resource_mirror resource_parent_edge resource_reconcile_outbox
		resource_registration_pointer resource_registration_retirement resource_registration_scope
		role_bind_role_rule role_create_binding_rule role_rule_ref role_rule_selectors
		role_selector_verbs_pending role_verb roles service_accounts subject_change_outbox
		user_access_keys user_login_methods user_oauth_clients users
	`)
	var missing []string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT ARRAY(
		SELECT name FROM unnest($2::text[]) AS x(name)
		WHERE NOT EXISTS (SELECT FROM pg_catalog.pg_locks l
			WHERE l.pid=$1 AND l.locktype='relation' AND l.granted AND l.mode='ExclusiveLock'
			AND l.relation=('kaname.' || name)::regclass)
		ORDER BY name)`, int32(pid), required).Scan(&missing))
	require.Empty(t, missing, "authority inputs must remain protected through COMMIT")
	requirePersonalDeliveryLock(t, r, pid, "resource_scope_edge", "AccessShareLock")
}

func personalB4Snapshot(t *testing.T, w sevenCRUDPublicWorld) [3]string {
	t.Helper()
	state := accountCreationGrantSnapshot(t, w)
	var human string
	require.NoError(t, w.r.admin.QueryRow(w.ctx, `SELECT md5(jsonb_build_array(
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY binding_id) FROM kaname.binding_reconcile_work t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM kaname.human_sessions t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY user_id) FROM kaname.human_first_authentications t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY user_id,kind) FROM kaname.user_login_methods t),
		(SELECT jsonb_agg(to_jsonb(t)-'attempts' ORDER BY id) FROM kaname.email_verification_codes t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM kaname.recovery_codes t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY recovery_jti) FROM kaname.recovery_completions t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY user_id) FROM kaname.user_token_revocations t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM kaname.invite_mail_outbox t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM kaname.invite_mail_delivery t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM kaname.audit_delivery t),
		(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM kaname.invite_mail_windows t))::text)`).Scan(&human))
	return [3]string{state[0], state[1], human}
}

type personalB4SessionRow struct {
	id, version string
	digest      domain.BearerDigest
	at          time.Time
}

func personalB4Session(t *testing.T, r protocolRig, bearer domain.SessionBearer) personalB4SessionRow {
	t.Helper()
	var row personalB4SessionRow
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT id,xmin::text,bearer_digest,authenticated_at
		FROM ONLY kaname.human_sessions WHERE bearer_digest=$1`, bearer.Digest()).Scan(&row.id, &row.version, &row.digest, &row.at))
	return row
}

type personalB4Effect struct {
	account, project, binding, audits string
	session                           personalB4SessionRow
	cutoff                            time.Time
}

func requirePersonalB4Committed(t *testing.T, w sevenCRUDPublicWorld, f personalB4Input, original personalB4SessionRow) personalB4Effect {
	t.Helper()
	r := w.r
	var effect personalB4Effect
	audits := requirePersonalDeliveryPendingAudits(t, w, f.user.ID, f.auditKind())
	requirePersonalDeliveryActivation(t, w, f.user.ID, string(f.user.InvitedBy))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM `+f.table()+` WHERE id=$1 AND user_id=$2 AND consumed_at IS NOT NULL`, f.codeID, f.user.ID))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.users WHERE id=$1 AND account_id=$2 AND invite_status='ACTIVE'`, f.user.ID, f.user.AccountID))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.memberships WHERE user_id=$1 AND account_id=$2 AND state='ACTIVE'`, f.user.ID, f.user.AccountID))
	require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.memberships WHERE user_id=$1 AND account_id=$2`, f.user.ID, r.b))
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT a.id,p.id,b.id
		FROM kaname.accounts a JOIN kaname.projects p ON p.account_id=a.id
		JOIN kaname.access_bindings b ON b.resource_id=a.id AND b.resource_type='account' AND b.subject_id=$1
		WHERE a.owner_user_id=$1 AND b.role_id=$2`, f.user.ID, domain.OwnerRoleID).Scan(&effect.account, &effect.project, &effect.binding))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.human_sessions WHERE user_id=$1 AND ended_at IS NULL`, f.user.ID))
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT id,xmin::text,bearer_digest,authenticated_at
		FROM ONLY kaname.human_sessions WHERE user_id=$1 AND ended_at IS NULL`, f.user.ID).Scan(
		&effect.session.id, &effect.session.version, &effect.session.digest, &effect.session.at))
	require.True(t, effect.session.digest != original.digest)
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT string_agg(id,',' ORDER BY id) FROM kaname.audit_outbox WHERE id=ANY($1::text[])`, audits).Scan(&effect.audits))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_outbox WHERE id=ANY($1::text[])
		AND event_type='iam.user.updated' AND tenant_account_id=$2 AND event_payload->>'actor'=$3
		AND event_payload->>'resource_id'=$3 AND event_payload->>'account_id'=$2`, audits, f.user.AccountID, f.user.ID))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_outbox WHERE id=ANY($1::text[])
		AND event_type='iam.access_binding.granted' AND tenant_account_id=$2 AND event_payload->>'actor'=$3
		AND event_payload->>'subject_id'=$3 AND event_payload->>'resource_id'=$2 AND event_payload->>'binding_id'=$4`, audits, effect.account, f.user.ID, effect.binding))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_outbox WHERE id=ANY($1::text[])
		AND event_type=$2 AND tenant_account_id=$3 AND event_payload->>'user_id'=$4 AND event_payload->>'session_id'=$5`,
		audits, f.auditKind(), f.user.AccountID, f.user.ID, effect.session.id))
	if f.recovery {
		require.NotEqual(t, original.id, effect.session.id)
		require.Equal(t, 2, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.human_sessions WHERE user_id=$1 AND ended_at IS NOT NULL`, f.user.ID))
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.recovery_completions WHERE user_id=$1 AND recovery_jti=$2`, f.user.ID, f.codeID))
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_outbox WHERE id=ANY($1::text[])
			AND event_type=$2 AND event_payload->>'recovery_jti'=$3 AND event_payload->>'actor'='self'
			AND event_payload->>'session_issued'='true'`, audits, f.auditKind(), f.codeID))
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT revoke_before FROM kaname.user_token_revocations WHERE user_id=$1`, f.user.ID).Scan(&effect.cutoff))
		require.True(t, effect.session.at.Equal(effect.cutoff.Add(time.Microsecond)), "recovery issues the only session after its cutoff")
	} else {
		require.Equal(t, original.id, effect.session.id)
		require.NotEqual(t, original.version, effect.session.version)
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.human_sessions WHERE user_id=$1 AND ended_at IS NOT NULL`, f.user.ID))
	}
	repo := kanamepg.NewHumanSessionRepo(r.runtime)
	for _, bearer := range []domain.SessionBearer{f.started.Bearer, f.otherBearer} {
		_, reason, err := repo.Resolve(r.ctx, bearer.Digest(), time.Now())
		require.NoError(t, err)
		require.NotEqual(t, humansession.SessionFound, reason)
	}
	return effect
}

func requirePersonalB4IssuedCookie(t *testing.T, r protocolRig, f personalB4Input, effect personalB4Effect, reply *httptest.ResponseRecorder) {
	t.Helper()
	var bearer domain.SessionBearer
	for _, cookie := range reply.Result().Cookies() {
		if cookie.Name == loginlanehttp.CookieSession {
			bearer = domain.PresentedSessionBearer(cookie.Value)
		}
	}
	require.False(t, bearer.IsZero())
	require.True(t, bearer.Digest() == effect.session.digest)
	resolved, reason, err := kanamepg.NewHumanSessionRepo(r.runtime).Resolve(r.ctx, bearer.Digest(), time.Now())
	require.NoError(t, err)
	require.Equal(t, humansession.SessionFound, reason)
	require.True(t, resolved.EmailVerified && resolved.User.ID == f.user.ID && string(resolved.Session.ID) == effect.session.id)
}

func personalB4Login(t *testing.T, r protocolRig, f personalB4Input, effect personalB4Effect) {
	t.Helper()
	verifier, err := passwordverify.New(1, censusVerifyObserver{})
	require.NoError(t, err)
	decoy, err := f.hasher.Hash("synthetic-unused-password-89")
	require.NoError(t, err)
	require.NoError(t, verifier.SetDecoy(decoy))
	envelope, err := passwordverify.NewEnvelope(verifier, passwordverify.NopEnvelopeObserver{}, passwordverify.WallClockCostMeter)
	require.NoError(t, err)
	wrapper, err := keywrap.New(bytes.Repeat([]byte{0x84}, keywrap.KeySize))
	require.NoError(t, err)
	totp, err := totpverify.New(wrapper)
	require.NoError(t, err)
	login, err := humansession.NewLoginUseCase(humansession.LoginDeps{
		Store: kanamepg.NewHumanSessionRepo(r.runtime), Users: kanamepg.NewUserDirectory(r.repo), Methods: kanamepg.NewLoginMethodRepo(r.runtime),
		Verifier: verifier, Hasher: f.hasher, Envelope: envelope, TOTP: totp, Sets: verifier,
		Limits: humansession.Limits{AddressAttempts: 50, AddressWindow: time.Hour, SourceAttempts: 500, SourceWindow: time.Hour},
		TTL:    24 * time.Hour, CutoffClock: kanamepg.NewSharedClock(r.runtime),
	})
	require.NoError(t, err)
	input := humansession.LoginInput{Email: string(f.user.Email), Password: personalB4OldPassword, Source: personalB4Source}
	if f.recovery {
		out, err := login.Execute(r.ctx, input)
		require.ErrorIs(t, err, humansession.ErrAuthenticationFailed)
		require.True(t, out.Bearer.IsZero())
		input.Password = personalB4NewPassword
	}
	out, err := login.Execute(r.ctx, input)
	require.NoError(t, err)
	require.True(t, out.View.EmailVerified && out.View.User.ID == f.user.ID && !out.Bearer.IsZero())
	require.NotEqual(t, effect.session.id, string(out.View.Session.ID))
	require.True(t, out.View.Session.AuthenticatedAt.After(effect.cutoff))
}

func personalB4Negative(t *testing.T, w sevenCRUDPublicWorld, h http.Handler, f personalB4Input, mode string, other registration.Output, trace *personalB4Trace) {
	t.Helper()
	r := w.r
	address, bearer := f.user.Email, f.started.Bearer
	codeOwner := f.user.ID
	switch mode {
	case "invite-expired":
		requirePersonalB4Mutation(t, r, `UPDATE ONLY kaname.users SET invite_expires_at=clock_timestamp()-interval '1 minute' WHERE id=$1`, f.user.ID)
	case "code-expired":
		requirePersonalB4Mutation(t, r, "UPDATE ONLY "+f.table()+` SET issued_at=clock_timestamp()-interval '2 hours',
			expires_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, f.codeID)
	case "address-changed":
		requirePersonalB4Mutation(t, r, `UPDATE ONLY kaname.users SET email=$2 WHERE id=$1`, f.user.ID,
			"b4-address-"+ids.NewID("tst")+"@example.invalid")
	case "other-person":
		address, bearer = other.View.User.Email, other.Bearer
		codeOwner = other.View.User.ID
	}
	before := personalB4Snapshot(t, w)
	attempts := personalB4Failures(t, r, address, codeOwner)
	reply := personalB4Serve(t, r.ctx, h, f, address, bearer)
	charge := [3]int{}
	if mode != "invite-expired" {
		if f.recovery {
			charge = [3]int{1, 1, 0}
		} else if mode == "other-person" {
			charge = [3]int{0, 0, 1}
		}
	}
	require.True(t, before == personalB4Snapshot(t, w), "refusal changes only its own failure accounting")
	after := personalB4Failures(t, r, address, codeOwner)
	require.Equal(t, charge, [3]int{after[0] - attempts[0], after[1] - attempts[1], after[2] - attempts[2]})
	require.Equal(t, 1, sevenCRUDCount(t, w, "SELECT count(*) FROM "+f.table()+" WHERE id=$1 AND consumed_at IS NULL", f.codeID))
	if mode == "invite-expired" {
		if reply.Code != http.StatusBadRequest && trace.clockError != nil {
			t.Logf("personal bootstrap clock returned SQLSTATE=%s (%s)", trace.clockError.Code, trace.clockError.Message)
		}
		personalB4Refusal(t, reply, f.code, http.StatusBadRequest, humansession.TextInviteNotValid)
		return
	}
	personalB4Refusal(t, reply, f.code, http.StatusUnauthorized, f.badCodeText())
}

func requirePersonalB4Mutation(t *testing.T, r protocolRig, query string, args ...any) {
	t.Helper()
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(r.ctx)) }()
	// Construct stale inputs in an isolated fixture without running the
	// address-change ceremony or altering guards for the issuing connections.
	_, err = tx.Exec(r.ctx, `SET LOCAL session_replication_role=replica`)
	require.NoError(t, err)
	tag, err := tx.Exec(r.ctx, query, args...)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.NoError(t, tx.Commit(r.ctx))
}

func personalB4Failures(t *testing.T, r protocolRig, email domain.Email, user domain.UserID) [3]int {
	t.Helper()
	var counts [3]int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		(SELECT count(*) FROM kaname.login_failures WHERE scope='address' AND key=$1),
		(SELECT count(*) FROM kaname.login_failures WHERE scope='source' AND key=$2),
		coalesce((SELECT max(attempts) FROM kaname.email_verification_codes WHERE user_id=$3),0)`,
		humansession.AddressKey(string(email)), personalB4Source, user).Scan(&counts[0], &counts[1], &counts[2]))
	return counts
}

func personalB4Mail(t *testing.T, r protocolRig, user domain.UserID) string {
	t.Helper()
	var state string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT md5(coalesce(jsonb_agg(jsonb_build_array(to_jsonb(m),to_jsonb(d)) ORDER BY m.id)::text,''))
		FROM kaname.invite_mail_outbox m LEFT JOIN kaname.invite_mail_delivery d ON d.mail_id=m.id
		WHERE m.payload->>'user_id'=$1`, user).Scan(&state))
	return state
}

func personalB4UnrelatedWork(t *testing.T, r protocolRig, id string, user domain.UserID) [2]string {
	t.Helper()
	var event string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT md5(jsonb_build_array(to_jsonb(a),to_jsonb(d))::text)
		FROM kaname.audit_outbox a LEFT JOIN kaname.audit_delivery d ON d.event_id=a.id WHERE a.id=$1`, id).Scan(&event))
	return [2]string{event, personalB4Mail(t, r, user)}
}

type personalB4ClockState struct {
	now, inviteExpiry, codeExpiry time.Time
	codeConsumed, pendingVerified bool
	err                           error
}

// The signed prepare step has already captured its records. Inspect them on
// that same connection and hold before the database reads its decision clock.
func (f *personalB4Trace) holdClock(ctx context.Context, conn *pgx.Conn) {
	var state personalB4ClockState
	state.err = conn.QueryRow(ctx, `SELECT clock_timestamp(),u.invite_expires_at,c.expires_at,c.consumed_at IS NOT NULL,
		u.invite_status='PENDING' AND u.email_verified_at IS NOT NULL
		FROM ONLY kaname.users u JOIN ONLY `+f.input.table()+` c ON c.user_id=u.id
		WHERE u.id=$1 AND c.id=$2`, f.input.user.ID, f.input.codeID).Scan(
		&state.now, &state.inviteExpiry, &state.codeExpiry, &state.codeConsumed, &state.pendingVerified)
	select {
	case f.clockEntered <- state:
	case <-ctx.Done():
		return
	}
	select {
	case <-f.clockRelease:
	case <-ctx.Done():
	}
}

func personalB4CrossExpiry(t *testing.T, w sevenCRUDPublicWorld, seat *kanamepg.Repository, f personalB4Input, mode string) {
	t.Helper()
	r := w.r
	ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
	defer cancel()
	trace := &personalB4Trace{
		input: f, mode: mode, clockEntered: make(chan personalB4ClockState, 1), clockRelease: make(chan struct{}),
	}
	writer := personalB4Runtime(t, r, trace)
	h := f.handler(t, writer, seat)
	q := f.request(t, ctx, "http://b4.test", f.user.Email, f.started.Bearer)
	invitation := mode == "invite-expires-at-clock"
	tie := mode == "same-expiry-at-clock"
	both := mode == "both-expired-at-clock"
	switch {
	case tie || both:
		codeDelay := "0 seconds"
		if both {
			codeDelay = "1 second"
		}
		requirePersonalB4Mutation(t, r, `WITH deadline AS MATERIALIZED (SELECT clock_timestamp()+interval '6 seconds' AS at),
			invitation AS (UPDATE ONLY kaname.users SET invite_expires_at=deadline.at FROM deadline WHERE id=$1 RETURNING id)
			UPDATE ONLY `+f.table()+` SET expires_at=deadline.at+$3::interval FROM deadline, invitation WHERE `+f.table()+`.id=$2`,
			f.user.ID, f.codeID, codeDelay)
	case invitation:
		requirePersonalB4Mutation(t, r, `UPDATE ONLY kaname.users SET invite_expires_at=clock_timestamp()+interval '6 seconds' WHERE id=$1`, f.user.ID)
	default:
		requirePersonalB4Mutation(t, r, "UPDATE ONLY "+f.table()+` SET expires_at=clock_timestamp()+interval '6 seconds' WHERE id=$1`, f.codeID)
	}
	before := personalB4Snapshot(t, w)
	attempts := personalB4Failures(t, r, f.user.Email, f.user.ID)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		reply := httptest.NewRecorder()
		h.ServeHTTP(reply, q)
		done <- reply
	}()
	var state personalB4ClockState
	select {
	case state = <-trace.clockEntered:
	case reply := <-done:
		t.Fatalf("handler returned HTTP %d before the signed decision clock", reply.Code)
	case <-ctx.Done():
		t.Fatal("the command did not reach the database decision clock")
	}
	require.NoError(t, state.err)
	require.True(t, state.codeConsumed && state.pendingVerified)
	require.True(t, state.now.Before(state.inviteExpiry) && state.now.Before(state.codeExpiry),
		"both the invitation and the consumed code must still be valid at the clock barrier")
	require.True(t, before == personalB4Snapshot(t, w), "the other replica must not see the consumed code before the decision")
	boundary, remaining := state.codeExpiry, state.inviteExpiry
	if invitation {
		boundary, remaining = remaining, boundary
	}
	// Wait for the database's clock, without touching the locked rows or
	// altering the signed preparation between the barrier and the decision.
	_, err := r.admin.Exec(ctx, `SELECT pg_sleep(greatest(0,extract(epoch FROM ($1::timestamptz-clock_timestamp()))))`, boundary)
	require.NoError(t, err)
	var now time.Time
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now))
	require.True(t, !now.Before(boundary), "PostgreSQL must have reached the target deadline")
	switch {
	case tie:
		require.True(t, state.codeExpiry.Equal(state.inviteExpiry), "both deadlines must have the same database timestamp")
	case both:
		require.True(t, state.inviteExpiry.Before(state.codeExpiry) && !now.Before(state.inviteExpiry),
			"the earlier invitation deadline and the later code deadline must both have passed")
	default:
		require.True(t, now.Before(remaining), "the other deadline must still be active")
	}
	close(trace.clockRelease)
	var reply *httptest.ResponseRecorder
	select {
	case reply = <-done:
	case <-ctx.Done():
		t.Fatal("timed-out command did not return after releasing the clock barrier")
	}
	require.True(t, before == personalB4Snapshot(t, w), "expiration at the decision must rollback the whole command")
	after := personalB4Failures(t, r, f.user.Email, f.user.ID)
	var charge [3]int
	if !invitation && f.recovery {
		charge = [3]int{1, 1, 0}
	}
	require.Equal(t, charge, [3]int{after[0] - attempts[0], after[1] - attempts[1], after[2] - attempts[2]})
	require.Equal(t, 1, sevenCRUDCount(t, w, "SELECT count(*) FROM "+f.table()+" WHERE id=$1 AND consumed_at IS NULL", f.codeID))
	if trace.clockError != nil {
		require.Equal(t, "42501", trace.clockError.Code)
		require.Equal(t, "personal invitation expired", trace.clockError.Message)
	}
	if invitation {
		personalB4Refusal(t, reply, f.code, http.StatusBadRequest, humansession.TextInviteNotValid)
	} else {
		personalB4Refusal(t, reply, f.code, http.StatusUnauthorized, f.badCodeText())
	}
	authorityWaitReleased(t, writer.runtime)
}
