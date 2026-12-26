// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam

// force_logout_test.go — unit-тесты InternalIAMService.ForceLogout. До этого
// фикса метод был advertised (caller_policy + permission_catalog), но
// Unimplemented. ForceLogout — admin force-logout, который ДОЛЖЕН записывать
// session-revocation для целевого subject (тот же writer, что и user-logout
// Revoke). Ретайр GetJWKSStatus — jwks_status_retired_test.go.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/operations"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	"github.com/PRO-Robotech/kaname/internal/testsupport/momentclock"
)

// adminCtx returns a ctx carrying an authenticated admin principal — the
// ForceLogout gate requires a non-empty principal holding system_admin@cluster
// (the allowing fakeForceLogoutChecker covers the ReBAC side).
const testAdminID = "usr0000000000000admin"

func adminCtx() context.Context {
	return operations.WithPrincipal(context.Background(),
		operations.Principal{Type: "user", ID: testAdminID})
}

var errForceLogoutDown = errors.New("user_token_revocations: backend down")

// fakeForceLogoutRecorder — in-memory cutoff writer. Records the user-level
// cutoff so a test can prove ForceLogout writes one, not just a synthetic
// per-jti row that can never match. allEventType captures the audit taxonomy
// value of the record committed with the cutoff (expected
// iam.session.force_logout).
//
// Писатель отсечки у глагола ОДИН — транзакция снятия наших записей сессии
// (`OwnSessions`, kaname#340). Прежде был и второй — `sessionRevoker` на
// посадке без наших записей; посадка у службы одна (kaname#363), и второй
// писатель снят. Исход самого снятия судит `force_logout_own_session_test.go`.
type fakeForceLogoutRecorder struct {
	ops *recordingForceLogoutOps
	// User-level revoke-all state.
	allCnt       int
	allUser      domain.UserID
	allBy        domain.UserID
	allBefore    time.Time
	allReason    string
	allEventType string
	allErr       error
}

// ForceLogoutWriter — писатель отсечки. Отсечка засчитывается
// ФИКСАЦИЕЙ, как и в настоящей транзакции: до неё её нет. Снятых записей ноль —
// предмет проб, провязывающих эту заглушку, не снятие.
func (f *fakeForceLogoutRecorder) ForceLogoutWriter(context.Context, domain.UserID, time.Duration) (OwnSessionsWriter, error) {
	return &fakeForceLogoutRecorderTx{rec: f}, nil
}

// fakeForceLogoutRecorderTx — транзакция заглушки: копит отсечку и тип записи
// события и отдаёт их записывающему только при фиксации.
type fakeForceLogoutRecorderTx struct {
	pending   operations.Operation
	rec       *fakeForceLogoutRecorder
	cutoff    *domain.UserTokenRevocation
	cutoffBy  domain.UserID
	eventType string
}

func (w *fakeForceLogoutRecorderTx) EndOtherSessions(context.Context, domain.UserID,
	domain.HumanSessionID, time.Time, string,
) (int, error) {
	return 0, nil
}

func (w *fakeForceLogoutRecorderTx) UpsertCutoff(_ context.Context, u domain.UserTokenRevocation, revokedBy domain.UserID) error {
	if w.rec.allErr != nil {
		return w.rec.allErr
	}
	w.cutoff, w.cutoffBy = &u, revokedBy
	return nil
}

func (w *fakeForceLogoutRecorderTx) EmitAudit(_ context.Context, ev outboxtypes.AuditEvent) error {
	w.eventType = ev.EventType
	return nil
}

func (w *fakeForceLogoutRecorderTx) FinishForceLogout(ctx context.Context, op operations.Operation) error {
	w.pending = op
	return ctx.Err()
}

func (w *fakeForceLogoutRecorderTx) Commit(ctx context.Context) error {
	if err := w.rec.ops.finish(ctx, w.pending); err != nil {
		return err
	}
	if w.cutoff != nil {
		w.rec.allCnt++
		w.rec.allUser = w.cutoff.UserID
		w.rec.allBefore = w.cutoff.RevokeBefore
		w.rec.allReason = w.cutoff.Reason
		w.rec.allBy = w.cutoffBy
		w.rec.allEventType = w.eventType
	}
	return nil
}

func (w *fakeForceLogoutRecorderTx) Rollback(context.Context) error { return nil }

// recordingForceLogoutOps — operations repo stub recording the transitions
// ForceLogout drives. Every method the handler touches is stubbed explicitly
// (embedding the interface and overriding only some leaves the rest as a
// nil-panic waiting to happen).
type recordingForceLogoutOps struct {
	operations.Repo

	calls     []string
	created   operations.Operation
	doneMeta  *anypb.Any
	doneResp  *anypb.Any
	errStatus *statuspb.Status

	// Состояние контекста в момент отметки — ошибкой и завершением.
	markErrorCtx ctxSnapshot
	markDoneCtx  ctxSnapshot
}

func (f *recordingForceLogoutOps) finish(ctx context.Context, op operations.Operation) error {
	if f == nil {
		return nil
	}
	if op.Error != nil {
		return f.MarkError(ctx, op.ID, op.Error)
	}
	return f.MarkDoneWithMetadata(ctx, op.ID, op.Metadata, op.Response)
}

func (f *recordingForceLogoutOps) Get(context.Context, string) (*operations.Operation, error) {
	return &f.created, nil
}

func (f *recordingForceLogoutOps) Create(_ context.Context, op operations.Operation) error {
	f.calls = append(f.calls, "create")
	f.created = op
	return nil
}

func (f *recordingForceLogoutOps) MarkDone(context.Context, string, *anypb.Any) error {
	f.calls = append(f.calls, "markdone")
	return nil
}

func (f *recordingForceLogoutOps) MarkDoneWithMetadata(ctx context.Context, _ string, meta, resp *anypb.Any) error {
	f.calls = append(f.calls, "markdone-with-metadata")
	f.markDoneCtx = snapshotOf(ctx)
	f.doneMeta, f.doneResp = meta, resp
	return nil
}

func (f *recordingForceLogoutOps) MarkError(ctx context.Context, _ string, st *statuspb.Status) error {
	f.calls = append(f.calls, "markerror")
	f.markErrorCtx = snapshotOf(ctx)
	f.errStatus = st
	return nil
}

func forceLogoutHandler(rec *fakeForceLogoutRecorder) *Handler {
	h, _ := forceLogoutHandlerWithOps(rec)
	return h
}

// forceLogoutHandlerWithOps is forceLogoutHandler plus a handle on the recorded
// operation transitions.
func forceLogoutHandlerWithOps(rec *fakeForceLogoutRecorder) (*Handler, *recordingForceLogoutOps) {
	// An allowing ReBAC checker — these tests exercise the revocation behaviour,
	// not the authZ gate (gate-specific cases live in force_logout_authz_test.go).
	ops := &recordingForceLogoutOps{}
	rec.ops = ops
	h := NewHandler(NewLookupSubjectUseCase(nil), nil).
		WithAdminChecker(&fakeForceLogoutChecker{allow: true}).
		WithOperations(ops).
		// Исполнитель снятия сессии провязан ТАК ЖЕ, как его провязывает
		// композиционный корень: без него глагол отказывает закрыто, и пробы
		// ниже судили бы отказ провязки вместо своего предмета (kaname#313).
		// Отсечку кладёт его транзакция (kaname#340) — поэтому это та же
		// заглушка, что пишет отсечку.
		WithOwnSessions(rec).WithCutoffClock(momentclock.Func(time.Now))
	return h, ops
}

func TestForceLogout_RecordsUserLevelRevocationForSubject(t *testing.T) {
	rec := &fakeForceLogoutRecorder{}
	h := forceLogoutHandler(rec)

	before := time.Now().UTC()
	op, err := h.ForceLogout(adminCtx(), &iamv1.ForceLogoutRequest{
		UserId: "usr_victim",
		Reason: "admin-force-logout",
	})
	require.NoError(t, err)
	require.NotNil(t, op)
	assert.True(t, op.GetDone())

	// ForceLogout MUST record a USER-LEVEL revoke-all cutoff — that is the gate a
	// reader enforces against the token's real session authentication instant. A
	// per-jti synthetic row would be inert (real jti never matches synthetic).
	require.Equal(t, 1, rec.allCnt, "ForceLogout must write a user-level revoke-all marker, not just a synthetic jti")
	assert.Equal(t, domain.UserID("usr_victim"), rec.allUser)
	// revoked_by is sourced from the VERIFIED principal (anti-spoof), not a body field.
	assert.Equal(t, domain.UserID(testAdminID), rec.allBy, "actor recorded as revoked_by for audit")
	assert.NotEmpty(t, rec.allReason)
	assert.False(t, rec.allBefore.Before(before), "revoke_before must be at-or-after request time")
}

func TestForceLogout_DoesNotWriteSyntheticJTI(t *testing.T) {
	// Regression guard: the old implementation wrote a synthetic
	// `force-logout:<user>:<unixnano>` jti to session_revocations that the real
	// token jti could never match (inert + silent false-success). ForceLogout
	// must take the user-level revoke-all path only. It must also
	// pass the iam.session.force_logout audit taxonomy value to the tx-scoped
	// writer (so the durable compliance row carries the right event_type).
	rec := &fakeForceLogoutRecorder{}
	h := forceLogoutHandler(rec)

	_, err := h.ForceLogout(adminCtx(), &iamv1.ForceLogoutRequest{
		UserId: "usr_victim",
	})
	require.NoError(t, err)
	assert.Equal(t, 1, rec.allCnt, "ForceLogout must use the user-level revoke-all path")
	assert.Equal(t, "iam.session.force_logout", rec.allEventType,
		"ForceLogout must emit the iam.session.force_logout audit event_type")
}

func TestForceLogout_RevokerError_MapsCode(t *testing.T) {
	rec := &fakeForceLogoutRecorder{allErr: errForceLogoutDown}
	h := forceLogoutHandler(rec)
	_, err := h.ForceLogout(adminCtx(), &iamv1.ForceLogoutRequest{
		UserId: "usr_victim",
	})
	require.Error(t, err, "a user-level revoke-all write error must surface, never silent success")
}

func TestForceLogout_MissingUserID_InvalidArgument(t *testing.T) {
	rec := &fakeForceLogoutRecorder{}
	h := forceLogoutHandler(rec)
	_, err := h.ForceLogout(adminCtx(), &iamv1.ForceLogoutRequest{Reason: "x"})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Zero(t, rec.allCnt)
}

func TestForceLogout_NotWired_Unavailable(t *testing.T) {
	// Gate passes (admin ctx + allowing checker); the not-wired login-session
	// teardown then yields Unavailable.
	h := NewHandler(NewLookupSubjectUseCase(nil), nil).
		WithAdminChecker(&fakeForceLogoutChecker{allow: true}) // no teardown wired
	_, err := h.ForceLogout(adminCtx(), &iamv1.ForceLogoutRequest{UserId: "usr_x"})
	require.Equal(t, codes.Unavailable, status.Code(err))
}

// ── Operation persistence (unit level) ───────────────────────────────────────

// ForceLogout returns an Operation, so the row that id names must exist. It
// used to be built in memory, stamped done=true and returned — the admin got an
// id that answered NotFound forever.
func TestForceLogout_PersistsOperationAndCompletesIt(t *testing.T) {
	rec := &fakeForceLogoutRecorder{}
	h, ops := forceLogoutHandlerWithOps(rec)

	op, err := h.ForceLogout(adminCtx(), &iamv1.ForceLogoutRequest{UserId: "usr_victim"})
	require.NoError(t, err)
	require.NotEmpty(t, op.GetId())

	require.Contains(t, ops.calls, "create", "the operation row must be persisted")
	require.Contains(t, ops.calls, "markdone-with-metadata",
		"the terminal transition must write the declared metadata and response")
	require.Equal(t, op.GetId(), ops.created.ID,
		"the id handed to the admin must be the id of the persisted row")

	meta := &iamv1.ForceLogoutMetadata{}
	require.NotNil(t, ops.doneMeta)
	require.NoError(t, ops.doneMeta.UnmarshalTo(meta))
	assert.Equal(t, "usr_victim", meta.GetUserId())

	resp := &iamv1.ForceLogoutResult{}
	require.NotNil(t, ops.doneResp, "ForceLogout declares response: ForceLogoutResult")
	require.NoError(t, ops.doneResp.UnmarshalTo(resp))
	assert.Equal(t, int32(1), resp.GetRevokedCount(),
		"one revocation record was committed — not the inert 0-with-success")
}

// A failing cutoff write must mark the already-persisted operation terminally
// with the error a poller will read.
func TestForceLogout_WriteFailure_MarksOperationError(t *testing.T) {
	rec := &fakeForceLogoutRecorder{allErr: errForceLogoutDown}
	h, ops := forceLogoutHandlerWithOps(rec)

	_, err := h.ForceLogout(adminCtx(), &iamv1.ForceLogoutRequest{UserId: "usr_victim"})
	require.Error(t, err)
	require.Contains(t, ops.calls, "create")
	require.Contains(t, ops.calls, "markerror",
		"a failed cutoff must leave a terminal error the poller can read")
	require.NotContains(t, ops.calls, "markdone-with-metadata")
	require.NotNil(t, ops.errStatus)
	assert.NotZero(t, ops.errStatus.GetCode())
}

// Without a place to persist the operation the RPC must refuse rather than hand
// back an id that names no row.
func TestForceLogout_NoOperationRepo_Unavailable(t *testing.T) {
	rec := &fakeForceLogoutRecorder{}
	h := NewHandler(NewLookupSubjectUseCase(nil), nil).
		WithOwnSessions(rec).WithCutoffClock(momentclock.Func(time.Now)).
		WithAdminChecker(&fakeForceLogoutChecker{allow: true})

	_, err := h.ForceLogout(adminCtx(), &iamv1.ForceLogoutRequest{UserId: "usr_victim"})
	require.Equal(t, codes.Unavailable, status.Code(err))
	assert.Zero(t, rec.allCnt, "the refusal must precede the mutation")
}
