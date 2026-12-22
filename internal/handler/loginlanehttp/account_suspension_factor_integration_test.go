// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package loginlanehttp_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/handler/loginlanehttp"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

func TestAccountSuspensionUsesOnlyTOTPStepUp(t *testing.T) {
	h := newSUAStand(t)
	// Keep the synthetic ceremony clock behind the database even after
	// advancing through enrollment. Proof must use database time.
	h.clock.Advance(-12 * time.Minute)
	p := h.person(t, "suspension")
	h.withCode(t, p)
	s := h.login(t, p)
	sid := h.recordOf(t, s.bearer.Value)
	stamp := func(id domain.HumanSessionID) *time.Time {
		t.Helper()
		var got *time.Time
		require.NoError(t, h.pool.QueryRow(h.ctx, "SELECT second_factor_verified_at FROM human_sessions WHERE id = $1", string(id)).Scan(&got))
		return got
	}
	check := func(expected time.Time) {
		t.Helper()
		got := stamp(sid)
		require.NotNil(t, got)
		require.True(t, got.Equal(expected))
	}
	require.Nil(t, stamp(sid))
	sibling := h.login(t, p)
	other := h.recordOf(t, sibling.bearer.Value)
	require.NotEqual(t, sid, other)
	dbNow := func() time.Time {
		t.Helper()
		var now time.Time
		require.NoError(t, h.pool.QueryRow(h.ctx, "SELECT clock_timestamp()").Scan(&now))
		return now
	}
	readProof := func(since time.Time) time.Time {
		t.Helper()
		got := stamp(sid)
		require.NotNil(t, got)
		require.False(t, got.Before(since))
		require.False(t, got.After(dbNow()))
		return *got
	}
	step := h.totpNow(t, p)
	began := dbNow()
	r := h.stepUpCode(t, s, "totp", step)
	require.Equal(t, http.StatusOK, r.status)
	s = rotated(t, "account-factor", r, s)
	require.Equal(t, "2", h.levelOf(t, s))
	first := readProof(began)
	check(first)
	require.Nil(t, stamp(other))
	requireAuthFailed(t, "account-factor", h.stepUpCode(t, s, "totp", step))
	check(first)
	h.clock.Advance(20 * time.Minute)
	r = h.stepUpPassword(t, s, integrationPassword, h.csrfFor(t, domain.FormStepUp, s.form))
	require.Equal(t, http.StatusOK, r.status)
	s = rotated(t, "account-password", r, s)
	require.Equal(t, sid, h.recordOf(t, s.bearer.Value))
	var last time.Time
	var methods []string
	var level string
	require.NoError(t, h.pool.QueryRow(h.ctx, "SELECT last_presented_at, presented_methods, assurance_level FROM human_sessions WHERE id = $1", string(sid)).Scan(&last, &methods, &level))
	require.Contains(t, methods, "totp")
	require.Equal(t, "2", level)
	require.True(t, last.Equal(h.clock.Now()))
	require.Greater(t, last.Sub(first), 300*time.Second)
	check(first)
	// Age the proof in the test database. Advancing the ceremony clock does not age database time.
	var authenticated, expired time.Time
	require.NoError(t, h.pool.QueryRow(h.ctx, `UPDATE kaname.human_sessions
 SET second_factor_verified_at = clock_timestamp() - interval '301 seconds'
 WHERE id = $1 RETURNING authenticated_at, second_factor_verified_at`, string(sid)).Scan(&authenticated, &expired))
	require.True(t, expired.After(authenticated))
	require.Greater(t, dbNow().Sub(expired), 5*time.Minute)
	require.Equal(t, "2", h.levelOf(t, s))
	newStep := h.totpNow(t, p)
	began = dbNow()
	r = h.stepUpCode(t, s, "totp", newStep)
	require.Equal(t, http.StatusOK, r.status)
	s = rotated(t, "account-factor-renewal", r, s)
	require.Equal(t, sid, h.recordOf(t, s.bearer.Value))
	proof := readProof(began)
	require.True(t, proof.After(first))
	require.Nil(t, stamp(other))
	requireAuthFailed(t, "account-factor-renewal", h.stepUpCode(t, s, "totp", newStep))
	check(proof)
	require.Equal(t, "1", h.levelOf(t, sibling))
	require.Nil(t, stamp(other))
	h.clock.Advance(time.Second)
	r = h.stepUpCode(t, s, "lookup_secret", p.codes[0])
	require.Equal(t, http.StatusOK, r.status)
	s = rotated(t, "account-backup", r, s)
	check(proof)
	r = h.lane.do(t, h.c, http.MethodPost, loginlanehttp.PathSecondFactorRemove, map[string]any{
		"method": "totp", "code": h.totpNow(t, p), "csrfToken": h.csrfFor(t, domain.FormSecondFactor, s.form),
	}, fwd(), s.bearer, s.form)
	require.Equal(t, http.StatusOK, r.status)
	s = rotated(t, "account-removal", r, s)
	require.Equal(t, sid, h.recordOf(t, s.bearer.Value))
	require.Nil(t, stamp(sid))
}

func TestAccountSuspensionFactorBoundariesAndCutoff(t *testing.T) {
	h := newSUAStand(t)
	// Keep the synthetic ceremony clock behind the database even after
	// advancing through enrollment. Proof must use database time.
	h.clock.Advance(-2 * time.Minute)
	p := h.person(t, "suspensioncut")
	h.withCode(t, p)
	other := h.login(t, p)
	s := h.raiseByCode(t, p, h.login(t, p))
	sid := h.recordOf(t, s.bearer.Value)
	var proof time.Time
	require.NoError(t, h.pool.QueryRow(h.ctx, "SELECT second_factor_verified_at FROM human_sessions WHERE id=$1", string(sid)).Scan(&proof))
	sibling := h.recordOf(t, other.bearer.Value)
	check := func(id domain.HumanSessionID, user domain.UserID, age time.Duration, want bool) {
		t.Helper()
		tx, err := h.pool.Begin(h.ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(h.ctx) }()
		ok, err := kanamepg.AccountSuspensionFactorCurrent(h.ctx, tx, user, id, proof.Add(age))
		require.NoError(t, err)
		require.Equal(t, want, ok)
	}
	check(sid, p.user, -time.Millisecond, false)
	check(sid, p.user, 0, true)
	check(sid, p.user, 5*time.Minute-time.Millisecond, true)
	check(sid, p.user, 5*time.Minute, true)
	check(sid, p.user, 5*time.Minute+time.Millisecond, false)
	check(sibling, p.user, 0, false)
	check(sid, h.user.ID, 0, false)
	// The same operator has TOTP enrolled, but this login used only a
	// verified key. Its level cannot transfer proof from the first session.
	key := h.withKey(t, p)
	keySession := h.keyLogin(t, key, strong())
	require.Equal(t, "2", h.levelOf(t, keySession))
	keyID := h.recordOf(t, keySession.bearer.Value)
	require.NotEqual(t, sid, keyID)
	var noProof bool
	require.NoError(t, h.pool.QueryRow(h.ctx, "SELECT second_factor_verified_at IS NULL FROM human_sessions WHERE id=$1", string(keyID)).Scan(&noProof))
	require.True(t, noProof)
	check(keyID, p.user, time.Second, false)
	check(sid, p.user, time.Second, true)
	w, err := h.sessions.PersonWriter(h.ctx, p.user)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(h.ctx) }()
	require.NoError(t, w.UpsertCutoff(h.ctx, domain.UserTokenRevocation{
		UserID: p.user, RevokeBefore: proof, Reason: domain.RevokeReasonSecondFactorReset, RevokedBy: h.user.ID,
	}, h.user.ID))
	require.NoError(t, w.Commit(h.ctx))
	var live bool
	require.NoError(t, h.pool.QueryRow(h.ctx, "SELECT ended_at IS NULL FROM human_sessions WHERE id=$1", string(sid)).Scan(&live))
	require.True(t, live)
	check(sid, p.user, time.Second, false)
}

// The stand creates an isolated database per test. A deferred failure must
// roll back the consumed code, the bearer rotation and the TOTP timestamp.
func TestAccountSuspensionFactorRollsBackOnCommitFailure(t *testing.T) {
	h := newSUAStand(t)
	p := h.person(t, "suspensionrb")
	h.withCode(t, p)
	s := h.login(t, p)
	sid := h.recordOf(t, s.bearer.Value)
	step := h.totpNow(t, p)
	_, err := h.pool.Exec(h.ctx, `
 CREATE FUNCTION kaname.reject_factor_commit() RETURNS trigger LANGUAGE plpgsql
 AS $$ BEGIN RAISE EXCEPTION 'injected commit failure'; END; $$;
 CREATE CONSTRAINT TRIGGER reject_factor_commit
 AFTER UPDATE ON kaname.human_sessions DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN (NEW.second_factor_verified_at IS NOT NULL)
 EXECUTE FUNCTION kaname.reject_factor_commit();`)
	require.NoError(t, err)
	r := h.stepUpCode(t, s, "totp", step)
	require.Equal(t, http.StatusServiceUnavailable, r.status)
	_, err = h.pool.Exec(h.ctx, "DROP TRIGGER reject_factor_commit ON kaname.human_sessions; DROP FUNCTION kaname.reject_factor_commit()")
	require.NoError(t, err)
	var empty bool
	require.NoError(t, h.pool.QueryRow(h.ctx, "SELECT second_factor_verified_at IS NULL FROM human_sessions WHERE id=$1", string(sid)).Scan(&empty))
	require.True(t, empty)
	require.Equal(t, sid, h.recordOf(t, s.bearer.Value))
	require.Equal(t, "1", h.levelOf(t, s))
	r = h.stepUpCode(t, s, "totp", step)
	require.Equal(t, http.StatusOK, r.status)
	require.Equal(t, "2", h.levelOf(t, rotated(t, "account-factor-retry", r, s)))
}
