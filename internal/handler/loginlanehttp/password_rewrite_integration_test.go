// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package loginlanehttp_test

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/passwordverify"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

// Блокируем только перенос проверенного материала, уже после выдачи сессии.
// Обе попытки успевают проверить одно и то же значение до первой замены.
type verifierBeforeRewrite struct {
	humansession.Verifier
	arrived chan<- struct{}
	release <-chan struct{}
}

func (v verifierBeforeRewrite) MeetsDeclared(stored domain.LoginVerifier, d passwordverify.Declared) (bool, error) {
	meets, err := v.Verifier.MeetsDeclared(stored, d)
	if err != nil || meets {
		return meets, err
	}
	select {
	case v.arrived <- struct{}{}:
	case <-v.release:
		return false, nil
	}
	select {
	case <-v.release:
		return false, nil
	case <-time.After(overlapSceneBudget):
		return false, errors.New("rewrite barrier timed out")
	}
}

type rewriteObserver struct {
	humansession.NopObserver
	done, failed, stale atomic.Int32
}

func (o *rewriteObserver) RewriteObserved(result humansession.RewriteOutcome) {
	switch result {
	case humansession.RewriteDone:
		o.done.Add(1)
	case humansession.RewriteSkippedStale:
		o.stale.Add(1)
	case humansession.RewriteWriteFailed:
		o.failed.Add(1)
	}
}

func setLoginMaterial(t *testing.T, h *sessionLane, user domain.UserID, v domain.LoginVerifier) {
	t.Helper()
	w, err := h.sessions.Writer(h.ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(h.ctx) }()
	changed, err := w.ReplaceLoginVerifier(h.ctx, domain.LoginMethod{UserID: user, Kind: domain.LoginMethodPassword, Verifier: v, State: domain.LoginMethodStateActive})
	require.NoError(t, err)
	require.True(t, changed)
	require.NoError(t, w.Commit(h.ctx))
}

func TestLogin_F3_43_RewriteOnlyTheCheckedMaterial(t *testing.T) {
	for _, tc := range []struct {
		name    string
		logins  int
		changed bool
	}{
		{"PWV10", 2, false}, {"intervening password change", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			arrived, release := make(chan struct{}, 2), make(chan struct{})
			unlock := sync.OnceFunc(func() { close(release) })
			obs := &rewriteObserver{}
			h := newSessionLaneWith(t, sessionLaneOptions{loginObserver: obs, loginVerifier: func(v humansession.Verifier) humansession.Verifier {
				return verifierBeforeRewrite{Verifier: v, arrived: arrived, release: release}
			}})
			defer unlock()
			previous := h.login(t, integrationPassword)
			encoded, err := bcrypt.GenerateFromPassword([]byte(integrationPassword), bcrypt.MinCost)
			require.NoError(t, err)
			legacy, err := domain.NewLoginVerifier(string(encoded))
			require.NoError(t, err)
			setLoginMaterial(t, h, h.user.ID, legacy)
			methods := kanamepg.NewLoginMethodRepo(h.pool)
			read := func() domain.LoginVerifier {
				t.Helper()
				method, err := methods.Get(h.ctx, h.user.ID, domain.LoginMethodPassword)
				require.NoError(t, err)
				return method.Verifier
			}
			require.Equal(t, http.StatusUnauthorized, h.loginReply(t, h.email, laneWrongPassword).status)
			require.True(t, legacy.SameMaterial(read()))
			concurrent := &overlapLane{sessionLane: h, slow: h.c}
			calls := make([]*overlapLoginCall, tc.logins)
			for i := range calls {
				calls[i] = concurrent.startLogin(t, overlapPerson{email: h.email}, integrationPassword, "")
			}
			for range calls {
				select {
				case <-arrived:
				case <-time.After(overlapSceneBudget):
					t.Fatal("login did not reach rewrite")
				}
			}
			next := integrationPassword
			var changed domain.LoginVerifier
			if tc.changed {
				next = "changed-" + integrationPassword
				changed, err = h.hasher.Hash(next)
				require.NoError(t, err)
				setLoginMaterial(t, h, h.user.ID, changed)
			}
			unlock()
			for _, call := range calls {
				res := call.await(t, "login")
				require.Equal(t, http.StatusOK, res.status)
				require.NotEmpty(t, res.bearer)
			}
			current := read()
			require.False(t, legacy.SameMaterial(current))
			require.Equal(t, int32(1), obs.stale.Load())
			require.Zero(t, obs.failed.Load())
			if tc.changed {
				require.True(t, changed.SameMaterial(current), "a later password must survive a delayed rewrite")
				require.Zero(t, obs.done.Load())
			} else {
				require.Equal(t, int32(1), obs.done.Load(), "PWV-10 counts committed replacements, not remaining rows")
				require.True(t, h.resolve(t, previous.bearer.Value).GetFound(), "Ф3-04: прежняя сессия сохраняется")
			}
			h.login(t, next)
			require.True(t, current.SameMaterial(read()), "current format is not rewritten again")
		})
	}
}

// PWV-03. Exercise one real HTTP refusal per class. The independent F3-31
// timing probe interleaves repeated measurements. All successful logins come
// last because they may upgrade the stored material.
func TestLogin_PWV03_RefusalPreservesEveryCostClass(t *testing.T) {
	h := newSessionLane(t)
	// With -race, bcrypt at the supported cost ceiling (14) can exceed
	// the fixture's default 5 s. Only this test owns this client. F3-31
	// measures timing independently, without race instrumentation.
	h.c.Timeout = time.Minute
	makeBcrypt := func(cost int) domain.LoginVerifier {
		t.Helper()
		value, err := bcrypt.GenerateFromPassword([]byte(integrationPassword), cost)
		require.NoError(t, err)
		stored, err := domain.NewLoginVerifier(string(value))
		require.NoError(t, err)
		return stored
	}
	// Include a transferred value below the issuance floor. The production
	// hasher correctly refuses to issue it, so seed the test store directly.
	makeArgon := func(memory, iterations uint32, threads uint8) domain.LoginVerifier {
		t.Helper()
		salt := []byte("synthetic-pwv-03")
		key := argon2.IDKey([]byte(integrationPassword), salt, iterations, memory, threads, 32)
		value := fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", memory, iterations, threads,
			base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
		stored, err := domain.NewLoginVerifier(value)
		require.NoError(t, err)
		return stored
	}
	type subject struct {
		id       domain.UserID
		email    string
		material domain.LoginVerifier
		live     int
	}
	var subjects []subject
	for i, v := range []domain.LoginVerifier{
		makeBcrypt(bcrypt.MinCost), makeBcrypt(14),
		makeArgon(65536, 3, 4), makeArgon(131072, 10, 8), makeArgon(32768, 3, 4),
	} {
		id, email := h.verifiedPerson(t, fmt.Sprintf("pwv03-%d", i))
		setLoginMaterial(t, h, id, v)
		subjects = append(subjects, subject{id: id, email: email, material: v, live: h.liveSessions(t, id)})
	}
	t.Logf("one refusal per address, %d per source, limits=%+v", len(subjects)+1, h.limits)
	missing := h.loginReply(t, "missing-pwv03@example.invalid", laneWrongPassword)
	require.Equal(t, http.StatusUnauthorized, missing.status)
	require.NotEmpty(t, missing.body)
	methods := kanamepg.NewLoginMethodRepo(h.pool)
	for _, person := range subjects {
		answer := h.loginReply(t, person.email, laneWrongPassword)
		require.Equal(t, missing.status, answer.status)
		require.Equal(t, missing.body, answer.body)
		require.Empty(t, answer.cookies)
	}
	for i, person := range subjects {
		m, err := methods.Get(h.ctx, person.id, domain.LoginMethodPassword)
		require.NoError(t, err)
		require.True(t, person.material.SameMaterial(m.Verifier), "class %d changed on refusal", i)
		require.Equal(t, person.live, h.liveSessions(t, person.id))
	}
	for _, person := range subjects {
		answer := h.loginReply(t, person.email, integrationPassword)
		require.Equal(t, http.StatusOK, answer.status)
		require.Equal(t, person.live+1, h.liveSessions(t, person.id))
	}
}
