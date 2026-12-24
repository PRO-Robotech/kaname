// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/assurance"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestMembershipUsesFreshLoginTOTPSeparatelyFromAccountSuspension(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	f := newInviteDecisionFixture(t)
	r := f.r
	ctx := r.ctx
	grantInviteAccountAdmin(t, f)
	account := domain.AccountID(r.a)
	logins := twoOperationLogins(t, r.admin)
	scene := logins.first.ctx
	scene.UserID = f.actor
	lmTOTP(t, pg.NewLoginMethodRepo(r.admin), domain.UserID(f.actor), "synthetic-initial-factor", domain.LoginMethodStateActive)
	ops, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	ops.WithMembershipAuthority(func(context.Context) (*granteffect.Bundle, *pg.FullWriterContract, error) {
		return r.bundle, nil, nil
	})
	const email domain.Email = "initial-factor@example.test"
	seedPendingInviteMembership(t, r, email)
	var recipient domain.UserID
	require.NoError(t, r.admin.QueryRow(ctx, "SELECT id FROM ONLY kaname.users WHERE email=$1", email).Scan(&recipient))
	limit := outboxtypes.InviteMailRateLimit{MaxPerWindow: 2, Window: time.Hour}
	resend := user.NewResendInviteUseCase(r.repo, ops, delegationNativeDoor{r: r}, limit, nil)
	for i, age := range []time.Duration{6 * time.Minute, time.Minute} {
		tag := []string{"tstexp", "tstfresh"}[i]
		login := membershipTOTPLogin(t, r, logins, scene, account, tag, 0x6a10+i*0x10, age, false)
		var distinct bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT login_totp_verified_at=authenticated_at
 AND second_factor_verified_at IS NULL
 AND NOT kaname.account_access_factor_current(user_id,id,clock_timestamp())
 FROM ONLY kaname.human_sessions WHERE id=$1`, login.ctx.SessionID).Scan(&distinct))
		require.True(t, distinct)
		before := inviteArtifacts(t, r, email)
		op, err := resend.Execute(logins.presented(t, login), recipient, account)
		require.NoError(t, err)
		done := awaitOperation(t, ctx, ops, op.ID)
		if age > 5*time.Minute {
			require.EqualValues(t, codes.PermissionDenied, done.Error.GetCode(), "%v", done.Error)
			require.Nil(t, done.Response)
			require.Equal(t, before, inviteArtifacts(t, r, email))
			continue
		}
		require.Nil(t, done.Error, "%v", done.Error)
		require.NotNil(t, done.Response)
		require.NotEqual(t, before, inviteArtifacts(t, r, email))
	}
}

func TestMembershipResendRequiresFreshWebAuthnOrPasswordWithLookup(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	f := newInviteDecisionFixture(t)
	r := f.r
	ctx := r.ctx
	grantInviteAccountAdmin(t, f)
	logins := twoOperationLogins(t, r.admin)
	actor := domain.UserID(f.actor)
	account := domain.AccountID(r.a)
	sessions := pg.NewHumanSessionRepo(r.admin)
	ops, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	ops.WithMembershipAuthority(func(context.Context) (*granteffect.Bundle, *pg.FullWriterContract, error) {
		return r.bundle, nil, nil
	})
	door := delegationNativeDoor{r: r}
	limit := outboxtypes.InviteMailRateLimit{MaxPerWindow: 5, Window: time.Hour}

	for i, method := range []assurance.Method{assurance.MethodWebAuthn, assurance.MethodLookupSecret} {
		t.Run(method.String(), func(t *testing.T) {
			email := domain.Email("resend-fresh-" + method.String() + "@example.test")
			seedPendingInviteMembership(t, r, email)
			var recipient domain.UserID
			require.NoError(t, r.admin.QueryRow(ctx, "SELECT id FROM ONLY kaname.users WHERE email=$1", email).Scan(&recipient))

			open := func(age time.Duration, proof assurance.Method, tag string, nonce int, keyLogin bool) (domain.HumanSessionID, context.Context) {
				t.Helper()
				now := time.Now().UTC()
				session := hsSession(actor, ceremonyPad(tag), now.Add(-age))
				session.OperationScope = domain.OperationScope{AccountID: account}
				if keyLogin {
					session.PresentedMethods = []string{assurance.MethodWebAuthn.String()}
					session.AssuranceLevel = "2"
				} else if method == assurance.MethodWebAuthn {
					// WebAuthn can authorize on its own. Start without a password.
					session.PresentedMethods = []string{assurance.MethodRecoveryCode.String()}
				}
				hsIssue(t, sessions, session)

				w, err := sessions.PersonWriter(ctx, actor)
				require.NoError(t, err)
				defer func() { _ = w.Rollback(ctx) }()
				bearer, err := domain.NewSessionBearer()
				require.NoError(t, err)
				record, err := w.PresentInSession(ctx, session.ID, append(session.PresentedMethods, method.String()), "2",
					bearer.Digest(), humansession.PresentationTime{At: now, StepUp: proof})
				require.NoError(t, err)
				require.Equal(t, "2", record.Level)
				require.NoError(t, w.Commit(ctx))

				scene := siblingOf(logins.first.ctx, tag)
				scene.UserID, scene.SessionID = f.actor, string(session.ID)
				login := logins.rig.exchangeIn(t, scene, nonce)
				token, err := logins.rig.signer.Sign(ctx, tokensigner.Request{
					Subject: f.actor, Audience: []string{presentedAudience},
					TokenType: tokenpolicy.TokenTypeAccess, TTL: assertionTokenTTL,
					Claims: map[string]any{domain.ClaimPrincipalType: "user", domain.ClaimPrincipalID: f.actor, "acr": "2"},
				})
				require.NoError(t, err)
				require.NoError(t, logins.rig.recorder.RecordAccessToken(ctx, token.JTI, scene.FamilyID, token.IssuedAt, token.ExpiresAt))
				login.at = token
				return session.ID, logins.presented(t, login)
			}
			begin := func(caller context.Context) (string, func()) {
				t.Helper()
				repo := &delayedMemberClaim{OperationRepo: ops, ready: make(chan struct{}), release: make(chan struct{})}
				release := sync.OnceFunc(func() { close(repo.release) })
				t.Cleanup(release)
				op, err := user.NewResendInviteUseCase(r.repo, repo, door, limit, nil).Execute(caller, recipient, account)
				require.NoError(t, err)
				require.NotEmpty(t, op.ID)
				select {
				case <-repo.ready:
				case <-time.After(5 * time.Second):
					t.Fatal("resend worker did not reach its execution claim")
				}
				return op.ID, release
			}
			readProofs := func(sid domain.HumanSessionID) (webauthn, lookup pgtype.Timestamptz) {
				t.Helper()
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT webauthn_verified_at,lookup_secret_verified_at
FROM ONLY kaname.human_sessions WHERE id=$1 AND second_factor_verified_at IS NULL`, sid).Scan(&webauthn, &lookup))
				return
			}
			requireRefusal := func(id, before string) {
				t.Helper()
				failed := awaitOperation(t, ctx, ops, id)
				require.Nil(t, failed.Response)
				require.EqualValues(t, codes.PermissionDenied, failed.Error.GetCode(), "%v", failed.Error)
				require.Equal(t, before, inviteArtifacts(t, r, email), "a rejected resend changes neither the invitation nor the mail quota or queue")
			}

			tag := []string{"memfreshkey", "memfreshpwd"}[i]
			nonce := 0x5e10 + i*0x100
			old, caller := open(30*time.Minute, method, tag+"prev", nonce, false)
			webauthn, lookup := readProofs(old)
			require.Equal(t, method == assurance.MethodWebAuthn, webauthn.Valid)
			require.Equal(t, method == assurance.MethodLookupSecret, lookup.Valid)

			young, otherCaller := open(time.Minute, assurance.Method{}, tag+"new", nonce+0x10, false)
			webauthn, lookup = readProofs(young)
			require.False(t, webauthn.Valid)
			require.False(t, lookup.Valid)
			before := inviteArtifacts(t, r, email)
			refused, goOn := begin(otherCaller)
			goOn()
			requireRefusal(refused, before)

			moveProof := func(seconds int) time.Time {
				t.Helper()
				// The witness has already been recorded by the real writer. Move
				// only its time to exercise both sides of the production clock
				// boundary without waiting five minutes or racing wall-clock equality.
				var at time.Time
				require.NoError(t, r.admin.QueryRow(ctx, `UPDATE ONLY kaname.human_sessions
SET webauthn_verified_at=CASE WHEN $2='webauthn'
    THEN clock_timestamp()-$3::integer*interval '1 second' ELSE webauthn_verified_at END,
    lookup_secret_verified_at=CASE WHEN $2='lookup_secret'
    THEN clock_timestamp()-$3::integer*interval '1 second' ELSE lookup_secret_verified_at END
WHERE id=$1 RETURNING coalesce(webauthn_verified_at,lookup_secret_verified_at)`,
					old, method.String(), seconds).Scan(&at))
				return at
			}
			rotate := func() {
				t.Helper()
				w, err := sessions.PersonWriter(ctx, actor)
				require.NoError(t, err)
				defer func() { _ = w.Rollback(ctx) }()
				bearer, err := domain.NewSessionBearer()
				require.NoError(t, err)
				require.NoError(t, w.RotateBearer(ctx, old, bearer.Digest(), time.Now().UTC()))
				require.NoError(t, w.Commit(ctx))
			}

			accepted, goOn := begin(caller)
			moveProof(290)
			rotate()
			goOn()
			done := awaitOperation(t, ctx, ops, accepted)
			require.Nil(t, done.Error, "%v", done.Error)
			require.NotNil(t, done.Response)
			var invited iamv1.User
			require.NoError(t, done.Response.UnmarshalTo(&invited))
			require.Equal(t, string(recipient), invited.GetId())
			require.Equal(t, iamv1.User_PENDING, invited.GetInviteStatus())
			var mailCount, quota int
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM ONLY kaname.invite_mail_outbox
   WHERE resource_id=$1 AND event_type='mail.invite.send' AND payload->>'account_id'=$2),
 (SELECT sent FROM ONLY kaname.invite_mail_windows WHERE kind='invite' AND recipient=$3)`,
				recipient, account, email).Scan(&mailCount, &quota))
			require.Equal(t, 1, mailCount)
			require.Equal(t, 1, quota)
			after := inviteArtifacts(t, r, email)

			expired, goOn := begin(caller)
			staleAt := moveProof(310)
			rotate()
			webauthn, lookup = readProofs(old)
			if method == assurance.MethodWebAuthn {
				require.True(t, webauthn.Time.Equal(staleAt))
			} else {
				require.True(t, lookup.Time.Equal(staleAt))
			}
			goOn()
			requireRefusal(expired, after)

			if method == assurance.MethodLookupSecret {
				// An old key login does not itself meet the freshness window.
				// The password may follow the code, but cannot refresh its time.
				sid, keyCaller := open(30*time.Minute, method, tag+"seq", nonce+0x20, true)
				keyAt, codeAt := readProofs(sid)
				require.True(t, codeAt.Valid && keyAt.Valid && keyAt.Time.Before(codeAt.Time))
				incomplete, release := begin(keyCaller)
				release()
				requireRefusal(incomplete, after)
				w, err := sessions.PersonWriter(ctx, actor)
				require.NoError(t, err)
				defer func() { _ = w.Rollback(ctx) }()
				bearer, err := domain.NewSessionBearer()
				require.NoError(t, err)
				_, err = w.PresentInSession(ctx, sid, []string{"webauthn", "lookup_secret", "password"}, "2",
					bearer.Digest(), humansession.PresentationTime{At: time.Now().UTC()})
				require.NoError(t, err)
				require.NoError(t, w.Commit(ctx))
				keyAfter, codeAfter := readProofs(sid)
				require.Equal(t, keyAt, keyAfter)
				require.Equal(t, codeAt, codeAfter)
				complete, release := begin(keyCaller)
				release()
				done = awaitOperation(t, ctx, ops, complete)
				require.Nil(t, done.Error, "%v", done.Error)
				require.NotNil(t, done.Response)
			}
		})
	}
}
