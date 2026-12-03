// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	accesskeys "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_keys"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	"github.com/PRO-Robotech/kaname/internal/webauthnverify"
	"github.com/PRO-Robotech/kaname/internal/webauthnverify/webauthntest"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	accessKeyFixtureRP     = "webauthn.example.test"
	accessKeyFixtureOrigin = "https://" + accessKeyFixtureRP
)

type accessKeyRegistrationCeremony struct {
	r       protocolRig
	user    string
	session string
	store   *kanamepg.AccessKeyRepo
	ops     operations.Repo
}

func seedAccessKeyRegistrationCeremonies(t *testing.T, r protocolRig) (allowed, missing, wrong accessKeyRegistrationCeremony) {
	t.Helper()
	akCeiling(t, r.admin, 10)
	allowed = seedAccessKeyRegistrationCeremony(t, r, "signed-access-key")
	missing = seedAccessKeyRegistrationCeremony(t, r, "signed-access-key-missing-subject")
	wrong = seedAccessKeyRegistrationCeremony(t, r, "signed-access-key-wrong-subject")
	seed := tokenStorageTx(t, r.ctx, r.admin)
	require.NoError(t, fga_outbox.EmitWriteTx(r.ctx, seed, []clients.RelationTuple{
		{User: "user:" + allowed.user, Relation: "subject", Object: "iam_user:" + allowed.user},
		{User: "user:" + allowed.user, Relation: "subject", Object: "iam_user:" + wrong.user},
	}))
	require.NoError(t, seed.Commit(r.ctx))
	return allowed, missing, wrong
}

func seedAccessKeyRegistrationCeremony(t *testing.T, r protocolRig, suffix string) accessKeyRegistrationCeremony {
	t.Helper()
	user := seedMemberUser(t, r.ctx, r.admin, r.a, suffix)
	session := ids.NewHyphenID(domain.HumanSessionIDPrefix)
	seed := tokenStorageTx(t, r.ctx, r.admin)
	_, err := seed.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=transaction_timestamp() WHERE id=$1`, user)
	require.NoError(t, err)
	// The digest is a unique placeholder with no corresponding bearer.
	var digest [32]byte
	_, err = rand.Read(digest[:])
	require.NoError(t, err)
	_, err = seed.Exec(r.ctx, `INSERT INTO kaname.human_sessions
	  (id,user_id,bearer_digest,authenticated_at,last_presented_at,expires_at,assurance_level,presented_methods)
	  VALUES($1,$2,$3,transaction_timestamp()-interval '30 minutes',transaction_timestamp(),
	    transaction_timestamp()+interval '30 minutes','2',ARRAY['password','totp'])`, session, user, hex.EncodeToString(digest[:]))
	require.NoError(t, err)
	require.NoError(t, seed.Commit(r.ctx))
	return accessKeyRegistrationCeremony{r, user, session, kanamepg.NewAccessKeyRepo(r.runtime), operations.NewRepo(r.runtime, "kaname")}
}

func (c accessKeyRegistrationCeremony) handler(t *testing.T, writer accesskeys.ProtectedRegistrationWriter) *accesskeys.Handler {
	t.Helper()
	h, err := accesskeys.NewHandler(accesskeys.Deps{
		Store: c.store, Freshness: kanamepg.NewHumanSessionFreshness(c.r.runtime),
		Methods: kanamepg.NewLoginMethodRepo(c.r.runtime), FreshnessWindow: 15 * time.Minute,
		Binding: webauthnverify.Binding{
			RPID: accessKeyFixtureRP, Origins: []string{accessKeyFixtureOrigin}, Algorithms: []webauthnverify.Algorithm{webauthnverify.AlgES256},
		},
	}, c.ops)
	require.NoError(t, err)
	h.RequireRegistrationWriter(writer)
	return h
}

func (c accessKeyRegistrationCeremony) response(t *testing.T, ctx context.Context, h *accesskeys.Handler) (
	*iamv1.AccessKeyRegistrationChallenge, *iamv1.FinishAccessKeyRegistrationRequest,
) {
	t.Helper()
	challenge, err := h.BeginRegistration(ctx, &iamv1.BeginAccessKeyRegistrationRequest{UserId: c.user})
	require.NoError(t, err)
	authenticator := webauthntest.New(t, webauthntest.AlgES256)
	client, attestation := authenticator.Register(t, webauthntest.RegistrationOptions{
		Challenge: challenge.GetChallenge(), RPID: challenge.GetRp().GetId(), Origin: accessKeyFixtureOrigin, UserVerified: true,
	})
	return challenge, &iamv1.FinishAccessKeyRegistrationRequest{
		UserId: c.user, Name: "isolated-webauthn-fixture",
		Credential: &iamv1.RegistrationCredential{
			Id: authenticator.CredentialID(), ClientDataJson: client, AttestationObject: attestation,
		},
	}
}

func (c accessKeyRegistrationCeremony) effects(t *testing.T) [3]int64 {
	t.Helper()
	var counts [3]int64
	require.NoError(t, c.r.admin.QueryRow(c.r.ctx, `SELECT
	  (SELECT count(*) FROM ONLY kaname.user_access_keys WHERE user_id=$1),
	  coalesce((SELECT used FROM ONLY kaname.project_resource_quotas
	    WHERE carrier_type='iam.user' AND carrier_id=$1 AND kind='iam.user.accessKey'),0),
	  (SELECT count(*) FROM ONLY kaname.audit_outbox
	    WHERE event_type='iam.access_key.registered' AND event_payload->>'user_id'=$1)`, c.user).
		Scan(&counts[0], &counts[1], &counts[2]))
	return counts
}

func (c accessKeyRegistrationCeremony) effectVersions(t *testing.T) string {
	t.Helper()
	var versions string
	require.NoError(t, c.r.admin.QueryRow(c.r.ctx, `SELECT jsonb_build_array(
	  (SELECT jsonb_object_agg(id,xmin::text) FROM ONLY kaname.user_access_keys WHERE user_id=$1),
	  (SELECT jsonb_build_array(xmin::text,used) FROM ONLY kaname.project_resource_quotas
	    WHERE carrier_type='iam.user' AND carrier_id=$1 AND kind='iam.user.accessKey'),
	  (SELECT jsonb_object_agg(id,xmin::text) FROM ONLY kaname.audit_outbox
	    WHERE event_type='iam.access_key.registered' AND event_payload->>'user_id'=$1))::text`, c.user).
		Scan(&versions))
	return versions
}

func (c accessKeyRegistrationCeremony) checkGrantRefusal(t *testing.T, ctx context.Context, h *accesskeys.Handler, expectedSubjects []string) {
	t.Helper()
	var subjects []string
	require.NoError(t, c.r.admin.QueryRow(c.r.ctx, `SELECT coalesce(array_agg(subject),ARRAY[]::text[])
	  FROM ONLY kaname.relation_fact WHERE object_type='iam_user' AND object_id=$1 AND relation='subject'
	    AND condition_name='' AND condition_params='{}'::jsonb`, c.user).Scan(&subjects))
	require.ElementsMatch(t, expectedSubjects, subjects)

	ctx = declarerCtx(ctx, c.user)
	challenge, request := c.response(t, ctx, h)
	before := c.effectVersions(t)
	original, found, err := c.store.Challenge(ctx, challenge.GetChallenge(), domain.UserID(c.user), domain.ChallengeForRegistration)
	require.NoError(t, err)
	require.True(t, found)
	require.Nil(t, original.ConsumedAt)

	op, err := h.FinishRegistration(ctx, request)
	require.NoError(t, err, "the fresh session and WebAuthn response reach the protected writer")
	require.NotEmpty(t, op.GetId())
	done := awaitOperation(t, ctx, c.ops, op.GetId())
	require.NotNil(t, done.Error)
	require.Nil(t, done.Response)
	denied := status.FromProto(done.Error)
	require.Equal(t, codes.PermissionDenied, denied.Code(), "%v", denied.Err())
	require.Equal(t, "permission denied", denied.Message())
	require.Equal(t, before, c.effectVersions(t))

	ch, found, err := c.store.Challenge(ctx, challenge.GetChallenge(), domain.UserID(c.user), domain.ChallengeForRegistration)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, original, ch)
}

func (c accessKeyRegistrationCeremony) checkCompletion(t *testing.T, ctx context.Context, h *accesskeys.Handler,
	challenge *iamv1.AccessKeyRegistrationChallenge, request *iamv1.FinishAccessKeyRegistrationRequest) {
	t.Helper()
	before := c.effects(t)
	op, err := h.FinishRegistration(ctx, request)
	require.NoError(t, err)
	done := awaitOperation(t, ctx, c.ops, op.GetId())
	require.Nil(t, done.Error)
	var response iamv1.RegisterAccessKeyResponse
	require.NoError(t, done.Response.UnmarshalTo(&response))
	keyID := response.GetAccessKey().GetId()
	require.NotEmpty(t, keyID)

	var exact bool
	require.NoError(t, c.r.admin.QueryRow(c.r.ctx, `SELECT EXISTS(
	  SELECT FROM ONLY kaname.access_key_challenges ch
	  JOIN ONLY kaname.user_access_keys k ON k.user_id=ch.user_id AND k.xmin=ch.xmin
	  JOIN ONLY kaname.audit_outbox a ON a.xmin=k.xmin AND a.event_type='iam.access_key.registered'
	    AND a.event_payload=jsonb_build_object('user_id',k.user_id,'access_key_id',k.id,'actor',k.user_id,'algorithm',k.algorithm)
	  JOIN ONLY kaname.project_resource_quotas q ON q.xmin=k.xmin AND q.carrier_type='iam.user'
	    AND q.carrier_id=k.user_id AND q.kind='iam.user.accessKey'
	  WHERE ch.challenge=$1 AND ch.purpose='registration' AND ch.issued_at<=ch.consumed_at AND ch.consumed_at<ch.expires_at
	    AND k.id=$2 AND k.user_id=$3 AND k.credential_id=$4 AND k.user_handle=$5 AND k.name=$6
	    AND k.algorithm=-7 AND k.last_used_at IS NULL AND octet_length(k.public_key)>0
	    AND a.tenant_account_id=$7)`, challenge.GetChallenge(), keyID, c.user, request.GetCredential().GetId(),
		challenge.GetUser().GetId(), request.GetName(), c.r.a).Scan(&exact))
	require.True(t, exact, "the exact challenge, WebAuthn row, quota and audit share one transaction")
	expected := [3]int64{before[0] + 1, before[1] + 1, before[2] + 1}
	require.Equal(t, expected, c.effects(t))

	replay, err := h.FinishRegistration(ctx, request)
	require.Nil(t, replay)
	requireAccessKeyRegistrationReason(t, status.Convert(err), codes.FailedPrecondition, accesskeys.ReasonChallengeConsumed)
	require.Equal(t, expected, c.effects(t))
}

func (c accessKeyRegistrationCeremony) checkFreshnessWait(t *testing.T, ctx context.Context, h *accesskeys.Handler, seat string) {
	t.Helper()
	challenge, request := c.response(t, ctx, h)
	before := c.effectVersions(t)
	original, found, err := c.store.Challenge(ctx, challenge.GetChallenge(), domain.UserID(c.user), domain.ChallengeForRegistration)
	require.NoError(t, err)
	require.True(t, found)
	require.Nil(t, original.ConsumedAt)
	holder, err := c.r.admin.Begin(c.r.ctx)
	require.NoError(t, err)
	defer func() { _ = holder.Rollback(context.WithoutCancel(c.r.ctx)) }()
	tag, err := holder.Exec(c.r.ctx, `UPDATE ONLY kaname.human_sessions
	  SET last_presented_at=clock_timestamp()-interval '16 minutes' WHERE id=$1`, c.session)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())

	// The front end still sees the fresh committed session. The protected
	// transaction must wait for the newer row before taking its final clock.
	op, err := h.FinishRegistration(ctx, request)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		var waiting bool
		err := c.r.admin.QueryRow(c.r.ctx, `SELECT EXISTS(
		  SELECT FROM pg_catalog.pg_stat_activity a WHERE a.usename=$1 AND a.datname=current_database()
		    AND $2::integer=ANY(pg_catalog.pg_blocking_pids(a.pid))
		    AND a.query LIKE '%authority_access_key_registration_prewait_v1%')`,
			seat, int(holder.Conn().PgConn().PID())).Scan(&waiting)
		return err == nil && waiting
	}, 5*time.Second, 20*time.Millisecond)
	require.NoError(t, holder.Commit(c.r.ctx))

	done := awaitOperation(t, ctx, c.ops, op.GetId())
	require.NotNil(t, done.Error)
	require.Nil(t, done.Response)
	requireAccessKeyRegistrationReason(t, status.FromProto(done.Error), codes.PermissionDenied, accesskeys.ReasonSessionNotFresh)
	require.Equal(t, before, c.effectVersions(t))
	ch, found, err := c.store.Challenge(ctx, challenge.GetChallenge(), domain.UserID(c.user), domain.ChallengeForRegistration)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, original, ch)

	tag, err = c.r.admin.Exec(c.r.ctx, `UPDATE ONLY kaname.human_sessions SET last_presented_at=clock_timestamp() WHERE id=$1`, c.session)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	c.checkCompletion(t, ctx, h, challenge, request)
}

func requireAccessKeyRegistrationReason(t *testing.T, s *status.Status, code codes.Code, reason string) {
	t.Helper()
	require.Equal(t, code, s.Code(), "%v", s.Err())
	for _, detail := range s.Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok && info.GetReason() == reason {
			return
		}
	}
	t.Fatalf("expected %s in %v", reason, s)
}
