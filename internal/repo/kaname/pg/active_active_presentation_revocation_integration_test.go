// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/sa_keys"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestActiveActivePresentation_UserForceLogout(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16 in Docker")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	writer := replicaPool(t, ctx, dsn)
	target := ceremonyScene(t, ctx, writer, "aav1ct")
	neighbor := ceremonyScene(t, ctx, writer, "aapeer1")
	rig := newFamilyRig(t, writer)
	targetLogin := rig.exchangeIn(t, target, 0x12860)
	neighborLogin := rig.exchangeIn(t, neighbor, 0x12862)
	// This token has no family record, so an end-of-session verdict cannot
	// hide a stale result for the user cutoff.
	personal := signReplicaPresentation(t, ctx, rig.signer, target.UserID, "user", "")
	revoked := []replicaPresentation{
		{token: targetLogin.at, subject: target.UserID, kind: "user"},
		personal,
	}
	unaffected := []replicaPresentation{
		{token: neighborLogin.at, subject: neighbor.UserID, kind: "user"},
	}
	ops := operations.NewRepo(writer, "kaname")
	handler := internaliam.NewHandler(internaliam.NewLookupSubjectUseCase(nil), nil).
		WithAdminChecker(allowCodeIssueForceLogoutAdmin{}).
		WithOperations(ops).
		WithOwnSessions(kanamepg.NewHumanSessionRepo(writer)).
		WithCutoffClock(kanamepg.NewSharedClock(writer))

	checkReplicaRevocation(t, ctx, dsn, writer, rig.keys, revoked, unaffected, func() {
		admin := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: neighbor.UserID})
		op, err := handler.ForceLogout(admin, &iamv1.ForceLogoutRequest{UserId: target.UserID})
		require.NoError(t, err)
		require.True(t, op.GetDone())
		require.Nil(t, op.GetError())
		var result iamv1.ForceLogoutResult
		require.NoError(t, op.GetResponse().UnmarshalTo(&result))
		require.EqualValues(t, 1, result.GetRevokedCount())
	})

	authority := kanamepg.NewMintedTokenRevocationRepo(writer)
	cutoff, found, err := authority.RevokedBefore(ctx, target.UserID)
	require.NoError(t, err)
	require.True(t, found)
	require.False(t, cutoff.Before(personal.token.IssuedAt))
	for _, item := range []struct {
		login codeScene
		ended bool
	}{{targetLogin, true}, {neighborLogin, false}} {
		var ended bool
		require.NoError(t, writer.QueryRow(ctx,
			`SELECT ended_at IS NOT NULL FROM kaname.human_sessions WHERE id=$1`, item.login.ctx.SessionID).Scan(&ended))
		require.Equal(t, item.ended, ended)
		familyRevoked, err := authority.FamilyRevoked(ctx, item.login.at.JTI)
		require.NoError(t, err)
		require.Equal(t, item.ended, familyRevoked)
	}
}

// A session end revokes one family without setting a subject-wide cutoff.
// Both sessions use the same user, client and clock on all readers.
func TestActiveActivePresentation_OneSessionEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16 in Docker")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	writer := replicaPool(t, ctx, dsn)
	scene := ceremonyScene(t, ctx, writer, "aa1ne")
	kept := siblingOf(scene, "aakeep")
	kept.SessionID = "hs-" + ceremonyPad("aakeep")
	_, err := writer.Exec(ctx, `INSERT INTO kaname.human_sessions
		(id,user_id,bearer_digest,authenticated_at,last_presented_at,expires_at,assurance_level,presented_methods)
		VALUES ($1,$2,$3,now(),now(),now()+interval '1 hour','1',ARRAY['password'])`,
		kept.SessionID, scene.UserID, ceremonyDigest(0x1286f))
	require.NoError(t, err)
	rig := newFamilyRig(t, writer)
	ended := rig.exchangeIn(t, scene, 0x12868)
	live := rig.exchangeIn(t, kept, 0x1286a)
	rig.requireNoSubjectCutoff(t, scene.UserID)
	checkReplicaRevocation(t, ctx, dsn, writer, rig.keys,
		[]replicaPresentation{{token: ended.at, subject: scene.UserID, kind: "user"}},
		[]replicaPresentation{{token: live.at, subject: scene.UserID, kind: "user"}}, func() {
			subject := domain.UserID(scene.UserID)
			w, err := kanamepg.NewHumanSessionRepo(writer).ForceLogoutWriter(ctx, subject, time.Second)
			require.NoError(t, err)
			defer func() { _ = w.Rollback(context.WithoutCancel(ctx)) }()
			count, err := w.EndOtherSessions(ctx, subject, domain.HumanSessionID(kept.SessionID), time.Now().UTC(), domain.RevokeReasonLogout)
			require.NoError(t, err)
			require.Equal(t, 1, count)
			require.NoError(t, w.Commit(ctx))
		})
	rig.requireNoSubjectCutoff(t, scene.UserID)
	reason, found := familyReason(t, writer, scene.FamilyID)
	require.True(t, found)
	require.NotNil(t, reason)
	require.Equal(t, string(domain.FamilyRevokedBySessionEnd), *reason)
	reason, found = familyReason(t, writer, kept.FamilyID)
	require.True(t, found)
	require.Nil(t, reason)
}

func TestActiveActivePresentation_ServiceAccountKeyRevoke(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16 in Docker")
	}
	fixture := newAssertionFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	rig := newFamilyRig(t, fixture.pool)
	const target = "soc00000000000012860"
	const neighbor = "soc00000000000012861"
	fixture.seedSAClient(t, target, rig.keys.mat.PublicKeyPEM, "ES256")
	fixture.seedSAClient(t, neighbor, rig.keys.mat.PublicKeyPEM, "ES256")
	revoked := []replicaPresentation{
		signReplicaPresentation(t, ctx, rig.signer, fixture.sva, domain.SubjectTypeServiceAccount, target),
	}
	unaffected := []replicaPresentation{
		signReplicaPresentation(t, ctx, rig.signer, fixture.sva, domain.SubjectTypeServiceAccount, neighbor),
	}

	keys := kanamepg.NewSAOAuthClientRepo(fixture.pool)
	ops := operations.NewRepo(fixture.pool, "kaname")
	revoke := sa_keys.NewRevokeSAKeyUseCase(keys, kanamepg.NewPoolTxBeginner(fixture.pool), ops).
		WithAuditEmitter(kanamepg.NewAuditOutboxEmitter(fixture.pool))
	owner := domain.ServiceAccountID(fixture.sva)
	checkReplicaRevocation(t, ctx, fixture.dsn, fixture.pool, rig.keys, revoked, unaffected, func() {
		actor := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: fixture.user})
		op, err := revoke.Execute(actor, sa_keys.RevokeInput{ServiceAccountID: owner, KeyID: target})
		require.NoError(t, err)
		completed := awaitOperation(t, ctx, ops, op.ID)
		require.Nil(t, completed.Error)
		require.NotNil(t, completed.Response)
		var result iamv1.RevokeSAKeyResponse
		require.NoError(t, completed.Response.UnmarshalTo(&result))
		require.Equal(t, target, result.GetKeyId())
		require.NotNil(t, result.GetRevokedAt())
	})

	authority := kanamepg.NewMintedTokenRevocationRepo(fixture.pool)
	cutoff, found, err := authority.RevokedBefore(ctx, target)
	require.NoError(t, err)
	require.True(t, found)
	require.False(t, cutoff.Before(revoked[0].token.IssuedAt))
	exists, err := keys.ExistsOwnedByID(ctx, owner, target)
	require.NoError(t, err)
	require.False(t, exists)
	exists, err = keys.ExistsOwnedByID(ctx, owner, neighbor)
	require.NoError(t, err)
	require.True(t, exists)
}

type replicaPresentation struct {
	token   tokensigner.Token
	subject string
	kind    domain.SubjectType
}

func signReplicaPresentation(t *testing.T, ctx context.Context, signer *tokensigner.Signer,
	subject string, kind domain.SubjectType, saKey string,
) replicaPresentation {
	t.Helper()
	claims := map[string]any{
		domain.ClaimPrincipalType: string(kind),
		domain.ClaimPrincipalID:   subject,
	}
	if saKey != "" {
		claims[domain.ClaimSAKeyID] = saKey
	}
	tok, err := signer.Sign(ctx, tokensigner.Request{
		Subject:   subject,
		Audience:  []string{presentedAudience},
		TokenType: tokenpolicy.TokenTypeAccess,
		TTL:       assertionTokenTTL,
		Claims:    claims,
	})
	require.NoError(t, err)
	return replicaPresentation{token: tok, subject: subject, kind: kind}
}

func checkReplicaRevocation(t *testing.T, ctx context.Context, dsn string, writer *pgxpool.Pool,
	keys issuanceKeys, revoked, unaffected []replicaPresentation, revoke func(),
) {
	t.Helper()
	var version int
	require.NoError(t, writer.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version))
	require.Equal(t, 16, version/10000)
	t.Logf("PostgreSQL server_version_num=%d", version)

	config, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	var isolated atomic.Bool
	config.MaxConns = 1
	config.BeforeConnect = func(context.Context, *pgx.ConnConfig) error {
		if isolated.Load() {
			return errors.New("test replica cannot reconnect to PostgreSQL")
		}
		return nil
	}
	isolatedPool, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	t.Cleanup(isolatedPool.Close)

	// Hold the reader clock fixed across the entire sequence. A prior
	// positive verdict cannot age out and hide stale authorization.
	now, err := kanamepg.NewSharedClock(writer).Now(ctx)
	require.NoError(t, err)
	newReader := func(pool *pgxpool.Pool) *presentedcred.Reader {
		r, err := presentedcred.New(presentedcred.Config{
			Issuer:             assertionIssuer,
			Audience:           presentedAudience,
			AllowedAlgorithms:  []string{tokenpolicy.AlgES256},
			Keys:               keys,
			Revocations:        kanamepg.NewMintedTokenRevocationRepo(pool),
			RevocationCacheTTL: time.Minute,
			Clock:              func() time.Time { return now },
			Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		require.NoError(t, err)
		return r
	}
	serving := newReader(replicaPool(t, ctx, dsn))
	disconnected := newReader(isolatedPool)
	accepted := presentedcred.Stats{Accepted: 1}
	refused := presentedcred.Stats{Refused: 1}
	unavailable := presentedcred.Stats{Unavailable: 1}
	for _, credential := range slices.Concat(revoked, unaffected) {
		requireReplicaPresentation(t, ctx, serving, credential, accepted)
		requireReplicaPresentation(t, ctx, disconnected, credential, accepted)
	}

	// Disconnect the warmed reader before the writer commits the revocation.
	// Keep its pool from reconnecting until the fail-closed checks finish.
	var pid int
	require.NoError(t, isolatedPool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
	isolated.Store(true)
	var terminated bool
	require.NoError(t, writer.QueryRow(ctx, `SELECT pg_terminate_backend($1, 5000)`, pid).Scan(&terminated))
	require.True(t, terminated)
	var connected bool
	require.NoError(t, writer.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1)`, pid).Scan(&connected))
	require.False(t, connected, "the isolated replica's PostgreSQL backend must be gone")

	revoke()
	checkCommitted := func(t *testing.T, reader *presentedcred.Reader) {
		t.Helper()
		for _, credential := range revoked {
			requireReplicaPresentation(t, ctx, reader, credential, refused)
		}
		for _, credential := range unaffected {
			requireReplicaPresentation(t, ctx, reader, credential, accepted)
		}
	}
	t.Run("previously_serving", func(t *testing.T) {
		checkCommitted(t, serving)
	})
	cold := newReader(replicaPool(t, ctx, dsn))
	t.Run("new_replica", func(t *testing.T) {
		checkCommitted(t, cold)
	})

	t.Run("database_disconnected", func(t *testing.T) {
		for _, credential := range revoked {
			requireReplicaPresentation(t, ctx, disconnected, credential, unavailable)
		}
		for _, credential := range unaffected {
			requireReplicaPresentation(t, ctx, disconnected, credential, unavailable)
		}
		checkCommitted(t, cold)
	})

	isolated.Store(false)
	t.Run("same_reader_reconnected", func(t *testing.T) {
		checkCommitted(t, disconnected)
		var replacement int
		require.NoError(t, isolatedPool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&replacement))
		require.NotEqual(t, pid, replacement)
	})
}

func requireReplicaPresentation(t *testing.T, ctx context.Context, reader *presentedcred.Reader,
	credential replicaPresentation, want presentedcred.Stats,
) {
	t.Helper()
	before := reader.Stats()
	called := false
	call := metadata.NewIncomingContext(ctx, metadata.Pairs(presentedcred.MetadataKey, "Bearer "+credential.token.Token))
	_, err := reader.UnaryOver(nil)(call, nil, &grpc.UnaryServerInfo{FullMethod: iamv1.AuthorizeService_WhoAmI_FullMethodName},
		func(ctx context.Context, _ any) (any, error) {
			called = true
			principal := operations.PrincipalFromContext(ctx)
			require.Equal(t, credential.subject, principal.ID)
			require.Equal(t, string(credential.kind), principal.Type)
			return nil, nil
		})
	if want.Accepted == 1 {
		require.NoError(t, err)
		require.True(t, called)
	} else {
		require.Equal(t, codes.Unauthenticated, status.Code(err))
		require.Equal(t, presentedcred.RefusalMessage, status.Convert(err).Message())
		require.False(t, called)
	}
	after := reader.Stats()
	require.Equal(t, want, presentedcred.Stats{
		Accepted:    after.Accepted - before.Accepted,
		Refused:     after.Refused - before.Refused,
		Unavailable: after.Unavailable - before.Unavailable,
	})
}
