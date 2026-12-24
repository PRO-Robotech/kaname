// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func membershipCommandFixture(t *testing.T, full bool) (protocolRig, *pg.MembershipAccessControl, context.Context, domain.MembershipAccessChange) {
	t.Helper()
	return membershipCommandFixtureWithSetup(t, full, nil)
}

func membershipCommandFixtureWithSetup(t *testing.T, full bool, setup func(protocolRig, operationLogins, domain.UserID)) (
	protocolRig, *pg.MembershipAccessControl, context.Context, domain.MembershipAccessChange,
) {
	t.Helper()
	return membershipCommandFixtureWithTrace(t, full, setup, nil, 0)
}

func membershipCommandFixtureWithTrace(t *testing.T, full bool, setup func(protocolRig, operationLogins, domain.UserID), trace pgx.QueryTracer, grantLifetime time.Duration) (
	protocolRig, *pg.MembershipAccessControl, context.Context, domain.MembershipAccessChange,
) {
	t.Helper()
	r, owner := writerProtocolRigBeforePreparation(t)
	logins := operationLoginsWithScope(t, r.admin, true)
	ctx, operator := membershipCommandLogin(t, r, logins, logins.first.ctx, "memcmd", 0x4641)
	target := domain.UserID(seedMemberUser(t, r.ctx, r.admin, r.a, "signed-membership-target"))
	seedMembership(t, r.ctx, r.admin, target, domain.AccountID(r.a), "ACTIVE")
	var membership domain.MembershipID
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT membership_id FROM ONLY kaname_history.membership_instances
 WHERE account_id=$1 AND user_id=$2`, r.a, target).Scan(&membership))
	if setup == nil {
		sevenCRUDSystemRelation(t, r, string(target), "account", r.a, "viewer")
	} else {
		setup(r, logins, target)
	}
	grantMembershipFixturePlatform(t, r, operator, grantLifetime)

	pool, seatName, _ := roleActorFiniteLogin(t, r)
	if trace != nil {
		cfg := pool.Config()
		cfg.ConnConfig.Tracer = multitracer.New(cfg.ConnConfig.Tracer, trace)
		traced, err := pgxpool.NewWithConfig(r.ctx, cfg)
		require.NoError(t, err)
		t.Cleanup(traced.Close)
		pool = traced
	}
	baseSeat := pg.New(pool, nil)
	seat := baseSeat
	enrollment := pg.WriterEnrollment{Bundle: r.bundle, RuntimeRole: r.role, ExecutorRole: seatName, Full: full}
	if full {
		fullContractActivate(t, r)
		publication, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
		require.NoError(t, err)
		snapshot, err := pg.NewCatalogRepo(r.runtime).LoadActivePublication(ctx)
		require.NoError(t, err)
		ctx, err = authzsnapshot.WithContext(ctx, &snapshot)
		require.NoError(t, err)
		published := func(base *pg.Repository) *pg.Repository {
			t.Helper()
			contract, err := pg.NewPublishedFullWriterContract(ctx, base, publication)
			require.NoError(t, err)
			repo, err := base.WithFullWriterContract(contract)
			require.NoError(t, err)
			return repo
		}
		r.repo, seat = published(r.repo), published(baseSeat)
		r.bundle = publication.Bundle
		enrollment.Bundle, enrollment.Revision, enrollment.Digest = r.bundle, publication.Revision, publication.Digest
	} else {
		require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	}
	require.NoError(t, owner.EnrollMembershipAccess(r.ctx, baseSeat, enrollment))
	if !full {
		require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	}

	ops, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	control, err := pg.NewMembershipAccessControl(ctx, r.repo, seat, r.bundle, ops, enrollment.Revision, enrollment.Digest)
	require.NoError(t, err)
	require.NotNil(t, control)
	return r, control, ctx, domain.MembershipAccessChange{
		Account: domain.AccountID(r.a), Membership: membership, Reason: domain.SuspendForAbuse, Key: ids.NewID("req"),
	}
}

func grantMembershipFixturePlatform(t *testing.T, r protocolRig, operator domain.UserID, lifetime time.Duration) {
	t.Helper()
	_, err := r.admin.Exec(r.ctx, `WITH grant_row AS (
 INSERT INTO kaname.cluster_admin_grants(id,cluster_id,subject_type,subject_id,granted_by,granted_until)
 VALUES($1,$2,'user',$3,(SELECT owner_user_id FROM ONLY kaname.accounts WHERE id=$4),
        CASE WHEN $5::double precision>0 THEN clock_timestamp()+make_interval(secs=>$5) END)
 RETURNING cluster_id,subject_id
 ) INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 SELECT 'cluster',cluster_id,'system_admin','user:'||subject_id FROM grant_row`,
		domain.NewKac127ID(domain.PrefixClusterAdminGrant), domain.ClusterSingletonID, operator, r.a, lifetime.Seconds())
	require.NoError(t, err)
}

func membershipCommandLogin(t *testing.T, r protocolRig, logins operationLogins, scene domain.CeremonyContext, tag string, nonce int) (context.Context, domain.UserID) {
	t.Helper()
	operator := domain.UserID(scene.UserID)
	lmTOTP(t, pg.NewLoginMethodRepo(r.admin), operator, "synthetic-"+tag+"-factor", domain.LoginMethodStateActive)
	session := hsSession(operator, ceremonyPad(tag), time.Now().UTC().Add(-time.Minute))
	session.OperationScope = domain.OperationScope{Global: true}
	session.AssuranceLevel = "2"
	session.PresentedMethods = []string{"password", "totp"}
	hsIssue(t, pg.NewHumanSessionRepo(r.admin), session)
	refreshSuspensionFactor(t, r, session.ID, true)

	scene = siblingOf(scene, tag)
	scene.SessionID = string(session.ID)
	issued := logins.rig.exchangeIn(t, scene, nonce)
	token, err := logins.rig.signer.Sign(r.ctx, tokensigner.Request{
		Subject: string(operator), Audience: []string{presentedAudience}, TokenType: tokenpolicy.TokenTypeAccess, TTL: assertionTokenTTL,
		Claims: map[string]any{domain.ClaimPrincipalType: "user", domain.ClaimPrincipalID: string(operator), "acr": "2"},
	})
	require.NoError(t, err)
	require.NoError(t, logins.rig.recorder.RecordAccessToken(r.ctx, token.JTI, scene.FamilyID, token.IssuedAt, token.ExpiresAt))
	issued.at = token
	ctx := logins.presented(t, issued)
	jti, ok := callerorigin.CredentialIDFrom(ctx)
	require.True(t, ok)
	require.Equal(t, token.JTI, jti)
	return ctx, operator
}

func TestMembershipAccessSignedTransitions(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, entry := range []struct {
		name string
		full bool
	}{{"gen1", false}, {"full", true}} {
		t.Run(entry.name, func(t *testing.T) {
			r, control, ctx, suspend := membershipCommandFixture(t, entry.full)
			success := func(in domain.MembershipAccessChange) string {
				t.Helper()
				op, err := control.ChangeMembershipAccess(ctx, in)
				require.NoError(t, err)
				require.NotNil(t, op)
				require.NotEmpty(t, op.ID)
				require.True(t, op.Done)
				require.Nil(t, op.Error)
				return op.ID
			}
			check := func(wantRevision int64, wantSuspended bool, wantOp string) {
				t.Helper()
				var revision, events int64
				var suspended bool
				var op string
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT s.revision,s.suspended,s.operation_id,
 (SELECT count(*) FROM ONLY kaname_history.membership_changes e
  WHERE (e.account_id,e.user_id)=(s.account_id,s.user_id))
 FROM ONLY kaname_history.membership_access s WHERE s.account_id=$1 AND s.membership_id=$2`,
					suspend.Account, suspend.Membership).Scan(&revision, &suspended, &op, &events))
				require.Equal(t, wantRevision, revision)
				require.Equal(t, wantRevision, events)
				require.Equal(t, wantSuspended, suspended)
				require.Equal(t, wantOp, op)
			}
			first := success(suspend)
			check(1, true, first)
			require.Equal(t, first, success(suspend))
			check(1, true, first)

			resume := suspend
			resume.Reason, resume.ExpectedRevision, resume.Key = domain.ResumeAfterAbuse, 1, ids.NewID("req")
			second := success(resume)
			require.NotEqual(t, first, second)
			check(2, false, second)
			require.Equal(t, second, success(resume))
			require.Equal(t, first, success(suspend), "the first receipt survives a later successful transition")
			check(2, false, second)
		})
	}
}
