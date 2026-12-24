// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	"github.com/PRO-Robotech/kaname/internal/refusaldomain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// Two independent credentials for one machine cannot identify the humans
// behind it. Neither caller may cancel on behalf of an unverified person.
func TestOperationTarget_SharedServiceAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	one, two := sharedOperationLogin(t, l, "soc00000000000000011"), sharedOperationLogin(t, l, "soc00000000000000012")
	require.NotEqual(t, one.at.JTI, two.at.JTI)
	writer := l.presented(t, one)
	op := operationFor(t, writer, &iamv1.UpdateAccountMetadata{AccountId: string(l.a)})
	require.NoError(t, repo.Create(writer, op))
	snapshot := &iamv1.Account{Id: string(l.a), Name: "private-name", Description: "internal description"}
	var reads atomic.Int32
	read := func(context.Context, domain.ResourceRef) (proto.Message, error) {
		reads.Add(1)
		return snapshot, nil
	}
	conn, front := operationWireReader(t, l, repo.PublicResultReads(read), nil)
	client := operationpb.NewOperationServiceClient(conn)
	for _, login := range []codeScene{two, one} {
		gc := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "Bearer "+login.at.Token))
		response, err := client.Get(gc, &operationpb.GetOperationRequest{OperationId: op.ID})
		require.NoError(t, err)
		require.True(t, proto.Equal(shared.AuthorReceipt(&op), response))
		_, err = client.Cancel(gc, &operationpb.CancelOperationRequest{OperationId: op.ID})
		require.Equal(t, codes.NotFound, status.Code(err))
		rec := httptest.NewRecorder()
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/operations/"+op.ID+":cancel", strings.NewReader(""))
		request.Header.Set("Authorization", "Bearer "+login.at.Token)
		front.ServeHTTP(rec, request)
		require.Equal(t, http.StatusNotFound, rec.Code)
	}
	pending, err := repo.Get(ctx, op.ID)
	require.NoError(t, err)
	require.False(t, pending.Done)
	packed, err := anypb.New(snapshot)
	require.NoError(t, err)
	require.NoError(t, repo.MarkDone(ctx, op.ID, packed))
	op.Done = true
	for _, login := range []codeScene{one, two} {
		gc := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "Bearer "+login.at.Token))
		response, err := client.Get(gc, &operationpb.GetOperationRequest{OperationId: op.ID})
		require.NoError(t, err)
		require.True(t, proto.Equal(shared.AuthorReceipt(&op), response))
		rec := httptest.NewRecorder()
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/operations/"+op.ID, nil)
		request.Header.Set("Authorization", "Bearer "+login.at.Token)
		front.ServeHTTP(rec, request)
		require.Equal(t, http.StatusOK, rec.Code)
		var body operationpb.Operation
		require.NoError(t, protojson.Unmarshal(rec.Body.Bytes(), &body))
		require.True(t, proto.Equal(response, &body))
		require.NotContains(t, rec.Body.String(), "private")
	}
	require.Zero(t, reads.Load())
}

func sharedOperationLogin(t *testing.T, l operationLogins, key string) codeScene {
	const sa = "sva00000000000000017"

	t.Helper()
	// Both credentials represent one live machine. The reader checks the
	// current account at presentation, independently of the signed key ID.
	_, err := l.rig.pool.Exec(t.Context(), `
		INSERT INTO kaname.service_accounts (id, account_id, name)
		VALUES ($1, $2, 'shared-operation-login')
		ON CONFLICT (id) DO NOTHING`, sa, string(l.a))
	require.NoError(t, err)
	at, err := l.rig.signer.Sign(t.Context(), tokensigner.Request{Subject: sa, Audience: []string{presentedAudience},
		TokenType: tokenpolicy.TokenTypeAccess, TTL: assertionTokenTTL, Claims: map[string]any{
			domain.ClaimPrincipalType: "service_account", domain.ClaimPrincipalID: sa, domain.ClaimSAKeyID: key, "acr": "2",
		}})
	require.NoError(t, err)
	return codeScene{at: at}
}

// The group in this fixture has no grants. Only this one group may
// reach the membership writer.
type emptyFixtureGroup domain.GroupID

func (g emptyFixtureGroup) RequireForGroup(_ context.Context, id domain.GroupID) error {
	if string(g) != string(id) {
		return status.Error(codes.PermissionDenied, "unexpected group")
	}
	return nil
}

// These are the two reference-error assertions behind project and group
// Newman receipts. Keep checking both the exact private outcome and the
// absence of the private fields on the two public transports.
func TestOperationTarget_SharedReferenceRefusals(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	require.NoError(t, refusaldomain.Declare(refusaldomain.ProductSuffix))
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	storage := pg.New(pool, nil)
	l.first = sharedOperationLogin(t, l, "soc00000000000000011")
	writer := l.presented(t, l.first)
	read := readDeletionRefusal(t, l, repo.PublicReads())
	verify := func(id, reason, message string) {
		t.Helper()
		done := awaitOperation(t, ctx, repo, id)
		require.Equal(t, int32(codes.FailedPrecondition), done.Error.GetCode(), "%v", done.Error)
		require.Equal(t, message, done.Error.Message)
		require.Len(t, done.Error.Details, 1)
		var info errdetails.ErrorInfo
		require.NoError(t, done.Error.Details[0].UnmarshalTo(&info))
		require.Equal(t, reason, info.Reason)
		require.Equal(t, refusaldomain.For(refusaldomain.ServiceIAM), info.Domain)
		checkHoldDetail(t, read(id), "")
	}
	projectID := ids.NewID(domain.PrefixProject)
	_, err = pool.Exec(ctx, `INSERT INTO kaname.projects(id,account_id,name) VALUES($1,$2,'test-oh')`, projectID, string(l.a))
	require.NoError(t, err)
	roleID := ids.NewID(domain.PrefixRole)
	_, err = pool.Exec(ctx, `INSERT INTO kaname.roles(id,project_id,name,description,permissions) VALUES($1,$2,'test_oh','private','["iam.project.*.get"]'::jsonb)`, roleID, projectID)
	require.NoError(t, err)
	op, err := project.NewDeleteProjectUseCase(storage, repo).Execute(writer, domain.ProjectID(projectID))
	require.NoError(t, err)
	verify(op.ID, "REFERENCE_IN_USE", "Project "+projectID+" is not empty (iam.role: 1)")
	var intact bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM kaname.projects p JOIN kaname.roles r ON r.project_id=p.id WHERE p.id=$1 AND r.id=$2)`, projectID, roleID).Scan(&intact))
	require.True(t, intact)
	gid := domain.GroupID(ids.NewID(domain.PrefixGroup))
	_, err = pool.Exec(ctx, `INSERT INTO kaname.groups(id,account_id,name) VALUES($1,$2,'group-oh')`, string(gid), string(l.a))
	require.NoError(t, err)
	op, err = group.NewAddMemberUseCase(storage, repo).WithGrantAuthority(emptyFixtureGroup(gid)).Execute(writer, group.AddMemberInput{
		GroupID: gid, MemberType: domain.SubjectTypeUser, MemberID: "usr0000000000000ghst",
	})
	require.NoError(t, err)
	verify(op.ID, "REFERENCE_MISSING", "referenced resource does not exist; create it or correct the reference before retrying")
	var count int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM kaname.group_members WHERE group_id=$1", string(gid)).Scan(&count))
	require.Zero(t, count)
}

func TestOperationTarget_SharedMembershipRefusals(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	require.NoError(t, refusaldomain.Declare(refusaldomain.ProductSuffix))
	f := newInviteDecisionFixture(t)
	r := f.r
	ctx, pool := r.ctx, r.admin
	grantInviteAccountAdmin(t, f)
	grantInviteScopeAdmin(t, f, domain.ScopeAnchor{Type: "project", ID: string(f.project)})
	door := delegationNativeDoor{r: r}
	for _, relation := range []string{"editor", "member_remover"} {
		allowed, err := door.Check(ctx, "user:"+f.actor, relation, "account:"+r.a)
		require.NoError(t, err)
		require.True(t, allowed, relation)
	}

	l := twoOperationLogins(t, pool)
	l.a, l.b = domain.AccountID(r.a), domain.AccountID(r.b)
	actor := domain.UserID(f.actor)
	seedMembership(t, ctx, pool, actor, l.b, "ACTIVE")
	lmTOTP(t, pg.NewLoginMethodRepo(pool), actor, "synthetic-shared-membership-factor", domain.LoginMethodStateActive)
	scene := l.first.ctx
	scene.UserID = f.actor
	l.first = sharedMembershipRefusalLogin(t, r, l, scene, l.a, "omra", 0x4a20)
	l.second = sharedMembershipRefusalLogin(t, r, l, scene, l.b, "omrb", 0x4a30)
	writer := l.presented(t, l.first)

	repo, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	repo.WithMembershipAuthority(func(context.Context) (*granteffect.Bundle, *pg.FullWriterContract, error) {
		return r.bundle, nil, nil
	})
	identity, err := pg.NewHumanAdmissionParticipant(ctx, r.repo, r.bundle)
	require.NoError(t, err)
	read := readDeletionRefusal(t, l, repo.PublicReads())

	rec, _ := newReconciler(pool)
	create := user.NewInviteUserUseCase(r.repo, repo, door).
		WithInviteDecisions(f.runner).
		WithInviteTTL(time.Hour).
		WithInviteMailRateLimit(outboxtypes.InviteMailRateLimit{MaxPerWindow: 5, Window: time.Hour}, nil).
		WithObjectReconciler(rec)
	in := membershipapp.CreateInput{AccountID: l.a, Email: "member@example.org", ProjectID: f.project, RoleID: f.role}
	pid := string(f.project)
	op, err := create.CreateMembership(writer, in)
	require.NoError(t, err)
	bound := awaitOperation(t, ctx, repo, op.ID)
	require.Nil(t, bound.Error)
	var member iamv1.Membership
	require.NoError(t, bound.Response.UnmarshalTo(&member))
	require.Equal(t, r.a, member.GetAccountId())
	require.Equal(t, iamv1.Membership_PENDING, member.GetState())
	var uid, bid string
	require.NoError(t, pool.QueryRow(ctx, `SELECT subject_id,id FROM kaname.access_bindings WHERE resource_id=$1 AND role_id=$2`, pid, string(in.RoleID)).Scan(&uid, &bid))
	require.Equal(t, uid, member.GetUserId())
	again, err := create.CreateMembership(writer, in)
	require.NoError(t, err)
	duplicate := awaitOperation(t, ctx, repo, again.ID)
	require.Equal(t, int32(codes.AlreadyExists), duplicate.Error.GetCode(), "%v", duplicate.Error)
	require.Equal(t, "these permissions are already granted to "+uid+" on project:"+pid, duplicate.Error.Message)
	getDuplicate := readOperationRefusal(t, l, repo.PublicReads(), codes.AlreadyExists)
	checkHoldDetail(t, getDuplicate(again.ID), "")

	remove, err := user.NewRemoveFromAccountUseCase(r.repo, repo).
		WithIdentityLifecycleWriter(identity).Execute(writer, domain.UserID(uid), l.a)
	require.NoError(t, err)
	blocked := awaitOperation(t, ctx, repo, remove.ID)
	require.Equal(t, int32(codes.FailedPrecondition), blocked.Error.GetCode(), "%v", blocked.Error)
	require.Equal(t, "User "+uid+" still has active access bindings in Account "+string(l.a)+" and cannot be removed from it: "+bid+" (1 total); revoke them before removing the membership", blocked.Error.Message)
	require.Len(t, blocked.Error.Details, 1)
	var info errdetails.ErrorInfo
	require.NoError(t, blocked.Error.Details[0].UnmarshalTo(&info))
	require.Equal(t, "MEMBERSHIP_CARRIES_RIGHTS", info.Reason)
	require.Equal(t, bid, info.Metadata["blocking_binding_ids"])
	require.Equal(t, "1", info.Metadata["blocking_binding_count"])
	checkHoldDetail(t, read(remove.ID), "")

	conn, front := operationWireReader(t, l, repo.PublicReads(), nil)
	client := operationpb.NewOperationServiceClient(conn)
	bearerB := "Bearer " + l.second.at.Token
	b := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", bearerB))
	for _, id := range []string{again.ID, remove.ID} {
		_, err := client.Get(b, &operationpb.GetOperationRequest{OperationId: id})
		require.Equal(t, codes.NotFound, status.Code(err))
		reply := httptest.NewRecorder()
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/operations/"+id, nil)
		request.Header.Set("Authorization", bearerB)
		front.ServeHTTP(reply, request)
		require.Equal(t, http.StatusNotFound, reply.Code)
	}

	unbound, err := create.CreateMembership(writer, membershipapp.CreateInput{AccountID: l.a, Email: "unbound@example.org"})
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, ctx, repo, unbound.ID).Error)
	var person string
	require.NoError(t, pool.QueryRow(ctx, "SELECT id FROM kaname.users WHERE email='unbound@example.org'").Scan(&person))
	e := &removalEnv{pool: pool, repo: lifecycleOwner(r), ops: repo}
	grant := string(e.grantOn(t, "account", string(l.a), domain.UserID(person)))

	// Global identity deletion still uses the shared machine receipt.
	machine := l
	machine.first = sharedOperationLogin(t, l, "soc00000000000000011")
	del, err := user.NewDeleteUserUseCase(r.repo, repo).WithIdentityLifecycleWriter(identity).
		Execute(machine.presented(t, machine.first), domain.UserID(person))
	require.NoError(t, err)
	hold := awaitOperation(t, ctx, repo, del.ID)
	require.Equal(t, int32(codes.FailedPrecondition), hold.Error.GetCode(), "%v", hold.Error)
	require.Equal(t, "User "+person+" has active access bindings and cannot be deleted: AccessBinding "+grant+" on account "+string(l.a)+" is revoked by an administrator of that account (active bindings: 1)", hold.Error.Message)
	readMachine := readDeletionRefusal(t, machine, repo.PublicReads())
	checkHoldDetail(t, readMachine(del.ID), "")
}

func sharedMembershipRefusalLogin(t *testing.T, r protocolRig, logins operationLogins, scene domain.CeremonyContext, account domain.AccountID, tag string, nonce int) codeScene {
	t.Helper()
	return membershipTOTPLogin(t, r, logins, scene, account, tag, nonce, time.Minute, true)
}

func membershipTOTPLogin(t *testing.T, r protocolRig, logins operationLogins, scene domain.CeremonyContext, account domain.AccountID, tag string, nonce int, age time.Duration, stepUp bool) codeScene {
	t.Helper()
	person := domain.UserID(scene.UserID)
	session := hsSession(person, ceremonyPad(tag), time.Now().UTC().Add(-age))
	session.OperationScope = domain.OperationScope{AccountID: account}
	session.AssuranceLevel = "2"
	session.PresentedMethods = []string{"password", "totp"}
	sessions := pg.NewHumanSessionRepo(r.admin)
	hsIssue(t, sessions, session)
	if stepUp {
		updated, err := r.admin.Exec(r.ctx, `UPDATE kaname.human_sessions SET second_factor_verified_at=clock_timestamp(),login_totp_verified_at=NULL WHERE id=$1`, session.ID)
		require.NoError(t, err)
		require.EqualValues(t, 1, updated.RowsAffected())
	}

	scene.FamilyID = ids.NewHyphenID("tfm")
	scene.SessionID = string(session.ID)
	issued := logins.rig.exchangeIn(t, scene, nonce)
	token, err := logins.rig.signer.Sign(r.ctx, tokensigner.Request{
		Subject: scene.UserID, Audience: []string{presentedAudience},
		TokenType: tokenpolicy.TokenTypeAccess, TTL: assertionTokenTTL,
		Claims: map[string]any{
			domain.ClaimPrincipalType: "user", domain.ClaimPrincipalID: scene.UserID, "acr": "2",
		},
	})
	require.NoError(t, err)
	require.NoError(t, logins.rig.recorder.RecordAccessToken(r.ctx, token.JTI, scene.FamilyID, token.IssuedAt, token.ExpiresAt))
	issued.at = token
	ctx := logins.presented(t, issued)
	actor, err := authzguard.RequirePublicPrincipalACR(ctx, "2")
	require.NoError(t, err)
	require.Equal(t, scene.UserID, actor.ID)
	login, ok, err := authzguard.ResolveOperationLogin(ctx, pg.NewHumanSessionRepo(r.runtime))
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, session.ID, login.Session)
	require.Equal(t, session.OperationScope, login.Scope)
	return issued
}
