// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	sakeys "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/sa_keys"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// A foreign write invalidates the first snapshot. A second writer is already
// active when the retry starts. PostgreSQL lock observations order the race.
type snapshotRace struct {
	*stageQueryBarrier
	stale         chan string
	resume        chan struct{}
	first         sync.Once
	expected      string
	foreign       string
	accountWriter bool
	secondWriter  func() pgx.Tx
	snapshots     atomic.Int32
}

func newSnapshotRace(t *testing.T, r protocolRig, entry, expected string) *snapshotRace {
	t.Helper()
	return &snapshotRace{
		stageQueryBarrier: stageBarrier(t, entry), expected: expected,
		foreign: stageSeedGroups(t, r, r.b, 1, "other")[0],
		stale:   make(chan string, 1), resume: make(chan struct{}),
	}
}

func (b *snapshotRace) TraceQueryStart(ctx context.Context, c *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(strings.ToLower(q.SQL), "begin isolation level repeatable read") {
		b.snapshots.Add(1)
	}
	return b.stageQueryBarrier.TraceQueryStart(ctx, c, q)
}

func (b *snapshotRace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	var conflict *pgconn.PgError
	if errors.As(q.Err, &conflict) && conflict.Code == "40001" {
		b.first.Do(func() {
			b.stale <- conflict.Message
			select {
			case <-b.resume:
			case <-ctx.Done():
			}
		})
	}
}

func (b *snapshotRace) run(t *testing.T, r protocolRig, operation func() error) error {
	t.Helper()
	foreign := b.foreign
	change := func(label string) pgx.Tx {
		t.Helper()
		tx, err := r.runtime.Begin(r.ctx)
		require.NoError(t, err)
		lifecycleRollback(t, tx)
		in := r.intent(r.b)
		if !b.accountWriter {
			in.Plan = kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal}
		}
		r.enter(t, tx, in, "participant")
		tag, err := tx.Exec(r.ctx, `UPDATE kaname.groups SET labels=jsonb_build_object('tier',$2::text) WHERE id=$1`, foreign, label)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		return tx
	}
	done := make(chan error, 1)
	go func() { done <- operation() }()
	defer b.releaseStage()
	defer func() {
		select {
		case <-b.resume:
		default:
			close(b.resume)
		}
	}()
	select {
	case <-b.reached:
	case err := <-done:
		t.Fatalf("operation finished before signed entry: %v", err)
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	require.NoError(t, change("first").Commit(r.ctx))
	b.releaseStage()
	select {
	case message := <-b.stale:
		require.Equal(t, b.expected, message)
		t.Logf("first snapshot rejected: SQLSTATE 40001 (%s)", message)
	case err := <-done:
		t.Fatalf("first snapshot did not conflict: %v", err)
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	var writer pgx.Tx
	if b.secondWriter != nil {
		writer = b.secondWriter()
	} else {
		writer = change("second")
	}
	if b.accountWriter {
		// Hold an unrelated account through the entire retry. An exclusive
		// root or a wider account wait would block even after writer commits.
		other, err := r.runtime.Begin(r.ctx)
		require.NoError(t, err)
		lifecycleRollback(t, other)
		r.enter(t, other, r.intent(r.a), "participant")
		defer func() { _ = other.Rollback(context.WithoutCancel(r.ctx)) }()
	}
	close(b.resume)
	require.Eventually(t, func() bool {
		var waiting bool
		e := r.admin.QueryRow(r.ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity
			WHERE datname=current_database() AND $1::integer=ANY(pg_blocking_pids(pid)))`, writer.Conn().PgConn().PID()).Scan(&waiting)
		return e == nil && waiting
	}, 5*time.Second, 10*time.Millisecond)
	require.EqualValues(t, 1, b.snapshots.Load(), "the retry must wait before opening another snapshot")
	require.NoError(t, writer.Commit(r.ctx))
	select {
	case err := <-done:
		require.EqualValues(t, 2, b.snapshots.Load(), "the retry must take its snapshot after the second writer commits")
		return err
	case <-r.ctx.Done():
		return r.ctx.Err()
	}
}

func TestBindingStageFreshAccountViewerRestagesAfterForeignWrite(t *testing.T) {
	r := writerProtocolRig(t)
	user := seedMemberUser(t, r.ctx, r.admin, r.a, "fresh-account-viewer")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, user)
	require.NoError(t, err)
	id := groupLifecycleBinding(t, r, r.a, user, "stage_account_viewer", domain.Rule{
		Module: "iam", Resources: []string{"account"}, Verbs: []string{"get", "list"},
	})
	visible := func() bool {
		return ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+user, "viewer", "account:"+r.a)
	}
	barrier := newSnapshotRace(t, r, "SELECT kaname.authority_protocol_enter", "binding stage changed")
	engine := bindingStageEngine(t, r, barrier)
	require.False(t, visible())
	require.NoError(t, barrier.run(t, r, func() error { return engine.ReconcileBindingForward(r.ctx, id) }))
	require.True(t, visible())
	require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+user, "viewer", "account:"+r.b))
}

func TestBindingStageLocalSnapshotWaitsForConflictingWriter(t *testing.T) {
	for _, scope := range []string{"global", "same-account"} {
		t.Run(scope, func(t *testing.T) {
			r := writerProtocolRig(t)
			id := stageBinding(t, r, r.b, false)
			barrier := newSnapshotRace(t, r, "SELECT kaname.authority_protocol_enter", "binding stage changed")
			barrier.accountWriter = scope == "same-account"
			engine := bindingStageEngine(t, r, barrier)
			require.NoError(t, barrier.run(t, r, func() error { return engine.ReconcileBinding(r.ctx, id) }))
			require.Equal(t, 1, stageCount(t, r, id))
		})
	}
}

func (b *snapshotRace) repo(t *testing.T, r protocolRig, pool *pgxpool.Pool) *kanamepg.Repository {
	t.Helper()
	cfg := pool.Config()
	cfg.ConnConfig.Tracer = b
	observed, err := pgxpool.NewWithConfig(r.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(observed.Close)
	t.Cleanup(b.releaseStage)
	return kanamepg.New(observed, nil)
}

func TestRoleUpdateAdmissionAfterForeignWrite(t *testing.T) {
	w := delegationUCFixture(t)
	role := roleFinalCreate(t, w, nil, "admit_role_rules")
	reader, err := w.r.repo.Reader(w.r.ctx)
	require.NoError(t, err)
	current, version, err := reader.Roles().GetWithVersion(w.r.ctx, role.ID)
	require.NoError(t, err)
	require.NoError(t, reader.Rollback(w.r.ctx))
	current.Rules = domain.Rules{{Module: "iam", Resources: []string{"role"}, Verbs: []string{"list", "update"}}}
	request := kaname.RoleMutationRequest{Role: current, Update: true, Rules: true, UpdateMask: []string{"rules"}, ExpectedVersion: version}
	barrier := newSnapshotRace(t, w.r, "SELECT kaname.authority_protocol_enter_full_", "full policy population changed")
	writers, err := kanamepg.NewGrantPolicyWriters(w.r.ctx, barrier.repo(t, w.r, w.r.runtime), w.r.bundle)
	require.NoError(t, err)
	require.NoError(t, lifecycleOwner(w.r).ActivateAuthorityBundle(w.r.ctx, w.r.bundle))
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(w.owner)}
	require.NoError(t, barrier.run(t, w.r, func() error {
		return writers.CheckRoleUpdateAuthority(declarerCtx(w.r.ctx, w.owner), request, actor)
	}))
}

func TestRoleCreateRestagesAfterForeignWrite(t *testing.T) {
	t.Run("unchanged authority", func(t *testing.T) { roleCreateAfterForeignWrite(t, false) })
	t.Run("former owner", func(t *testing.T) { roleCreateAfterForeignWrite(t, true) })
}

func roleCreateAfterForeignWrite(t *testing.T, replaceOwner bool) {
	t.Helper()
	w := delegationUCFixture(t)
	r := w.r
	barrier := newSnapshotRace(t, r, "SELECT kaname.authority_protocol_enter_full_", "full policy population changed")
	if replaceOwner {
		barrier.secondWriter = func() pgx.Tx {
			tx, err := r.runtime.Begin(r.ctx)
			require.NoError(t, err)
			lifecycleRollback(t, tx)
			r.enter(t, tx, kaname.AuthorityWriteIntent{Kind: kaname.AuthorityIdentity, Bundle: r.bundle,
				Plan: kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal}}, "participant")
			tag, err := tx.Exec(r.ctx, `UPDATE kaname.accounts SET owner_user_id=$2 WHERE id=$1 AND owner_user_id=$3`, r.a, w.member, w.owner)
			require.NoError(t, err)
			require.EqualValues(t, 1, tag.RowsAffected())
			return tx
		}
	}
	writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, barrier.repo(t, r, r.runtime), r.bundle)
	require.NoError(t, err)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	create := roleapp.NewCreateRoleUseCase(r.repo, w.ops, w.source).WithRoleAuthorityWriter(writers)
	op, err := create.Execute(declarerCtx(r.ctx, w.owner), domain.Role{
		AccountID: domain.AccountID(r.a), Name: "restaged_role",
		Rules: domain.Rules{{Module: "iam", Resources: []string{"role"}, Verbs: []string{"list"}}},
	})
	require.NoError(t, err)
	err = barrier.run(t, r, func() error { return awaitOperationOutcome(r.ctx, w.ops, op.ID) })
	want := [3]int{1, 1, 1}
	if replaceOwner {
		require.Error(t, err)
		require.EqualValues(t, codes.PermissionDenied, roleFinalAwaitOperation(t, w, op.ID).Error.GetCode())
		want = [3]int{}
	} else {
		require.NoError(t, err)
	}
	meta := new(iamv1.CreateRoleMetadata)
	require.NoError(t, op.Metadata.UnmarshalTo(meta))
	var roles, links, audits int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		(SELECT count(*) FROM kaname.roles WHERE id=$1),
		(SELECT count(*) FROM kaname.relation_fact WHERE object_type='iam_role' AND object_id=$1 AND relation='account' AND subject=$2),
		(SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.role.created' AND event_payload->>'resource_id'=$1)`,
		meta.GetRoleId(), "account:"+r.a).Scan(&roles, &links, &audits))
	require.Equal(t, want, [3]int{roles, links, audits})
}

func TestSAKeyIssueRestagesAfterForeignWrite(t *testing.T) {
	w, _, _ := seedServiceAccountHeldApply(t)
	r := w.r
	seat, seatName, _ := roleActorFiniteLogin(t, r)
	_, err := r.admin.Exec(r.ctx, `SELECT kaname.authority_sa_key_issue_install_v1($1::regrole,$2::regrole,NULL)`, r.role, seatName)
	require.NoError(t, err)
	barrier := newSnapshotRace(t, r, "SELECT kaname.authority_sa_key_issue_enter_v1", "full policy population changed")
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	writer, err := kanamepg.NewStagedSAKeyIssueWriter(r.ctx, r.repo, barrier.repo(t, r, seat), r.bundle)
	require.NoError(t, err)
	issue := sakeys.NewIssueSAKeyUseCase(kanamepg.NewSAOAuthClientRepo(r.runtime), kanamepg.NewPoolTxBeginner(r.runtime), w.ops).WithOwnIssuance()
	handler := sakeys.NewHandler(issue, nil, nil)
	handler.RequireIssueWriter(writer)
	var operationID string
	require.NoError(t, barrier.run(t, r, func() error {
		op, err := handler.Issue(declarerCtx(r.ctx, w.actor), &iamv1.IssueSAKeyRequest{
			ServiceAccountId: string(w.sa.ID), Name: "retry", TtlSeconds: 120, CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_SECRET,
		})
		operationID = op.GetId()
		return err
	}))
	done := awaitOperation(t, r.ctx, w.ops, operationID)
	require.Nil(t, done.Error)
	meta := new(iamv1.IssueSAKeyMetadata)
	require.NoError(t, done.Metadata.UnmarshalTo(meta))
	var keys, audits int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		(SELECT count(*) FROM kaname.service_account_oauth_clients WHERE id=$1 AND sva_id=$2),
		(SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.sa_key.issued' AND event_payload->>'key_id'=$1)`,
		meta.GetKeyId(), w.sa.ID).Scan(&keys, &audits))
	require.Equal(t, [2]int{1, 1}, [2]int{keys, audits})
}

func TestBindingRevokeRestagesAfterForeignWrite(t *testing.T) {
	r := writerProtocolRig(t)
	owner := bindingPublicOwner(t, r)
	id := stageBinding(t, r, r.a, false)
	groupLifecycleBinding(t, r, r.a, owner, "revoke_retry_method", domain.Rule{Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get", "delete"}})
	plans, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	native := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
	r.a, r.b = r.b, r.a
	barrier := newSnapshotRace(t, r, "SELECT kaname.authority_protocol_enter_full_", "full policy population changed")
	participant := withdrawalParticipant(t, r, barrier)
	ops := operations.NewRepo(r.runtime, "kaname")
	revoke := bindingapp.NewRevokeAccessBindingUseCase(r.repo, ops).WithRelationStore(native, slog.Default()).WithBindingWithdrawal(participant)
	op, err := revoke.Execute(declarerCtx(r.ctx, owner), id)
	require.NoError(t, err)
	require.NoError(t, barrier.run(t, r, func() error { return operations.Wait(r.ctx) }))
	require.Nil(t, awaitOperation(t, r.ctx, ops, op.ID).Error)
	require.Equal(t, domain.AccessBindingStatusRevoked, bindingRow(t, r, id).Status)
}
