// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

type saPopulationTrace struct {
	bindingReservationTrace
	entrySuccess, prewaitSuccess, applySuccess int
	holdAttempts, holdSuccess                  int
	firstErrorWasHold                          bool
}

func (tr *saPopulationTrace) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, event pgx.TraceQueryEndData) {
	sql, _ := ctx.Value(bindingReservationQuery{}).(string)
	tr.mu.Lock()
	switch {
	case strings.Contains(sql, tr.reservedEntry) && event.Err == nil && tr.observed.reservationPID == 0:
		tr.entrySuccess++
	case strings.Contains(sql, "kaname.authority_policy_epoch_lock_full_v2("):
		tr.holdAttempts++
		if event.Err == nil {
			tr.holdSuccess++
		} else if tr.holdAttempts == 1 {
			tr.firstErrorWasHold = true
		}
	case strings.Contains(sql, "kaname.authority_sa_create_prewait_v1(") && event.Err == nil:
		tr.prewaitSuccess++
	case strings.Contains(sql, "kaname.authority_sa_create_apply_v1(") && event.Err == nil:
		tr.applySuccess++
	}
	tr.mu.Unlock()
	tr.bindingReservationTrace.TraceQueryEnd(ctx, conn, event)
}

func TestServiceAccountCreationRetriesWithReservedFullPolicyCensus(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	ctx := r.ctx
	ownerID := groupCreationOwner(t, r, owner)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(ownerID)}
	readerID := seedMemberUser(t, ctx, r.admin, r.a, "sa-population-reader")
	reader := groupLifecycleBinding(t, r, r.a, readerID, "sa_population_reader", domain.Rule{
		Module: "iam", Resources: []string{"serviceAccount"}, Verbs: []string{"get"},
		MatchLabels: map[string]string{"team": "blue"},
	})
	otherActor := policyActor(t, r, r.b)
	otherMember := seedMemberUser(t, ctx, r.admin, r.b, "sa-population-other-member")
	allowBindingCreateTestActors(t, r, ownerID, readerID, string(otherActor.ID), otherMember)
	otherGroup := seedGroup(t, ctx, lifecycleOwner(r), domain.AccountID(r.b), "sa-population-other-group")
	require.NoError(t, owner.PrepareAuthorityBundle(ctx, r.bundle))

	seat, seatName, _ := roleActorFiniteLogin(t, r)
	require.NoError(t, owner.EnrollServiceAccountWriters(ctx, kanamepg.New(seat, nil),
		kanamepg.WriterEnrollment{Bundle: r.bundle, RuntimeRole: r.role, ExecutorRole: seatName}, ""))
	require.NoError(t, owner.ActivateAuthorityBundle(ctx, r.bundle))
	require.NoError(t, owner.CloseAuthorityBundle(ctx))
	full, contract := fullContractActivate(t, r)
	writers, err := kanamepg.NewGrantPolicyWriters(ctx, full, r.bundle)
	require.NoError(t, err)
	ops := operations.NewRepo(r.runtime, "kaname")
	add := groupapp.NewAddMemberUseCase(full, ops).
		WithGroupAdditionAuthorityWriter(writers).
		WithGroupAdditionAuthorityAdmission(writers)
	source := groupapp.AddMemberInput{
		GroupID: otherGroup.ID, MemberType: domain.SubjectTypeUser, MemberID: domain.SubjectID(otherMember),
	}
	reservationHeld := func(ctx context.Context, pid uint32) (bool, error) {
		var held bool
		err := r.admin.QueryRow(ctx, `SELECT EXISTS (
			SELECT FROM pg_catalog.pg_locks WHERE pid=$1 AND granted AND locktype='advisory'
			  AND mode='ExclusiveLock' AND classid=1262569283::oid AND objid=0 AND objsubid=2
			  AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
		)`, pid).Scan(&held)
		return held, err
	}
	trace := &saPopulationTrace{
		bindingReservationTrace: bindingReservationTrace{
			reservedEntry:   "kaname.authority_protocol_enter_full_v3(",
			reservationHeld: reservationHeld,
			// A separate ordinary request must not inherit the held attempt's context.
			commitSource: func(context.Context) error {
				op, err := add.Execute(declarerCtx(ctx, string(otherActor.ID)), source)
				if err != nil {
					return errors.New("legitimate Group.AddMember admission failed")
				}
				if err := awaitOperationOutcome(ctx, ops, op.ID); err != nil {
					return errors.New("legitimate Group.AddMember did not commit")
				}
				return nil
			},
		},
	}
	cfg := seat.Config()
	cfg.MaxConns, cfg.MinConns = 1, 0
	cfg.ConnConfig.Tracer = trace
	observedSeat, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(observedSeat.Close)
	roles := groupCreationRoleWriters(t, r, full, observedSeat)
	writer, err := roles.InstalledServiceAccountCreation(ctx)
	require.NoError(t, err)
	require.NotNil(t, writer)
	participants, err := kanamepg.NewResourceObjectParticipant(ctx, full, r.bundle)
	require.NoError(t, err)
	reconciler, err := participants.NewObjectReconciler(slog.Default())
	require.NoError(t, err)
	handler := saapp.NewHandler(saapp.NewCreateServiceAccountUseCase(full, ops).
		WithServiceAccountCreateCommand(writer).WithObjectReconciler(reconciler), nil, nil, nil, nil, nil, nil)
	request := &iamv1.CreateServiceAccountRequest{
		AccountId: r.a, Name: "population-retry-sa", Labels: map[string]string{"team": "blue"},
	}
	op, err := handler.Create(declarerCtx(contract.Context(ctx), ownerID), request)
	require.NoError(t, err)
	done := awaitOperation(t, ctx, ops, op.GetId())

	trace.mu.Lock()
	proof := trace.observed
	firstErrorWasHold := trace.firstErrorWasHold
	entrySuccess, holdSuccess := trace.entrySuccess, trace.holdSuccess
	prewaitSuccess, applySuccess := trace.prewaitSuccess, trace.applySuccess
	trace.mu.Unlock()
	var pgErr *pgconn.PgError
	var state, class string
	if errors.As(proof.err, &pgErr) {
		state = pgErr.Code
		switch pgErr.Message {
		case "authority entry requires a fresh unlocked transaction":
			class = "ordinary-entry-on-reserved-backend"
		case "reserved policy entry requires a fresh transaction holding only the global reservation":
			class = "reserved-entry-lock-precondition"
		case "full policy population changed":
			class = "full-policy-population-changed"
		}
	}
	require.True(t, proof.err == nil, "source committed=%t reservation=%t observed RR=%t lock held=%t entry=%t apply=%d diagnostic=%T SQLSTATE=%s class=%s",
		proof.sourceCommitted, proof.reservationPID != 0, proof.reservedSnapshotPID != 0, proof.lockHeldInSnapshot,
		proof.reservedEntryPID != 0, applySuccess, proof.err, state, class)
	require.True(t, proof.sourceCommitted)
	require.True(t, firstErrorWasHold)
	require.NotNil(t, proof.firstError)
	require.True(t, proof.firstError.Code == "40001")
	require.True(t, proof.firstError.Message == "full policy population changed")
	require.Equal(t, 2, proof.attempts)
	require.Equal(t, 1, entrySuccess)
	require.True(t, proof.reservationOutsideTx && proof.reservationPID != 0)
	require.True(t, proof.reservedSnapshotPID == proof.reservationPID && proof.lockHeldInSnapshot)
	require.True(t, proof.reservedEntryPID == proof.reservationPID && proof.reservedPolicySucceeded)
	require.GreaterOrEqual(t, holdSuccess, 1)
	require.Equal(t, 1, prewaitSuccess)
	require.Equal(t, 1, applySuccess)
	require.True(t, done.Done && done.Error == nil && done.Response != nil, "legitimate ServiceAccount.Create succeeded on original retry")
	result := new(iamv1.ServiceAccount)
	require.NoError(t, done.Response.UnmarshalTo(result))
	require.Equal(t, request.GetLabels(), result.GetLabels())
	require.Empty(t, result.GetAccessLabels())
	requireServiceAccountCreationEffects(t, r, result, actor, reader)
	membershipCounts(t, r, string(otherGroup.ID), "user:"+otherMember, 1)
	require.Eventually(t, func() bool {
		held, err := reservationHeld(ctx, proof.reservationPID)
		return err == nil && !held
	}, 2*time.Second, 5*time.Millisecond, "finished attempt releases the session reservation")
	require.NoError(t, observedSeat.Ping(ctx), "the only slot is available after the reserved attempt")
	t.Log("ServiceAccount.Create: hold-policy 40001 full-policy-population-changed, original retry committed once with the reservation released")
}
