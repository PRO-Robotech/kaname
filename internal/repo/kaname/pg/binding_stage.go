// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/resource_mirror"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/target_members"
	"github.com/PRO-Robotech/kaname/internal/resourceeffect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/semaphore"
)

const bindingStagePage = 256

// Only a hint for draining outstanding writers. The next snapshot must
// discover its own scope before signed entry, even if the scope has changed.
type bindingSnapshotConflict struct{ accounts []string }

func (*bindingSnapshotConflict) Error() string { return kaname.ErrBindingStageEpochChanged.Error() }
func (*bindingSnapshotConflict) Unwrap() error { return kaname.ErrBindingStageEpochChanged }

type bindingSnapshotConflictAt struct {
	error
	stage seed.BindingConflictStage
}

func (e *bindingSnapshotConflictAt) Unwrap() error { return e.error }

func atBindingSnapshotConflict(err error, stage seed.BindingConflictStage) error {
	var conflict *bindingSnapshotConflict
	if errors.As(err, &conflict) {
		return &bindingSnapshotConflictAt{error: err, stage: stage}
	}
	return err
}

type bindingStageRetryExhausted struct{ cause error }

func (e *bindingStageRetryExhausted) Error() string {
	return "binding stage retry exhausted: " + e.cause.Error()
}

func (e *bindingStageRetryExhausted) Unwrap() error { return e.cause }

func (e *bindingStageRetryExhausted) BindingConflictStage() seed.BindingConflictStage {
	var conflict *bindingSnapshotConflictAt
	if errors.As(e.cause, &conflict) {
		return conflict.stage
	}
	return seed.BindingConflictStageUnknown
}

func (c *bindingSnapshotConflict) awaitWriters(ctx context.Context, conn *pgxpool.Conn) error {
	if c.accounts == nil {
		return awaitSnapshotWriters(ctx, conn)
	}
	// A shared root alone would let a same-account writer invalidate the
	// next snapshot. Release both levels before RR on this same connection.
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	err = lockAuthorityAccounts(ctx, tx, c.accounts)
	return errors.Join(err, policyRollback(ctx, tx))
}

const (
	bindingStageSpoolRows  = 64
	bindingStageSpoolBytes = 256 * 1024
)

// BindingStageParticipant — bounded snapshot/atomic apply для настоящих full
// binding entrypoints. kaname#1034: не D1/D2/D3 и не неявная активация carrier.
type BindingStageParticipant struct {
	owner             *GroupMembershipParticipant
	engine            *reconcile.Reconciler
	facts             *catalog.Facts
	maintenance       *semaphore.Weighted
	withdrawalRetries *semaphore.Weighted
}

func (p *GroupMembershipParticipant) NewBindingStageParticipant(ctx context.Context, logger *slog.Logger) (*BindingStageParticipant, error) {
	if p == nil || p.repo == nil {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	if err := p.bundle.Validate(); err != nil {
		return nil, err
	}
	var protected bool
	if err := p.repo.master.QueryRow(ctx, `SELECT NOT pg_catalog.has_table_privilege(current_user,'kaname.authority_binding_epoch','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')`).Scan(&protected); err != nil {
		return nil, err
	}
	if !protected {
		return nil, errors.New("binding epochs require protected owner-only metadata")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var halves catalog.Halves
	if err := json.Unmarshal(p.bundle.CanonicalCatalog(), &halves); err != nil {
		return nil, err
	}
	facts, err := catalog.NewFacts(halves)
	if err != nil {
		return nil, err
	}
	return &BindingStageParticipant{
		owner: p, facts: facts, engine: reconcile.New(nil, logger, catalog.Fixed{F: facts}),
		maintenance:       semaphore.NewWeighted(bindingMaintenanceSlots),
		withdrawalRetries: semaphore.NewWeighted(1),
	}, nil
}

type bindingStageMode uint8

const (
	bindingStageReconcile bindingStageMode = iota
	bindingStageConverge
	bindingStageSweep
)

// The two consumers share these slots across regular work and full passes.
// Every distributed claim uses one slot even when retrying. Waiting for
// the sibling's slot would stall an independent lease on the same pod.
// Legacy unqueued sweep/convergence loops still share a retry turn.
const bindingMaintenanceSlots = seed.BindingConsumerSlots

func (mode bindingStageMode) background() bool {
	return mode == bindingStageSweep || mode == bindingStageConverge
}

func (mode bindingStageMode) retryingGlobalSnapshot(conflict *bindingSnapshotConflict) bool {
	return mode.background() && conflict != nil && conflict.accounts == nil
}

func (mode bindingStageMode) maintenanceWeight(ctx context.Context, conflict *bindingSnapshotConflict) int64 {
	if !mode.background() {
		return 0
	}
	if _, claimed := seed.BindingClaimFromContext(ctx); !claimed && mode.retryingGlobalSnapshot(conflict) {
		return bindingMaintenanceSlots
	}
	return 1
}

// One extra attempt only for a known stale global snapshot. Longer bursts
// are handled at the end of each pass so other bindings and notifications
// still get their turn. Unrelated failures retain the normal writer budget.
func (mode bindingStageMode) canAttempt(attempt int, conflict *bindingSnapshotConflict) bool {
	return attempt < authorityEntryAttempts ||
		(attempt == authorityEntryAttempts && mode.retryingGlobalSnapshot(conflict))
}

func (p *BindingStageParticipant) ReconcileStagedBinding(ctx context.Context, id domain.AccessBindingID, converge bool, recorder reconcile.SizeRecorder) error {
	mode := bindingStageReconcile
	if converge {
		mode = bindingStageConverge
	}
	return p.reconcileStagedBinding(ctx, id, mode, recorder)
}

// SweepStagedBinding checks the current selector membership using a bound snapshot.
func (p *BindingStageParticipant) SweepStagedBinding(ctx context.Context, id domain.AccessBindingID, recorder reconcile.SizeRecorder) error {
	return p.reconcileStagedBinding(ctx, id, bindingStageSweep, recorder)
}

func (p *BindingStageParticipant) reconcileStagedBinding(ctx context.Context, id domain.AccessBindingID, mode bindingStageMode, recorder reconcile.SizeRecorder) error {
	if p == nil || p.owner == nil || id == "" {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	logger := kaname.BindingMaterializationLoggerFromContext(ctx)
	var observation bindingMaterializationTiming
	if logger != nil && logger.Enabled(ctx, slog.LevelInfo) {
		observation = newBindingMaterializationTiming(ctx, id, mode)
	}
	var last error
	var conflict *bindingSnapshotConflict
	for attempt := 0; mode.canAttempt(attempt, conflict); attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		// once has released the failed transaction and its spool. A local
		// retry does not need to coordinate with writers in other accounts.
		if conflict != nil {
			if err := shared.WaitSerializationRetry(ctx, last, attempt); err != nil {
				return err
			}
		}
		var materialization *bindingMaterializationAttempt
		if observation.Source != "" {
			materialization = observation.startAttempt(attempt + 1)
		}
		last = p.once(ctx, id, mode, recorder, conflict, materialization)
		if last == nil && materialization != nil {
			materialization.logCommitted(ctx, logger, id)
		}
		if last == nil || preparedCleanupFailed(last) || errors.Is(last, seed.ErrBindingClaimLost) {
			return last
		}
		// A continuation can lose its lease when it is reserved or at
		// the deferred COMMIT check. Both abort the transaction. An old
		// owner must not start a second census after either rejection.
		if _, queued := seed.BindingClaimFromContext(ctx); queued && bindingContinuationLeaseLost(last) {
			return errors.Join(seed.ErrBindingClaimLost, last)
		}
		// A verified capability change during rollback can also invalidate
		// the snapshot. An unclassified SQL error stays terminal.
		conflict = nil
		var pgerr *pgconn.PgError
		if !errors.As(last, &conflict) && !errors.Is(last, target_members.ErrMemberClockConflict) &&
			!errors.Is(last, kaname.ErrAuthorityClassificationChanged) &&
			(!errors.As(last, &pgerr) || (pgerr.Code != "40001" && pgerr.Code != "40P01")) {
			return last
		}
	}
	return &bindingStageRetryExhausted{cause: errors.Join(iamerr.ErrAborted, last)}
}

// The published v1 functions predate the verification lease constraint.
// Match only their two literal RAISEs. Ordinary serialization failures,
// snapshot changes and deadlocks continue through the existing retry path.
func bindingContinuationLeaseLost(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "40001" || pgErr.ConstraintName != "" {
		return false
	}
	return pgErr.Message == "binding continuation lost its lease" ||
		pgErr.Message == "binding continuation lost its lease or receipt"
}

type bindingStage struct {
	conn        *pgxpool.Conn
	timing      *bindingTimer
	binding     domain.AccessBinding
	children    bindingChildStage
	epochs      map[string]json.RawMessage
	accounts    map[string]bool
	global      bool
	hasCommands bool
	localMirror bool
	objects     int
	tuples      int
	sequence    *bindingSequenceCapture
}

func (s *bindingStage) emptyLocalAccount(accounts []string) bool {
	return len(accounts) == 1 && !s.hasCommands && !s.localMirror &&
		s.binding.Scope == domain.ScopeAccount && s.binding.ResourceType == "account" &&
		s.binding.ResourceID == accounts[0] && s.binding.DelegationID == ""
}

func (s *bindingStage) ObserveBindingMaterialization(objects, tuples int) {
	s.objects += objects
	s.tuples += tuples
}

func (s *bindingStage) close() {
	s.finish(context.Background(), false)
}

// Only a completed reconciliation can return its session to the pool.
// Both transactions have finished on this backend. Remove all temporary
// objects, including owner proofs, before a new reader can acquire it.
// A lost cleanup reply retires the connection without replaying a commit.
func (s *bindingStage) finish(request context.Context, reuse bool) {
	if s == nil || s.conn == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lease := s.conn
	s.conn = nil
	// Cleanup survives cancellation. Recheck the request after DISCARD,
	// before deciding whether the idle session may return to the pool.
	if reuse && request.Err() == nil && resetBindingSession(ctx, lease, s.timing) && request.Err() == nil {
		s.timing.markStage(stageSpoolClose)
		lease.Release()
		s.timing.markStage(stageAfterSpoolClose)
		return
	}
	s.timing.markStage(stageSpoolHijack)
	c := lease.Hijack()
	s.timing.markStage(stageSpoolClose)
	_ = c.Close(ctx)
	s.timing.markStage(stageAfterSpoolClose)
}

func resetBindingSession(ctx context.Context, lease *pgxpool.Conn, timing *bindingTimer) bool {
	pg := lease.Conn().PgConn()
	idle := func() bool { return !pg.IsClosed() && !pg.IsBusy() && pg.TxStatus() == 'I' }
	if !idle() {
		return false
	}
	// Reserve the rest of the original cleanup budget for the close fallback.
	reset, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	timing.markStage(stageSpoolReset)
	tag, err := lease.Exec(reset, "DISCARD TEMP")
	return err == nil && tag.String() == "DISCARD TEMP" && reset.Err() == nil && idle()
}

func (p *BindingStageParticipant) once(ctx context.Context, id domain.AccessBindingID, mode bindingStageMode, recorder reconcile.SizeRecorder, conflict *bindingSnapshotConflict, materialization *bindingMaterializationAttempt) error {
	return p.onceWithBudget(ctx, id, mode, recorder, conflict, &relverdict.AdministrativeReadBudget{}, materialization)
}

func (p *BindingStageParticipant) onceWithBudget(ctx context.Context, id domain.AccessBindingID, mode bindingStageMode, recorder reconcile.SizeRecorder, conflict *bindingSnapshotConflict, budget *relverdict.AdministrativeReadBudget, materialization *bindingMaterializationAttempt) (result error) {
	timing := newBindingTimer(ctx, "snapshot")
	defer func() {
		result = bindingStageBudgetFailure(result)
		timing.finish(result)
	}()
	// Queue BEFORE acquiring a pool connection. The turn covers one snapshot
	// and its checked apply, never the wait between attempts or the whole pass.
	if weight := mode.maintenanceWeight(ctx, conflict); weight > 0 {
		if err := p.maintenance.Acquire(ctx, weight); err != nil {
			return err
		}
		defer p.maintenance.Release(weight)
	}
	stage, err := p.stageAttempt(ctx, id, mode == bindingStageConverge, conflict, timing, budget, materialization)
	if err != nil {
		return atBindingSnapshotConflict(err, seed.BindingConflictStageSnapshotCapture)
	}
	committed := false
	defer func() {
		// Runs after writer cleanup. A failed cleanup can change result.
		stage.finish(ctx, committed && result == nil)
	}()
	if stage.binding.ID == "" || stage.binding.Status != domain.AccessBindingStatusActive {
		return nil
	}
	// The completed snapshot includes the SQL owner's verification of the full
	// program. A global sweep with an empty program has no rows to apply. Local
	// mirror programs can still initialize policy epochs during writer admission.
	// A claim for an explicit project also needs a fenced receipt on an
	// unchanged pass. Recheck its epochs and lease through recordBindingApplication.
	claim, queued := seed.BindingClaimFromContext(ctx)
	directProjectClaim := queued && claim.ID == id && bindingHasExplicitProjectTarget(stage.binding)
	if mode == bindingStageSweep && stage.global && stage.sequence != nil && !stage.hasCommands &&
		!stage.sequence.registrationDeltaReady && !directProjectClaim {
		if err := ctx.Err(); err != nil {
			return err
		}
		if recorder != nil {
			recorder.ObserveBindingMaterialization(stage.objects, stage.tuples)
		}
		return nil
	}
	in := kaname.AuthorityWriteIntent{Kind: kaname.AuthorityBinding, Bundle: p.owner.bundle, Plan: kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal}}
	var accounts []string
	if !stage.global {
		for a := range stage.accounts {
			accounts = append(accounts, a)
		}
		slices.Sort(accounts)
		if len(accounts) == 0 || len(accounts) > kaname.MaxAuthorityFenceAccounts {
			return kaname.ErrInvalidAuthorityFencePlan
		}
		in.Plan.Mode = kaname.AuthorityFenceAccounts
		for _, a := range accounts {
			in.Plan.Accounts = append(in.Plan.Accounts, domain.AccountID(a))
			in.Owners = append(in.Owners, kaname.AuthorityOwnerRef{Kind: "account", ID: a})
		}
	}
	expected := stage.epochs
	if accounts != nil {
		expected = map[string]json.RawMessage{"": stage.epochs[""], "$generation": stage.epochs["$generation"]}
		for _, a := range accounts {
			v, ok := stage.epochs[a]
			if !ok {
				return kaname.ErrAuthorityClassificationChanged
			}
			expected[a] = v
		}
	}
	encoded, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	if err = stage.sequence.checkLocalAttempt(ctx, accounts, expected); err != nil {
		return atBindingSnapshotConflict(err, seed.BindingConflictStagePreAdmissionEpoch)
	}
	timing.waitForFence(stage.global)
	if materialization != nil {
		materialization.timing.FenceNS = kaname.BindingClockNS()
	}
	w, err := p.owner.repo.coordinatedAuthorityWriterWithBegin(ctx, in, "participant", stage.conn.BeginTx)
	if materialization != nil {
		materialization.timing.FencedNS = kaname.BindingClockNS()
	}
	timing.fenceAcquired(err)
	if err != nil {
		return err
	}
	defer func() {
		timing.rollingBack()
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		result = preparedEntryFailure(result, w.Rollback(cleanup))
		timing.released()
	}()
	if err = stage.sequence.confirmTargetProject(ctx, w.tx, accounts); err != nil {
		return atBindingSnapshotConflict(err, seed.BindingConflictStageEpochLock)
	}
	// Rebase only over committed changes covered by the owner's proof.
	// The local guard protects the named accounts and possible new matches
	// through the subsequent prepare and apply.
	encoded, err = stage.sequence.rebaseRegistrationDelta(ctx, w.tx, encoded, timing)
	if err != nil {
		return err
	}
	epochMode, err := stage.sequence.localEpochGuard(ctx, w.tx, accounts)
	if err != nil {
		return err
	}
	lockEpoch := stage.lockLegacyEpoch
	prepare := stage.sequence.prepare
	// Epoch locks закрывают legacy source writes даже в prepared/compatibility.
	// Время решения берётся ПОСЛЕ их ожидания, не из snapshot либо начала TX.
	var at time.Time
	if epochMode != legacyEpochs {
		lockEpoch = stage.sequence.lockLocalBindingEpoch
		prepare = stage.sequence.prepareLocalBindingEpoch
		at, encoded, err = stage.sequence.acquireLocalBindingEpoch(ctx, w.tx, accounts, encoded, epochMode)
	} else {
		at, err = lockEpoch(ctx, w.tx, accounts, encoded)
	}
	if err != nil {
		return atBindingSnapshotConflict(err, seed.BindingConflictStageEpochLock)
	}
	timing.markStage(stageWriterPrepare)
	var emptyAccount bool
	if epochMode == localEpochsWithVerification && stage.emptyLocalAccount(accounts) {
		emptyAccount, err = stage.sequence.canVerifyEmptyAccount(ctx, w.tx)
		if err != nil {
			return err
		}
	}
	store := &reconcileStore{tx: w.tx, cat: p.facts, decisionAt: at}
	if err = store.AcquireBindingLock(ctx, id); err != nil {
		return err
	}
	if err = store.LockBindingsAndRoles(ctx, []domain.AccessBindingID{id}); err != nil {
		return err
	}
	// Legacy advisory/row waits тоже могут пересечь expiry. Читаем locked carrier,
	// повторно проверяем ТОТ ЖЕ удерживаемый epoch set и только затем берём время.
	// Никакого нового scope, discovery, lock upgrade или второй pool connection.
	current, err := (&abReader{tx: w.tx}).Get(ctx, id)
	if errors.Is(err, iamerr.ErrNotFound) {
		return kaname.ErrAuthorityClassificationChanged
	}
	if err != nil {
		return err
	}
	if !emptyAccount {
		if err = grantMutationPreflight(ctx, w.tx, "binding"); err != nil {
			return err
		}
	}
	if err = stage.children.lock(ctx, w.tx); err != nil {
		return err
	}
	if stage.sequence == nil {
		return kaname.ErrSourceUnconfirmed
	}
	var deferred map[int64]bool
	if emptyAccount {
		at, err = stage.sequence.verifyEmptyAccount(ctx, w.tx, accounts, encoded, false)
		if err != nil {
			return atBindingSnapshotConflict(err, seed.BindingConflictStageEmptyAccountVerify)
		}
	} else {
		if err = prelockBindingCommands(ctx, w.tx); err != nil {
			return err
		}
		if err = prepare(ctx, w.tx, id, accounts, encoded); err != nil {
			return err
		}
		if current.Scope == domain.ScopeCluster && stage.hasCommands {
			at, deferred, err = stage.sequence.finalizeCluster(ctx, w.tx)
		} else {
			at, err = lockEpoch(ctx, w.tx, accounts, encoded)
			if err != nil {
				return atBindingSnapshotConflict(err, seed.BindingConflictStageEpochRecheck)
			}
			_, err = w.tx.Exec(ctx, `SELECT kaname.authority_binding_stage_sequence_finalize_v3($1)`, string(id))
		}
	}
	if err != nil {
		return err
	}
	w.fence.decisionAt = at.UTC()
	store.decisionAt = at.UTC()
	if current.Status != domain.AccessBindingStatusActive || (current.ExpiresAt != nil && !current.ExpiresAt.After(at)) {
		timing.skipApply()
		return nil
	}
	// An event queued while the account was active does not authorize
	// a fresh write. The locked binding and validated epoch are current,
	// and suspension cannot cross this transaction's authority fence.
	if stage.hasCommands {
		if err = w.requireActiveBinding(ctx, current, stage.sequence.parents.source.budget); err != nil {
			return reconcileAdmission(err)
		}
	}
	if materialization != nil {
		materialization.setTarget(id, stage.binding, current)
		materialization.timing.ApplyNS = kaname.BindingClockNS()
	}
	timing.applying()
	batchedRejections, err := stage.sequence.applyRejectionBatch(ctx, w.tx)
	if err != nil {
		return err
	}
	if emptyAccount && len(batchedRejections) != 0 {
		return kaname.ErrSourceUnconfirmed
	}
	// Здесь читается только уже вычисленный spool, не inventory/normalizer.
	// Все batches — в одной TX; deletes после всех новых ledger claims.
	for phase := 0; phase < 2; phase++ {
		var after int64
		for {
			timing.markApply(applyReadCommands)
			rows, e := w.tx.Query(ctx, `SELECT seq,body FROM pg_temp.kaname_binding_stage WHERE phase=$1 AND seq>$2 ORDER BY seq LIMIT $3`, phase, after, bindingStagePage)
			if e != nil {
				return e
			}
			var commands []reconcile.BindingCommand
			scanned := 0
			for rows.Next() {
				if emptyAccount {
					rows.Close()
					return kaname.ErrSourceUnconfirmed
				}
				var seq int64
				var raw []byte
				if e = rows.Scan(&seq, &raw); e != nil {
					rows.Close()
					return e
				}
				scanned++
				after = seq
				if deferred[seq] || batchedRejections[seq] {
					continue
				}
				var command reconcile.BindingCommand
				if e = json.Unmarshal(raw, &command); e != nil {
					rows.Close()
					return e
				}
				commands = append(commands, command)
			}
			e = rows.Err()
			rows.Close()
			if e != nil {
				return e
			}
			timing.executingCommands(len(commands) > 0)
			for _, command := range commands {
				if e = applyBindingCommand(ctx, &preparedBindingStageStore{reconcileStore: store, at: at.UTC(), materialization: materialization}, command); e != nil {
					return e
				}
			}
			if scanned < bindingStagePage {
				break
			}
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	timing.markApply(applyReceipt)
	if emptyAccount {
		_, err = stage.sequence.verifyEmptyAccount(ctx, w.tx, accounts, encoded, true)
		if err != nil {
			return atBindingSnapshotConflict(err, seed.BindingConflictStageEmptyAccountReceipt)
		}
	} else {
		err = recordBindingApplication(ctx, w.tx, id, len(deferred) > 0)
	}
	if err != nil {
		return err
	}
	timing.markApply(applyCommit)
	if materialization != nil {
		materialization.timing.SendNS = kaname.BindingClockNS()
	}
	if err = w.Commit(ctx); err != nil {
		return err
	}
	if materialization != nil {
		materialization.timing.AckNS = kaname.BindingClockNS()
	}
	timing.released()
	if timing != nil {
		timing.sample.EmptyAccount = emptyAccount
		if directProjectClaim && stage.sequence.projectCensus != "" {
			timing.sample.ProjectCensus = stage.sequence.projectCensus
			timing.sample.ProjectCoordinates = new(len(stage.sequence.coordinates))
		}
	}
	if recorder != nil {
		recorder.ObserveBindingMaterialization(stage.objects, stage.tuples)
	}
	if len(deferred) > 0 {
		return kaname.ErrAccountReconcileSuspended
	}
	committed = true
	return nil
}

func bindingHasExplicitProjectTarget(b domain.AccessBinding) bool {
	return b.Scope == domain.ScopeAccount && len(b.Target.Resources) == 1 &&
		b.Target.Resources[0].Type == domain.ScopeTypeProjectDotted
}

func (s *bindingStage) lockLegacyEpoch(ctx context.Context, tx pgx.Tx, accounts []string, expected []byte) (time.Time, error) {
	if bindingHasExplicitProjectTarget(s.binding) && s.sequence != nil {
		// The legacy lock reads the epoch witness too. SQL prepare accounts
		// for its own comparison separately.
		if err := chargeNativePolicyBudget(s.sequence.parents.source.budget, 1, 1); err != nil {
			return time.Time{}, err
		}
	}
	return lockBindingStageEpoch(ctx, tx, accounts, expected)
}

func lockBindingStageEpoch(ctx context.Context, tx pgx.Tx, accounts []string, expected []byte) (time.Time, error) {
	var at time.Time
	err := tx.QueryRow(ctx, `SELECT kaname.authority_binding_epoch_lock($1::text[],$2::jsonb)`, accounts, expected).Scan(&at)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "40001" && pgErr.Message == "binding stage changed" {
		err = errors.Join(&bindingSnapshotConflict{accounts: accounts}, err)
	}
	return at, err
}

func (p *BindingStageParticipant) stage(ctx context.Context, id domain.AccessBindingID, converge bool) (*bindingStage, error) {
	return p.stageAttempt(ctx, id, converge, nil, nil, &relverdict.AdministrativeReadBudget{}, nil)
}

// The verifier runs as the function owner on the same backend after the
// staging transaction commits. It only needs the columns it compares.
const bindingStageSpoolBegin = `DO $stage$
DECLARE
    verifier_oid oid;
    verifier name;
    spool_oid oid;
    spool_owner oid;
    prior_path text := pg_catalog.current_setting('search_path');
BEGIN
    PERFORM pg_catalog.set_config('search_path', 'pg_catalog,pg_temp', true);
    CREATE TEMP TABLE kaname_binding_stage(`

const bindingStageSpoolSQL = bindingStageSpoolBegin + `
        seq bigint PRIMARY KEY,
        phase integer NOT NULL,
        body jsonb NOT NULL` + bindingStageSpoolEnd

// Only after the last coordinate and a successful flush can an empty account
// use this shape. Keep the verifier's table, column grants and lifetime. With
// no commands there is no sequence to index or large JSON body to store.
const bindingStageEmptySpoolSQL = bindingStageSpoolBegin + `
        seq bigint NOT NULL,
        phase integer NOT NULL,
        body jsonb STORAGE PLAIN NOT NULL` + bindingStageSpoolEnd

const bindingStageSpoolEnd = `
    ) ON COMMIT PRESERVE ROWS;

    SELECT r.oid, r.rolname, spool.oid, spool.relowner
    INTO verifier_oid, verifier, spool_oid, spool_owner
    FROM pg_catalog.pg_class protocol
    JOIN pg_catalog.pg_namespace n ON n.oid=protocol.relnamespace AND n.nspowner=protocol.relowner
    JOIN pg_catalog.pg_roles r ON r.oid=protocol.relowner
    JOIN pg_catalog.pg_proc p ON p.pronamespace=n.oid AND p.proowner=r.oid
    JOIN pg_catalog.pg_class spool ON spool.relnamespace=pg_catalog.pg_my_temp_schema()
    WHERE protocol.oid='kaname.authority_writer_protocol'::pg_catalog.regclass
      AND p.oid='kaname.authority_binding_stage_sequence_prepare_v3(pg_catalog.text,pg_catalog.text[],pg_catalog.jsonb,pg_catalog.int4,pg_catalog.int4)'::pg_catalog.regprocedure
      AND p.prosecdef
      AND spool.relname='kaname_binding_stage' AND spool.relpersistence='t' AND spool.relkind='r'
      AND spool.relowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'binding stage verifier owner differs' USING ERRCODE='42501';
    END IF;

    IF verifier_oid <> spool_owner THEN
        EXECUTE pg_catalog.format('GRANT SELECT (seq, body) ON TABLE pg_temp.kaname_binding_stage TO %I', verifier);
    END IF;

    IF EXISTS (
        SELECT FROM pg_catalog.pg_class c CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) acl
        WHERE c.oid=spool_oid AND acl.grantee<>spool_owner
    ) OR (
        SELECT pg_catalog.count(*)=CASE WHEN verifier_oid=spool_owner THEN 0 ELSE 2 END
           AND COALESCE(pg_catalog.bool_and(a.attname IN ('seq','body') AND acl.grantee=verifier_oid
                AND acl.grantor=spool_owner AND acl.privilege_type='SELECT' AND NOT acl.is_grantable), true)
        FROM pg_catalog.pg_attribute a CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) acl
        WHERE a.attrelid=spool_oid AND acl.grantee<>spool_owner
    ) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding stage verifier column grants differ' USING ERRCODE='42501';
    END IF;
    PERFORM pg_catalog.set_config('search_path', prior_path, true);
END;
$stage$`

type bindingStageCommandSpool struct {
	exec    func(context.Context, string, ...any) (pgconn.CommandTag, error)
	timing  *bindingTimer
	lastSeq int64
	phases  []int32
	bodies  []string
	bytes   int
}

func (s *bindingStageCommandSpool) flush(ctx context.Context) error {
	if len(s.bodies) == 0 {
		return nil
	}
	// Owner command numbers are one-based in capture order across both phases.
	s.timing.markStage(stageRRCommandSpool)
	_, err := s.exec(ctx, `INSERT INTO pg_temp.kaname_binding_stage(seq,phase,body)
		SELECT $1::bigint + item.ord, item.phase, item.body::jsonb
		FROM unnest($2::int[], $3::text[]) WITH ORDINALITY AS item(phase, body, ord)
		ORDER BY item.ord`, s.lastSeq, s.phases, s.bodies)
	s.timing.markStage(stageRRCapture)
	if err != nil {
		return err
	}
	s.lastSeq += int64(len(s.bodies))
	clear(s.bodies)
	s.phases, s.bodies, s.bytes = s.phases[:0], s.bodies[:0], 0
	return nil
}

func (s *bindingStageCommandSpool) emit(ctx context.Context, command reconcile.BindingCommand) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	data, err := json.Marshal(command)
	if err != nil {
		return err
	}
	var phase int32
	if command.Kind == "delete" {
		phase = 1
	}
	if len(s.bodies) == bindingStageSpoolRows || s.bytes+len(data) > bindingStageSpoolBytes {
		if err = s.flush(ctx); err != nil {
			return err
		}
	}
	if len(data) > bindingStageSpoolBytes {
		s.timing.markStage(stageRRCommandSpool)
		_, err = s.exec(ctx, `INSERT INTO pg_temp.kaname_binding_stage(seq,phase,body) VALUES($1::bigint,$2,$3::jsonb)`, s.lastSeq+1, phase, data)
		s.timing.markStage(stageRRCapture)
		if err == nil {
			s.lastSeq++
		}
		return err
	}
	s.phases = append(s.phases, phase)
	s.bodies = append(s.bodies, string(data))
	s.bytes += len(data)
	return nil
}

func (p *BindingStageParticipant) stageAttempt(ctx context.Context, id domain.AccessBindingID, converge bool, conflict *bindingSnapshotConflict, timing *bindingTimer, budget *relverdict.AdministrativeReadBudget, materialization *bindingMaterializationAttempt) (result *bindingStage, err error) {
	timing.markStage(stagePrimaryAcquire)
	conn, err := p.owner.repo.master.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	if materialization != nil {
		materialization.timing.PrimaryReadyNS = kaname.BindingClockNS()
	}
	timing.markStage(stageBeforeRR)
	stage := &bindingStage{conn: conn, timing: timing, accounts: map[string]bool{}}
	defer func() {
		if err != nil {
			stage.close()
			result = nil
		}
	}()
	if conflict != nil {
		if err := conflict.awaitWriters(ctx, conn); err != nil {
			return nil, err
		}
	}
	timing.markStage(stageRRBegin)
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return nil, err
	}
	defer func() {
		timing.markStage(stageRRFinish)
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		rollbackErr := tx.Rollback(cleanup)
		if rollbackErr == nil && err != nil && stage.sequence != nil && stage.sequence.targetProject != nil {
			err = stage.sequence.targetProjectFailure(ctx, conn, err)
		}
		err = preparedEntryFailure(err, rollbackErr)
		timing.markStage(stageBeforeWriterAdmission)
	}()
	// Charge both the bounded command buffers and the physical table to
	// spool setup. Only queue work can defer DDL until the first command.
	timing.markStage(stageRRSpoolSetup)
	spool := bindingStageCommandSpool{
		exec:   tx.Exec,
		timing: timing,
		phases: make([]int32, 0, bindingStageSpoolRows),
		bodies: make([]string, 0, bindingStageSpoolRows),
	}
	created := false
	createSpool := func(ddl string) error {
		timing.markStage(stageRRSpoolSetup)
		// A pre-existing table must fail CREATE, even for an empty program.
		_, e := tx.Exec(ctx, ddl)
		created = e == nil
		return e
	}
	if claim, ok := seed.BindingClaimFromContext(ctx); !ok || claim.ID != id {
		if err = createSpool(bindingStageSpoolSQL); err != nil {
			return nil, err
		}
	}
	commit := func() error {
		// Missing and inactive bindings return before compilation.
		if !created {
			if e := createSpool(bindingStageSpoolSQL); e != nil {
				return e
			}
		}
		timing.markStage(stageRRFinish)
		return tx.Commit(ctx)
	}
	// Capture covers the source reads and witness construction. Time writes of
	// the compiled commands at their existing batch boundaries.
	timing.markStage(stageRRCapture)
	var raw []byte
	if err = tx.QueryRow(ctx, `SELECT kaname.authority_binding_epoch_read(ARRAY[]::text[])`).Scan(&raw); err != nil {
		return nil, err
	}
	if err = json.Unmarshal(raw, &stage.epochs); err != nil {
		return nil, err
	}
	if _, ok := stage.epochs[""]; !ok {
		return nil, errors.New("binding epochs are uninitialized")
	}
	reader := &abReader{tx: tx}
	stage.binding, err = reader.Get(ctx, id)
	if errors.Is(err, iamerr.ErrNotFound) {
		err = nil
		return stage, commit()
	}
	if err != nil {
		return nil, err
	}
	if stage.binding.Subjects, err = reader.ListSubjects(ctx, id); err != nil {
		return nil, err
	}
	if err = stage.children.capture(ctx, tx, id, timing); err != nil {
		return nil, err
	}
	roles, err := loadRolesWithLifecycleMode(ctx, tx, []string{string(stage.binding.RoleID)}, rowLock(""))
	if err != nil {
		return nil, err
	}
	bs := bindingScopeFrom(p.facts, stage.binding, roles[stage.binding.RoleID])
	if !bs.Active {
		return stage, commit()
	}
	stage.global = bs.Scope.Type != "account" || len(bs.Target.Resources) > 0
	for _, sel := range bs.Selectors {
		if sel.Arm != domain.ArmAnchor || sel.Container != nil {
			stage.global = true
		}
	}
	if !stage.global {
		stage.accounts[bs.Scope.ID] = true
	}
	lifetime, e := newResourceAttemptLifetime(tx.Conn(), p.owner.bundle)
	if e != nil {
		return nil, e
	}
	// The root witness was read before loading the binding so that it
	// precedes capture. The binding's target determines the S12 budget.
	projectTarget := bindingHasExplicitProjectTarget(stage.binding)
	if projectTarget {
		if err = chargeNativePolicyBudget(budget, 1, 1); err != nil {
			return nil, err
		}
	}
	source, e := newResourceSourceCapture(tx, budget, lifetime)
	if e != nil {
		return nil, e
	}
	parents, e := newResourceParentCapture(tx, source)
	if e != nil {
		return nil, e
	}
	stage.sequence = &bindingSequenceCapture{parents: parents, binding: id, converge: converge, coordinates: []bindingSequenceCoordinate{}}
	store := &bindingSnapshotStore{reconcileStore: &reconcileStore{tx: tx, cat: p.facts}}
	targetInventory, e := stage.sequence.captureCarrier(ctx, store)
	if e != nil {
		return nil, e
	}
	var inventory *bindingInventoryStore
	if bs.Scope.Type == "project" || bs.Scope.Type == "cluster" {
		inventory, err = newBindingInventoryStore(store, stage.sequence)
		if err != nil {
			return nil, err
		}
	}
	projectUnderAccount, protectedProjectUnderAccount := bindingProjectSelectors(bs.Selectors)
	types := map[string]bool{}
	for _, sel := range bs.Selectors {
		for _, typ := range sel.ObjectTypes {
			types[typ] = true
		}
	}
	if len(bs.Selectors) > 0 {
		types["iam."+bs.Scope.Type] = true
	}
	if projectTarget {
		if err = stage.sequence.addRetainedMemberTypes(types); err != nil {
			return nil, err
		}
	} else if err = readBindingMemberTypes(ctx, tx, id, types); err != nil {
		return nil, err
	}
	ordered := make([]string, 0, len(types))
	for typ := range types {
		ordered = append(ordered, typ)
	}
	slices.Sort(ordered)
	for _, typ := range ordered {
		_, direct := iamDirectScanSpecs[typ]
		bulk := inventory != nil && direct && typ != "iam.group"
		after := ""
		for {
			if bulk || (projectTarget && stage.sequence.targetProject == nil) {
				if err = chargeNativePolicyBudget(source.budget, 0, 1); err != nil {
					return nil, err
				}
			}
			ids, e := stage.sequence.coordinatePage(ctx, tx, bs, typ, after)
			if e != nil {
				return nil, e
			}
			var pageAncestors map[string][]domain.MirrorObject
			if bulk {
				pageAncestors, e = inventory.captureIAMPage(ctx, typ, ids, !(projectUnderAccount && typ == domain.ScopeTypeProjectDotted))
				if e != nil {
					return nil, e
				}
			}
			for _, oid := range ids {
				var obj domain.MirrorObject
				var present bool
				var capturedGroup *bindingCapturedGroupStore
				var coordinateStore reconcile.ReconcileStore = store
				projectionReads := 0
				if typ == "iam.group" {
					capturedGroup, obj, present, e = stage.sequence.captureGroup(ctx, store, oid)
					coordinateStore = capturedGroup
				} else if bulk {
					obj, present, e = parents.captureObjectProjection(ctx, typ, oid)
					coordinateStore = inventory
				} else if direct {
					obj, present, e = store.GetIAMDirectObject(ctx, typ, oid)
					projectionReads++
					if targetInventory != nil {
						coordinateStore = targetInventory
					}
				} else {
					obj, present, e = store.GetMirrorObject(ctx, typ, oid)
				}
				if e != nil {
					return nil, e
				}
				if !stage.global && typ == "iam.group" {
					var scopes groupMembershipScope
					e = tx.QueryRow(ctx, `SELECT accounts,global_scope FROM kaname.authority_group_object_scopes($1)`, oid).Scan(&scopes.accounts, &scopes.global)
					if e != nil {
						return nil, e
					}
					stage.global = scopes.global
					for _, a := range scopes.accounts {
						stage.accounts[a] = true
					}
					if len(stage.accounts) > kaname.MaxAuthorityFenceAccounts {
						stage.global = true
					}
				}
				var input reconcile.CapturedObjectDiff
				projectCoordinate := projectUnderAccount && present && typ == domain.ScopeTypeProjectDotted
				if projectCoordinate && bindingCanSelectNativeOwner(bs, obj) {
					graph, err := parents.captureProjectObjectGraph(ctx, oid)
					if err != nil {
						return nil, err
					}
					if err = retainBindingProjectOwner(obj, &graph); err != nil {
						return nil, err
					}
					if protectedProjectUnderAccount && len(graph.Ancestors) != 0 {
						if err = parents.confirmBindingProjectOwnerEdge(ctx, obj, graph); err != nil {
							return nil, err
						}
					}
					input, e = p.engine.CaptureStagedProjectCoordinate(ctx, coordinateStore, bs, obj, graph)
				} else {
					var ancestors []domain.MirrorObject
					if bulk {
						ancestors = pageAncestors[oid]
					} else if !projectCoordinate {
						ancestors, e = store.AncestorObjects(ctx, typ, oid)
						projectionReads++
						if e != nil {
							return nil, e
						}
					}
					input, e = p.engine.CaptureStagedBindingCoordinate(ctx, coordinateStore, bs, reconcile.MemberCoord{ObjectType: typ, ObjectID: oid}, obj, present, ancestors)
				}
				if e != nil {
					return nil, e
				}
				commands, e := reconcile.CompileCapturedBindingCoordinate(ctx, input, reconcile.MemberCoord{ObjectType: typ, ObjectID: oid}, converge)
				if e != nil {
					return nil, e
				}
				if bulk {
					// The versioned direct projection and the page's reads are
					// captured. Direct IAM needs no additional ancestor witness.
					e = stage.sequence.recordCoordinate(typ, oid, input, commands, len(input.Current)+len(input.Ledger))
				} else if coordinateStore == targetInventory {
					e = stage.sequence.captureTargetProjectCoordinate(ctx, typ, oid, input, commands, projectionReads)
				} else {
					e = stage.sequence.captureCoordinate(ctx, typ, oid, input, commands, capturedGroup)
				}
				if e != nil {
					return nil, e
				}
				if !stage.global {
					if domain.FeedSourceForType(typ) != domain.FeedIAMDirect {
						local, err := stage.sequence.captureMirrorLocality(ctx, p.facts, typ, oid, input, commands)
						if err != nil {
							return nil, err
						}
						stage.global = !local
						stage.localMirror = stage.localMirror || local
					} else {
						// Прежняя классификация IAM не расширяется mirror-доказательством.
						for _, command := range commands {
							for _, tuple := range command.Tuples {
								if !strings.HasPrefix(tuple.Object, "iam_group:") {
									stage.global = true
								}
							}
						}
					}
				}
				objects, tuples := 0, 0
				if len(input.Desired) > 0 {
					objects = 1
				}
				for _, member := range input.Desired {
					tuples += len(member.Tuples)
				}
				stage.ObserveBindingMaterialization(objects, tuples)
				if !created && len(commands) > 0 {
					if e = createSpool(bindingStageSpoolSQL); e != nil {
						return nil, e
					}
					timing.markStage(stageRRCapture)
				}
				for _, command := range commands {
					if e = spool.emit(ctx, command); e != nil {
						return nil, e
					}
				}
			}
			if len(ids) < bindingStagePage {
				break
			}
			after = ids[len(ids)-1]
		}
	}
	if err = spool.flush(ctx); err != nil {
		return nil, err
	}
	stage.hasCommands = spool.lastSeq > 0
	if materialization != nil {
		materialization.timing.VerifyNS = kaname.BindingClockNS()
	}
	timing.markStage(stageRRVerify)
	// Новая mirror ветвь остаётся singleton даже при смешанных IAM coordinates.
	if stage.localMirror && len(stage.accounts) != 1 {
		stage.global = true
	}
	// Всё ещё тот же RR snapshot, зафиксированный root-read ДО первой страницы.
	// Локальный путь читает лишь discovered epochs, global — scalar digest;
	// inventory и карта всех accounts в память процесса не материализуются.
	var accounts []string
	if !stage.global {
		for a := range stage.accounts {
			accounts = append(accounts, a)
		}
		slices.Sort(accounts)
	}
	if !created {
		ddl := bindingStageSpoolSQL
		if stage.emptyLocalAccount(accounts) {
			ddl = bindingStageEmptySpoolSQL
		}
		if err = createSpool(ddl); err != nil {
			return nil, err
		}
		timing.markStage(stageRRVerify)
	}
	if projectTarget {
		if err = chargeNativePolicyBudget(budget, 1, 1); err != nil {
			return nil, err
		}
	}
	if err = tx.QueryRow(ctx, `SELECT kaname.authority_binding_epoch_read($1::text[])`, accounts).Scan(&raw); err != nil {
		return nil, err
	}
	if err = json.Unmarshal(raw, &stage.epochs); err != nil {
		return nil, err
	}
	if _, ok := stage.epochs["$generation"]; !ok {
		return nil, errors.New("binding epochs are uninitialized")
	}
	if err = stage.sequence.verifySnapshot(ctx, accounts, stage.epochs); err != nil {
		return nil, err
	}
	if materialization != nil {
		materialization.timing.VerifiedNS = kaname.BindingClockNS()
	}
	return stage, commit()
}

func readBindingMemberTypes(ctx context.Context, tx pgx.Tx, id domain.AccessBindingID, types map[string]bool) error {
	rows, err := tx.Query(ctx, `SELECT DISTINCT object_type FROM kaname.access_binding_target_members WHERE binding_id=$1`, string(id))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var typ string
		if err = rows.Scan(&typ); err != nil {
			return err
		}
		types[typ] = true
	}
	return rows.Err()
}

// Keyset pages берут надмножество candidates и прежние coordinates, включая
// последнюю страницу и исчезнувший source. Нет OFFSET или inventory под fence.
func bindingCoordinatePage(ctx context.Context, tx pgx.Tx, bs reconcile.BindingScope, typ, after string) ([]string, error) {
	var scope any
	narrow := bs.Scope.Type == "account" && len(bs.Target.Resources) == 0
	for _, sel := range bs.Selectors {
		if sel.Arm != domain.ArmAnchor || sel.Container != nil {
			narrow = false
		}
	}
	if narrow {
		scope = bs.Scope.ID
	}
	source := `SELECT m.object_id AS id FROM kaname.resource_mirror m LEFT JOIN kaname.projects pj ON pj.id=m.parent_project_id WHERE m.object_type=$2 AND ($5::text IS NULL OR coalesce(nullif(m.parent_account_id,''),pj.account_id,'')=$5)`
	if spec, ok := iamDirectScanSpecs[typ]; ok {
		predicate := "($5::text IS NULL OR $5=ANY(" + spec.accountsExpr() + "))"
		if narrow && typ == "iam.user" {
			// В узком обходе PostgreSQL может начать с членств одного
			// аккаунта. UNION ниже сохраняет прежние объекты для отзыва.
			predicate = "EXISTS(" + userAccountRows + " AND m.account_id=$5::text)"
		}
		source = "SELECT o.id FROM " + spec.table + " o " + spec.join + " WHERE " + predicate
	}
	query := `SELECT id FROM (` + source + ` UNION SELECT object_id FROM kaname.access_binding_target_members WHERE binding_id=$1 AND object_type=$2) candidates WHERE id>$3 ORDER BY id LIMIT $4`
	rows, err := tx.Query(ctx, query, string(bs.BindingID), typ, after, bindingStagePage, scope)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0, bindingStagePage)
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func bindingProjectSelectors(selectors []domain.RuleSelector) (nested, protected bool) {
	for _, sel := range selectors {
		if sel.Container != nil && sel.Container.Type == domain.ScopeTypeAccountDotted && slices.Contains(sel.ObjectTypes, domain.ScopeTypeProjectDotted) {
			nested = true
			protected = protected || sel.Arm == domain.ArmAccessLabels || sel.Container.Arm == domain.ArmAccessLabels
		}
	}
	return nested, protected
}

// В пообъектной выдаче целью вложенной ветви служит выбранный аккаунт.
func bindingCanSelectNativeOwner(bs reconcile.BindingScope, project domain.MirrorObject) bool {
	if len(project.ParentAccountIDs) != 1 {
		return false
	}
	owner := project.ParentAccountIDs[0]
	if bs.Scope.Type != "cluster" && (bs.Scope.Type != "account" || bs.Scope.ID != owner) {
		return false
	}
	return len(bs.Target.Resources) == 0 || bs.Target.Contains(domain.ScopeTypeAccountDotted, owner)
}

// Для защищённой ветви проверяем исходные строки: свёртка ancestors теряет
// глубину, повторы аккаунта и рёбра прочих типов. Это тот же RR capture.
func (p *resourceParentCapture) confirmBindingProjectOwnerEdge(ctx context.Context, project domain.MirrorObject, graph resourceeffect.ProjectGraphProjection) error {
	child, err := p.catalog(ctx, domain.ScopeTypeProjectDotted)
	if err != nil {
		return err
	}
	parent, err := p.catalog(ctx, domain.ScopeTypeAccountDotted)
	if err != nil {
		return err
	}
	childModel, childOK := child.selected()
	parentModel, parentOK := parent.selected()
	if !childOK || !childModel.live || childModel.identity.Dotted != domain.ScopeTypeProjectDotted ||
		!parentOK || !parentModel.live || parentModel.identity.Dotted != domain.ScopeTypeAccountDotted {
		return kaname.ErrSourceUnconfirmed
	}
	rows, err := p.source.read(ctx, p.tx, resourceSourceKey{kind: resourceSourceParentEdges, typ: childModel.identity.ObjectType, id: project.ObjectID})
	if err != nil {
		return err
	}
	if err = p.source.budget.Charge(len(rows), 0); err != nil {
		return err
	}
	return verifyBindingProjectOwnerEdge(project, graph, childModel.identity.ObjectType, parentModel.identity.ObjectType, rows)
}

func verifyBindingProjectOwnerEdge(project domain.MirrorObject, graph resourceeffect.ProjectGraphProjection, childModel, parentModel string, rows []resourceSourceRow) error {
	if len(project.ParentAccountIDs) != 1 || len(graph.Ancestors) != 1 ||
		graph.Ancestors[0].ObjectType != domain.ScopeTypeAccountDotted || graph.Ancestors[0].ObjectID != project.ParentAccountIDs[0] {
		return kaname.ErrSourceUnconfirmed
	}
	// Обычное согласование допускает посторонние рёбра. Право на нативные
	// метки подтверждает единственное прямое ребро именно его владельца.
	ownerEdges := 0
	for _, row := range rows {
		var edge struct {
			ObjectType string `json:"object_type"`
			ObjectID   string `json:"object_id"`
			ParentType string `json:"parent_type"`
			ParentID   string `json:"parent_id"`
			Depth      int    `json:"depth"`
		}
		if json.Unmarshal(row.value, &edge) != nil || edge.ObjectType != childModel || edge.ObjectID != project.ObjectID {
			return kaname.ErrSourceUnconfirmed
		}
		if edge.ParentType != parentModel || edge.ParentID != project.ParentAccountIDs[0] {
			continue
		}
		if edge.Depth != 1 {
			return kaname.ErrSourceUnconfirmed
		}
		ownerEdges++
	}
	if ownerEdges != 1 {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

// Вложенная выдача на нативный проект требует совпадения владельца в
// собственной строке, в зеркале и в типизированном наборе рёбер проекта.
func retainBindingProjectOwner(project domain.MirrorObject, graph *resourceeffect.ProjectGraphProjection) error {
	if graph.Object == nil {
		return nil
	}
	if len(project.ParentAccountIDs) != 1 {
		return kaname.ErrSourceUnconfirmed
	}
	graph.Ancestors = slices.DeleteFunc(graph.Ancestors, func(a domain.MirrorObject) bool {
		return a.ObjectType != domain.ScopeTypeAccountDotted || a.ObjectID != project.ParentAccountIDs[0]
	})
	if len(graph.Ancestors) > 0 && !slices.Equal(graph.Object.ParentAccountIDs, project.ParentAccountIDs) {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

type bindingSnapshotStore struct{ *reconcileStore }

func (s *bindingSnapshotStore) LockMirrorObjects(ctx context.Context, coords []reconcile.MemberCoord) (map[reconcile.MemberCoord]struct{}, error) {
	out := make(map[reconcile.MemberCoord]struct{}, len(coords))
	for _, coord := range coords {
		_, ok, err := s.GetMirrorObject(ctx, coord.ObjectType, coord.ObjectID)
		if err != nil {
			return nil, err
		}
		if ok {
			out[coord] = struct{}{}
		}
	}
	return out, nil
}
func (s *bindingSnapshotStore) AncestorObjects(ctx context.Context, typ, id string) ([]domain.MirrorObject, error) {
	rows, err := resource_mirror.AncestorsSnapshot(ctx, s.tx, typ, id)
	if err != nil {
		return nil, err
	}
	out := make([]domain.MirrorObject, 0, len(rows))
	for _, row := range rows {
		out = append(out, mirrorRowToDomain(row))
	}
	return out, nil
}

var _ reconcile.StagedBindingReconciler = (*BindingStageParticipant)(nil)

// kaname#1034: snapshot-порт не может случайно унаследовать старую блокировку
// после будущего изменения общего diff. Непредусмотренный путь закрыт ошибкой.
func (*bindingSnapshotStore) AcquireBindingLock(context.Context, domain.AccessBindingID) error {
	return errors.New("binding snapshot cannot acquire business locks")
}
func (*bindingSnapshotStore) AcquireBindingLocks(context.Context, []domain.AccessBindingID) error {
	return errors.New("binding snapshot cannot acquire business locks")
}
func (*bindingSnapshotStore) LockBindingsAndRoles(context.Context, []domain.AccessBindingID) error {
	return errors.New("binding snapshot cannot acquire business locks")
}
func (*bindingSnapshotStore) LockBindingForDeactivation(context.Context, domain.AccessBindingID) error {
	return errors.New("binding snapshot cannot acquire business locks")
}
func (*bindingSnapshotStore) LoadBinding(context.Context, domain.AccessBindingID) (reconcile.BindingScope, bool, error) {
	return reconcile.BindingScope{}, false, errors.New("binding snapshot cannot use locking loader")
}
func (*bindingSnapshotStore) LoadBindingForForward(context.Context, domain.AccessBindingID) (reconcile.BindingScope, bool, error) {
	return reconcile.BindingScope{}, false, errors.New("binding snapshot cannot use locking loader")
}
func (*bindingSnapshotStore) LoadBindingsForForward(context.Context, []domain.AccessBindingID) (map[domain.AccessBindingID]reconcile.BindingScope, error) {
	return nil, errors.New("binding snapshot cannot use locking loader")
}

// Prepared Stage уже выбрал owner-программу и единственный final clock.
// Отзыв использует эту координату, а не новые часы обычного reconcile adapter.
// DEFAULT берёт только заранее зарезервированный ID; payload остаётся штатным.
type preparedBindingStageStore struct {
	*reconcileStore
	at              time.Time
	materialization *bindingMaterializationAttempt
}

// Только один неизменённый Begin/body за сетевое обращение. End зависит от
// настоящего ответа Begin и выполняется после чтения и Close обоих результатов.
// QueryTracer без BatchTracer сохраняет прежние callbacks, в том числе wait hooks.
func applyBindingCommand(ctx context.Context, store *preparedBindingStageStore, command reconcile.BindingCommand) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if store.materialization != nil {
		store.materialization.observeForget(command)
	}
	if command.Kind == "audit" {
		return applyBindingAuditCommand(ctx, store, command)
	}
	if tracer := store.tx.Conn().Config().Tracer; tracer != nil {
		if _, supported := tracer.(pgx.BatchTracer); !supported {
			return command.Apply(ctx, store)
		}
	}
	statement, args, label, supported := bindingCommandBatchBody(command)
	if !supported {
		return command.Apply(ctx, store)
	}
	encoded, err := json.Marshal(command)
	if err != nil {
		return err
	}
	batch := &pgx.Batch{}
	batch.Queue(`SELECT kaname.authority_binding_command_begin_v3($1::jsonb)`, encoded)
	batch.Queue(statement, args...)
	results := store.tx.SendBatch(ctx, batch)
	var active bool
	if err = results.QueryRow().Scan(&active); err != nil {
		_ = results.Close()
		return err
	}
	tag, bodyErr := results.Exec()
	var insertedNS int64
	if store.materialization != nil && store.materialization.target.BindingID != "" && command.Kind == "record" {
		insertedNS = kaname.BindingClockNS()
	}
	closeErr := results.Close()
	if bodyErr != nil {
		return fmt.Errorf("%s: %w", label, bodyErr)
	}
	if closeErr != nil {
		return closeErr
	}
	if insertedNS != 0 {
		if bindings, ok := args[0].([]string); ok {
			store.materialization.observeInsert(command, len(bindings), tag, insertedNS)
		}
	}
	if command.Kind == "members" {
		// В массиве SQL каждый ключ учтён ровно один раз после удаления дублей.
		bindings, ok := args[0].([]string)
		if !ok {
			return kaname.ErrInvalidAuthorityFencePlan
		}
		if tag.RowsAffected() != int64(len(bindings)) {
			return target_members.ErrMemberClockConflict
		}
	}
	if active {
		return store.EndBindingCommand(ctx, command)
	}
	return nil
}

func applyBindingAuditCommand(ctx context.Context, store *preparedBindingStageStore, command reconcile.BindingCommand) error {
	encoded, err := json.Marshal(command)
	if err != nil {
		return err
	}
	var active, auditAllowed bool
	if err = store.tx.QueryRow(ctx, `SELECT kaname.authority_binding_command_begin_v3($1::jsonb),
        coalesce(pg_catalog.has_function_privilege(pg_catalog.to_regprocedure('kaname.authority_binding_command_audit_v3(jsonb)'), 'EXECUTE'), false)`,
		encoded).Scan(&active, &auditAllowed); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	member := command.Member
	if !active && auditAllowed {
		// Begin checked the owner snapshot's identity and established that no
		// mirror program is present. Use the same fallback audit body without
		// serializing the entire snapshot again for this coordinate.
		return store.reconcileStore.EmitContainmentAudit(ctx, command.Binding, member.ObjectType, member.ObjectID, command.Scope)
	}
	if err = store.EmitContainmentAudit(ctx, command.Binding, member.ObjectType, member.ObjectID, command.Scope); err != nil {
		return err
	}
	if active {
		return store.EndBindingCommand(ctx, command)
	}
	return nil
}

// SQL дословно повторяет исходные stores. FGA и chunked members остаются
// в обычном Apply, а audit проверяет EXECUTE вместе с Begin отдельно выше.
func bindingCommandBatchBody(command reconcile.BindingCommand) (string, []any, string, bool) {
	switch command.Kind {
	case "members":
		if len(command.Members) == 0 || len(command.Members) > 4096 {
			return "", nil, "", false
		}
		var bindings, roles, fps, types, ids, statuses []string
		seen := make(map[[5]string]struct{}, len(command.Members))
		for _, m := range command.Members {
			key := [5]string{string(m.BindingID), string(m.RoleID), m.RuleFP, m.ObjectType, m.ObjectID}
			if _, duplicate := seen[key]; duplicate {
				continue
			}
			seen[key] = struct{}{}
			bindings = append(bindings, key[0])
			roles = append(roles, key[1])
			fps = append(fps, key[2])
			types = append(types, key[3])
			ids = append(ids, key[4])
			statuses = append(statuses, string(m.VerificationStatus))
		}
		return target_members.PreparedUpsertManySQL,
			[]any{bindings, roles, fps, types, ids, statuses}, fmt.Sprintf("target_members: upsert many (%d)", len(bindings)), true
	case "record":
		if len(command.Refs) == 0 || len(command.Refs) > 4096 {
			return "", nil, "", false
		}
		cols := newLedgerColumns(len(command.Refs))
		for _, ref := range command.Refs {
			if err := cols.add(ref.BindingID, ref.Member, ref.Tuple); err != nil {
				// Прежний Begin должен предшествовать и этой ошибке валидации.
				return "", nil, "", false
			}
		}
		return `INSERT INTO kaname.access_binding_emitted_tuples
		        (binding_id, member_object_type, member_object_id, fga_user, relation, object, source)
		 SELECT b, mt, mi, u, r, o, 'member'
		   FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[])
		        AS t(b, mt, mi, u, r, o)
		 ON CONFLICT (binding_id, member_object_type, member_object_id, fga_user, relation, object) DO NOTHING`,
			[]any{cols.binds, cols.types, cols.ids, cols.users, cols.rels, cols.objs}, "reconcile: record emitted tuples batch", true
	case "forget":
		if len(command.Rows) == 0 || len(command.Rows) > 4096 {
			return "", nil, "", false
		}
		cols := newLedgerColumns(len(command.Rows))
		for _, row := range command.Rows {
			if err := cols.add(command.Binding, row.Member, row.Tuple); err != nil {
				return "", nil, "", false
			}
		}
		return forgetEmittedTuplesSQL, []any{string(command.Binding), cols.types, cols.ids, cols.users, cols.rels, cols.objs},
			"reconcile: forget emitted tuple", true
	case "member_delete":
		return target_members.DeleteMemberSQL,
			[]any{string(command.Binding), command.RuleFP, command.Member.ObjectType, command.Member.ObjectID},
			"target_members: delete", true
	default:
		return "", nil, "", false
	}
}

func (s *preparedBindingStageStore) EmitTupleDelete(ctx context.Context, tuples []domain.MembershipTuple) error {
	return fga_outbox.EmitDecisionTx(ctx, s.tx, fga_outbox.EventTypeDelete, membershipTuplesToClients(tuples), s.at)
}

// Каждый prepared wrapper использует тот же tx; локальный флаг не даёт authority.
func (s *preparedBindingStageStore) BeginBindingCommand(ctx context.Context, command reconcile.BindingCommand) (bool, error) {
	encoded, err := json.Marshal(command)
	if err != nil {
		return false, err
	}
	var active bool
	err = s.tx.QueryRow(ctx, `SELECT kaname.authority_binding_command_begin_v3($1::jsonb)`, encoded).Scan(&active)
	return active, err
}

func (s *preparedBindingStageStore) EndBindingCommand(ctx context.Context, command reconcile.BindingCommand) error {
	encoded, err := json.Marshal(command)
	if err != nil {
		return err
	}
	_, err = s.tx.Exec(ctx, `SELECT kaname.authority_binding_command_end_v3($1::jsonb)`, encoded)
	return err
}

func (s *preparedBindingStageStore) EmitContainmentAudit(ctx context.Context, binding domain.AccessBindingID, typ, id string, scope domain.ScopeAnchor) error {
	command := reconcile.BindingCommand{Kind: "audit", Binding: binding, Member: reconcile.MemberCoord{ObjectType: typ, ObjectID: id}, Scope: scope}
	encoded, err := json.Marshal(command)
	if err != nil {
		return err
	}
	var applied bool
	if err = s.tx.QueryRow(ctx, `SELECT kaname.authority_binding_command_audit_v3($1::jsonb)`, encoded).Scan(&applied); err != nil {
		return err
	}
	if applied {
		return nil
	}
	// Только owner-подтверждённый legacy stage; mirror никогда не делает late tenant lookup.
	return s.reconcileStore.EmitContainmentAudit(ctx, binding, typ, id, scope)
}
