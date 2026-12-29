// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/spf13/cobra"

	"github.com/PRO-Robotech/corelib/migratorcli/cobraargs"
)

const operationTransferReviewTTL = 5 * time.Minute

var (
	errOperationTransferOwner  = errors.New("operation transfer requires the database owner on the expected durable PostgreSQL server without prepared transactions")
	errOperationTransferBusy   = errors.New("initialization, authority or operation writes are busy")
	errOperationTransferState  = errors.New("operation transfer does not match the current protocol and receipt")
	errOperationTransferWAL    = errors.New("the standby or promoted primary has no proven replay of the sealed source")
	errOperationTransferReview = errors.New("operation transfer review is stale or differs from this writer; inspect this endpoint again")
)

func newOperationTransferCmd(opts *rootOptions, source fs.FS) *cobra.Command {
	group := &cobra.Command{
		Use:   "transfer",
		Short: "Transfer operation authority during a planned physical PostgreSQL switchover",
		Long: "Seal the source after isolating other writers. Wait for the selected standby to replay the receipt, " +
			"then fence the source, promote that standby and activate it. The owner confirms that this is the sole " +
			"successor and all other writers have remained isolated since sealing. Use status with the same seal " +
			"after an interrupted command.",
		Args: cobraargs.OnlyKnownCommands,
	}
	var sealInput string
	group.PersistentFlags().StringVar(&sealInput, "seal", "", "new UUID for this switchover, reused in all of its steps")

	run := func(cmd *cobra.Command, _ []string) error {
		binding, err := cmd.Flags().GetString("binding")
		if err != nil {
			return err
		}
		var seal pgtype.UUID
		if opts.dialect != defaultDialect || !managedUpDigest(binding) || seal.Scan(sealInput) != nil ||
			seal.String() != sealInput || seal.Bytes == [16]byte{} {
			return errors.New("provide the PostgreSQL installation binding and a nonzero canonical switchover UUID")
		}
		step := cmd.Name()
		var confirmSourceContinuity bool
		if step == "inspect-source" || step == "seal" {
			confirmSourceContinuity, err = cmd.Flags().GetBool("confirm-source-continuity")
			if err != nil {
				return err
			}
		}
		var review string
		switch step {
		case "seal", "activate":
			flag := "writers-isolated"
			if step == "activate" {
				flag = "old-primary-fenced"
			}
			confirmed, err := cmd.Flags().GetBool(flag)
			if err != nil {
				return err
			}
			if !confirmed {
				return fmt.Errorf("the database owner must confirm --%s", flag)
			}
			review, err = cmd.Flags().GetString("review")
			if err != nil {
				return err
			}
			if review == "" {
				return errOperationTransferReview
			}
		}
		dsn, err := validatedMigrationDSN(opts)
		if err != nil {
			return err
		}
		result, err := runOperationTransfer(cmd.Context(), source, dsn, step, review, binding, seal, confirmSourceContinuity)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), result)
		return err
	}
	inspectSource := &cobra.Command{
		Use: "inspect-source", Short: "Print the review token for the original writing primary",
		Args: cobraargs.NoExtraArguments, RunE: run,
	}
	const sourceContinuityHelp = "owner confirms this is the original primary after restart and all other writers remain isolated"
	inspectSource.Flags().Bool("confirm-source-continuity", false, sourceContinuityHelp)
	seal := &cobra.Command{
		Use: "seal", Short: "Seal the original writer and record its WAL flush boundary",
		Args: cobraargs.NoExtraArguments, RunE: run,
	}
	seal.Flags().String("review", "", "fresh review token from inspect-source on the original primary")
	seal.Flags().Bool("writers-isolated", false, "owner confirms isolation of every other writer through switchover")
	seal.Flags().Bool("confirm-source-continuity", false, sourceContinuityHelp)
	inspectTarget := &cobra.Command{
		Use: "inspect-target", Short: "Verify replay and print the review token for the promoted primary",
		Args: cobraargs.NoExtraArguments, RunE: run,
	}
	activate := &cobra.Command{
		Use: "activate", Short: "Activate the promoted physical standby with the existing operation epoch",
		Args: cobraargs.NoExtraArguments, RunE: run,
	}
	activate.Flags().String("review", "", "fresh review token from inspect-target on the promoted primary")
	activate.Flags().Bool("old-primary-fenced", false, "owner confirms continued writer isolation, old-primary fencing and this sole successor")
	status := &cobra.Command{
		Use: "status", Short: "Read the committed transfer outcome for the current writer and seal",
		Args: cobraargs.NoExtraArguments, RunE: run,
	}
	verifyStandby := &cobra.Command{
		Use: "verify-standby", Short: "Verify the sealed receipt was applied on a standby before promotion",
		Args: cobraargs.NoExtraArguments, RunE: run,
	}
	group.AddCommand(inspectSource, seal, verifyStandby, inspectTarget, activate, status, newOperationLiveTransferCmd(opts, source))
	return group
}

// These coordinates survive physical replication. Process start and endpoint
// belong to the primary on which the owner reviews them.
type operationTransferScope struct {
	Database, Instance, Epoch, Binding, Generation, Ledger string
	DatabaseOID, OwnerOID                                  uint32
}

type operationTransferPrimary struct {
	Timeline, Address string
	Port              uint16
	StartedAt         time.Time
}

type operationTransferState struct {
	scope                           operationTransferScope
	live                            operationTransferPrimary
	timeline, xmin                  string
	seal, approvedEpoch             pgtype.UUID
	leased, pending, responseReview bool
	now                             time.Time
}

func (s operationTransferState) active() bool {
	return s.leased && !s.pending && !s.responseReview && !s.seal.Valid &&
		s.approvedEpoch.String() == s.scope.Epoch && s.timeline == s.live.Timeline
}

func (s operationTransferState) sealed(seal pgtype.UUID, sourceTimeline string) bool {
	return !s.leased && !s.pending && s.responseReview && !s.approvedEpoch.Valid &&
		s.seal == seal && s.timeline == sourceTimeline
}

type operationTransferReceipt struct {
	scope                    operationTransferScope
	source                   operationTransferPrimary
	sourceObserved           time.Time
	flushLSN, targetTimeline *string
	targetStarted            *time.Time
	liveSwitchover           bool
}

func (r *operationTransferReceipt) sealedSource(s operationTransferState, seal pgtype.UUID) bool {
	return r != nil && r.scope == s.scope && r.targetTimeline == nil && r.targetStarted == nil &&
		r.source.Timeline == s.live.Timeline && s.sealed(seal, r.source.Timeline)
}

func (r *operationTransferReceipt) activeTarget(s operationTransferState) bool {
	return r != nil && r.scope == s.scope && r.flushLSN != nil &&
		r.targetTimeline != nil && r.targetStarted != nil &&
		*r.targetTimeline == s.live.Timeline && s.live.Timeline > r.source.Timeline && s.active()
}

func validateOperationTransferSource(s operationTransferState, receipt *operationTransferReceipt, seal pgtype.UUID) error {
	if receipt == nil && s.active() {
		return nil
	}
	if !receipt.sealedSource(s, seal) || !receipt.source.StartedAt.Equal(s.live.StartedAt) {
		return errOperationTransferState
	}
	return nil
}

func validateOperationTransferSourceRecovery(s operationTransferState, receipt *operationTransferReceipt, seal pgtype.UUID) error {
	if !receipt.sealedSource(s, seal) || receipt.flushLSN != nil ||
		receipt.source.StartedAt.Equal(s.live.StartedAt) ||
		receipt.source.Address == "" || receipt.source.Port == 0 ||
		receipt.source.Address != s.live.Address || receipt.source.Port != s.live.Port {
		return errOperationTransferState
	}
	return nil
}

func validateOperationTransferStandby(s operationTransferState, receipt *operationTransferReceipt, seal pgtype.UUID) error {
	if receipt == nil || receipt.scope != s.scope || receipt.flushLSN == nil ||
		receipt.targetTimeline != nil || receipt.targetStarted != nil || s.live.Timeline != "" ||
		!s.sealed(seal, receipt.source.Timeline) {
		return errOperationTransferWAL
	}
	return nil
}

func validateOperationTransferTarget(s operationTransferState, receipt *operationTransferReceipt, seal pgtype.UUID) error {
	if receipt == nil || receipt.scope != s.scope || receipt.flushLSN == nil ||
		s.live.Timeline <= receipt.source.Timeline {
		return errOperationTransferWAL
	}
	// A physical handoff keeps existing lease deadlines. Do not resume on
	// a clock earlier than the source's last durable handoff observation.
	if receipt.liveSwitchover && (receipt.sourceObserved.IsZero() || s.now.Before(receipt.sourceObserved)) {
		return errOperationTransferState
	}
	if receipt.targetTimeline == nil && receipt.targetStarted == nil && s.sealed(seal, receipt.source.Timeline) {
		return nil
	}
	// The execution path remains tied to the exact reviewed postmaster.
	// Status can observe the completed outcome after that postmaster exits.
	if !receipt.activeTarget(s) || !receipt.targetStarted.Equal(s.live.StartedAt) {
		return errOperationTransferState
	}
	return nil
}

func operationTransferStatus(s operationTransferState, receipt *operationTransferReceipt, seal pgtype.UUID) (string, error) {
	if receipt.activeTarget(s) {
		return "activated", nil
	}
	if receipt.sealedSource(s, seal) {
		if receipt.flushLSN == nil {
			return "sealed awaiting-wal-boundary", nil
		}
		return "sealed " + *receipt.flushLSN, nil
	}
	return "", errOperationTransferState
}

func runOperationTransfer(ctx context.Context, source fs.FS, dsn, step, review, binding string, seal pgtype.UUID, confirmSourceContinuity bool) (string, error) {
	expected, err := operationWriterVersions(source)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return "", errors.New("cannot connect to the reviewed PostgreSQL endpoint")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = conn.Close(cleanup)
	}()

	standby := step == "verify-standby"
	tx, state, receipt, err := beginOperationTransfer(ctx, conn, expected, binding, seal, step == "status" || standby, standby)
	if err != nil {
		return "", err
	}
	defer cleanupOperationTransfer(ctx, tx)
	switch step {
	case "status":
		return operationTransferStatus(state, receipt, seal)
	case "verify-standby":
		if err := validateOperationTransferStandby(state, receipt, seal); err != nil {
			return "", err
		}
		if err := verifyOperationTransferReplay(ctx, tx, *receipt.flushLSN, standby); err != nil {
			return "", err
		}
		return "replayed " + *receipt.flushLSN, nil
	case "inspect-source", "seal":
		if confirmSourceContinuity {
			if err := validateOperationTransferSourceRecovery(state, receipt, seal); err != nil {
				return "", err
			}
			if step == "inspect-source" {
				return operationTransferReview("source-recovery", seal, state, receipt, "", true)
			}
			if _, err := operationTransferReview("source-recovery", seal, state, receipt, review, false); err != nil {
				return "", err
			}
			return recordOperationTransferBoundary(ctx, tx, seal, false)
		}
		if err := validateOperationTransferSource(state, receipt, seal); err != nil {
			return "", err
		}
		if step == "inspect-source" {
			return operationTransferReview("source", seal, state, nil, "", true)
		}
		if _, err := operationTransferReview("source", seal, state, nil, review, false); err != nil {
			return "", err
		}
		if receipt == nil {
			if err := sealOperationTransfer(ctx, tx, state, seal); err != nil {
				return "", err
			}
			// Observe the WAL flush boundary only in a later transaction on
			// this connection, once the first COMMIT has been acknowledged.
			reviewed := state
			tx, state, receipt, err = beginOperationTransfer(ctx, conn, expected, binding, seal, false, false)
			if err != nil {
				return "", err
			}
			defer cleanupOperationTransfer(ctx, tx)
			if state.scope != reviewed.scope || state.live != reviewed.live || receipt == nil {
				return "", errOperationTransferState
			}
			if err := validateOperationTransferSource(state, receipt, seal); err != nil {
				return "", err
			}
		}
		if receipt.flushLSN != nil {
			return "sealed " + *receipt.flushLSN, nil
		}
		return recordOperationTransferBoundary(ctx, tx, seal, false)

	case "inspect-target", "activate":
		if err := validateOperationTransferTarget(state, receipt, seal); err != nil {
			return "", err
		}
		if err := verifyOperationTransferReplay(ctx, tx, *receipt.flushLSN, standby); err != nil {
			return "", err
		}
		if step == "inspect-target" {
			return operationTransferReview("target", seal, state, receipt, "", true)
		}
		if _, err := operationTransferReview("target", seal, state, receipt, review, false); err != nil {
			return "", err
		}
		if receipt.targetTimeline == nil {
			if err := activateOperationTransfer(ctx, tx, state, seal, false); err != nil {
				return "", err
			}
		}
		return "activated", nil
	}
	return "", errOperationTransferState
}

// cleanupOperationTransfer releases the transaction on exit. Callers that
// need a confirmed rollback before continuing check it at that point.
func cleanupOperationTransfer(ctx context.Context, tx pgx.Tx) {
	_ = tx.Rollback(ctx)
}

func verifyOperationTransferReplay(ctx context.Context, tx pgx.Tx, flushLSN string, standby bool) error {
	// The snapshot must first show the second source commit. Replay of the
	// lower boundary alone can coincide with a still incomplete receipt.
	var replayed bool
	err := tx.QueryRow(ctx, `SELECT pg_is_in_recovery()=$2 AND coalesce(
		pg_last_wal_replay_lsn() >= $1::text::pg_lsn AND $1::text::pg_lsn > '0/0'::pg_lsn, false)`,
		flushLSN, standby).Scan(&replayed)
	if err != nil {
		return fmt.Errorf("read PostgreSQL replay position: %w", err)
	}
	if !replayed {
		return errOperationTransferWAL
	}
	return nil
}

type operationTransferMode uint8

const (
	transferOffline operationTransferMode = iota
	transferLive
	transferLiveActivation
)

func beginOperationTransfer(ctx context.Context, conn *pgx.Conn, expected []int64, binding string, seal pgtype.UUID, observe, standby bool) (
	pgx.Tx, operationTransferState, *operationTransferReceipt, error,
) {
	return beginOperationTransferWithMode(ctx, conn, expected, binding, seal, observe, standby, transferOffline)
}

func beginOperationTransferWithMode(ctx context.Context, conn *pgx.Conn, expected []int64, binding string, seal pgtype.UUID, observe, standby bool, mode operationTransferMode) (
	pgx.Tx, operationTransferState, *operationTransferReceipt, error,
) {
	var state operationTransferState
	options := pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite}
	if observe {
		options = pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	}
	tx, err := conn.BeginTx(ctx, options)
	if err != nil {
		return nil, state, nil, fmt.Errorf("begin owner transfer transaction: %w", err)
	}
	state, receipt, err := loadOperationTransfer(ctx, tx, expected, binding, seal, observe, standby, mode)
	if err != nil {
		_ = tx.Rollback(ctx)
		return nil, state, nil, err
	}
	return tx, state, receipt, nil
}

// Run all transfer checks on the transaction that will commit the change.
// A live handoff can already hold the claim gate when entering here.
func loadOperationTransfer(ctx context.Context, tx pgx.Tx, expected []int64, binding string, seal pgtype.UUID, observe, standby bool, mode operationTransferMode) (
	operationTransferState, *operationTransferReceipt, error,
) {
	var state operationTransferState
	if mode != transferOffline && mode != transferLive && mode != transferLiveActivation ||
		mode == transferLiveActivation && (observe || standby) {
		return state, nil, errOperationTransferState
	}
	if err := mode.lockOperationTransfer(ctx, tx, observe, standby); err != nil {
		return state, nil, err
	}
	if err := operationWriterLedger(ctx, tx, expected, &state.scope.Ledger); err != nil {
		return state, nil, err
	}
	err := tx.QueryRow(ctx, operationTransferStateSQL, binding, standby).Scan(
		&state.scope.Database, &state.scope.DatabaseOID, &state.scope.OwnerOID,
		&state.scope.Instance, &state.scope.Epoch, &state.scope.Binding, &state.scope.Generation,
		&state.live.Timeline, &state.live.Address, &state.live.Port, &state.live.StartedAt, &state.now,
		&state.timeline, &state.xmin, &state.seal, &state.approvedEpoch,
		&state.leased, &state.pending, &state.responseReview)
	if errors.Is(err, pgx.ErrNoRows) {
		return state, nil, errOperationTransferState
	}
	if err != nil {
		return state, nil, fmt.Errorf("read operation authority: %w", err)
	}

	receipt, err := readOperationTransferReceiptWithMode(ctx, tx, seal, mode != transferOffline)
	return state, receipt, err
}

func operationWriterLedger(ctx context.Context, tx pgx.Tx, expected []int64, stamp *string) error {
	var versions []int64
	if err := tx.QueryRow(ctx, `SELECT ARRAY(SELECT version_id FROM (
		SELECT DISTINCT ON (version_id) version_id, is_applied FROM ONLY public.goose_db_version
		ORDER BY version_id,id DESC
	) latest WHERE is_applied ORDER BY version_id), (`+managedUpLedgerQuery+`)`).Scan(&versions, stamp); err != nil {
		return fmt.Errorf("read operation transfer migration ledger: %w", err)
	}
	if !slices.Equal(versions, expected) {
		return errors.New("operation transfer requires the exact applied migration set")
	}
	return nil
}

func readOperationTransferReceipt(ctx context.Context, tx pgx.Tx, seal pgtype.UUID) (*operationTransferReceipt, error) {
	return readOperationTransferReceiptWithMode(ctx, tx, seal, false)
}

func readOperationTransferReceiptWithMode(ctx context.Context, tx pgx.Tx, seal pgtype.UUID, live bool) (*operationTransferReceipt, error) {
	var receipt operationTransferReceipt
	err := tx.QueryRow(ctx, operationTransferReceiptSQL, seal).Scan(
		&receipt.scope.Database, &receipt.scope.DatabaseOID, &receipt.scope.OwnerOID,
		&receipt.scope.Instance, &receipt.scope.Epoch, &receipt.scope.Binding, &receipt.scope.Generation,
		&receipt.scope.Ledger, &receipt.source.Timeline, &receipt.source.StartedAt,
		&receipt.source.Address, &receipt.source.Port, &receipt.sourceObserved,
		&receipt.flushLSN, &receipt.targetTimeline, &receipt.targetStarted, &receipt.liveSwitchover)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read operation transfer receipt: %w", err)
	}
	if receipt.liveSwitchover != live {
		return nil, errOperationTransferState
	}
	return &receipt, nil
}

func lockOperationTransfer(ctx context.Context, tx pgx.Tx, observe, standby bool) error {
	return transferOffline.lockOperationTransfer(ctx, tx, observe, standby)
}

func (mode operationTransferMode) lockOperationTransfer(ctx context.Context, tx pgx.Tx, observe, standby bool) error {
	if _, err := tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,public,pg_temp;
		SET LOCAL lock_timeout='1s';
		SET LOCAL statement_timeout='10s';
		SET LOCAL synchronous_commit='on'`); err != nil {
		return fmt.Errorf("configure durable operation transfer: %w", err)
	}
	if err := checkOperationTransferOwner(ctx, tx, observe, standby); err != nil {
		return err
	}

	locks := `LOCK TABLE ONLY public.goose_db_version, ONLY kaname.operations,
		ONLY kaname.delivery_protocol, ONLY kaname_reconcile.operation_transfer_receipt IN ACCESS SHARE MODE NOWAIT`
	if !observe {
		// The writer protocol has a separate lock used by SQL authority writers
		// and guarded Down. Acquire it after the launcher's INIT and AUTH.
		writerKey := [2]int32{1262569283, 0}
		for _, key := range [][2]int32{
			{managedUpLockNamespace, managedUpInitLock},
			{managedUpLockNamespace, managedUpAuthorityLock},
			writerKey,
		} {
			// Never queue on INIT or AUTH. A managed migration child needs
			// a shared try-lock on another backend before it can commit.
			// On a promoted primary new shared writers can continuously
			// overtake a try-lock. Queue only activation at this final gate
			// with the existing one-second lock timeout.
			if mode == transferLiveActivation && key == writerKey {
				if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1,$2)`, key[0], key[1]); err != nil {
					var pgErr *pgconn.PgError
					if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
						return errOperationTransferBusy
					}
					return fmt.Errorf("claim live activation barrier: %w", err)
				}
				continue
			}
			var acquired bool
			if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1,$2)`, key[0], key[1]).Scan(&acquired); err != nil {
				return fmt.Errorf("claim operation transfer barrier: %w", err)
			}
			if !acquired {
				return errOperationTransferBusy
			}
		}
		locks = `LOCK TABLE ONLY public.goose_db_version IN SHARE MODE NOWAIT;
			LOCK TABLE ONLY kaname.operations IN EXCLUSIVE MODE NOWAIT;
			LOCK TABLE ONLY kaname.delivery_protocol IN EXCLUSIVE MODE NOWAIT;
			LOCK TABLE ONLY kaname_reconcile.operation_transfer_receipt IN SHARE ROW EXCLUSIVE MODE NOWAIT`
	}
	if _, err := tx.Exec(ctx, locks); err != nil {
		return fmt.Errorf("lock migration ledger and operation authority: %w", err)
	}

	// The private receipt must have neither table nor column grants to any
	// other role, including PUBLIC.
	var intact bool
	if err := tx.QueryRow(ctx, operationTransferRelationsSQL).Scan(&intact); err != nil {
		return fmt.Errorf("verify operation transfer relations: %w", err)
	}
	if !intact {
		return errOperationTransferOwner
	}
	return checkOperationTransferOwner(ctx, tx, observe, standby)
}

func checkOperationTransferOwner(ctx context.Context, tx pgx.Tx, observe, standby bool) error {
	var owner bool
	if err := tx.QueryRow(ctx, operationTransferOwnerSQL, observe, standby).Scan(&owner); err != nil {
		return fmt.Errorf("verify operation transfer owner: %w", err)
	}
	if !owner {
		return errOperationTransferOwner
	}
	return nil
}

const operationTransferOwnerSQL = `SELECT EXISTS (
	SELECT FROM pg_database d JOIN pg_roles r ON r.oid=d.datdba
	WHERE d.datname=current_database() AND r.rolname=session_user AND r.rolcanlogin
		AND current_user=session_user AND current_setting('role')='none'
		AND pg_is_in_recovery()=$2 AND (current_setting('transaction_read_only')='on')=$1
		AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on'
		AND current_setting('wal_level') IN ('replica','logical')
		AND current_setting('synchronous_commit')='on'
		AND current_setting('session_replication_role')='origin'
		AND NOT EXISTS (SELECT FROM pg_prepared_xacts WHERE database=current_database())
)`

const operationTransferRelationsSQL = `SELECT count(*)=7 AND bool_and(
	c.relowner=(SELECT oid FROM pg_roles WHERE rolname=session_user)
	AND c.relkind=expected.kind AND c.relpersistence='p'
	AND NOT c.relispartition AND NOT EXISTS (
		SELECT FROM pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid)
	AND (c.relkind<>'m' OR c.relispopulated)
	AND (expected.name<>'kaname_reconcile.operation_transfer_receipt' OR (
		NOT EXISTS (SELECT FROM aclexplode(c.relacl) a WHERE a.grantee<>c.relowner)
		AND NOT EXISTS (
			SELECT FROM pg_attribute t CROSS JOIN LATERAL aclexplode(t.attacl) a
			WHERE t.attrelid=c.oid AND a.grantee<>c.relowner)))
) AND ` + operationTransferGuardsSQL + ` FROM (VALUES
	('public.goose_db_version','r'::"char"),
	('kaname.operations','r'),
	('kaname.delivery_protocol','r'),
	('kaname.authority_writer_protocol','r'),
	('kaname_reconcile.operation_transfer_receipt','r'),
	('kaname_reconcile.operation_execution_origin','m'),
	('kaname.operation_execution_instance','v')
) expected(name,kind) JOIN pg_class c ON c.oid=to_regclass(expected.name)`

const operationTransferStateSQL = `SELECT d.datname::text,d.oid,d.datdba,
	p.operation_instance::text,p.operation_epoch::text,p.operation_attachment,p.generation::text,
	coalesce(i.primary_timeline,''),coalesce(host(inet_server_addr()),''),coalesce(inet_server_port(),0),
	pg_postmaster_start_time(),clock_timestamp(),p.operation_timeline,p.xmin::text,
	p.operation_seal,p.operation_approved_epoch,p.leased,p.pending,p.response_review_pending
FROM ONLY kaname.delivery_protocol p
JOIN pg_database d ON d.datname=current_database()
JOIN kaname.operation_execution_instance i ON i.instance_id=p.operation_instance
WHERE p.singleton AND p.operation_attachment COLLATE "C"=$1
	AND pg_is_in_recovery()=$2
	AND CASE WHEN $2 THEN i.primary_timeline IS NULL
		ELSE i.primary_timeline COLLATE "C" ~ '^[0-9A-F]{8}$' AND i.primary_timeline<>'00000000' END`

const operationTransferReceiptSQL = `SELECT database_name,database_oid,owner_oid,instance_id::text,
	operation_epoch::text,attachment,generation::text,ledger_stamp,source_timeline,source_started_at,
	source_address,source_port,source_observed_at,flush_lsn::text,target_timeline,target_started_at,live_switchover
FROM ONLY kaname_reconcile.operation_transfer_receipt WHERE seal=$1 AND restore_kind IS NULL`

func sealOperationTransfer(ctx context.Context, tx pgx.Tx, state operationTransferState, seal pgtype.UUID) error {
	return sealOperationTransferWithMode(ctx, tx, state, seal, false)
}

func sealOperationTransferWithMode(ctx context.Context, tx pgx.Tx, state operationTransferState, seal pgtype.UUID, live bool) error {
	if err := verifyTransferDeliveryIdle(ctx, tx); err != nil {
		return err
	}
	s := state.scope
	if _, err := tx.Exec(ctx, `INSERT INTO kaname_reconcile.operation_transfer_receipt (
		seal,database_name,database_oid,owner_oid,instance_id,operation_epoch,attachment,generation,
		ledger_stamp,source_timeline,source_started_at,source_address,source_port,live_switchover
	) VALUES ($1,$2,$3,$4,$5::text::uuid,$6::text::uuid,$7,$8::text::uuid,$9,$10,$11,$12,$13,$14)`,
		seal, s.Database, s.DatabaseOID, s.OwnerOID, s.Instance, s.Epoch, s.Binding, s.Generation,
		s.Ledger, state.live.Timeline, state.live.StartedAt, state.live.Address, state.live.Port, live); err != nil {
		return fmt.Errorf("create operation transfer receipt: %w", err)
	}
	tag, err := tx.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol SET operation_seal=$1,
		leased=false,pending=false,response_review_pending=true,operation_approved_epoch=NULL
	WHERE singleton AND xmin::text=$2 AND leased AND NOT pending AND NOT response_review_pending
		AND operation_seal IS NULL AND operation_approved_epoch=operation_epoch
		AND `+operationTransferGuardsSQL, seal, state.xmin)
	if err != nil {
		return fmt.Errorf("seal operation authority: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return errOperationTransferState
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("source seal commit was not confirmed; check status on the original primary with the same seal")
	}
	return nil
}

func recordOperationTransferBoundary(ctx context.Context, tx pgx.Tx, seal pgtype.UUID, live bool) (string, error) {
	var flushLSN string
	err := tx.QueryRow(ctx, `WITH boundary AS MATERIALIZED (SELECT pg_current_wal_flush_lsn() AS position)
	UPDATE ONLY kaname_reconcile.operation_transfer_receipt r
	SET flush_lsn=b.position,boundary_started_at=pg_catalog.pg_postmaster_start_time(),
		source_observed_at=CASE WHEN r.live_switchover THEN greatest(r.source_observed_at,clock_timestamp())
			ELSE r.source_observed_at END
	FROM boundary b WHERE r.seal=$1 AND r.flush_lsn IS NULL
		AND r.target_timeline IS NULL AND r.target_started_at IS NULL
		AND r.restore_kind IS NULL AND r.live_switchover=$2
		AND b.position > '0/0'::pg_lsn AND `+operationTransferGuardsSQL+`
	RETURNING r.flush_lsn::text`, seal, live).Scan(&flushLSN)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errOperationTransferState
	}
	if err != nil {
		return "", fmt.Errorf("record source WAL flush boundary: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", errors.New("source boundary commit was not confirmed; check status on the original primary with the same seal")
	}
	return "sealed " + flushLSN, nil
}

func activateOperationTransfer(ctx context.Context, tx pgx.Tx, state operationTransferState, seal pgtype.UUID, live bool) error {
	tag, err := tx.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol SET operation_timeline=$1,
		leased=true,pending=false,response_review_pending=false,
		operation_approved_epoch=operation_epoch,operation_seal=NULL
	WHERE singleton AND xmin::text=$2 AND operation_seal=$3
		AND NOT leased AND NOT pending AND response_review_pending AND operation_approved_epoch IS NULL
		AND `+operationTransferGuardsSQL,
		state.live.Timeline, state.xmin, seal)
	if err != nil {
		return fmt.Errorf("activate transferred operation authority: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return errOperationTransferState
	}
	tag, err = tx.Exec(ctx, `UPDATE ONLY kaname_reconcile.operation_transfer_receipt
	SET target_timeline=$1,target_started_at=$2
	WHERE seal=$3 AND flush_lsn IS NOT NULL AND target_timeline IS NULL AND target_started_at IS NULL
		AND restore_kind IS NULL AND live_switchover=$4
		AND (NOT live_switchover OR source_observed_at<=clock_timestamp())`, state.live.Timeline, state.live.StartedAt, seal, live)
	if err != nil {
		return fmt.Errorf("consume operation transfer receipt: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return errOperationTransferState
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("target activation commit was not confirmed; check status on the promoted primary with the same seal")
	}
	return nil
}

// The digest binds the review to the exact observed writer and receipt.
// Authority comes from the PostgreSQL owner and their explicit confirmation.
func operationTransferReview(phase string, seal pgtype.UUID, state operationTransferState, receipt *operationTransferReceipt, review string, inspect bool) (string, error) {
	issued := state.now.Unix()
	if !inspect {
		stamp, _, found := strings.Cut(review, ".")
		var err error
		issued, err = strconv.ParseInt(stamp, 10, 64)
		if !found || err != nil || issued > state.now.Unix() || issued < state.now.Add(-operationTransferReviewTTL).Unix() {
			return "", errOperationTransferReview
		}
	}
	var source operationTransferPrimary
	var flushLSN string
	if receipt != nil {
		source = receipt.source
		if receipt.flushLSN != nil {
			flushLSN = *receipt.flushLSN
		}
	}
	data, err := json.Marshal([]any{
		"operation-transfer/v2", phase, issued, seal.String(), state.scope,
		state.live.Timeline, state.live.Address, state.live.Port, state.live.StartedAt.UnixMicro(),
		source.Timeline, source.Address, source.Port, source.StartedAt.UnixMicro(), flushLSN,
	})
	if err != nil {
		return "", err
	}
	token := fmt.Sprintf("%d.%x", issued, sha256.Sum256(data))
	if !inspect && token != review {
		return "", errOperationTransferReview
	}
	return token, nil
}
