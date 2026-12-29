// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/spf13/cobra"

	"github.com/PRO-Robotech/corelib/migratorcli/cobraargs"
)

var (
	errOperationLiveSynchronous = errors.New("live operation transfer requires a synchronous PostgreSQL configuration")
	errOperationLiveEndpoint    = errors.New("live transfer endpoint pinning requires a Pod IP and a single verify-full PostgreSQL host")
)

type operationLiveTransferRequest struct {
	step, binding, review, endpointAddress string
	sourceProof, selectedProof, otherProof string
	seal                                   pgtype.UUID
}

func newOperationLiveTransferCmd(opts *rootOptions, source fs.FS) *cobra.Command {
	group := &cobra.Command{
		Use:   "live",
		Short: "Transfer operation authority during an owner-managed synchronous CNPG switchover",
		Long: "Close operation admission and external delivery on the original primary of one synchronous CNPG installation. " +
			"Verify the receipt and replay position directly on both standbys with the same post-commit source proof before promotion. " +
			"The owner verifies uninterrupted cluster history and that the old primary was stopped before the sole selected successor " +
			"was promoted and has rejoined as a replica.",
		Args: cobraargs.OnlyKnownCommands,
	}
	var r operationLiveTransferRequest
	group.PersistentFlags().StringVar(&r.endpointAddress, "endpoint-address", "",
		"connect to this PostgreSQL Pod IP using the DSN host for verify-full TLS")
	var planned, sourceRejoined, soleSuccessor bool
	run := func(cmd *cobra.Command, _ []string) error {
		var err error
		r.binding, err = cmd.Flags().GetString("binding")
		if err != nil {
			return err
		}
		seal, err := cmd.Flags().GetString("seal")
		if err != nil {
			return err
		}
		if opts.dialect != defaultDialect || !managedUpDigest(r.binding) || r.seal.Scan(seal) != nil ||
			r.seal.String() != seal || r.seal.Bytes == [16]byte{} {
			return errors.New("provide the PostgreSQL installation binding and a nonzero canonical switchover UUID")
		}
		r.step = cmd.Name()
		switch r.step {
		case "seal":
			if !planned {
				return errors.New("the database owner must confirm --confirm-planned-switchover")
			}
		case "activate":
			if !sourceRejoined || !soleSuccessor {
				return errors.New("the database owner must confirm --confirm-source-fenced-and-rejoined and --confirm-sole-successor")
			}
		}
		if (r.step == "seal" || r.step == "activate") && r.review == "" {
			return errOperationTransferReview
		}
		if (r.step == "verify-standby" || r.step == "inspect-target" || r.step == "activate") && r.sourceProof == "" {
			return errOperationLiveProof
		}
		if (r.step == "inspect-target" || r.step == "activate") && (r.selectedProof == "" || r.otherProof == "") {
			return errOperationLiveProof
		}
		dsn, err := validatedMigrationDSN(opts)
		if err != nil {
			return err
		}
		result, err := r.run(cmd.Context(), source, dsn)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), result)
		return err
	}
	step := func(name, short string) *cobra.Command {
		return &cobra.Command{Use: name, Short: short, Args: cobraargs.NoExtraArguments, RunE: run}
	}
	inspectSource := step("inspect-source", "Print a live transfer review for the original primary")
	seal := step("seal", "Close admission and delivery and print proof of the post-commit source WAL boundary")
	seal.Flags().StringVar(&r.review, "review", "", "fresh review token from live inspect-source")
	seal.Flags().BoolVar(&planned, "confirm-planned-switchover", false,
		"owner confirms a planned synchronous switchover of this installation with only compatible writers")
	standby := step("verify-standby", "Verify the live receipt and replay position directly on one standby")
	inspectTarget := step("inspect-target", "Review the selected successor with evidence from both standbys")
	activate := step("activate", "Activate the selected successor with the existing operation epoch")
	activate.Flags().StringVar(&r.review, "review", "", "fresh review token from live inspect-target with the same proofs")
	activate.Flags().BoolVar(&sourceRejoined, "confirm-source-fenced-and-rejoined", false,
		"owner confirms the original primary stopped before promotion and rejoined this same cluster as a replica")
	activate.Flags().BoolVar(&soleSuccessor, "confirm-sole-successor", false,
		"owner confirms uninterrupted synchronous cluster history, both pre-promotion observations and this sole selected writer")
	for _, cmd := range []*cobra.Command{standby, inspectTarget, activate} {
		cmd.Flags().StringVar(&r.sourceProof, "source-proof", "", "post-commit WAL proof from live seal on the original primary")
	}
	for _, cmd := range []*cobra.Command{inspectTarget, activate} {
		cmd.Flags().StringVar(&r.selectedProof, "selected-standby-proof", "", "live verify-standby proof from the selected standby before promotion")
		cmd.Flags().StringVar(&r.otherProof, "other-standby-proof", "", "live verify-standby proof from the other standby before promotion")
	}
	status := step("status", "Read the outcome on the original primary or selected successor")
	group.AddCommand(inspectSource, seal, standby, inspectTarget, activate, status)
	return group
}

func (r operationLiveTransferRequest) run(ctx context.Context, source fs.FS, dsn string) (string, error) {
	expected, err := operationWriterVersions(source)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	config, err := operationLiveTransferConnConfig(dsn, r.endpointAddress)
	if err != nil {
		return "", err
	}
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return "", errors.New("cannot connect to the reviewed PostgreSQL endpoint")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = conn.Close(cleanup)
	}()

	mode := transferLive
	if r.step == "activate" {
		mode = transferLiveActivation
	}
	begin := func(observe, standby bool) (pgx.Tx, operationTransferState, *operationTransferReceipt, error) {
		tx, state, receipt, err := beginOperationTransferWithMode(ctx, conn, expected, r.binding, r.seal, observe, standby, mode)
		if err == nil && r.endpointAddress != "" {
			want, _ := netip.ParseAddr(r.endpointAddress)
			got, _ := netip.ParseAddr(state.live.Address)
			if got.Unmap() != want.Unmap() {
				_ = tx.Rollback(ctx)
				return nil, state, nil, errors.New("the PostgreSQL server address differs from the pinned Pod IP")
			}
		}
		return tx, state, receipt, err
	}
	standby := r.step == "verify-standby"
	// Inspection only returns a review of the selected primary. Activation
	// re-reads every input under the ordered writer barriers and verifies
	// the review again before the first change.
	tx, state, receipt, err := begin(r.step == "status" || r.step == "inspect-target" || standby, standby)
	if err != nil {
		return "", err
	}
	defer cleanupOperationTransfer(ctx, tx)

	switch r.step {
	case "inspect-source", "seal":
		if err := validateOperationLiveSource(state, receipt, r.seal); err != nil {
			return "", err
		}
		if err := requireOperationLiveSynchronous(ctx, tx); err != nil {
			return "", err
		}
		if r.step == "inspect-source" {
			return operationTransferReview("live/source", r.seal, state, nil, "", true)
		}
		if _, err := operationTransferReview("live/source", r.seal, state, nil, r.review, false); err != nil {
			return "", err
		}
		if receipt == nil {
			err := sealOperationTransferWithMode(ctx, tx, state, r.seal, true)
			if errors.Is(err, errTransferDeliveryInFlight) {
				// Only this pre-write refusal permits another seal attempt. A
				// lost commit reply must be resolved by the status command.
				if rollbackErr := tx.Rollback(ctx); rollbackErr != nil {
					return "", fmt.Errorf("release live transfer before delivery drain: %w", rollbackErr)
				}
				err = r.sealAfterDeliveryDrain(ctx, conn, expected, state)
			}
			if err != nil {
				return "", err
			}
			tx, state, receipt, err = begin(false, false)
			if err != nil {
				return "", err
			}
			defer cleanupOperationTransfer(ctx, tx)
			if receipt == nil {
				return "", errOperationTransferState
			}
			if err := validateOperationLiveSource(state, receipt, r.seal); err != nil {
				return "", err
			}
			if err := requireOperationLiveSynchronous(ctx, tx); err != nil {
				return "", err
			}
		}
		if receipt.flushLSN == nil {
			if _, err := recordOperationTransferBoundary(ctx, tx, r.seal, true); err != nil {
				return "", err
			}
			// Read a flushed position after the receipt's second COMMIT.
			// The boundary stored by that COMMIT precedes the receipt update.
			tx, state, receipt, err = begin(true, false)
			if err != nil {
				return "", err
			}
			defer cleanupOperationTransfer(ctx, tx)
		}
		return readOperationLiveSourceProof(ctx, tx, state, receipt, r.seal)
	case "verify-standby":
		return r.verifyStandby(ctx, tx, state, receipt)
	case "inspect-target", "activate":
		return r.target(ctx, tx, state, receipt)
	case "status":
		if receipt.activeTarget(state) {
			return "activated", nil
		}
		if receipt.sealedSource(state, r.seal) && receipt.flushLSN == nil {
			return "sealed awaiting-wal-boundary", nil
		}
		return readOperationLiveSourceProof(ctx, tx, state, receipt, r.seal)
	}
	return "", errOperationTransferState
}

func operationLiveTransferConnConfig(dsn, address string) (*pgx.ConnConfig, error) {
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("cannot configure the reviewed PostgreSQL endpoint")
	}
	if address == "" {
		return config, nil
	}
	pinned, err := netip.ParseAddr(address)
	if err != nil || pinned.Zone() != "" || pinned.IsUnspecified() || pinned.IsMulticast() ||
		config.TLSConfig == nil || config.TLSConfig.InsecureSkipVerify || config.Host == "" ||
		config.TLSConfig.ServerName != config.Host || len(config.Fallbacks) != 0 {
		return nil, errOperationLiveEndpoint
	}
	// pgx resolves the address independently from the TLS ServerName. Keep
	// verification against the CNPG service DNS name while dialing one Pod.
	config.LookupFunc = func(_ context.Context, host string) ([]string, error) {
		if host != config.Host {
			return nil, errOperationLiveEndpoint
		}
		return []string{pinned.String()}, nil
	}
	return config, nil
}

func validateOperationLiveSource(state operationTransferState, receipt *operationTransferReceipt, seal pgtype.UUID) error {
	if !validOperationLiveEndpoint(state.live.Address, state.live.Port, state.live.StartedAt.UnixMicro()) ||
		(receipt != nil && (!receipt.liveSwitchover || receipt.source.Address != state.live.Address || receipt.source.Port != state.live.Port)) {
		return errOperationTransferState
	}
	// A restarted source cannot issue a live proof, even if its timeline is unchanged.
	return validateOperationTransferSource(state, receipt, seal)
}

func requireOperationLiveSynchronous(ctx context.Context, tx pgx.Tx) error {
	var configured bool
	if err := tx.QueryRow(ctx, `SELECT current_setting('synchronous_standby_names')<>''`).Scan(&configured); err != nil {
		return fmt.Errorf("read synchronous PostgreSQL configuration: %w", err)
	}
	if !configured {
		return errOperationLiveSynchronous
	}
	return nil
}

func readOperationLiveSourceProof(ctx context.Context, tx pgx.Tx, state operationTransferState, receipt *operationTransferReceipt, seal pgtype.UUID) (string, error) {
	if receipt == nil || receipt.flushLSN == nil {
		return "", errOperationTransferState
	}
	if err := validateOperationLiveSource(state, receipt, seal); err != nil {
		return "", err
	}
	if err := requireOperationLiveSynchronous(ctx, tx); err != nil {
		return "", err
	}
	var position string
	if err := tx.QueryRow(ctx, `SELECT pg_current_wal_flush_lsn()::text`).Scan(&position); err != nil {
		return "", fmt.Errorf("read post-commit source WAL position: %w", err)
	}
	proof, err := makeOperationLiveSourceProof(seal, receipt, position)
	if err != nil {
		return "", err
	}
	return "sealed " + proof, nil
}

func (r operationLiveTransferRequest) verifyStandby(ctx context.Context, tx pgx.Tx, state operationTransferState, receipt *operationTransferReceipt) (string, error) {
	if err := validateOperationTransferStandby(state, receipt, r.seal); err != nil {
		return "", err
	}
	boundary, err := validateOperationLiveSourceProof(r.seal, receipt, r.sourceProof)
	if err != nil {
		return "", err
	}
	// Inspect the replay position only after the snapshot has shown the
	// second receipt commit. This also rejects a concurrently promoted server.
	var replay string
	err = tx.QueryRow(ctx, `WITH replay AS MATERIALIZED (SELECT pg_last_wal_replay_lsn() AS position)
		SELECT position::text FROM replay WHERE pg_is_in_recovery() AND position >= $1::text::pg_lsn`, boundary).Scan(&replay)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errOperationTransferWAL
	}
	if err != nil {
		return "", fmt.Errorf("read PostgreSQL standby replay position: %w", err)
	}
	observed := operationLiveStandby{
		Address: state.live.Address, Port: state.live.Port, StartedAt: state.live.StartedAt.UnixMicro(), Replay: replay,
	}
	proof, err := makeOperationLiveStandbyProof(r.seal, receipt, r.sourceProof, boundary, observed)
	if err != nil {
		return "", err
	}
	return "replayed " + replay + " " + proof, nil
}

func (r operationLiveTransferRequest) target(ctx context.Context, tx pgx.Tx, state operationTransferState, receipt *operationTransferReceipt) (string, error) {
	if err := validateOperationTransferTarget(state, receipt, r.seal); err != nil {
		return "", err
	}
	boundary, err := r.validateStandbyProofs(state, receipt)
	if err != nil {
		return "", err
	}
	if err := verifyOperationTransferReplay(ctx, tx, boundary, false); err != nil {
		return "", err
	}
	if err := requireOperationLiveSynchronous(ctx, tx); err != nil {
		return "", err
	}
	phase := "live/target/" + r.sourceProof + "/" + r.selectedProof + "/" + r.otherProof
	if r.step == "inspect-target" {
		return operationTransferReview(phase, r.seal, state, receipt, "", true)
	}
	if _, err := operationTransferReview(phase, r.seal, state, receipt, r.review, false); err != nil {
		return "", err
	}
	if receipt.targetTimeline == nil {
		if err := verifyTransferDeliveryIdle(ctx, tx); err != nil {
			return "", err
		}
		if err := activateOperationTransfer(ctx, tx, state, r.seal, true); err != nil {
			return "", err
		}
	}
	return "activated", nil
}
