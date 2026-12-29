// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/spf13/cobra"

	"github.com/PRO-Robotech/corelib/migratorcli/cobraargs"
)

// The owner retains the evidence outside the backup. A restored seal alone
// cannot establish which acknowledged commands were included in the backup.
type operationRestoreRequest struct {
	step, kind, binding, evidence, review string
	seal                                  pgtype.UUID
}

var errOperationRestoreMismatch = errors.New("restored operation history does not match the sealed source or reviewed destination")

func newOperationRestoreCmd(opts *rootOptions, source fs.FS) *cobra.Command {
	group := &cobra.Command{
		Use:   "restore",
		Short: "Review a complete, isolated copy of a sealed PostgreSQL database",
		Long: "Seal the original writer with transfer before taking a full backup. Keep the output of evidence " +
			"from that source separately. With all previous writers fenced and only one destination selected, " +
			"inspect the destination and attach it using a new installation binding. This leaves operation " +
			"admission closed until the normal installation approval. A partial backup requires separate reconciliation.",
		Args: cobraargs.OnlyKnownCommands,
	}
	var seal string
	group.PersistentFlags().StringVar(&seal, "seal", "", "seal UUID used to close the source before taking the backup")
	run := func(cmd *cobra.Command, _ []string) error {
		binding, err := cmd.Flags().GetString("binding")
		if err != nil {
			return err
		}
		r := operationRestoreRequest{step: cmd.Name(), binding: binding}
		if opts.dialect != defaultDialect || !managedUpDigest(binding) ||
			r.seal.Scan(seal) != nil || r.seal.String() != seal || r.seal.Bytes == [16]byte{} {
			return errors.New("provide the PostgreSQL installation binding and canonical source seal UUID")
		}
		if r.step != "evidence" {
			r.kind, err = cmd.Flags().GetString("kind")
			if err != nil {
				return err
			}
			r.evidence, err = cmd.Flags().GetString("evidence")
			if err != nil {
				return err
			}
			if (r.kind != "physical" && r.kind != "logical") || !managedUpDigest(r.evidence) {
				return errors.New("provide --kind physical or logical and the separate --evidence from the sealed source")
			}
		}
		if r.step == "attach" {
			for _, flag := range []string{"source-fenced", "complete-copy"} {
				ok, err := cmd.Flags().GetBool(flag)
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("the database owner must confirm --%s", flag)
				}
			}
			r.review, err = cmd.Flags().GetString("review")
			if err != nil {
				return err
			}
			if r.review == "" {
				return errOperationTransferReview
			}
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
	group.AddCommand(&cobra.Command{Use: "evidence", Short: "Print the source history digest after sealing", Args: cobraargs.NoExtraArguments, RunE: run})
	for _, action := range []struct{ name, description string }{
		{"inspect", "Print the review token for the isolated destination"},
		{"attach", "Prepare a new operation generation without enabling admission"},
		{"status", "Check if the reviewed destination accepted this copy after an interrupted attach"},
	} {
		c := &cobra.Command{Use: action.name, Short: action.description, Args: cobraargs.NoExtraArguments, RunE: run}
		c.Flags().String("kind", "", "backup method, either physical or logical")
		c.Flags().String("evidence", "", "history digest retained independently from the sealed source")
		if action.name == "attach" {
			c.Flags().String("review", "", "current destination review from inspect")
			c.Flags().Bool("source-fenced", false, "all former writers are isolated and this is the sole selected destination")
			c.Flags().Bool("complete-copy", false, "the backup covers the entire seal, including committed effects, audit and outstanding obligations")
		}
		group.AddCommand(c)
	}
	return group
}

func (r operationRestoreRequest) run(ctx context.Context, source fs.FS, dsn string) (string, error) {
	versions, err := operationWriterVersions(source)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return "", errors.New("cannot connect to the reviewed PostgreSQL endpoint")
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = conn.Close(closeCtx)
	}()

	if r.step == "evidence" {
		tx, s, receipt, err := beginOperationTransfer(ctx, conn, versions, r.binding, r.seal, false, false)
		if err != nil {
			return "", err
		}
		defer cleanupOperationTransfer(ctx, tx)
		if !receipt.sealedSource(s, r.seal) || receipt.flushLSN == nil || !receipt.source.StartedAt.Equal(s.live.StartedAt) ||
			receipt.source.Address != s.live.Address || receipt.source.Port != s.live.Port {
			return "", errOperationTransferState
		}
		return operationRestoreEvidence(ctx, tx, receipt, r.seal)
	}
	return r.destination(ctx, conn, versions)
}
