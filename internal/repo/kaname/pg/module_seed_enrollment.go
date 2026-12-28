// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"fmt"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/initializationtx"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// EnrollModuleSeedExecutor installs the finite seed command for the already
// configured pair and proves that the real executor LOGIN can use it.
func (r *Repository) EnrollModuleSeedExecutor(ctx context.Context, executor *Repository, target WriterEnrollment) error {
	return r.withWriterEnrollmentConnections(ctx, executor, target, func(owner, seat *pgxpool.Conn) error {
		var pair credentialWriterPair
		readOnly := pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}
		if err := pgx.BeginTxFunc(ctx, owner, readOnly, func(tx pgx.Tx) error {
			if err := lockMetadataAuthority(ctx, tx); err != nil {
				return err
			}
			var err error
			pair, err = target.readPair(ctx, tx)
			if err != nil {
				return err
			}
			if !pair.bound {
				return errors.New("module seed enrollment requires an existing configured runtime/executor LOGIN pair")
			}
			if err := verifyCredentialEnrollmentEndpoint(ctx, tx, seat, pair.executor, target.ExecutorRole); err != nil {
				return err
			}
			return target.verifyExecutorPair(ctx, seat, pair)
		}); err != nil {
			return fmt.Errorf("module seed enrollment preflight: %w", err)
		}

		id := target.Bundle.Identity()
		contract := 1
		if target.Full {
			contract = 2
		}
		if err := initializationtx.BeginTxFunc(ctx, owner, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			const enroll = `SELECT kaname.authority_module_seed_execute_enroll_v1(
				$1::oid::regrole,$2::oid::regrole,$3::integer,$4::text,$5::text,$6::text,$7::bigint,$8::text)`
			if _, err := tx.Exec(ctx, enroll, pair.runtime, pair.executor, contract,
				id.ModelID, id.CatalogID, id.ProjectorVersion, target.Revision, target.Digest); err != nil {
				return err
			}
			lockedPair, err := target.readPair(ctx, tx)
			if err != nil {
				return err
			}
			if lockedPair != pair {
				return kaname.ErrSemanticIdentityUnavailable
			}
			if err := authorityEditionsMatch(ctx, tx, target.Editions); err != nil {
				return err
			}
			return authorityCatalogMatches(ctx, tx, target.Bundle)
		}); err != nil {
			return fmt.Errorf("install module seed executor: %w", err)
		}

		ticket := ModuleSeedExecutor{
			target: ModuleSeedApprovalTarget{
				Identity: id, WriterContract: contract, PublicationRevision: target.Revision, PublicationDigest: target.Digest,
			},
			runtimeOID: pair.runtime, seatOID: pair.executor, runtimeName: target.RuntimeRole, seatName: target.ExecutorRole,
		}
		if err := pgx.BeginTxFunc(ctx, seat, readOnly, func(tx pgx.Tx) error {
			if err := lockMetadataAuthority(ctx, tx); err != nil {
				return err
			}
			if err := ticket.verifyAdmission(ctx, tx); err != nil {
				return err
			}
			return authorityCatalogMatches(ctx, tx, target.Bundle)
		}); err != nil {
			return fmt.Errorf("verify committed module seed enrollment: %w", err)
		}
		return nil
	})
}
