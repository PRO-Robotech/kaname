// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"fmt"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/initializationtx"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// EnrollGen1UserUnblock installs the owner-controlled ports for User.Unblock.
// It verifies the committed ports through the selected executor connection.
func (r *Repository) EnrollGen1UserUnblock(ctx context.Context, executor *Repository, target WriterEnrollment) error {
	if target.Full || target.Revision != 0 || target.Digest != "" {
		return kaname.ErrSemanticIdentityUnavailable
	}
	return r.withWriterEnrollment(ctx, executor, target, func(owner, seat *pgxpool.Conn, pair credentialWriterPair) error {
		id := target.Bundle.Identity()
		if err := initializationtx.BeginTxFunc(ctx, owner, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			if err := verifyUserUnblockEnrollmentCatalog(ctx, tx, pair, false); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `SELECT kaname.authority_user_unblock_gen1_effects_install_v1($1::oid::regrole,$2::oid::regrole,$3,$4,$5)`,
				pair.runtime, pair.executor, id.ModelID, id.CatalogID, id.ProjectorVersion); err != nil {
				return err
			}
			if err := target.verifyLockedEnrollment(ctx, tx, pair); err != nil {
				return err
			}
			return verifyUserUnblockEnrollmentCatalog(ctx, tx, pair, true)
		}); err != nil {
			return fmt.Errorf("install Gen1 User.Unblock: %w", err)
		}
		if err := pgx.BeginTxFunc(ctx, seat, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			if err := lockMetadataAuthority(ctx, tx); err != nil {
				return err
			}
			if err := target.verifyExecutorPair(ctx, tx, pair); err != nil {
				return err
			}
			if err := requireCredentialWriterProof(ctx, tx, userUnblockGen1CatalogSQL, pair.runtime, nil, true); err != nil {
				return err
			}
			if err := verifyUserUnblockGen1Effects(ctx, tx, pair.runtime, target.RuntimeRole, target.Bundle); err != nil {
				return err
			}
			return authorityCatalogMatches(ctx, tx, target.Bundle)
		}); err != nil {
			return fmt.Errorf("verify committed User.Unblock enrollment: %w", err)
		}
		return nil
	})
}

func verifyUserUnblockEnrollmentCatalog(ctx context.Context, tx pgx.Tx, pair credentialWriterPair, installed bool) error {
	for _, query := range []string{userUnblockGen1CatalogSQL, userUnblockGen1HoldCatalogSQL, userUnblockGen1EffectCatalogSQL} {
		if err := requireCredentialWriterProof(ctx, tx, query, pair.runtime, pair.executor, installed); err != nil {
			return err
		}
	}
	return nil
}
