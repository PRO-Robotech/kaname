// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/initializationtx"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type userUnblockFullProfile struct {
	runtimeOID  uint32
	runtimeName string
	catalog     string
	revision    int64
	digest      string
}

// NewEnrolledUserUnblockWriter requires the finite FULL commands for the
// generation admitted on both the ordinary runtime and executor pools.
func NewEnrolledUserUnblockWriter(ctx context.Context, role *RolePolicyWriters, revision int64, digest string) (*UserUnblockWriter, error) {
	if role == nil || role.policy == nil || role.policy.repo == nil || role.ValidateFor(role.shared, role.policy.bundle) != nil ||
		!role.shared.fullContract.profile.MatchesPublication(revision, digest) ||
		!role.policy.repo.fullContract.profile.MatchesPublication(revision, digest) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	bundle := role.policy.bundle
	profile := &userUnblockFullProfile{
		runtimeOID: role.runtimeOID, runtimeName: role.runtimeName,
		catalog: bundle.Identity().CatalogID, revision: revision, digest: digest,
	}
	err := pgx.BeginTxFunc(ctx, role.policy.repo.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		return profile.verifyAdmission(ctx, tx, bundle)
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return &UserUnblockWriter{
		policy: role.policy, primary: role.shared, full: profile,
		ports: userUnblockSignedPorts{
			reserve:  `SELECT kaname.authority_user_unblock_full_reserve_v1($1)`,
			readback: `SELECT kaname.authority_user_unblock_full_readback_v1($1,$2,$3,$4)`,
			execute:  `SELECT kaname.authority_user_unblock_full_execute_v1($1)`,
			apply:    userUnblockFullApply,
		},
	}, nil
}

func (p *userUnblockFullProfile) verifyAdmission(ctx context.Context, tx pgx.Tx, bundle *granteffect.Bundle) error {
	if err := requireCredentialWriterProof(ctx, tx, userUnblockFullCatalogSQL, p.runtimeOID, nil, true); err != nil {
		return err
	}
	id := bundle.Identity()
	return requireCredentialWriterProof(ctx, tx, `SELECT kaname.authority_user_unblock_full_ready_v1($1::oid,$2,$3,$4,$5,$6,$7)`,
		p.runtimeOID, p.runtimeName, id.ModelID, id.CatalogID, id.ProjectorVersion, p.revision, p.digest)
}

func (p *UserUnblockWriter) prepareAndHoldFull(ctx context.Context, tx pgx.Tx, population []byte, command userUnblockCommand,
	budget *relverdict.AdministrativeReadBudget, held *userUnblockGen1HeldScope,
) (time.Time, error) {
	if err := chargeNativePolicyBudget(budget, 0, 2); err != nil {
		return time.Time{}, err
	}
	id, profile := p.policy.bundle.Identity(), p.full
	const prepare = `SELECT kaname.authority_user_unblock_full_prepare_v1($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::oid,$10,$11,$12)`
	var at time.Time
	if err := tx.QueryRow(ctx, prepare, command.request, command.actor.Type, command.actor.ID, command.target,
		id.ModelID, id.CatalogID, id.ProjectorVersion, population, profile.runtimeOID, profile.runtimeName, profile.revision, profile.digest).Scan(&at); err != nil {
		return time.Time{}, err
	}
	// Prepare acquired the authority barrier shared by the owner installer.
	if err := requireCredentialWriterProof(ctx, tx, userUnblockFullCatalogSQL, profile.runtimeOID, nil, true); err != nil {
		return time.Time{}, err
	}
	var raw json.RawMessage
	if err := tx.QueryRow(ctx, `SELECT kaname.authority_user_unblock_full_hold_v1()`).Scan(&raw); err != nil {
		return time.Time{}, err
	}
	if json.Unmarshal(raw, held) != nil || at.IsZero() || held.Cutoff.IsZero() {
		return time.Time{}, kaname.ErrSourceUnconfirmed
	}
	return at.UTC(), chargeNativePolicyBudget(budget, held.Scope.rowCount(), 0)
}

// EnrollFullUserUnblock installs only the distinct FULL User.Unblock commands.
// The owner verifies the installation while the SQL drain is still held.
func (r *Repository) EnrollFullUserUnblock(ctx context.Context, executor *Repository, target WriterEnrollment) error {
	if !target.Full {
		return kaname.ErrSemanticIdentityUnavailable
	}
	return r.withWriterEnrollment(ctx, executor, target, func(owner, seat *pgxpool.Conn, pair credentialWriterPair) error {
		id := target.Bundle.Identity()
		if err := initializationtx.BeginTxFunc(ctx, owner, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			if err := requireCredentialWriterProof(ctx, tx, userUnblockFullCatalogSQL, pair.runtime, pair.executor, false); err != nil {
				return err
			}
			const install = `SELECT kaname.authority_user_unblock_full_install_v1($1::oid::regrole,$2::oid::regrole,$3,$4,$5,$6,$7)`
			if _, err := tx.Exec(ctx, install, pair.runtime, pair.executor, id.ModelID, id.CatalogID, id.ProjectorVersion, target.Revision, target.Digest); err != nil {
				return err
			}
			if err := target.verifyLockedEnrollment(ctx, tx, pair); err != nil {
				return err
			}
			return requireCredentialWriterProof(ctx, tx, userUnblockFullCatalogSQL, pair.runtime, pair.executor, true)
		}); err != nil {
			return fmt.Errorf("install FULL User.Unblock: %w", err)
		}
		if err := pgx.BeginTxFunc(ctx, seat, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			if err := lockMetadataAuthority(ctx, tx); err != nil {
				return err
			}
			if err := target.verifyExecutorPair(ctx, tx, pair); err != nil {
				return err
			}
			profile := userUnblockFullProfile{
				runtimeOID: pair.runtime, runtimeName: target.RuntimeRole,
				catalog: id.CatalogID, revision: target.Revision, digest: target.Digest,
			}
			if err := profile.verifyAdmission(ctx, tx, target.Bundle); err != nil {
				return err
			}
			return authorityCatalogMatches(ctx, tx, target.Bundle)
		}); err != nil {
			return fmt.Errorf("verify committed FULL User.Unblock enrollment: %w", err)
		}
		return nil
	})
}
