// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"fmt"

	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// EnrollMembershipAccess attaches the Membership commands to the existing
// restricted writer LOGIN for the installed authority profile.
func (r *Repository) EnrollMembershipAccess(ctx context.Context, executor *Repository, target WriterEnrollment) error {
	return r.withWriterEnrollment(ctx, executor, target, func(owner, seat *pgxpool.Conn, pair credentialWriterPair) error {
		id := target.Bundle.Identity()
		err := pgx.BeginTxFunc(ctx, owner, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			const install = `SELECT kaname.membership_access_install($1::oid::regrole,$2::oid::regrole,$3,$4,$5,$6,$7)`
			if _, err := tx.Exec(ctx, install, pair.runtime, pair.executor, id.ModelID, id.CatalogID, id.ProjectorVersion, target.Revision, target.Digest); err != nil {
				return err
			}
			return target.verifyLockedEnrollment(ctx, tx, pair)
		})
		if err != nil {
			return fmt.Errorf("install Membership access writer: %w", err)
		}
		profile := membershipAccessProfile{
			runtimeOID: pair.runtime, runtimeName: target.RuntimeRole, revision: target.Revision, digest: target.Digest,
		}
		err = pgx.BeginTxFunc(ctx, seat, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			if err := lockMetadataAuthority(ctx, tx); err != nil {
				return err
			}
			if err := target.verifyExecutorPair(ctx, tx, pair); err != nil {
				return err
			}
			if err := profile.verifyAdmission(ctx, tx, target.Bundle); err != nil {
				return err
			}
			return authorityCatalogMatches(ctx, tx, target.Bundle)
		})
		if err != nil {
			return fmt.Errorf("verify committed Membership access enrollment: %w", err)
		}
		return nil
	})
}

type membershipAccessProfile struct {
	policy      *GrantPolicyWriters
	runtimeOID  uint32
	runtimeName string
	revision    int64
	digest      string
}

func newMembershipAccessProfile(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle,
	revision int64, digest string,
) (*membershipAccessProfile, error) {
	if primary == nil || seat == nil || primary.master == nil || seat.master == nil || primary.master == seat.master ||
		seat.slave != nil || !sameAuthorityEndpoint(primary, seat) || bundle.Validate() != nil ||
		revision < 0 || (revision == 0) != (digest == "") {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	if primary.fullContract == nil {
		if seat.fullContract != nil || revision != 0 {
			return nil, kaname.ErrSemanticIdentityUnavailable
		}
		if err := primary.ValidateStagedWriterContract(ctx); err != nil {
			return nil, err
		}
	} else {
		if !primary.fullContractMatches(bundle) || !seat.fullContractMatches(bundle) ||
			!primary.fullContract.profile.MatchesPublication(revision, digest) || !seat.fullContract.profile.MatchesPublication(revision, digest) {
			return nil, kaname.ErrSemanticIdentityUnavailable
		}
		if err := primary.ValidateAuthorityRuntime(ctx); err != nil {
			return nil, err
		}
	}
	policy, err := NewGrantPolicyWriters(ctx, seat, bundle)
	if err != nil {
		return nil, err
	}
	profile := &membershipAccessProfile{policy: policy, revision: revision, digest: digest}
	if err := primary.master.QueryRow(ctx, `SELECT r.oid,r.rolname::text FROM pg_catalog.pg_roles r
		WHERE r.rolname=session_user AND current_user=session_user AND NOT pg_catalog.pg_is_in_recovery()`).
		Scan(&profile.runtimeOID, &profile.runtimeName); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	err = pgx.BeginTxFunc(ctx, seat.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		return profile.verifyAdmission(ctx, tx, bundle)
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return profile, nil
}

func (p *membershipAccessProfile) verifyAdmission(ctx context.Context, tx pgx.Tx, bundle *granteffect.Bundle) error {
	const query = `SELECT kaname.membership_access_ready($1::oid,$2,$3,$4,$5,$6,$7)`
	id := bundle.Identity()
	return requireCredentialWriterProof(ctx, tx, query, p.runtimeOID, p.runtimeName, id.ModelID, id.CatalogID,
		id.ProjectorVersion, p.revision, p.digest)
}
