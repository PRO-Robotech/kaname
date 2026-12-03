// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

// ServiceAccountCreationActive checks whether this application login is enrolled.
// Command readiness is verified again using the independently enrolled executor.
func (r *Repository) ServiceAccountCreationActive(ctx context.Context) (bool, error) {
	if r == nil || r.master == nil {
		return false, kaname.ErrSemanticIdentityUnavailable
	}
	var installed bool
	err := pgx.BeginTxFunc(ctx, r.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		var visible, valid bool
		if err := tx.QueryRow(ctx, `SELECT pg_catalog.has_table_privilege(c.oid,'SELECT'),
			current_user=session_user AND c.relowner=n.nspowner AND c.relkind='r' AND c.relpersistence='p'
			 AND NOT pg_catalog.has_table_privilege(c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
			FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
			WHERE n.nspname='kaname' AND c.relname='authority_sa_create_executor'`).Scan(&visible, &valid); err != nil {
			return err
		}
		if !valid {
			return kaname.ErrSemanticIdentityUnavailable
		}
		if !visible {
			return nil
		}
		return tx.QueryRow(ctx, `SELECT EXISTS(
			SELECT FROM kaname.authority_sa_create_executor e JOIN pg_catalog.pg_roles r ON r.oid=e.runtime_oid
			WHERE r.rolname=session_user AND e.runtime_name=session_user::text)`).Scan(&installed)
	})
	if err != nil {
		return false, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return installed, nil
}

func (p *RolePolicyWriters) InstalledServiceAccountCreation(ctx context.Context) (*enrolledServiceAccountCreation, error) {
	if p == nil || p.policy == nil || p.ValidateFor(p.shared, p.policy.bundle) != nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	return p.verifyServiceAccountCreation(ctx)
}

// NewStagedServiceAccountCreation uses a separate executor in signed Gen1,
// both PREPARED and ACTIVE. This dependency exposes only the Create command.
func NewStagedServiceAccountCreation(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle) (*enrolledServiceAccountCreation, error) {
	active, err := primary.ServiceAccountCreationActive(ctx)
	if err != nil || !active {
		return nil, err
	}
	if seat == nil || seat.master == nil || seat.master == primary.master || seat.slave != nil ||
		primary.fullContract != nil || seat.fullContract != nil || !sameAuthorityEndpoint(primary, seat) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	if err := primary.ValidateStagedWriterContract(ctx); err != nil {
		return nil, err
	}
	policy, err := NewGrantPolicyWriters(ctx, seat, bundle)
	if err != nil {
		return nil, err
	}
	login := &RolePolicyWriters{shared: primary, policy: policy}
	if err := primary.master.QueryRow(ctx, `SELECT r.oid, r.rolname::text
		FROM pg_catalog.pg_roles r WHERE r.rolname=session_user AND current_user=session_user`).Scan(&login.runtimeOID, &login.runtimeName); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return login.verifyServiceAccountCreation(ctx)
}

func (p *RolePolicyWriters) verifyServiceAccountCreation(ctx context.Context) (*enrolledServiceAccountCreation, error) {
	err := pgx.BeginTxFunc(ctx, p.policy.repo.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		return verifyServiceAccountCreationAdmission(ctx, tx, p.runtimeOID, p.runtimeName)
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return &enrolledServiceAccountCreation{login: p}, nil
}

func verifyServiceAccountCreationAdmission(ctx context.Context, tx pgx.Tx, runtimeOID uint32, runtimeName string) error {
	if err := requireCredentialWriterProof(ctx, tx, serviceAccountCreationReadinessSQL); err != nil {
		return err
	}
	return requireCredentialWriterProof(ctx, tx, `SELECT kaname.authority_sa_create_ready_v1($1::oid,$2::text)`, runtimeOID, runtimeName)
}

// Pin the SQL verifier before calling it. It in turn validates the enrolled
// pair, protected triggers, the owner closure, and the command signatures and ACLs.
const serviceAccountCreationReadinessSQL = `
SELECT current_user=session_user AND EXISTS(
    SELECT FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace AND n.nspowner=p.proowner
    JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
    WHERE n.nspname='kaname' AND p.oid=to_regprocedure('kaname.authority_sa_create_ready_v1(oid,text)')
    AND p.prokind='f' AND p.prosecdef AND p.prorettype='boolean'::regtype AND p.provolatile='s' AND p.proparallel='u'
    AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
    AND p.proargnames=ARRAY['p_runtime','p_runtime_name'] AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
    AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0
    AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
    AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=CASE
        WHEN to_regprocedure('kaname._authority_module_seed_creation_v1(oid,jsonb)') IS NOT NULL THEN '57e21eb5a22ca142cfa3ed0c34e7d6b7957c9ee347121c942394115ee52d43ef'
        ELSE 'e292dcf532087a0016193a7c9ed528ae3d6b0ed54d79250f567223e3426c5b13' END
    AND has_function_privilege(p.oid,'EXECUTE')
    AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc a WHERE a.pronamespace=n.oid AND a.proname=p.proname AND a.oid<>p.oid)
    AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        WHERE a.grantee<>p.proowner AND (a.grantee<>current_user::regrole OR a.is_grantable OR a.privilege_type<>'EXECUTE'))
)`
