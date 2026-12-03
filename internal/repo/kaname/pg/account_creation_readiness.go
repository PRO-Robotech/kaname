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

// accountCreationActive checks whether this application login is enrolled.
// Command readiness is verified again using the independently enrolled executor.
func (r *Repository) accountCreationActive(ctx context.Context) (bool, error) {
	if r == nil || r.master == nil {
		return false, kaname.ErrSemanticIdentityUnavailable
	}
	var enrolled accountCreationEnrollment
	err := pgx.BeginTxFunc(ctx, r.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		var err error
		enrolled, err = readAccountCreationEnrollment(ctx, tx)
		return err
	})
	if err != nil {
		return false, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return enrolled.runtimeOID != 0, nil
}

type accountCreationEnrollment struct {
	runtimeOID   uint32
	runtimeName  string
	executorOID  uint32
	executorName string
}

// Catalog lookup followed, when visible, by the singleton enrollment and its
// runtime role. No enrollment relation is named in SQL on older schemas.
const accountCreationEnrollmentProbes = 3

func readAccountCreationEnrollment(ctx context.Context, tx pgx.Tx) (accountCreationEnrollment, error) {
	var pair accountCreationEnrollment
	var visible, valid bool
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.has_table_privilege(c.oid,'SELECT'),
			current_user=session_user AND c.relowner=n.nspowner AND c.relkind='r' AND c.relpersistence='p'
			 AND NOT pg_catalog.has_table_privilege(c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
			FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
			WHERE n.nspname='kaname' AND c.relname='authority_account_create_executor'`).Scan(&visible, &valid); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return pair, nil
		}
		return pair, err
	}
	if !valid {
		return pair, kaname.ErrSemanticIdentityUnavailable
	}
	if !visible {
		return pair, nil
	}
	err := tx.QueryRow(ctx, `SELECT e.runtime_oid,e.runtime_name::text,e.executor_oid,e.executor_name::text
		FROM ONLY kaname.authority_account_create_executor e JOIN pg_catalog.pg_roles r ON r.oid=e.runtime_oid
		WHERE e.singleton AND r.rolname=session_user AND e.runtime_name=session_user`).
		Scan(&pair.runtimeOID, &pair.runtimeName, &pair.executorOID, &pair.executorName)
	if errors.Is(err, pgx.ErrNoRows) {
		return pair, nil
	}
	return pair, err
}

func NewStagedAccountCreation(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle) (kaname.AccountCreationCommand, error) {
	active, err := primary.accountCreationActive(ctx)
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
	return login.verifyStagedAccountCreation(ctx)
}

func (p *RolePolicyWriters) verifyStagedAccountCreation(ctx context.Context) (kaname.AccountCreationCommand, error) {
	err := pgx.BeginTxFunc(ctx, p.policy.repo.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		var trusted bool
		if err := tx.QueryRow(ctx, stagedAccountCreationReadinessSQL).Scan(&trusted); err != nil {
			return err
		}
		if !trusted {
			return kaname.ErrSemanticIdentityUnavailable
		}
		var ready bool
		if err := tx.QueryRow(ctx, `SELECT kaname.authority_account_create_ready_v1($1::oid,$2::text)`, p.runtimeOID, p.runtimeName).Scan(&ready); err != nil {
			return err
		}
		if !ready {
			return kaname.ErrSemanticIdentityUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return &stagedAccountCreation{crud: &CRUDWriters{runner: &ResourceDecisionRunner{repo: p.policy.repo, bundle: p.policy.bundle}, accountLogin: p}}, nil
}

// Pin the SQL verifier before calling it. It in turn validates the enrolled
// pair, protected triggers, the owner closure, and the command signatures and ACLs.
const stagedAccountCreationReadinessSQL = `
SELECT current_user=session_user AND EXISTS(
    SELECT FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace AND n.nspowner=p.proowner
    JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
    WHERE n.nspname='kaname' AND p.oid=to_regprocedure('kaname.authority_account_create_ready_v1(oid,text)')
    AND p.prokind='f' AND p.prosecdef AND p.prorettype='boolean'::regtype AND p.provolatile='s' AND p.proparallel='u'
    AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
    AND p.proargnames=ARRAY['p_runtime','p_runtime_name'] AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
    AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0
    AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
    AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=CASE (` + inviteServiceOriginSchemaSQL + `)
        WHEN false THEN 'fb5c0d5c2c45147181bb11447dc616c262d0bcd6fafeb56c2faffff349aadd17'
        WHEN true THEN '83d1c0d65d81acf75f56555679e338f265af0a097a5f27ae9c7e9942265794d4'
    END
    AND has_function_privilege(p.oid,'EXECUTE')
    AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc a WHERE a.pronamespace=n.oid AND a.proname=p.proname AND a.oid<>p.oid)
    AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        WHERE a.grantee<>p.proowner AND (a.grantee<>current_user::regrole OR a.is_grantable OR a.privilege_type<>'EXECUTE'))
)`
