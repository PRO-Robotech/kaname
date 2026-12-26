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

// NewStagedProjectCreation loads the independently enrolled Gen1 executor.
// The returned command exposes no generic writer or SQL entry.
func NewStagedProjectCreation(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle) (kaname.ProjectCreationWriter, error) {
	if primary == nil || primary.master == nil || primary.fullContract != nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	var enrolled bool
	if err := primary.master.QueryRow(ctx, `SELECT has_table_privilege(current_user,
		'kaname.authority_project_create_executor','SELECT')`).Scan(&enrolled); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	if !enrolled {
		return nil, nil
	}
	if seat == nil || seat.master == nil || seat.master == primary.master || seat.slave != nil ||
		seat.fullContract != nil || !sameAuthorityEndpoint(primary, seat) {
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
	if err := primary.master.QueryRow(ctx, `SELECT oid,rolname::text FROM pg_catalog.pg_roles
		WHERE rolname=session_user AND current_user=session_user`).Scan(&login.runtimeOID, &login.runtimeName); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	err = pgx.BeginTxFunc(ctx, seat.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		var ready bool
		if err := tx.QueryRow(ctx, projectCreationGen1ReadinessSQL).Scan(&ready); err != nil {
			return err
		}
		if !ready {
			return kaname.ErrSemanticIdentityUnavailable
		}
		if err := tx.QueryRow(ctx, `SELECT kaname.authority_project_create_gen1_ready_v1($1::oid,$2)`,
			login.runtimeOID, login.runtimeName).Scan(&ready); err != nil {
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
	return &enrolledProjectCreation{login: login}, nil
}

const projectCreationGen1ReadyDigestSQL = `CASE (` + inviteServiceOriginSchemaSQL + `)
    WHEN false THEN 'c13c805f5d88c66a69e13f3408cea37f64a4aeb7cb782b47f29123925c2d334a'
    WHEN true THEN CASE ` + personalBootstrapGenerationSQL + `
        WHEN 1 THEN 'f7746b5cae1316ed78f7adeb34d9d25bc65c47bcb2570b883715af9d289cefb4'
        WHEN 2 THEN '21623349e73a8b08f0672b1849c9769f5167abff1ffdf18d5eda098e33a13598'
    END
END`

const projectCreationGen1ReadinessSQL = `
WITH personal_expected(executor,project_installed) AS (VALUES(current_user::regrole::oid,true))
SELECT current_user=session_user AND EXISTS(
    SELECT FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace AND n.nspowner=p.proowner
    JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
    WHERE n.nspname='kaname' AND p.oid=to_regprocedure('kaname.authority_project_create_gen1_ready_v1(oid,text)')
    AND p.prokind='f' AND p.prosecdef AND p.prorettype='boolean'::regtype AND p.provolatile='s' AND p.proparallel='u'
    AND NOT(p.proretset OR p.proisstrict OR p.proleakproof)
    AND p.proargnames=ARRAY['p_runtime','p_runtime_name'] AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
    AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0
    AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
    AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=` + projectCreationGen1ReadyDigestSQL + `
    AND has_function_privilege(p.oid,'EXECUTE')
    AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc a WHERE a.pronamespace=n.oid AND a.proname=p.proname AND a.oid<>p.oid)
    AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        WHERE a.grantee<>p.proowner AND (a.grantee<>current_user::regrole OR a.is_grantable OR a.privilege_type<>'EXECUTE'))
)`
