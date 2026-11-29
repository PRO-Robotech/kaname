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

// A revoked or mismatched entry cannot fall back to the ordinary group writer.
func (p *RolePolicyWriters) InstalledGroupCreation(ctx context.Context) (kaname.GroupCreationWriter, error) {
	if p == nil || p.policy == nil || p.ValidateFor(p.shared, p.policy.bundle) != nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	return p.verifyGroupCreation(ctx, false)
}

// The ordinary runtime supplies only its identity. The separate enrolled
// executor owns the physical transaction and its signed Gen1 entry.
func NewStagedGroupCreation(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle) (kaname.GroupCreationWriter, error) {
	if primary == nil || primary.master == nil || primary.fullContract != nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	if seat == nil || seat.master == nil {
		return nil, nil
	}
	if seat.master == primary.master || seat.slave != nil || seat.fullContract != nil || !sameAuthorityEndpoint(primary, seat) {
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
	return login.verifyGroupCreation(ctx, true)
}

func (p *RolePolicyWriters) verifyGroupCreation(ctx context.Context, staged bool) (kaname.GroupCreationWriter, error) {
	var installed, accessLabelsReady bool
	err := pgx.BeginTxFunc(ctx, p.policy.repo.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		var verified bool
		if err := tx.QueryRow(ctx, groupCreationReadinessSQL, staged).Scan(&installed, &verified, &accessLabelsReady); err != nil {
			return err
		}
		if !installed {
			return nil
		}
		if !verified {
			return kaname.ErrSemanticIdentityUnavailable
		}
		if err := tx.QueryRow(ctx, `SELECT kaname.authority_group_create_ready_v1($1::oid,$2)`, p.runtimeOID, p.runtimeName).Scan(&verified); err != nil {
			return err
		}
		if !verified {
			return kaname.ErrSemanticIdentityUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	if !installed {
		return nil, nil
	}
	if !staged {
		if err := p.policy.repo.ValidateFullAuthorityBundle(ctx, p.policy.bundle); err != nil {
			return nil, err
		}
	}
	return &enrolledGroupCreation{login: p, accessLabelsReady: accessLabelsReady}, nil
}

const groupCreationReadinessSQL = `
WITH abi AS (
    SELECT to_regprocedure('kaname.authority_group_create_gen1_enter_v1(text,text,text,text,text,text,text,jsonb,oid,text)') IS NOT NULL AS gen1,
        to_regprocedure('kaname._authority_group_create_insert_origin_v1()') IS NOT NULL AS access_labels,
        to_regprocedure('kaname._authority_module_seed_creation_v1(oid,jsonb)') IS NOT NULL AS signed_module_seed
),
expected(signature,sha,definer,vol,result,exposed) AS(VALUES
    ('kaname.authority_group_create_ready_v1(oid,text)','cbd8e8e690ab765c5a589bbb1a56b17b26905efceeb8e903db0db10b878bc40d',true,'s','boolean',true),
    ('kaname.authority_group_create_apply_v1(timestamptz,integer,integer,oid,text)','f47321172ec9a23f795d10447298c9d9266e86707ea46e84f81dd7a02e53bebd',true,'v','jsonb',true),
    ('kaname.authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)','d54fdd584260904f2ca216a2e260ef53df42bdef57ce6ebf8c04568118e9e03f',true,'v','jsonb',true),
    ('kaname._authority_group_create_surface_v1(oid)',CASE
        WHEN (SELECT signed_module_seed FROM abi) THEN 'ac13d4db9963d5fdd46b913736e57d3dea5ad6d27f57d519c4e7d5eb5b4fc06f'
        WHEN (SELECT access_labels FROM abi) THEN '7b9626c45c5288b1ff12628fc78a895116f1593e7e21e7b97b1ae6ff4496d949'
        WHEN (SELECT gen1 FROM abi) THEN 'cf3fadd9a24152109c3aa6c21c28294a7a0bb40a28fc70ebd4e8330a61e86f0f'
        ELSE '9f7162c19f91b2ff54752fb3464ecb8c85449ff966082798f7fab465862a5479' END,false,'s','boolean',false),
    ('kaname.authority_group_create_install_v1(regrole,regrole)',CASE WHEN (SELECT gen1 FROM abi) THEN '2c745024ae1e8d565607f63b387f936438f5305b44a40723f48dc2bf3a9e0b21' ELSE '4b7366dee16e11676a9d859b3185cc24b49cc34cc36f3c1e10a15f23b4ebfdfa' END,false,'v','void',false)
    UNION ALL SELECT 'kaname.authority_group_create_gen1_enter_v1(text,text,text,text,text,text,text,jsonb,oid,text)','36c5e650e126d273d33538489b04de6aeb0fc238d1b8da0d64a90c45d8a6de71',true,'v','timestamptz',true FROM abi WHERE gen1
),owner AS(
	SELECT n.oid AS namespace,c.relowner FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_class c ON c.relnamespace=n.oid
	WHERE n.nspname='kaname' AND c.relname='authority_writer_protocol' AND n.nspowner=c.relowner AND c.relkind='r'
)
SELECT EXISTS(SELECT FROM expected e WHERE e.exposed
    AND has_function_privilege(current_user,to_regprocedure(e.signature),'EXECUTE')),
    current_user=session_user AND (SELECT gen1 OR NOT ($1::boolean OR access_labels) FROM abi) AND NOT EXISTS(SELECT FROM expected e WHERE NOT EXISTS(
	SELECT FROM pg_catalog.pg_proc p JOIN owner o ON p.pronamespace=o.namespace AND p.proowner=o.relowner
	JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql' WHERE p.oid=to_regprocedure(e.signature)
	AND p.prokind='f' AND p.prosecdef=e.definer AND p.prorettype=to_regtype(e.result)
	AND p.provolatile::text=e.vol AND p.proparallel='u' AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
	AND p.provariadic=0 AND p.prosupport=0 AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.pronargdefaults=0
	AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.sha
	AND has_function_privilege(current_user,p.oid,'EXECUTE')=e.exposed
	AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc alt WHERE alt.pronamespace=p.pronamespace AND alt.proname=p.proname AND alt.oid<>p.oid)
	AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
	    WHERE a.grantee<>p.proowner AND (NOT e.exposed OR a.grantee<>current_user::regrole OR a.is_grantable)))),
    (SELECT access_labels FROM abi)`
