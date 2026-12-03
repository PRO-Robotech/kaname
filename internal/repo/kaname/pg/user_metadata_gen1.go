// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type userMetadataGen1 struct {
	runtimeOID  uint32
	runtimeName string
}

// NewStagedUserMetadataWriter opens the same User program on a separate
// enrolled LOGIN, in either signed Gen1 phase. The owner enrolls the port.
func NewStagedUserMetadataWriter(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle) (kaname.UserAccessLabelsWriter, error) {
	if primary == nil || primary.master == nil || primary.fullContract != nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	var gen1 userMetadataGen1
	var installed bool
	err := pgx.BeginTxFunc(ctx, primary.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		return tx.QueryRow(ctx, userMetadataGen1InstalledSQL).Scan(&gen1.runtimeOID, &gen1.runtimeName, &installed)
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	if !installed {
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
	err = pgx.BeginTxFunc(ctx, seat.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		var trusted bool
		if err := tx.QueryRow(ctx, userMetadataGen1CatalogSQL).Scan(&trusted); err != nil {
			return err
		}
		if !trusted {
			return kaname.ErrSemanticIdentityUnavailable
		}
		var sharedInstalled, sharedTrusted bool
		if err := tx.QueryRow(ctx, userReadinessCatalogSQL).Scan(&sharedInstalled, &sharedTrusted); err != nil {
			return err
		}
		if !sharedInstalled || !sharedTrusted {
			return kaname.ErrSemanticIdentityUnavailable
		}
		return gen1.confirm(ctx, tx, bundle)
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return &userAccessLabelsWriter{factory: &MetadataMutationWriters{policy: policy}, gen1: &gen1}, nil
}

func (g *userMetadataGen1) confirm(ctx context.Context, tx pgx.Tx, bundle *granteffect.Bundle) error {
	id := bundle.Identity()
	var ready bool
	err := tx.QueryRow(ctx, `SELECT kaname.authority_user_gen1_metadata_ready_v1($1::oid,$2,$3,$4,$5)`,
		g.runtimeOID, g.runtimeName, id.ModelID, id.CatalogID, id.ProjectorVersion).Scan(&ready)
	if err != nil {
		return userMetadataGen1Error(err)
	}
	if !ready {
		return errors.Join(iamerr.ErrUnavailable, kaname.ErrSemanticIdentityUnavailable)
	}
	return nil
}

func (g *userMetadataGen1) enter(ctx context.Context, tx pgx.Tx, bundle *granteffect.Bundle, op userMetadataOperation, plan *policyPlan) (*authorityWriteTx, error) {
	if plan.population == nil || !plan.population.valid() || plan.nativeBudget == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	population := *plan.population
	encoded, err := population.json()
	if err != nil {
		return nil, err
	}
	if err := chargeNativePolicyBudget(plan.nativeBudget, 4, 4); err != nil {
		return nil, err
	}
	id := bundle.Identity()
	var at time.Time
	err = tx.QueryRow(ctx, `SELECT kaname.authority_user_gen1_metadata_enter_v1($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::oid,$10)`,
		op.pending.ResourceID, op.pending.ID, op.actor.Type, op.actor.ID, id.ModelID, id.CatalogID, id.ProjectorVersion,
		encoded, g.runtimeOID, g.runtimeName).Scan(&at)
	if err != nil {
		return nil, userMetadataGen1Error(err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &authorityWriteTx{population: &population, writeTx: &writeTx{readTx: readTx{tx: tx}},
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: at.UTC()}}, nil
}

func userMetadataGen1Error(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "42883" || pgErr.Code == "P1036" ||
		(pgErr.Code == "42501" && (pgErr.Routine == "aclcheck_error" || pgErr.ConstraintName == "user_gen1_metadata_contract"))) {
		return errors.Join(iamerr.ErrUnavailable, kaname.ErrSemanticIdentityUnavailable, err)
	}
	return err
}

const userMetadataGen1InstalledSQL = `SELECT r.oid,r.rolname::text,EXISTS (
    SELECT FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
    CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
    WHERE n.nspname='kaname' AND p.proname IN ('authority_user_gen1_metadata_ready_v1','authority_user_gen1_metadata_enter_v1')
      AND a.grantee<>p.proowner)
FROM pg_catalog.pg_roles r WHERE r.rolname=session_user AND current_user=session_user`

// A pinned verifier can check the shared eight exports. Keep the Gen1 entry
// and its ACL independent of FULL so a FULL role gains no new entry by default.
const userMetadataGen1CatalogSQL = `
WITH expected(signature,digest,result,args,definer,volatility,exported) AS (VALUES
 ('kaname.authority_user_gen1_metadata_ready_v1(oid,text,text,text,text)',
  '9b54e67e311d7fe22f951927ae45eb4312e3f3ace881efdd4e31dbed48ed1a30','boolean',
  ARRAY['p_runtime','p_login','p_model','p_catalog','p_projector'],true,'s',true),
 ('kaname.authority_user_gen1_metadata_enter_v1(text,text,text,text,text,text,text,jsonb,oid,text)',
  'c2749a8d74f55ce7eac0769f4d432a4459780a39e95d30d638618173d9c21c81','timestamptz',
  ARRAY['p_user','p_op','p_actor_type','p_actor_id','p_model','p_catalog','p_projector','p_population','p_runtime','p_login'],true,'v',true),
 ('kaname.authority_user_gen1_metadata_install_v1(regrole,regrole,boolean)',
  '2c88ccddc3064f791e3418280e8f18056a7d877f9524f0a65ea1373750ad66ed','void',
  ARRAY['p_runtime','p_executor','p_enable'],false,'v',false)
), verified AS (
 SELECT p.oid FROM expected e JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(e.signature)
 JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace AND n.nspowner=p.proowner
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
 WHERE n.nspname='kaname' AND p.prokind='f' AND p.prosecdef=e.definer AND p.provolatile::text=e.volatility AND p.proparallel='u'
   AND p.prorettype=pg_catalog.to_regtype(e.result) AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
   AND p.proargnames=e.args AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
   AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0 AND p.protrftypes IS NULL AND p.probin IS NULL AND p.prosqlbody IS NULL
   AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.digest
   AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc other WHERE other.pronamespace=p.pronamespace AND other.proname=p.proname AND other.oid<>p.oid)
   AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
       WHERE a.grantee<>p.proowner AND (NOT e.exported OR a.grantee<>session_user::regrole
           OR a.grantor<>p.proowner OR a.privilege_type<>'EXECUTE' OR a.is_grantable))
   AND has_function_privilege(session_user,p.oid,'EXECUTE')=e.exported
)
SELECT current_user=session_user AND (SELECT count(*) FROM verified)=(SELECT count(*) FROM expected)`
