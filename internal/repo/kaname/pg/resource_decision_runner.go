// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/PRO-Robotech/corelib/platformmodules"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

// Один immutable runner разделяет существующий runtime repo, bundle и roster
// gate. Per-attempt checker связывается отдельной копией gate; исходный pool
// checker и Registrar не меняются при конкурентных вызовах.
type ResourceDecisionRunner struct {
	repo                *Repository
	firstRegistration   *Repository
	publicationExecutor *resourcePublicationExecutor
	bundle              *granteffect.Bundle
	gate                *authzguard.RelationWriteGate
	facts               *catalog.Facts
}

func NewResourceDecisionRunner(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, gate *authzguard.RelationWriteGate) (*ResourceDecisionRunner, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if repo == nil || repo.master == nil || gate == nil {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	if err := bundle.Validate(); err != nil {
		return nil, err
	}
	if err := validateResourceRegistrationModel(bundle); err != nil {
		return nil, err
	}
	if err := repo.ValidateAuthorityRuntime(ctx); err != nil {
		return nil, err
	}
	if err := validatePolicyEpochStorage(ctx, repo); err != nil {
		return nil, err
	}
	mapping, err := json.Marshal(struct {
		ABI      int               `json:"abi"`
		Aliases  map[string]string `json:"aliases"`
		Fallback string            `json:"fallback"`
	}{ABI: 1, Aliases: platformmodules.AliasesByService(), Fallback: "identity"})
	if err != nil {
		return nil, err
	}
	var protected bool
	// Нет fallback при старом SQL ABI, неполном graph или недоступной проверке.
	// Владелец схемы поставляет этот contract вместе со всеми v2 consumers.
	if err := repo.master.QueryRow(ctx, `SELECT kaname.authority_resource_storage_v2($1::jsonb)`, mapping).Scan(&protected); err != nil {
		return nil, err
	}
	if !protected {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	var halves catalog.Halves
	if err := json.Unmarshal(bundle.CanonicalCatalog(), &halves); err != nil {
		return nil, err
	}
	facts, err := catalog.NewFacts(halves)
	if err != nil {
		return nil, err
	}
	return &ResourceDecisionRunner{repo: repo, bundle: bundle, gate: gate, facts: facts}, nil
}

// Check both entry points before calling the security-definer readiness function.
const firstRegistrationReadinessCatalogSQL = `
WITH root AS (
    SELECT c.relowner, n.oid AS namespace
    FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_class c ON c.relnamespace=n.oid
    WHERE n.nspname='kaname' AND c.relname='authority_writer_protocol'
      AND c.relowner=n.nspowner AND c.relkind='r' AND c.relpersistence='p'
), expected(signature,digest,result,argnames,volatility) AS (
    VALUES
        ('kaname.authority_resource_first_registration_ready_v1(oid,text)',
         '83ccbd47430599f175fc4109aa18fbe588a279fba05c704ecb9de296435e14ec',
         'pg_catalog.bool', ARRAY['p_runtime','p_runtime_name'], 's'),
        ('kaname.authority_resource_first_registration_execute_v1(integer,integer)',
         '4dfea9ca9ca5c7b2098476761b57aa3d8da9f80dfb27529eee834af129c8ca88',
         'pg_catalog.jsonb', ARRAY['p_rows','p_reads'], 'v')
), entries AS (
    SELECT e.*, pg_catalog.to_regprocedure(e.signature) AS oid FROM expected e
), verified AS (
    SELECT p.oid
    FROM entries e JOIN pg_catalog.pg_proc p ON p.oid=e.oid
    JOIN root r ON p.pronamespace=r.namespace AND p.proowner=r.relowner
    JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
    WHERE p.prokind='f' AND p.prosecdef AND p.provolatile::text=e.volatility AND p.proparallel='u'
      AND p.prorettype=pg_catalog.to_regtype(e.result) AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
      AND p.proargnames=e.argnames AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
      AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0 AND p.protrftypes IS NULL
      AND p.probin IS NULL AND p.prosqlbody IS NULL
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=e.digest
      AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc other WHERE other.pronamespace=p.pronamespace
                       AND other.proname=p.proname AND other.oid<>p.oid)
      AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
                      WHERE a.grantee<>p.proowner AND
                            (a.grantee<>session_user::regrole OR a.grantor<>p.proowner OR a.is_grantable))
      AND EXISTS (SELECT FROM pg_catalog.aclexplode(p.proacl) a
                  WHERE a.grantee=session_user::regrole AND a.privilege_type='EXECUTE')
)
SELECT EXISTS (SELECT FROM entries WHERE oid IS NOT NULL), (SELECT count(*) FROM verified)=2`

// WithInstalledFirstRegistration attaches the enrolled pool to this immutable
// composition. The database admission is repeated for every protected write.
func (r *ResourceDecisionRunner) WithInstalledFirstRegistration(ctx context.Context, role *RolePolicyWriters) (*ResourceDecisionRunner, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil || r.repo == nil || r.firstRegistration != nil {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	if role == nil {
		return r, nil
	}
	if err := role.ValidateFor(r.repo, r.bundle); err != nil {
		return nil, err
	}
	var installed bool
	executor := role.policy.repo
	err := pgx.BeginTxFunc(ctx, executor.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		var present, verified bool
		if err := tx.QueryRow(ctx, firstRegistrationReadinessCatalogSQL).Scan(&present, &verified); err != nil {
			return err
		}
		if !present {
			return nil
		}
		if !verified {
			return kaname.ErrSemanticIdentityUnavailable
		}
		if err := tx.QueryRow(ctx, `SELECT current_user=session_user AND
 kaname.authority_resource_first_registration_ready_v1($1::oid,$2::text)`, role.runtimeOID, role.runtimeName).Scan(&installed); err != nil {
			return err
		}
		if !installed {
			return kaname.ErrSemanticIdentityUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	if !installed {
		return r, nil
	}
	withExecutor := *r
	withExecutor.firstRegistration = executor
	return &withExecutor, nil
}

func (r *ResourceDecisionRunner) CanRegisterInitialAccessLabels() bool {
	return r != nil && r.firstRegistration != nil
}
