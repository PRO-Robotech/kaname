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
)

// EnrollProjectCreateGen1 installs the finite Project.Create executor for the
// already bound Gen1 pair and verifies the committed contract as that login.
func (r *Repository) EnrollProjectCreateGen1(ctx context.Context, executor *Repository, target WriterEnrollment) error {
	if r == nil || r.master == nil || executor == nil || executor.master == nil || r.master == executor.master ||
		executor.slave != nil || r.fullContract != nil || executor.fullContract != nil || !sameAuthorityEndpoint(r, executor) ||
		target.Full || target.Revision != 0 || target.Digest != "" || target.Bundle.Validate() != nil ||
		target.RuntimeRole == "" || target.ExecutorRole == "" || target.RuntimeRole == target.ExecutorRole {
		return kaname.ErrSemanticIdentityUnavailable
	}
	if executor.master.Config().ConnConfig.User != target.ExecutorRole {
		return errors.New(executorConnectionMismatch)
	}
	owner, err := r.master.Acquire(ctx)
	if err != nil {
		return errors.New("open migration owner connection for Project.Create enrollment")
	}
	defer owner.Release()
	seat, err := executor.master.Acquire(ctx)
	if err != nil {
		return errors.New("open Project.Create executor connection")
	}
	defer seat.Release()

	// The finite login must prove the existing coupled writers before any marker
	// or grant can be committed. Owner checks repeat the durable dependencies
	// under the installer drain before changing the Project contract.
	dependencyErr := pgx.BeginTxFunc(ctx, seat, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		if err := requireCredentialWriterProof(ctx, tx, stagedAccountCreationReadinessSQL); err != nil {
			return err
		}
		if err := requireCredentialWriterProof(ctx, tx, personalBootstrapIssuerReadinessSQL); err != nil {
			return err
		}
		return requireCredentialWriterProof(ctx, tx, `SELECT
			kaname.authority_account_create_ready_v1((SELECT oid FROM pg_catalog.pg_roles WHERE rolname::text=$1),$1)
			AND kaname.authority_personal_bootstrap_ready_v1()`, target.RuntimeRole)
	})
	var pair credentialWriterPair
	err = initializationtx.BeginTxFunc(ctx, owner, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL search_path = pg_catalog, pg_temp`); err != nil {
			return err
		}
		if err := requireCredentialWriterProof(ctx, tx, `SELECT current_user=session_user AND session_user::text=$1`,
			r.master.Config().ConnConfig.User); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
			return err
		}
		var err error
		pair, err = target.readPair(ctx, tx)
		if err != nil {
			return err
		}
		if !pair.bound {
			return errors.New("Project.Create enrollment requires an existing configured runtime/executor LOGIN pair")
		}
		if err := verifyCredentialEnrollmentEndpoint(ctx, tx, seat, pair.executor, target.ExecutorRole); err != nil {
			return err
		}
		return installProjectCreateGen1(ctx, tx, pair, target, dependencyErr)
	})
	if err != nil {
		return fmt.Errorf("install Gen1 Project.Create: %w", err)
	}
	err = pgx.BeginTxFunc(ctx, seat, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		if err := target.verifyExecutorPair(ctx, tx, pair); err != nil {
			return err
		}
		if err := requireCredentialWriterProof(ctx, tx, projectCreationGen1ReadinessSQL); err != nil {
			return err
		}
		if err := requireCredentialWriterProof(ctx, tx, projectCreateGen1ReadySQL, pair.runtime, target.RuntimeRole); err != nil {
			return err
		}
		id := target.Bundle.Identity()
		if err := requireCredentialWriterProof(ctx, tx, projectCreateGen1BundleSQL,
			id.ModelID, id.CatalogID, id.ProjectorVersion, target.Bundle.ModelSource(), target.Bundle.CanonicalCatalog()); err != nil {
			return err
		}
		if err := authorityEditionsMatch(ctx, tx, target.Editions); err != nil {
			return err
		}
		return authorityCatalogMatches(ctx, tx, target.Bundle)
	})
	if err != nil {
		return fmt.Errorf("verify committed Gen1 Project.Create enrollment: %w", err)
	}
	return nil
}

func installProjectCreateGen1(ctx context.Context, tx pgx.Tx, pair credentialWriterPair, target WriterEnrollment, dependencyErr error) error {
	id := target.Bundle.Identity()
	if err := requireCredentialWriterProof(ctx, tx, roleGen1OwnerProfileSQL,
		id.ModelID, id.CatalogID, id.ProjectorVersion, target.Bundle.ModelSource(), target.Bundle.CanonicalCatalog()); err != nil {
		return err
	}
	if err := authorityEditionsMatch(ctx, tx, target.Editions); err != nil {
		return err
	}
	if err := authorityCatalogMatches(ctx, tx, target.Bundle); err != nil {
		return err
	}
	var installed, matches bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.authority_project_create_executor),
		NOT EXISTS(SELECT FROM ONLY kaname.authority_project_create_executor
			WHERE NOT singleton OR (runtime_oid,runtime_name::text,executor_oid,executor_name::text)
				IS DISTINCT FROM ($1::oid,$2::text,$3::oid,$4::text))`,
		pair.runtime, target.RuntimeRole, pair.executor, target.ExecutorRole).Scan(&installed, &matches); err != nil {
		return err
	}
	if !matches {
		return errors.New("Project.Create is already enrolled for another LOGIN pair")
	}
	if dependencyErr != nil {
		return fmt.Errorf("Project.Create requires Account.Create and Personal enrollment for the same Gen1 LOGIN pair: %w", dependencyErr)
	}
	if err := requireCredentialWriterProof(ctx, tx, projectCreateGen1OwnerContractSQL, pair.runtime, pair.executor, installed); err != nil {
		return err
	}
	if err := requireCredentialWriterProof(ctx, tx,
		`SELECT kaname._authority_project_create_gen1_dependencies_v1($1::oid)`, pair.executor); err != nil || installed {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT kaname.authority_project_create_gen1_install_v1($1::oid::regrole,$2::oid::regrole)`,
		pair.runtime, pair.executor); err != nil {
		return err
	}
	return requireCredentialWriterProof(ctx, tx, projectCreateGen1OwnerContractSQL, pair.runtime, pair.executor, true)
}

const projectCreateGen1ReadySQL = `SELECT kaname.authority_project_create_gen1_ready_v1($1::oid,$2)`

const projectCreateGen1BundleSQL = `SELECT kaname.authority_staged_contract_validate_v3() IS TRUE
 AND EXISTS(SELECT FROM kaname.authority_protocol_read_bundle() b
   WHERE (b.model_id,b.catalog_id,b.projector_version,b.model_source,b.catalog_json)=($1,$2,$3,$4,$5))`

const projectCreateGen1OwnerContractSQL = roleGen1OwnerSQL + `,
personal_expected(executor,project_installed) AS (VALUES($2::oid,$3::boolean)),
expected(signature,digest,args,result,volatility,definer,exported) AS (VALUES
  ('authority_project_create_gen1_install_v1(regrole,regrole)','8737227ddc964082301b348bb9bb013003c78e12296f646eead95a22802181e2',ARRAY['p_runtime','p_executor'],'void','v',false,false),
  ('_authority_project_create_gen1_clear_acl_v1()','c05c3e494d3a631fc8df295d5c4b9a5d70980982cde22dff887dfa5e9ea2180c',NULL,'void','v',false,false),
  ('_authority_project_create_access_label_requirements_v1(text,jsonb,integer,integer)','2a78f45c3aa54e0f7462da9c294ea05b6fcdd30b1bb356a6045c8f0d9ef59be3',ARRAY['p_account','p_labels','p_rows','p_reads'],'jsonb','v',false,false),
  ('_authority_project_create_gen1_insert_origin_v1()','a0cd712a91bd6901b49ecd9744b9af1be4b0bf1e86c2a96773c09851810426af',NULL,'jsonb','v',false,false),
  ('authority_access_label_definition_hold_v1(text,text,text,text,text,uuid,bigint,text,text,text)','b859960574d437d1422b8bf6e2a46eff5c76967dcdbb50c709056dbefb69c912',ARRAY['p_scope_kind','p_scope_id','p_module','p_resource','p_key','p_id','p_revision','p_xmin','p_ctid','p_value'],'boolean','v',false,false),
  ('_authority_resource_access_label_sources_hold_v1(text,text,jsonb,integer,integer)','6c5d4260df16a17e56fe6c12b3490282fb182f8f3985d44411f9f6be02b82e56',ARRAY['p_actor_type','p_actor_id','p_requirements','p_rows','p_reads'],'jsonb','v',false,false),
  ('_authority_resource_access_label_sources_require_v1(jsonb,jsonb,timestamptz,integer,integer)','cc67f3220faa4440e9afbd81e9f644833871b85f598df52c77c7a5339716c416',ARRAY['p_receipt','p_requirements','p_at','p_rows','p_reads'],'jsonb','v',false,false),
  ('_authority_project_create_gen1_dependencies_v1(oid)',CASE (` + inviteServiceOriginSchemaSQL + `)
     WHEN false THEN '532c35dcc25182276ab68e83c8433b0cfbdc2198cd97b8aa95aaadfc8dca7001'
     WHEN true THEN CASE ` + personalBootstrapGenerationSQL + `
        WHEN 1 THEN 'ca80415f2c75e958b4de887c8bae37713c011d6a222668fb2885a93ba2b56061'
        WHEN 2 THEN 'd6b5243743798d9cd545801b82244941a98f49a8bd16c0491fc83ddcada5875c'
    END
   END,ARRAY['p_executor'],'boolean','s',false,false),
  ('_authority_project_create_gen1_proof_v1(boolean)','0cdf21bb311344ad340ac4ba04678e95171fc07b62fa251ee755792fc52dd857',ARRAY['p_finalized'],'jsonb','v',false,false),
  ('_authority_project_create_gen1_complete_v1()','c61e77a83e5a4aae56c1ccc29197d0d4c9d12ccf68a2a6d07862f7b6a8f5405e',NULL,'trigger','v',true,false),
  ('_authority_project_create_gen1_insert_v1()','8be709a54bde23d91e82ba744b1ec1203be033ccb02b5723b4925f60a29a2c55',NULL,'trigger','v',true,false),
  ('authority_project_create_gen1_prepare_v1(jsonb,text,text,text,text,text,text,jsonb,integer,integer,oid,text)','10a30ac2e1330c60ca2603ba5f4d662c254c256a37113c2fc9578250dba80c95',
     ARRAY['p_project','p_actor_type','p_actor_id','p_audit','p_model','p_catalog','p_projector','p_population','p_rows','p_reads','p_runtime','p_runtime_name'],
     'jsonb','v',true,true),
  ('authority_project_create_gen1_apply_v1(timestamptz,integer,integer,oid,text)','a5080e72037a22528bb8b7a8ac5a46ccc0cd0abd57acfe81eca1b15357384fcf',
     ARRAY['p_decision','p_rows','p_reads','p_runtime','p_runtime_name'],'jsonb','v',true,true),
  ('authority_project_create_gen1_ready_v1(oid,text)',` + projectCreationGen1ReadyDigestSQL + `,
     ARRAY['p_runtime','p_runtime_name'],'boolean','s',true,true)
)
SELECT EXISTS(SELECT FROM authority_owner o
 JOIN pg_catalog.pg_class c ON c.relnamespace=o.namespace AND c.relowner=o.owner
 WHERE c.oid='kaname.authority_project_create_executor'::regclass
   AND c.relkind='r' AND c.relpersistence='p' AND NOT(c.relrowsecurity OR c.relforcerowsecurity)
   AND EXISTS(SELECT FROM ONLY kaname.authority_project_create_executor WHERE singleton)=$3::boolean
   AND has_table_privilege($1::oid,c.oid,'SELECT')=$3::boolean
   AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE c.oid IN (i.inhparent,i.inhrelid))
   AND NOT EXISTS(SELECT FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attacl IS NOT NULL)
   AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
     WHERE a.grantee<>o.owner AND (NOT $3::boolean OR a.grantee<>$1::oid OR a.is_grantable OR a.privilege_type<>'SELECT'))
   AND NOT EXISTS(SELECT FROM expected e WHERE NOT EXISTS(
     SELECT FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang
     WHERE p.oid=to_regprocedure('kaname.'||e.signature) AND p.pronamespace=o.namespace AND p.proowner=o.owner AND l.lanname='plpgsql'
       AND p.prokind='f' AND p.prorettype=to_regtype(e.result) AND p.provolatile::text=e.volatility
       AND p.prosecdef=e.definer AND p.proparallel='u' AND NOT(p.proretset OR p.proisstrict OR p.proleakproof)
       AND p.proargnames IS NOT DISTINCT FROM e.args AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
       AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0
       AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
       AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.digest
       AND has_function_privilege($2::oid,p.oid,'EXECUTE')=(e.exported AND $3::boolean)
       AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc x WHERE x.pronamespace=p.pronamespace AND x.proname=p.proname AND x.oid<>p.oid)
       AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
         WHERE a.grantee<>o.owner AND (NOT e.exported OR NOT $3::boolean OR a.grantee<>$2::oid OR a.privilege_type<>'EXECUTE' OR a.is_grantable))))
   AND EXISTS(SELECT FROM pg_catalog.pg_trigger t WHERE t.tgrelid='kaname.projects'::regclass
     AND t.tgname='projects_create_command_guard' AND t.tgfoid='kaname._authority_project_create_gen1_insert_v1()'::regprocedure
     AND t.tgenabled='O' AND t.tgtype=7 AND NOT(t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred)
     AND t.tgnargs=0 AND t.tgqual IS NULL))
 AND NOT has_any_column_privilege($2::oid,'kaname.projects','INSERT')
 AND has_table_privilege($2::oid,'kaname.projects','SELECT')
 AND NOT has_table_privilege($2::oid,'kaname.projects','TRIGGER,TRUNCATE')
 AND has_table_privilege($1::oid,'kaname.projects','INSERT')
 AND NOT EXISTS(SELECT FROM (VALUES
    ('resource_journal','resource_journal_sequence_no_seq'),('fga_outbox','fga_outbox_id_seq')
 ) w(table_name,sequence_name) WHERE NOT has_table_privilege($2::oid,to_regclass('kaname.'||w.table_name),'INSERT')
    OR NOT has_sequence_privilege($2::oid,to_regclass('kaname.'||w.sequence_name),'USAGE,UPDATE'))
 AND NOT EXISTS(SELECT FROM unnest(ARRAY['audit_outbox','resource_reconcile_outbox','relation_fact']) w(table_name)
   WHERE NOT has_table_privilege($1::oid,to_regclass('kaname.'||w.table_name),'INSERT'))
 AND has_table_privilege($1::oid,'kaname.relation_fact','UPDATE')
 AND has_sequence_privilege($1::oid,'kaname.resource_reconcile_outbox_id_seq','USAGE,UPDATE')
 AND has_function_privilege($2::oid,'kaname.authority_role_actor_pair_ready_v1(oid,text)','EXECUTE')
 AND has_function_privilege($2::oid,'kaname.authority_role_actor_publication_matches_v1(bigint,text,text)','EXECUTE')
 AND has_function_privilege($2::oid,'kaname.authority_protocol_read_bundle()','EXECUTE')
 AND has_function_privilege($2::oid,'kaname.authority_staged_contract_validate_v3()','EXECUTE')
 AND kaname._authority_full_contract_storage_v3() IS TRUE
 AND kaname.authority_access_label_storage_valid_v1() IS TRUE`
