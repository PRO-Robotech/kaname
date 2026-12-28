// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5/pgconn"
)

// EnrolledRoleMutationWriter exposes the finite Role command on a separate LOGIN.
type EnrolledRoleMutationWriter struct {
	entry enrolledRoleMutations
}

// RoleGen1MutationRequired reads the durable owner opt-in through its fixed
// probe. Revoking a seat leaves this bit set until the schema is rolled back.
func (r *Repository) RoleGen1MutationRequired(ctx context.Context) (bool, error) {
	if r == nil || r.master == nil || r.fullContract != nil {
		return false, kaname.ErrInvalidAuthorityFencePlan
	}
	var verified bool
	if err := r.master.QueryRow(ctx, roleGen1InstallationContractSQL).Scan(&verified); err != nil {
		return false, err
	}
	if !verified {
		return false, kaname.ErrSemanticIdentityUnavailable
	}
	var required bool
	err := r.master.QueryRow(ctx, `SELECT kaname.authority_role_gen1_installation_required_v1()`).Scan(&required)
	return required, err
}

// NewEnrolledRoleMutationWriter uses the same restricted actor LOGIN and
// immutable semantic bundle already attested by Gen1 Binding metadata.
func NewEnrolledRoleMutationWriter(ctx context.Context, seat *EnrolledBindingMetadataWriter) (*EnrolledRoleMutationWriter, error) {
	if seat == nil || seat.policy == nil || seat.policy.repo == nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	required, err := seat.policy.repo.RoleGen1MutationRequired(ctx)
	if err != nil {
		return nil, err
	}
	if !required {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	var ready bool
	err = seat.policy.repo.master.QueryRow(ctx, roleGen1EnrollmentSQL, seat.runtimeOID, seat.runtimeName).Scan(&ready)
	if err != nil {
		return nil, err
	}
	if !ready {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	return &EnrolledRoleMutationWriter{entry: enrolledRoleMutations{
		policy: seat.policy, runtimeOID: seat.runtimeOID, runtimeName: seat.runtimeName,
	}}, nil
}

func (w *EnrolledRoleMutationWriter) ApplyRoleMutation(ctx context.Context, request kaname.RoleMutationRequest) (domain.Role, error) {
	if w == nil || w.entry.policy == nil {
		return domain.Role{}, kaname.ErrSemanticIdentityUnavailable
	}
	role, err := w.entry.execute(ctx, request)
	if errors.Is(err, kaname.ErrSemanticIdentityUnavailable) || errors.Is(err, kaname.ErrSourceUnconfirmed) {
		return domain.Role{}, errors.Join(iamerr.ErrUnavailable, err)
	}
	var failure *pgconn.PgError
	if errors.As(err, &failure) {
		switch {
		case failure.Code == "54000":
			err = errors.Join(kaname.ErrSourceReadLimit, err)
		case failure.Code == "42883" || (failure.Code == "42501" && failure.Routine == "aclcheck_error"):
			err = errors.Join(iamerr.ErrUnavailable, err)
		}
	}
	return role, err
}

func (w *EnrolledRoleMutationWriter) SupportsRoleAccessLabels() bool {
	return w != nil && w.entry.policy != nil
}

var _ kaname.RoleMutationCommand = (*EnrolledRoleMutationWriter)(nil)

const roleGen1OwnerSQL = `
WITH authority_owner AS (
    SELECT n.oid AS namespace,n.nspowner AS owner
    FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_class c ON c.relnamespace=n.oid
    WHERE n.nspname='kaname' AND c.relname='authority_writer_protocol' AND c.relowner=n.nspowner
      AND c.relkind='r' AND c.relpersistence='p'
)`

const roleGen1InstallationContractSQL = roleGen1OwnerSQL + `
SELECT EXISTS(SELECT FROM authority_owner o JOIN pg_catalog.pg_proc p ON p.pronamespace=o.namespace AND p.proowner=o.owner
    JOIN pg_catalog.pg_language l ON l.oid=p.prolang
    WHERE p.oid=pg_catalog.to_regprocedure('kaname.authority_role_gen1_installation_required_v1()')
      AND l.lanname='sql' AND p.prokind='f' AND p.prosecdef AND p.provolatile='s'
      AND p.prorettype='boolean'::regtype AND NOT p.proretset
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='2d46668e4e308425e4ea040de43f3197cba57ed68d9b282a72dc035a435ae9b8'
      AND EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
        WHERE a.grantee=0 AND a.grantor=p.proowner
        AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)
      AND NOT EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
        WHERE a.grantee NOT IN (0,p.proowner)))
 AND EXISTS(SELECT FROM authority_owner o JOIN pg_catalog.pg_class c ON c.relnamespace=o.namespace AND c.relowner=o.owner
    WHERE c.relname='authority_role_gen1_installation' AND c.relkind='r' AND c.relpersistence='p'
      AND NOT EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))) a
        WHERE a.grantee<>c.relowner AND a.privilege_type<>'SELECT')
      AND NOT EXISTS(SELECT FROM pg_catalog.pg_attribute col CROSS JOIN LATERAL pg_catalog.aclexplode(col.attacl) a
        WHERE col.attrelid=c.oid AND col.attnum>0 AND a.grantee<>c.relowner AND a.privilege_type<>'SELECT'))
 AND EXISTS(SELECT FROM authority_owner o JOIN pg_catalog.pg_proc p ON p.pronamespace=o.namespace AND p.proowner=o.owner
    JOIN pg_catalog.pg_trigger t ON t.tgfoid=p.oid
    WHERE p.oid=pg_catalog.to_regprocedure('kaname._authority_role_gen1_root_guard_v1()')
      AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='432dd14fd8adcf60068326b819cef13135c07be9cb0d6bfe70d38241a36878e1'
      AND NOT EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
      AND t.tgrelid='kaname.roles'::regclass AND t.tgname='roles_000_gen1_enrolled_command'
      AND t.tgenabled='A' AND t.tgtype=21 AND NOT t.tgisinternal AND t.tgconstraint=0
      AND t.tgnargs=0 AND t.tgqual IS NULL
      AND ARRAY(SELECT n FROM unnest(t.tgattr::smallint[]) n ORDER BY n)=
          ARRAY(SELECT col.attnum FROM pg_catalog.pg_attribute col
              WHERE col.attrelid=t.tgrelid AND NOT col.attisdropped
              AND col.attname IN ('id','account_id','project_id','cluster_id','is_system','owner_module',
                  'name','description','rules','permissions','labels','access_labels','updated_at') ORDER BY col.attnum))`

// Startup and owner enrollment must see one complete queue protocol in a
// single catalog snapshot. Older installations have only the output function.
// The helper is never granted to a runtime or executor LOGIN.
const roleGen1OutputCatalogSQL = `, output_contract AS (
    SELECT p.oid, p.prorettype, encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') AS digest
    FROM pg_catalog.pg_proc p JOIN authority_owner o ON p.pronamespace=o.namespace AND p.proowner=o.owner
    JOIN pg_catalog.pg_language l ON p.prolang=l.oid AND l.lanname='plpgsql'
    WHERE p.proname IN ('_authority_role_gen1_outputs_v1','_authority_output_guards_v1')
      AND p.prokind='f' AND p.provolatile='v' AND p.proparallel='u'
      AND NOT (p.prosecdef OR p.proretset OR p.proisstrict OR p.proleakproof)
      AND p.pronargdefaults=0 AND p.provariadic=0 AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
      AND p.proargnames=CASE WHEN p.proname='_authority_output_guards_v1'
            THEN ARRAY['p_audit','p_reconcile'] ELSE ARRAY['p_request','p_actor','p_audit','p_old','p_new'] END
      AND p.prosupport=0 AND p.procost=100 AND p.prorows=0 AND p.probin IS NULL AND p.prosqlbody IS NULL
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND EXISTS (SELECT FROM pg_catalog.aclexplode(p.proacl) acl WHERE acl.grantee=p.proowner
                  AND acl.grantor=p.proowner AND acl.privilege_type='EXECUTE')
      AND NOT EXISTS (
        SELECT FROM pg_catalog.aclexplode(p.proacl) acl WHERE acl.grantee<>p.proowner)
), output_ready AS (
    SELECT 1 FROM output_contract f
    LEFT JOIN output_contract g ON g.oid=pg_catalog.to_regprocedure('kaname._authority_output_guards_v1(boolean,boolean)')
      AND g.prorettype='void'::regtype
    WHERE f.oid=pg_catalog.to_regprocedure('kaname._authority_role_gen1_outputs_v1(jsonb,jsonb,text,jsonb,jsonb)')
      AND f.prorettype='jsonb'::regtype
      AND (SELECT count(*) FROM pg_catalog.pg_proc p JOIN authority_owner o ON p.pronamespace=o.namespace
           WHERE p.proname IN ('_authority_role_gen1_outputs_v1','_authority_output_guards_v1')) =
          CASE WHEN g.oid IS NULL THEN 1 ELSE 2 END
      AND ((g.oid IS NULL AND f.digest='f50577f0f351a25f3d536b985f4d70eadd77bdbdda293d8646f955e2a3127529')
        OR (f.digest='a0cfea3aae85be5492c9f48a3c99fd24229cdf9fc3a77aae1ef0132c7724a3ee'
            AND EXISTS (SELECT FROM pg_catalog.pg_proc p JOIN authority_owner o ON p.proowner=o.owner
                        WHERE p.oid=pg_catalog.to_regprocedure('kaname.workload_siem_account_event()')
                          AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=CASE g.digest
                            WHEN '3ef69533eb05d64b2b0b0d2ecdadda77c10ae04fba2575a25fedfbc727db7d7c' THEN '` + immediateSIEMEventDigest + `'
                            WHEN '85e56df8fd1d36ce3288a36df4bd12fcb647c4dde108244b810e5c5ce4006b9c' THEN '` + registrationSIEMEventDigest + `'
                          END)))
)`

const roleGen1FacadeCatalogSQL = roleGen1OutputCatalogSQL + `, expected(signature,digest,result,returns_set) AS (VALUES
    ('kaname._authority_role_gen1_fence_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,text,text,text,oid,text,text,integer,integer,jsonb)',
     'c5e8dfe2ea632717d6d38122ef042df5d8b933e6bf160944697c774ae312b0ac','record',true),
    ('kaname._authority_role_gen1_decision_clock_v1(jsonb,jsonb,oid,text,timestamptz,integer)',
     '3527e8d6a826e781e816a850299bb3bd27d2978bbc034c5674f7e0d08e5c705a','record',true),
    ('kaname._authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)',
     '19e98419896032e7945df5e78380a3c8a0898d1112c5e956345b11626d65dd74','jsonb',false)
), verified AS (
    SELECT p.oid FROM expected e JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(e.signature)
    JOIN authority_owner o ON p.pronamespace=o.namespace AND p.proowner=o.owner
    JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
    CROSS JOIN executor e_acl
    WHERE p.prokind='f' AND p.prosecdef AND p.provolatile='v' AND p.proparallel='u'
      AND p.prorettype=pg_catalog.to_regtype(e.result) AND p.proretset=e.returns_set
      AND NOT (p.proisstrict OR p.proleakproof) AND p.pronargdefaults=0 AND p.provariadic=0
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.digest
      AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc other WHERE other.pronamespace=p.pronamespace AND other.proname=p.proname AND other.oid<>p.oid)
      AND (NOT e_acl.require_grant OR EXISTS(SELECT FROM pg_catalog.aclexplode(p.proacl) a WHERE a.grantee=e_acl.oid
        AND a.grantor=p.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
      AND NOT EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
        WHERE a.grantee<>p.proowner AND (a.grantee IS DISTINCT FROM e_acl.oid OR a.grantor<>p.proowner
          OR a.privilege_type<>'EXECUTE' OR a.is_grantable))
)
SELECT EXISTS(SELECT FROM output_ready) AND (SELECT count(*) FROM verified)=(SELECT count(*) FROM expected)`

const roleGen1EnrollmentSQL = roleGen1OwnerSQL + `, executor(oid,require_grant) AS (VALUES (session_user::regrole::oid,true))` +
	roleGen1FacadeCatalogSQL + ` AND current_user=session_user AND kaname.authority_role_actor_pair_ready_v1($1,$2)
 AND kaname.authority_staged_contract_validate_v3()
 AND has_table_privilege(session_user,'kaname.roles','INSERT')
 AND has_table_privilege(session_user,'kaname.roles','UPDATE')
 AND kaname.authority_role_gen1_installation_required_v1()`
