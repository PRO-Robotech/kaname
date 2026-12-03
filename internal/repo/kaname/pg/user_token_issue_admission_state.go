// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// UserTokenIssueAdmissionActive reads the physical cutover from the ordinary
// application pool. Disabled requires an intact guard and owner-only commands.
// Active requires a second validation by the exact enrolled service LOGIN.
func (r *Repository) UserTokenIssueAdmissionActive(ctx context.Context) (bool, error) {
	if r == nil || r.master == nil {
		return false, kaname.ErrSemanticIdentityUnavailable
	}
	var state string
	if err := r.master.QueryRow(ctx, userTokenIssueAdmissionStateSQL).Scan(&state); err != nil {
		return false, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	switch state {
	case "active":
		return true, nil
	case "inactive":
		return false, nil
	default:
		return false, kaname.ErrSemanticIdentityUnavailable
	}
}

// A missing or partially removed 37000 installation cannot select the old
// writer. The deployment migrator applies the schema before starting the new
// service. A genuine owner
// deactivation returns to the disabled trigger and removes the service grants.
const userTokenIssueAdmissionStateSQL = `WITH ` + userTokenIssueExpectedCommands + `, target AS (
 SELECT c.oid,c.relowner FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='kaname' AND c.relname='user_oauth_clients' AND c.relkind='r' AND c.relpersistence='p'
   AND c.relowner=n.nspowner AND NOT c.relispartition
), guard AS (
 SELECT t.tgenabled FROM target c JOIN pg_catalog.pg_trigger t ON t.tgrelid=c.oid
 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid AND p.proowner=c.relowner
 WHERE (t.tgname,t.tgtype) IN (('authority_user_token_issue',23),('authority_user_token_issue_no_truncate',34))
 AND NOT t.tgisinternal AND t.tgparentid=0
 AND t.tgconstraint=0 AND NOT (t.tgdeferrable OR t.tginitdeferred) AND t.tgattr=''::int2vector
 AND t.tgnargs=0 AND t.tgargs=''::bytea AND t.tgqual IS NULL AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
 AND p.oid=pg_catalog.to_regprocedure('kaname._authority_user_token_issue_insert_v1()') AND NOT p.prosecdef
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')='4a93180a057f6d57b31b0bb592823aecde5e43ecd9db1f7f6cdaadf794db61fd'
), commands AS (
 SELECT p.oid,p.proacl,p.proowner FROM target c CROSS JOIN expected e
 JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(e.signature)
 WHERE p.proowner=c.relowner AND p.prosecdef AND p.prokind='f' AND p.prorettype=e.result
 AND p.proargnames IS NOT DISTINCT FROM e.args AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=e.digest
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc s WHERE s.pronamespace=p.pronamespace AND s.proname=p.proname AND s.oid<>p.oid)
), private_routines AS (
 SELECT p.oid FROM target c CROSS JOIN (VALUES
 ('kaname._authority_user_token_issue_profile_v1(integer,text,text,text)','036735448dae47f4c343c3029d3f6915b51cc17bedfd748c4d790433d3d781a1'),
 ('kaname._authority_user_token_issue_frame_v1(jsonb)','610d177e8b6743415a1894df1a05ec4bc2c795a274ffd313eea1e76c0363549b'),
 ('kaname._authority_user_token_issue_model_v1(text)','c2dd101faf7fee5222bd6b8c217afa069820e36c433dbff79da741d5c5c82c47'),
 ('kaname._authority_user_token_issue_admission_v1(oid)','49037a99f023a0ec4cc39bd9fbe3f8585916f08fc68bea6fe821476e9a0c5641'),
 ('kaname.authority_user_token_issue_install_v1(regrole,regrole,text,text,text,bigint,text)','e57c6a59481b3ffe69a16e2c1bdaa1ec1bf6e962538a8c7582fa617b5e0a6c97'),
 ('kaname.authority_user_token_issue_uninstall_v1()','ef4232a7aabc9abc8c50d5c4d3ed7878ca4970ccc2daa173ebb2258044deebc1'),
 ('kaname._authority_user_token_issue_insert_v1()','4a93180a057f6d57b31b0bb592823aecde5e43ecd9db1f7f6cdaadf794db61fd')
 ) e(signature,digest) JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(e.signature)
 WHERE p.proowner=c.relowner AND NOT p.prosecdef AND p.prokind='f'
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=e.digest
 AND NOT EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
 WHERE a.grantee<>p.proowner)
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc s WHERE s.pronamespace=p.pronamespace AND s.proname=p.proname AND s.oid<>p.oid)
)
SELECT CASE WHEN (SELECT count(*) FROM commands)<>4 OR (SELECT count(*) FROM private_routines)<>7
   OR (SELECT count(*) FROM guard)<>2 THEN 'invalid'
 WHEN (SELECT bool_and(tgenabled='A') FROM guard) THEN 'active'
 WHEN (SELECT bool_and(tgenabled='D') FROM guard) AND NOT EXISTS(SELECT FROM commands c
 CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(c.proacl,pg_catalog.acldefault('f',c.proowner))) a
 WHERE a.grantee<>c.proowner) THEN 'inactive'
 ELSE 'invalid' END`
