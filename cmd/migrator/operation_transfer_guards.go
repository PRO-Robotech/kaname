// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// The launcher and migrator are separate Go modules. Keep the exact same
// guard predicate on both approval paths. The contract test compares the
// complete declarations before a change to either can ship.
const operationTransferGuardsSQL = `(
	WITH guards(name, function_name, kind, definer, digest) AS (VALUES
		('operation_execution_admission','initialize_operation_execution',7,false,
		 '49f0cf24d98ff5257ad9f1512823378996297a2d6866d8d9b556d9e89bca8198'),
		('operation_execution_terminal','guard_operation_terminal',17,true,
		 '1a15249c48bb94f60fe14c37a045cc8998baa9378660b10eb061f09971ac6aca')
	)
	SELECT count(*)=2
	FROM guards g
	JOIN pg_catalog.pg_trigger t ON t.tgname=g.name
	JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
	JOIN pg_catalog.pg_proc f ON f.oid=t.tgfoid
	WHERE c.oid=pg_catalog.to_regclass('kaname.operations')
		AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
		AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhassubclass OR c.relispartition OR c.relhasrules)
		AND t.tgenabled='A' AND t.tgtype=g.kind AND t.tgparentid=0 AND t.tgconstraint=0
		AND NOT (t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred)
		AND t.tgnargs=0 AND pg_catalog.octet_length(t.tgargs)=0 AND t.tgattr=''::int2vector
		AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
		AND CASE WHEN g.kind=7 THEN t.tgqual IS NULL ELSE t.tgqual IS NOT NULL
			AND pg_catalog.strpos(pg_catalog.pg_get_triggerdef(t.oid,false),
				' FOR EACH ROW WHEN (((NOT old.done) AND new.done)) EXECUTE FUNCTION ')>0 END
		AND f.pronamespace=c.relnamespace AND f.proname=g.function_name AND f.proowner=c.relowner
		AND f.prokind='f' AND f.prorettype='pg_catalog.trigger'::regtype AND f.prosecdef=g.definer
		AND f.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
		AND f.provolatile='v' AND f.proparallel='u' AND f.pronargs=0
		AND NOT (f.proretset OR f.proisstrict OR f.proleakproof)
		AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
		AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(f.prosrc,'UTF8')),'hex')=g.digest
		AND NOT EXISTS (
			SELECT FROM pg_catalog.aclexplode(coalesce(f.proacl,pg_catalog.acldefault('f',f.proowner))) a
			WHERE a.grantee<>f.proowner
		)
)`
