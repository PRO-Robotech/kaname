// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"testing"

	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// The fixture runs private owner commands from the actual enrolled session.
// Apply is optional so the SQL reservation can be tested independently of the public authorization path.
func installRoleGen1RowProbe(t *testing.T, r protocolRig, login string) {
	t.Helper()
	const args = "(jsonb,jsonb,jsonb,jsonb,text,text,text,jsonb,jsonb,jsonb,oid,text,text,boolean,bigint)"
	_, err := r.admin.Exec(r.ctx, `CREATE SCHEMA role_gen1_probe;
GRANT USAGE ON SCHEMA role_gen1_probe TO `+pgx.Identifier{login}.Sanitize()+`;
CREATE FUNCTION role_gen1_probe.held(
actor jsonb, req jsonb, physical jsonb, scope_image jsonb, model text, catalog text, projector text,
population jsonb, epochs jsonb, binding_epochs jsonb, runtime oid, login text, audit_id text, apply_role boolean, test_gate bigint)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $test$
DECLARE entered timestamptz; final timestamptz; program jsonb;
BEGIN
    entered:=kaname._authority_role_gen1_prepare_v1(actor,req,physical,model,catalog,projector,population,runtime,login);
    PERFORM kaname._authority_role_gen1_hold_row_v1(actor,req,scope_image,binding_epochs,epochs,runtime,login);
    IF test_gate IS NOT NULL THEN
        PERFORM pg_advisory_xact_lock(test_gate);
    END IF;
    IF EXISTS(SELECT FROM unnest(ARRAY['kaname.role_rule_selectors'::regclass,'kaname.role_verb'::regclass,
          'kaname.authority_policy_carrier_pending'::regclass,'kaname.access_binding_emitted_tuples'::regclass,
          'kaname.resource_reconcile_outbox_id_seq'::regclass]) expected(rel)
        WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_locks l WHERE l.pid=pg_backend_pid() AND l.granted
           AND l.locktype='relation' AND l.relation=expected.rel AND l.mode='RowExclusiveLock')) THEN
        RAISE EXCEPTION 'Gen1 role table and sequence prewait incomplete';
    END IF;
    PERFORM kaname._authority_role_gen1_effects_v1(req,actor,runtime,login,audit_id,100000,4096);
    program:=kaname._authority_sequence_store_v3();
    IF program#>>'{frozen,kind}' IS DISTINCT FROM 'role.gen1.mutation'
      OR program#>>'{frozen,mode}' IS DISTINCT FROM 'authorize'
      OR program#>'{frozen,request}' IS DISTINCT FROM req
      OR program#>'{frozen,actor}' IS DISTINCT FROM actor
      OR (req->'rules'='false' AND (program#>'{frozen,projection}' IS DISTINCT FROM 'null'::jsonb
          OR program#>'{frozen,projection_rows}' IS DISTINCT FROM 'null'::jsonb))
      OR (req->'rules'='true' AND (program#>'{frozen,projection,permissions}' IS DISTINCT FROM req#>'{role,permissions}'
          OR program#>'{frozen,projection,selectors,0,Grants,iam.group}' IS DISTINCT FROM '["get"]'::jsonb
          OR program#>'{frozen,projection,refs}' IS DISTINCT FROM '[{"Module":"iam","Resource":"group","Verb":"get"}]'::jsonb
          OR program#>'{frozen,projection,verbs}' IS DISTINCT FROM '[{"ObjectType":"iam.group","Verb":"get"}]'::jsonb
          OR program#>'{frozen,projection,capabilities}' IS DISTINCT FROM '[]'::jsonb
          OR program#>'{frozen,projection_rows,old}' IS DISTINCT FROM '{"selectors":[],"verbs":[],"refs":[],"create_rules":[],"bind_rules":[],"pending":[]}'::jsonb
          OR program#>'{frozen,projection_rows,new,selectors,0,verbs_by_type,iam.group}' IS DISTINCT FROM '["get"]'::jsonb
          OR program#>'{frozen,projection_rows,new,verbs,0}' IS DISTINCT FROM jsonb_build_object('role_id',req#>'{role,id}','object_type','iam.group','verb','get','live',true)
          OR program#>'{frozen,projection_rows,new,refs,0}' IS DISTINCT FROM jsonb_build_object('role_id',req#>'{role,id}','module','iam','resource','group','verb','get','live',true)
          OR program#>'{frozen,projection_rows,new,pending}' IS DISTINCT FROM '[]'::jsonb))
      OR (program#>'{frozen,outputs,audit_row}'<>'null'::jsonb AND
         (program#>>'{frozen,outputs,audit_row,event_payload,actor}' IS DISTINCT FROM actor->>'id'
          OR program#>>'{frozen,outputs,audit_row,event_payload,account_id}' IS DISTINCT FROM req#>>'{role,account_id}'))
      OR (req->'create'='true' AND program#>>'{frozen,outputs,audit_row,event_type}' IS DISTINCT FROM 'iam.role.created')
      OR ((req->'create'='true' OR req#>'{role,labels}' IS DISTINCT FROM physical#>'{2,labels}') AND
          program#>>'{frozen,outputs,reconcile_row,object_id}' IS DISTINCT FROM req#>>'{role,id}')
      OR (req->'create'='false' AND req#>'{role,labels}' IS DISTINCT FROM physical#>'{2,labels}'
          AND program#>'{frozen,outputs,audit_row,event_payload,changed_fields}' IS DISTINCT FROM '["labels"]')
      OR (req->'create'='false' AND req#>'{role,labels}'=physical#>'{2,labels}' AND
          program#>'{frozen,outputs}' IS DISTINCT FROM '{"changed_fields":[],"audit_row":null,"reconcile_row":null}'::jsonb)
      OR program->'selected' IS DISTINCT FROM 'null'::jsonb
      OR program#>>'{maximum,0,origin,table}' IS DISTINCT FROM 'roles' THEN
        RAISE EXCEPTION 'unexpected Gen1 effect program';
    END IF;
    SELECT x.decision_at INTO STRICT final
      FROM kaname.authority_policy_epoch_lock_full_v2(epochs,ARRAY[]::text[],population,100000) x;
    PERFORM kaname._authority_role_gen1_hold_epochs_v1(actor,req,runtime,login,final);
    SELECT x.decision_at INTO STRICT final
      FROM kaname._authority_role_gen1_refresh_v1(actor,req,runtime,login,100000) x;
    program:=kaname._authority_role_gen1_final_effects_v1(actor,req,runtime,login,final);
    IF program->'ordinals' IS DISTINCT FROM '[1]' OR
        kaname._authority_sequence_store_v3()->'selected' IS DISTINCT FROM 'null'::jsonb THEN
        RAISE EXCEPTION 'Gen1 role final selection differs from exact ordinary effect';
    END IF;
    IF apply_role THEN
        PERFORM kaname._authority_role_gen1_apply_v1(actor,req,runtime,login,final);
    END IF;
    RETURN program;
END;
$test$;
REVOKE ALL ON FUNCTION role_gen1_probe.held`+args+` FROM PUBLIC;
GRANT EXECUTE ON FUNCTION role_gen1_probe.held`+args+` TO `+pgx.Identifier{login}.Sanitize())
	require.NoError(t, err)
	for _, fn := range []string{
		"_authority_role_gen1_prepare_v1(jsonb,jsonb,jsonb,text,text,text,jsonb,oid,text)",
		"_authority_role_gen1_hold_row_v1(jsonb,jsonb,jsonb,jsonb,jsonb,oid,text)",
		"_authority_role_gen1_hold_epochs_v1(jsonb,jsonb,oid,text,timestamptz)",
		"_authority_role_gen1_outputs_v1(jsonb,jsonb,text,jsonb,jsonb)",
		"_authority_role_gen1_effects_v1(jsonb,jsonb,oid,text,text,integer,integer)",
		"_authority_role_gen1_tuple_census_v1(boolean,integer,integer,jsonb,jsonb,oid,text)",
		"_authority_role_gen1_final_row_v1(jsonb,jsonb,oid,text,timestamptz)",
		"_authority_role_gen1_held_row_v1(jsonb,jsonb,oid,text,timestamptz)",
		"_authority_role_gen1_final_effects_v1(jsonb,jsonb,oid,text,timestamptz)",
		"_authority_role_gen1_table_prewait_v1()",
		"_authority_role_gen1_projection_v1(jsonb,jsonb,jsonb,jsonb,integer)",
		"_authority_role_gen1_projection_rows_v1(text,oid,integer)",
		"_authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)",
	} {
		var closed bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT NOT has_function_privilege($1,$3,'EXECUTE')
			AND NOT has_function_privilege($2,$3,'EXECUTE')`, r.role, login, "kaname."+fn).Scan(&closed))
		require.True(t, closed)
	}
}

const roleGen1ProbeAuditID = "evt_0000000000000000000001"

type roleGen1ProbeCommand struct {
	request, physical, scope, population, epochs, bindingEpochs json.RawMessage
}

func captureRoleGen1Probe(t *testing.T, r protocolRig, old domain.Role, createID, project string) roleGen1ProbeCommand {
	t.Helper()
	var c roleGen1ProbeCommand
	var name, id, acct, version string
	var mask []string
	create := createID != ""
	if create {
		name, id, mask = "role_gen1_"+createID, createID, []string{}
	} else {
		name, id, acct, mask = string(old.Name), string(old.ID), string(old.AccountID), []string{"labels"}
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT xmin::text,jsonb_build_array(xmin::text,ctid::text,to_jsonb(t))
			FROM ONLY kaname.roles t WHERE id=$1`, id).Scan(&version, &c.physical))
	}
	role := map[string]any{"id": id, "name": name, "account_id": acct, "project_id": project, "description": "",
		"rules": []any{}, "permissions": []string{}, "labels": map[string]string{"project": "review"}}
	if create {
		role["rules"] = []map[string]any{{"module": "iam", "resources": []string{"group"}, "verbs": []string{"get"}}}
		role["permissions"] = []string{"iam.group.*.get"}
	}
	req, err := json.Marshal(map[string]any{"create": create, "rules": create, "retier": false, "role": role, "mask": mask, "version": version})
	require.NoError(t, err)
	c.request = req
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT kaname._authority_role_gen1_scope_v1($1::jsonb->'role',false),
		jsonb_build_object('generation',p.generation,'count',p.row_count,'revision',p.revision_sum),kaname.authority_policy_epoch_read(ARRAY['*']),kaname.authority_binding_epoch_read(NULL::text[])
		FROM kaname.authority_policy_population_read(100000) p`, req).Scan(&c.scope, &c.population, &c.epochs, &c.bindingEpochs))
	return c
}

type roleGen1ProbeResult struct {
	Row     json.RawMessage `json:"row"`
	Outputs struct {
		Audit     *struct{ ID string } `json:"audit_row"`
		Reconcile *struct{ ID int64 }  `json:"reconcile_row"`
	} `json:"outputs"`
}

func runRoleGen1RowProbe(ctx context.Context, tx pgx.Tx, r protocolRig, c roleGen1ProbeCommand, auditID string, apply bool, gate *int64) (roleGen1ProbeResult, error) {
	var result roleGen1ProbeResult
	var program json.RawMessage
	id := r.bundle.Identity()
	err := tx.QueryRow(ctx, `SELECT role_gen1_probe.held('{"type":"user","id":"usr_role_test"}',
		$1::jsonb,$2::jsonb,$3::jsonb,$4,$5,$6,$7::jsonb,$8::jsonb,$9::jsonb,$10::text::regrole::oid,$10::text,$11,$12,$13)`,
		c.request, c.physical, c.scope, id.ModelID, id.CatalogID, id.ProjectorVersion, c.population, c.epochs, c.bindingEpochs,
		r.role, auditID, apply, gate).Scan(&program)
	if err != nil {
		return result, err
	}
	err = json.Unmarshal(program, &result)
	return result, err
}

func beginRoleGen1Probe(t *testing.T, ctx context.Context, pool *pgxpool.Pool) pgx.Tx {
	t.Helper()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	return tx
}

func TestRoleGen1EnrolledRowReservation(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	prj := kac127SeedProject(t, r.ctx, r.admin, r.a, "gen1-role")
	old := seedCustomRole(t, r.ctx, owner, domain.AccountID(r.a), "role_gen1_old")
	pool, login, _ := roleActorFiniteLogin(t, r)
	installRoleGen1RowProbe(t, r, login)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	run := func(t *testing.T, c roleGen1ProbeCommand) (json.RawMessage, error) {
		t.Helper()
		tx := beginRoleGen1Probe(t, r.ctx, pool)
		defer func() { _ = tx.Rollback(r.ctx) }()
		result, err := runRoleGen1RowProbe(r.ctx, tx, r, c, roleGen1ProbeAuditID, false, nil)
		return result.Row, err
	}
	for _, phase := range []string{"prepared", "active"} {
		if phase == "active" {
			require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		}
		t.Run(phase, func(t *testing.T) {
			for _, create := range []bool{true, false} {
				var createID, project string
				if create {
					createID, project = "rol_gen1_new--------", prj
				}
				c := captureRoleGen1Probe(t, r, old, createID, project)
				b, err := run(t, c)
				require.NoError(t, err)
				var row struct {
					Old   json.RawMessage `json:"old"`
					New   map[string]any  `json:"new"`
					Scope json.RawMessage `json:"scope"`
				}
				require.NoError(t, json.Unmarshal(b, &row))
				require.JSONEq(t, string(c.scope), string(row.Scope))
				require.Equal(t, map[string]any{"project": "review"}, row.New["labels"])
				if create {
					require.Equal(t, "null", string(row.Old))
					require.Equal(t, prj, row.New["project_id"])
					require.Nil(t, row.New["account_id"])
					mismatch := c
					var forged map[string]json.RawMessage
					require.NoError(t, json.Unmarshal(c.request, &forged))
					var changed map[string]any
					require.NoError(t, json.Unmarshal(forged["role"], &changed))
					changed["permissions"] = []string{"iam.group.*.delete"}
					forged["role"], err = json.Marshal(changed)
					require.NoError(t, err)
					mismatch.request, err = json.Marshal(forged)
					require.NoError(t, err)
					_, err = run(t, mismatch)
					var mismatchErr *pgconn.PgError
					require.ErrorAs(t, err, &mismatchErr)
					require.Equal(t, "42501", mismatchErr.Code)
					require.Contains(t, mismatchErr.Message, "stored permissions differ")
				} else {
					require.Equal(t, string(old.Name), row.New["name"])
					require.Equal(t, string(old.AccountID), row.New["account_id"])
					unchanged := c
					var request map[string]json.RawMessage
					require.NoError(t, json.Unmarshal(c.request, &request))
					var sameRole map[string]any
					require.NoError(t, json.Unmarshal(request["role"], &sameRole))
					sameRole["labels"] = old.Labels
					if old.Labels == nil {
						sameRole["labels"] = map[string]string{}
					}
					request["role"], err = json.Marshal(sameRole)
					require.NoError(t, err)
					unchanged.request, err = json.Marshal(request)
					require.NoError(t, err)
					_, err = run(t, unchanged)
					require.NoError(t, err)
					stale := c
					var staleRequest map[string]any
					require.NoError(t, json.Unmarshal(stale.request, &staleRequest))
					staleRequest["version"] = "0"
					stale.request, err = json.Marshal(staleRequest)
					require.NoError(t, err)
					_, err = run(t, stale)
					var casErr *pgconn.PgError
					require.ErrorAs(t, err, &casErr)
					require.Equal(t, "P0001", casErr.Code)
					require.Equal(t, "role_gen1_stale_version", casErr.ConstraintName)
				}
				stale := c
				stale.bindingEpochs = json.RawMessage(`{}`)
				_, err = run(t, stale)
				var bindingErr *pgconn.PgError
				require.ErrorAs(t, err, &bindingErr)
				require.Equal(t, "40001", bindingErr.Code)
				c.scope = json.RawMessage(`{"account":null,"project":null}`)
				_, err = run(t, c)
				var pgErr *pgconn.PgError
				require.ErrorAs(t, err, &pgErr)
				require.Equal(t, "40001", pgErr.Code)
			}
		})
	}
}

// Discover and bound both Role RPCs on the independently enrolled RR seat.
// The account pointer from Create also needs the ancestor/issuer population.
func TestRoleGen1EnrolledDiscovery(t *testing.T) {
	world := delegationUCFixture(t)
	r := world.r
	admin := lifecycleOwner(r)
	actorID := groupCreationOwner(t, r, admin)
	old := roleFinalCreate(t, world, nil, "role_gen1_discovery")
	var version string
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT xmin::text FROM ONLY kaname.roles WHERE id=$1", old.ID).Scan(&version))
	pool, _, _ := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(pool, nil)
	var runtime uint32
	require.NoError(t, r.runtime.QueryRow(r.ctx, "SELECT current_user::regrole::oid").Scan(&runtime))
	ctx := declarerCtx(r.ctx, actorID)
	actor := grantpolicy.Actor(ctx)
	for _, phase := range []string{"prepared", "active"} {
		if phase == "active" {
			require.NoError(t, admin.ActivateAuthorityBundle(r.ctx, r.bundle))
		}
		t.Run(phase, func(t *testing.T) {
			for _, create := range []bool{true, false} {
				req := kaname.RoleMutationRequest{Role: old, Update: !create, Create: create, Rules: create}
				if create {
					req.Role.ID = "rol_gen1_discovery_n"
					req.Role.Name = "role_gen1_discovery_new"
				} else {
					req.Role.Description = "discovered metadata"
					req.ExpectedVersion = version
					req.UpdateMask = []string{"description"}
				}
				rr, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
				require.NoError(t, err)
				probe, err := kanamepg.ProbeRoleGen1Discovery(ctx, rr, seat, r.bundle, runtime, r.role, req, actor)
				require.NoError(t, rr.Rollback(ctx))
				require.NoError(t, err)
				require.True(t, probe.Global)
				require.True(t, probe.Actor)
				require.Equal(t, create, probe.Ancestors)
				require.Equal(t, create, len(probe.Physical) == 0)
				var expected json.RawMessage
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT kaname._authority_role_gen1_scope_v1(
                    jsonb_build_object('account_id',$1::text,'project_id',''),false)`, r.a).Scan(&expected))
				require.JSONEq(t, string(expected), string(probe.Scope))
			}
		})
	}
}

func TestRoleGen1EnrolledMethodTierGrantAtFinalClock(t *testing.T) {
	world := delegationUCFixture(t)
	r := world.r
	owner := lifecycleOwner(r)
	groupCreationOwner(t, r, owner)
	old := roleFinalCreate(t, world, nil, "role_gen1_method_target")
	sevenCRUDSystemRelation(t, r, world.member, "account", r.a, "editor")
	rule := domain.Rule{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}
	groupLifecycleBinding(t, r, r.a, world.member, "role_gen1_method_content", rule)
	pool, login, _ := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(pool, nil)
	var runtime uint32
	require.NoError(t, r.runtime.QueryRow(r.ctx, "SELECT current_user::regrole::oid").Scan(&runtime))
	var version string
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT xmin::text FROM ONLY kaname.roles WHERE id=$1", old.ID).Scan(&version))
	grantRoleGen1Probe(t, r, login, false)
	next := domain.Role{ID: "rol_gen1_new_review-", AccountID: domain.AccountID(r.a), Name: "role_gen1_review", Rules: domain.Rules{rule}}
	create := kaname.RoleMutationRequest{Role: next, Create: true, Rules: true}
	old.Description = "reviewed"
	update := kaname.RoleMutationRequest{Role: old, Update: true, UpdateMask: []string{"description"}, ExpectedVersion: version}
	rulesUpdate := update
	rulesUpdate.Role.Rules = domain.Rules{rule}
	rulesUpdate.Rules = true
	rulesUpdate.UpdateMask = []string{"rules"}

	bind := create
	bind.Role.Rules = domain.Rules{{Module: "iam", Resources: []string{"role"}, Verbs: []string{"bind"}, ResourceNames: []string{string(old.ID)}}}
	for _, phase := range []string{"prepared", "active"} {
		if phase == "active" {
			require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		}
		t.Run(phase, func(t *testing.T) {
			for _, req := range []kaname.RoleMutationRequest{create, update, rulesUpdate, bind} {
				at, err := kanamepg.ProbeRoleGen1GrantDecision(declarerCtx(r.ctx, world.owner), seat, r.bundle, runtime, r.role, req)
				require.NoError(t, err)
				require.False(t, at.IsZero())
			}
			at, err := kanamepg.ProbeRoleGen1GrantDecision(declarerCtx(r.ctx, world.member), seat, r.bundle, runtime, r.role, create)
			require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
			require.True(t, at.IsZero())
			var count int
			require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT count(*) FROM ONLY kaname.roles WHERE id=$1", next.ID).Scan(&count))
			require.Zero(t, count)
		})
	}
}

func grantRoleGen1Probe(t *testing.T, r protocolRig, login string, apply bool) {
	t.Helper()
	functions := []string{
		"kaname._authority_role_gen1_fence_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,text,text,text,oid,text,text,integer,integer,jsonb)",
		"kaname._authority_role_gen1_decision_clock_v1(jsonb,jsonb,oid,text,timestamptz,integer)",
	}
	if apply {
		functions = append(functions, "kaname._authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)")
	}
	for _, fn := range functions {
		var open bool
		require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT has_function_privilege($1,$2,'EXECUTE')", login, fn).Scan(&open))
		require.False(t, open)
		_, err := r.admin.Exec(r.ctx, "GRANT EXECUTE ON FUNCTION "+fn+" TO "+pgx.Identifier{login}.Sanitize())
		require.NoError(t, err)
	}
}

func TestRoleGen1EnrolledAtomicCreateUpdate(t *testing.T) {
	world := delegationUCFixture(t)
	r := world.r
	owner := lifecycleOwner(r)
	groupCreationOwner(t, r, owner)
	pool, login, _ := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(pool, nil)
	var runtime uint32
	require.NoError(t, r.runtime.QueryRow(r.ctx, "SELECT current_user::regrole::oid").Scan(&runtime))
	grantRoleGen1Probe(t, r, login, true)
	ctx := declarerCtx(r.ctx, world.owner)
	for _, phase := range []string{"prepared", "active"} {
		if phase == "active" {
			require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		}
		t.Run(phase, func(t *testing.T) {
			id := domain.RoleID("rol_gen1_atomic_" + phase)
			role := domain.Role{ID: id, AccountID: domain.AccountID(r.a), Name: domain.RoleName("gen1_atomic_" + phase),
				Rules: domain.Rules{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}}}
			create := kaname.RoleMutationRequest{Role: role, Create: true, Rules: true}
			check := func(auditCount, reconcileCount, structuralCount int) {
				t.Helper()
				var audits, reconciles, pointers, facts int
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT
				  (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_payload->>'resource_id'=$1),
				  (SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.role' AND object_id=$1),
				  (SELECT count(*) FROM ONLY kaname.fga_outbox WHERE event_type='fga.tuple.write' AND payload->>'object'='iam_role:'||$1 AND payload->>'relation'='account' AND payload->>'user'='account:'||$2),
				  (SELECT count(*) FROM ONLY kaname.relation_fact WHERE (object_type,object_id,relation,subject)=('iam_role',$1,'account','account:'||$2))`,
					string(id), r.a).Scan(&audits, &reconciles, &pointers, &facts))
				require.Equal(t, []int{auditCount, reconcileCount, structuralCount, structuralCount}, []int{audits, reconciles, pointers, facts})
			}
			version := func() string {
				t.Helper()
				var value string
				require.NoError(t, r.admin.QueryRow(ctx, "SELECT xmin::text FROM ONLY kaname.roles WHERE id=$1", id).Scan(&value))
				return value
			}
			verbs := func(want string) {
				t.Helper()
				var got, refs []string
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT
				 ARRAY(SELECT object_type||':'||verb FROM ONLY kaname.role_verb WHERE role_id=$1 ORDER BY object_type, verb),
				 ARRAY(SELECT verb FROM ONLY kaname.role_rule_ref WHERE role_id=$1 AND module='iam' AND resource='group' ORDER BY verb)`, id).Scan(&got, &refs))
				require.Equal(t, []string{"iam.group:" + want}, got)
				require.Equal(t, []string{want}, refs)
			}
			reconcileSequence := func() int64 {
				t.Helper()
				var state int64
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT last_value FROM kaname.resource_reconcile_outbox_id_seq`).Scan(&state))
				return state
			}
			_, err := kanamepg.ProbeRoleGen1Apply(declarerCtx(r.ctx, world.member), seat, r.bundle, runtime, r.role, create)
			require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
			check(0, 0, 0)
			before := reconcileSequence()
			created, err := kanamepg.ProbeRoleGen1Apply(ctx, seat, r.bundle, runtime, r.role, create)
			require.NoError(t, err)
			require.Equal(t, id, created.ID)
			check(1, 1, 1)
			require.Equal(t, before+2, reconcileSequence())
			verbs("get")
			changed := func(fields string) {
				t.Helper()
				var actual string
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT (event_payload->'changed_fields')::text
					FROM ONLY kaname.audit_outbox WHERE event_payload->>'resource_id'=$1 AND event_type='iam.role.updated'
					ORDER BY created_at DESC LIMIT 1`, id).Scan(&actual))
				require.JSONEq(t, fields, actual)
			}
			before = reconcileSequence()
			update := kaname.RoleMutationRequest{Role: created, Update: true, UpdateMask: []string{"description"}, ExpectedVersion: version()}
			update.Role.Description = "verified"
			described, err := kanamepg.ProbeRoleGen1Apply(ctx, seat, r.bundle, runtime, r.role, update)
			require.NoError(t, err)
			require.Equal(t, update.Role.Description, described.Description)
			changed(`["description"]`)
			check(2, 1, 1)
			require.Equal(t, before+1, reconcileSequence())

			before = reconcileSequence()
			update = kaname.RoleMutationRequest{Role: described, Update: true, UpdateMask: []string{"labels"}, ExpectedVersion: version()}
			update.Role.Labels = domain.Labels{"stage": domain.LabelVal(phase)}
			updated, err := kanamepg.ProbeRoleGen1Apply(ctx, seat, r.bundle, runtime, r.role, update)
			require.NoError(t, err)
			require.Equal(t, update.Role.Labels, updated.Labels)
			changed(`["labels"]`)
			check(3, 2, 1)
			require.Equal(t, before+2, reconcileSequence())
			_, err = kanamepg.ProbeRoleGen1Apply(ctx, seat, r.bundle, runtime, r.role, update)
			require.ErrorIs(t, err, iamerr.ErrFailedPrecondition)
			check(3, 2, 1)

			before = reconcileSequence()
			update = kaname.RoleMutationRequest{Role: updated, Rules: true, Update: true, UpdateMask: []string{"rules"}, ExpectedVersion: version()}
			update.Role.Rules = domain.Rules{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"list"}}}
			edited, err := kanamepg.ProbeRoleGen1Apply(ctx, seat, r.bundle, runtime, r.role, update)
			require.NoError(t, err)
			require.Equal(t, update.Role.Rules, edited.Rules)
			verbs("list")
			changed(`["rules"]`)
			check(4, 2, 1)
			require.Equal(t, before+1, reconcileSequence())

			before = reconcileSequence()
			update.Role = edited
			update.ExpectedVersion = version()
			edited, err = kanamepg.ProbeRoleGen1Apply(ctx, seat, r.bundle, runtime, r.role, update)
			require.NoError(t, err)
			require.Equal(t, update.Role.Rules, edited.Rules)
			verbs("list")
			changed(`["rules"]`)
			check(5, 2, 1)
			require.Equal(t, before+1, reconcileSequence())

			before = reconcileSequence()
			unchanged := kaname.RoleMutationRequest{Role: edited, Update: true, UpdateMask: []string{"labels"}, ExpectedVersion: version()}
			noOp, err := kanamepg.ProbeRoleGen1Apply(ctx, seat, r.bundle, runtime, r.role, unchanged)
			require.NoError(t, err)
			require.Equal(t, edited.Labels, noOp.Labels)
			check(5, 2, 1)
			require.Equal(t, before+1, reconcileSequence())
			// Simulate legacy bindings pending their first tuple reconciliation.
			// Use the signed fixture participant in both phases. The expired
			// binding has a valid lifetime entirely before the decision clock.
			seed, err := r.admin.Begin(ctx)
			require.NoError(t, err)
			pendingID := "acb_gen1_live_" + phase
			expiredID := "acb_gen1_expired_" + phase
			intent := kaname.AuthorityWriteIntent{
				Kind: kaname.AuthorityBinding, Bundle: r.bundle,
				Plan: kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal},
			}
			require.NoError(t, policyFixtureApply(ctx, seed, intent, bindingset.With(`INSERT INTO kaname.access_bindings
 (id,subject_type,subject_id,role_id,resource_type,resource_id,scope,status,created_at,expires_at)
 VALUES ($1,'user',$2,$3,'account',$4,$5,'PENDING',transaction_timestamp(),NULL),
        ($6,'user',$7,$3,'account',$4,$5,'ACTIVE',transaction_timestamp()-interval '2 hours',transaction_timestamp()-interval '1 hour')`),
				pendingID, world.member, id, r.a, domain.ScopeAccount, expiredID, world.owner))
			// The real role tuple builder repairs both ledgers and promotes the
			// unexpired binding's capability version at the final decision clock.
			update.Role = edited
			update.Role.Rules = role.Rules
			update.ExpectedVersion = version()
			update.Tuples = bindingapp.NewRoleTupleReconciler()
			_, err = kanamepg.ProbeRoleGen1Apply(ctx, seat, r.bundle, runtime, r.role, update)
			require.NoError(t, err)
			verbs("get")
			check(6, 2, 1)
			for bindingID, capability := range map[string]int{pendingID: 1, expiredID: 0} {
				var ledger, fga, fact, got int
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT
				   (SELECT count(*) FROM ONLY kaname.access_binding_emitted_tuples WHERE binding_id=$1 AND source='binding' AND relation='account' AND object='iam_access_binding:'||$1 AND fga_user='account:'||$2),
				   (SELECT count(*) FROM ONLY kaname.fga_outbox WHERE event_type='fga.tuple.write' AND payload->>'object'='iam_access_binding:'||$1 AND payload->>'user'='account:'||$2),
				   (SELECT count(*) FROM ONLY kaname.relation_fact WHERE (object_type,object_id,relation,subject)=('iam_access_binding',$1,'account','account:'||$2)),
				   (SELECT grant_capability_version FROM ONLY kaname.access_bindings WHERE id=$1)`, bindingID, r.a).Scan(&ledger, &fga, &fact, &got))
				require.Equal(t, []int{1, 1, 1, capability}, []int{ledger, fga, fact, got})
			}
		})
	}
}
