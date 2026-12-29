// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

const targetProjectCaptureSQL = `SELECT logical_rows,logical_reads
FROM kaname.authority_binding_stage_capture_target_project_v1($1::jsonb,$2::text[],$3::jsonb,$4,$5)`

type targetProjectSQLCoordinate struct {
	Type     string          `json:"type"`
	ID       string          `json:"id"`
	Desired  json.RawMessage `json:"desired"`
	Commands json.RawMessage `json:"commands"`
}

type targetProjectSQLSource struct {
	Kind       int      `json:"kind"`
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	Projection string   `json:"projection"`
	States     []string `json:"states"`
}

type targetProjectSQLProposal struct {
	Binding     string                       `json:"binding"`
	Converge    bool                         `json:"converge"`
	Sources     []targetProjectSQLSource     `json:"sources"`
	Coordinates []targetProjectSQLCoordinate `json:"coordinates"`
}

type targetProjectSQLFixture struct {
	account, project, issuer string
	recipients               []string
	foreignProject           string
}

func seedTargetProjectSQLFixture(t *testing.T, r protocolRig) targetProjectSQLFixture {
	t.Helper()
	var fixture targetProjectSQLFixture
	fixture.issuer, fixture.account = kac127SeedUserAndAccount(t, r.ctx, r.admin, "point-owner")
	fixture.project = kac127SeedProject(t, r.ctx, r.admin, fixture.account, "point-own")
	for i := range 13 {
		suffix := fmt.Sprintf("point-%02d", i)
		user, account := kac127SeedUserAndAccount(t, r.ctx, r.admin, suffix)
		fixture.foreignProject = kac127SeedProject(t, r.ctx, r.admin, account, suffix)
		fixture.recipients = append(fixture.recipients, user)
		_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.memberships(id,user_id,account_id,state)
			VALUES(kaname.membership_mirror_id($1,$2),$1,$2,'ACTIVE')`, user, fixture.account)
		require.NoError(t, err)
	}
	var accounts, projects, activeMembers int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT
		(SELECT count(*) FROM ONLY kaname.accounts),
		(SELECT count(*) FROM ONLY kaname.projects),
		(SELECT count(DISTINCT m.user_id) FROM ONLY kaname.memberships m JOIN ONLY kaname.users u ON u.id=m.user_id
		 WHERE m.account_id=$1 AND m.user_id=ANY($2::text[]) AND m.state='ACTIVE' AND u.invite_status='ACTIVE')`,
		fixture.account, fixture.recipients).Scan(&accounts, &projects, &activeMembers))
	require.Equal(t, 17, accounts)
	require.Equal(t, 14, projects)
	require.Equal(t, 13, activeMembers)
	return fixture
}

func (f targetProjectSQLFixture) bind(t *testing.T, r protocolRig, subject, arm string) domain.AccessBindingID {
	t.Helper()
	rule := domain.Rule{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}}
	if arm == "names" {
		rule.ResourceNames = []string{f.project}
	}
	return f.bindRule(t, r, subject, arm, rule)
}

func (f targetProjectSQLFixture) bindRule(t *testing.T, r protocolRig, subject, label string, definitions ...domain.Rule) domain.AccessBindingID {
	t.Helper()
	rules := domain.Rules(definitions)
	permissions, err := domain.CompileRules(rules)
	require.NoError(t, err)
	w, err := lifecycleOwner(r).Writer(r.ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(context.WithoutCancel(r.ctx)) }()
	role, err := w.RolesW().Insert(r.ctx, domain.Role{
		ID: domain.RoleID(ids.NewID(domain.PrefixRole)), AccountID: domain.AccountID(f.account),
		Name: domain.RoleName("point_sql_" + label), Rules: rules, Permissions: permissions,
	})
	require.NoError(t, err)
	projection, err := r.bundle.Projection(role)
	require.NoError(t, err)
	require.NoError(t, w.RolesW().ReplaceRuleSelectors(r.ctx, role.ID, projection.Selectors))
	require.NoError(t, w.RolesW().ReplaceRoleVerbs(r.ctx, role.ID, projection.Verbs))
	binding, err := bindingset.Insert(r.ctx, w.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)), RoleID: role.ID,
		ResourceType: "account", ResourceID: f.account, Scope: domain.ScopeAccount,
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(subject),
		Status: domain.AccessBindingStatusActive, GrantedByUserID: domain.UserID(f.issuer),
		Target: domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.project", ID: f.project}}},
	})
	require.NoError(t, err)
	require.NoError(t, w.Commit(r.ctx))
	return binding.ID
}

// Read the full proposal at the normal capture entry on 212. The test probe
// leaves the binding unchanged and verifies the ordinary reservation by rollback.
func readTargetProjectControl(t *testing.T, r protocolRig, binding domain.AccessBindingID) pgx.TraceQueryStartData {
	t.Helper()
	var control pgx.TraceQueryStartData
	trace := &bindingAccountCertificateTrace{probe: func(_ *pgx.Conn, q pgx.TraceQueryStartData) {
		require.Empty(t, control.SQL)
		control = q
	}}
	cfg := r.runtime.Config()
	cfg.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
	require.NoError(t, err)
	defer pool.Close()
	cost := kanamepg.ProbeBindingCapturedBudgetForTest(t, r.ctx, kanamepg.New(pool, nil), r.bundle, binding)
	require.Equal(t, 31, cost.Coordinates)
	require.NotEmpty(t, control.SQL)
	return control
}

// Independently enumerate the stock tables in the same RR snapshot as the
// SQL comparison. Every omitted coordinate must have empty desired and diff.
func targetProjectProposal(t *testing.T, r protocolRig, tx pgx.Tx, control pgx.TraceQueryStartData,
	f targetProjectSQLFixture, subject string) targetProjectSQLProposal {
	t.Helper()
	var full targetProjectSQLProposal
	require.NoError(t, json.Unmarshal(control.Args[0].([]byte), &full))
	rows, err := tx.Query(r.ctx, `SELECT 'iam.account',id FROM ONLY kaname.accounts
		UNION ALL SELECT 'iam.project',id FROM ONLY kaname.projects`)
	require.NoError(t, err)
	defer rows.Close()
	var known [][2]string
	for rows.Next() {
		var pair [2]string
		require.NoError(t, rows.Scan(&pair[0], &pair[1]))
		known = append(known, pair)
	}
	require.NoError(t, rows.Err())
	require.Len(t, known, 31)

	point := targetProjectSQLProposal{Binding: full.Binding, Converge: full.Converge}
	wanted := [][2]string{{"iam.account", f.account}, {"iam.project", f.project}}
	var fullKeys, pointKeys [][2]string
	for _, coordinate := range full.Coordinates {
		pair := [2]string{coordinate.Type, coordinate.ID}
		fullKeys = append(fullKeys, pair)
		if slices.Contains(wanted, pair) {
			point.Coordinates = append(point.Coordinates, coordinate)
			pointKeys = append(pointKeys, pair)
		} else {
			require.JSONEq(t, "[]", string(coordinate.Desired))
			require.JSONEq(t, "[]", string(coordinate.Commands))
		}
	}
	require.ElementsMatch(t, known, fullKeys)
	require.ElementsMatch(t, wanted, pointKeys)
	for _, source := range full.Sources {
		if source.Kind == 30 && (source.Type == "iam.account" || source.Type == "iam.project") &&
			!slices.Contains(wanted, [2]string{source.Type, source.ID}) {
			continue
		}
		if source.Kind == 1 && source.Type == "project" && source.ID != f.project {
			continue
		}
		point.Sources = append(point.Sources, source)
	}
	const userStates = `SELECT ARRAY(SELECT jsonb_build_array(r.xmin::text,r.ctid::text,to_jsonb(r))::text
		FROM ONLY kaname.users r WHERE r.id=$1)`
	const membershipStates = `SELECT ARRAY(SELECT jsonb_build_array(r.xmin::text,r.ctid::text,to_jsonb(r))::text
		FROM ONLY kaname.memberships r WHERE r.user_id=$1)`
	for _, dependency := range []struct {
		kind  int
		id    string
		query string
	}{{30, subject, userStates}, {30, f.issuer, userStates}, {31, subject, membershipStates}} {
		source := targetProjectSQLSource{Kind: dependency.kind, Type: "iam.user", ID: dependency.id}
		require.NoError(t, tx.QueryRow(r.ctx, dependency.query, dependency.id).Scan(&source.States))
		require.NotEmpty(t, source.States)
		slices.Sort(source.States)
		point.Sources = append(point.Sources, source)
	}
	return point
}

func requireTargetProjectSQLRefusal(t *testing.T, r protocolRig, tx pgx.Tx, proposal targetProjectSQLProposal, reason string) {
	t.Helper()
	encoded, err := json.Marshal(proposal)
	require.NoError(t, err)
	var epochs []byte
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT kaname.authority_binding_epoch_read(NULL::text[])`).Scan(&epochs))
	probe, err := tx.Begin(r.ctx)
	require.NoError(t, err)
	var rows, reads int
	err = probe.QueryRow(r.ctx, targetProjectCaptureSQL, encoded, nil, epochs, 100000, 4096).Scan(&rows, &reads)
	bindingVerificationSQLState(t, err, "42501")
	require.ErrorContains(t, err, reason)
	require.NoError(t, probe.Rollback(r.ctx))
	var absent bool
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT to_regclass('pg_temp.kaname_binding_sequence_snapshot') IS NULL`).Scan(&absent))
	require.True(t, absent)
}

func TestBindingTargetProjectSQLCapture(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	step, previous := historicalMigrationStage(t, "_binding_target_project.sql")
	require.EqualValues(t, 20261229001342, step.version)
	require.EqualValues(t, 20261228044338, previous)
	r := writerProtocolRig(t, step)
	invitationDeliveryGrantReadiness(t, r)
	base := context.WithoutCancel(r.ctx)
	f := seedTargetProjectSQLFixture(t, r)
	provider := historicalMigrationProvider(t, r, step)
	restoreStagedMigrationAtCleanup(t, provider, step.version)

	for index, arm := range []string{"anchor", "names"} {
		t.Run(arm, func(t *testing.T) {
			r := bindingFunctionalRequestRig(t, r, base)
			subject := f.recipients[index]
			binding := f.bind(t, r, subject, arm)
			var materialized int
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT
				(SELECT count(*) FROM ONLY kaname.access_binding_target_members WHERE binding_id=$1)+
				(SELECT count(*) FROM ONLY kaname.access_binding_emitted_tuples WHERE binding_id=$1 AND member_object_type<>'')`,
				binding).Scan(&materialized))
			require.Zero(t, materialized)

			passes := []string{"first", "steady"}
			if arm == "anchor" {
				passes = append(passes, "retained")
			}
			for _, pass := range passes {
				t.Run(pass, func(t *testing.T) {
					r := bindingFunctionalRequestRig(t, r, base)
					down, err := provider.Down(r.ctx)
					require.NoError(t, err)
					require.Equal(t, step.version, down.Source.Version)
					if pass == "steady" {
						require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, binding))
						require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, binding, "user:"+subject, "v_get", "project:"+f.project))
					}
					if pass == "retained" {
						insertTargetProjectHistory(t, r, string(binding), subject, f.project, "REJECTED")
						// The account coordinate has no member for this ledger row.
						targetProjectChangeOne(t, r, `INSERT INTO kaname.access_binding_emitted_tuples
							(binding_id,member_object_type,member_object_id,fga_user,relation,object,source)
							VALUES($1,'iam.account',$2,'user:'||$3::text,'v_get','account:'||$2::text,'member')`, binding, f.account, subject)
					}
					control := readTargetProjectControl(t, r, binding)
					up, err := provider.UpByOne(r.ctx)
					require.NoError(t, err)
					require.Equal(t, step.version, up.Source.Version)

					tx, err := r.runtime.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
					require.NoError(t, err)
					lifecycleRollback(t, tx)
					point := targetProjectProposal(t, r, tx, control, f, subject)
					encoded, err := json.Marshal(point)
					require.NoError(t, err)
					limits := verificationCost{rows: control.Args[3].(int), reads: control.Args[4].(int)}
					fullCost := probeVerificationCost(t, r, tx.Conn(), control, limits)
					pointQuery := pgx.TraceQueryStartData{SQL: targetProjectCaptureSQL, Args: slices.Clone(control.Args)}
					pointQuery.Args[0] = encoded
					pointCost := probeVerificationCost(t, r, tx.Conn(), pointQuery, limits)
					require.Less(t, pointCost.rows, fullCost.rows)
					require.Less(t, pointCost.reads, fullCost.reads)
					t.Logf("owner RR cost for 31 and 2 coordinates: rows %d and %d, reads %d and %d",
						fullCost.rows, pointCost.rows, fullCost.reads, pointCost.reads)

					wrong := point
					wrong.Coordinates = slices.Clone(point.Coordinates)
					for i := range wrong.Coordinates {
						if wrong.Coordinates[i].Type == "iam.project" {
							wrong.Coordinates[i].ID = f.foreignProject
						}
					}
					requireTargetProjectSQLRefusal(t, r, tx, wrong, "binding coordinate census incomplete")
					require.NoError(t, tx.Rollback(r.ctx))

					// Capture the production point program through the installed owner.
					// Compare with the full compiler's ordinary per-coordinate SQL reads.
					repo, trace := targetProjectBudgetRepository(t, r)
					cost := kanamepg.ProbeBindingCapturedBudgetForTest(t, r.ctx, repo, r.bundle, binding)
					require.Equal(t, 2, cost.Coordinates)
					require.Empty(t, trace.full)
					require.Len(t, trace.point, 1)
					require.Equal(t, pointCost.rows, trace.captureRows-cost.AfterRRRows)
					require.Equal(t, pointCost.reads, trace.captureReads-cost.AfterRRReads)
					var actual targetProjectSQLProposal
					require.NoError(t, json.Unmarshal(trace.point[0], &actual))
					require.ElementsMatch(t, point.Sources, actual.Sources)
					require.Len(t, actual.Coordinates, len(point.Coordinates))
					for i, want := range point.Coordinates {
						got := actual.Coordinates[i]
						require.Equal(t, want.Type, got.Type)
						require.Equal(t, want.ID, got.ID)
						require.JSONEq(t, string(want.Desired), string(got.Desired))
						require.JSONEq(t, string(want.Commands), string(got.Commands))
					}
					if arm == "anchor" && pass == "first" {
						checkRetainedTargetProjectSQLCoordinates(t, r, point, f, subject)
					}
				})
			}
		})
	}
}

func insertTargetProjectHistory(t *testing.T, r protocolRig, binding, subject, object, status string) (string, string, int) {
	t.Helper()
	const member = `INSERT INTO kaname.access_binding_target_members
		(binding_id,role_id,rule_fp,object_type,object_id,verification_status)
		SELECT id,role_id,'retained-target-project','iam.project',$2,$3 FROM ONLY kaname.access_bindings WHERE id=$1`
	const ledger = `INSERT INTO kaname.access_binding_emitted_tuples
		(binding_id,member_object_type,member_object_id,fga_user,relation,object,source)
		VALUES($1,'iam.project',$2,'user:'||$3::text,'v_get','project:'||$2::text,'member')`
	table, column, kind := "access_binding_target_members", "object_id", 10
	query, argument := member, status
	if status == "" {
		table, column, kind = "access_binding_emitted_tuples", "member_object_id", 11
		query, argument = ledger, subject
	}
	inserted, err := r.admin.Exec(r.ctx, query, binding, object, argument)
	require.NoError(t, err)
	require.EqualValues(t, 1, inserted.RowsAffected())
	return table, column, kind
}

func checkRetainedTargetProjectSQLCoordinates(t *testing.T, r protocolRig, point targetProjectSQLProposal,
	f targetProjectSQLFixture, subject string) {
	t.Helper()
	for _, tc := range []struct {
		name   string
		object string
		status string
	}{
		{name: "rejected", object: f.foreignProject, status: "REJECTED"},
		{name: "missing_object", object: ids.NewID(domain.PrefixProject), status: "ACTIVE"},
		{name: "ledger_without_member", object: f.foreignProject},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
			table, column, kind := insertTargetProjectHistory(t, r, point.Binding, subject, tc.object, tc.status)
			t.Cleanup(func() {
				_, err := r.admin.Exec(r.ctx, `DELETE FROM ONLY kaname.`+pgx.Identifier{table}.Sanitize()+
					` WHERE binding_id=$1 AND `+pgx.Identifier{column}.Sanitize()+`=$2`, point.Binding, tc.object)
				require.NoError(t, err)
			})
			tx, err := r.runtime.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
			require.NoError(t, err)
			lifecycleRollback(t, tx)
			changed := point
			changed.Sources = slices.Clone(point.Sources)
			for i := range changed.Sources {
				if changed.Sources[i].Kind != kind {
					continue
				}
				witness := `SELECT ARRAY(SELECT jsonb_build_array(r.xmin::text,r.ctid::text,to_jsonb(r))::text FROM ONLY kaname.` +
					pgx.Identifier{table}.Sanitize() + ` r WHERE r.binding_id=$1)`
				require.NoError(t, tx.QueryRow(r.ctx, witness, point.Binding).Scan(&changed.Sources[i].States))
				require.Len(t, changed.Sources[i].States, 1)
			}
			requireTargetProjectSQLRefusal(t, r, tx, changed, "target project binding has a retained coordinate")
			require.NoError(t, tx.Rollback(r.ctx))
		})
	}
}

func TestBindingTargetProjectSQLMigration(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	step, previous := historicalMigrationStage(t, "_binding_target_project.sql")
	r := writerProtocolRig(t, step)
	base := context.WithoutCancel(r.ctx)
	provider := historicalMigrationProvider(t, r, step)
	restoreStagedMigrationAtCleanup(t, provider, step.version)
	project := kac127SeedProject(t, r.ctx, r.admin, r.a, "point-mig")
	var pgMajor int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::integer / 10000`).Scan(&pgMajor))
	require.Equal(t, 16, pgMajor)

	predecessors := func(t *testing.T, r protocolRig) string {
		t.Helper()
		var catalog string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_agg(jsonb_build_array(
			p.oid,p.proowner,p.proacl,pg_get_functiondef(p.oid)) ORDER BY p.proname)::text
			FROM pg_proc p WHERE p.oid IN (
			  'kaname.authority_binding_stage_sequence_capture_v3(jsonb,text[],jsonb,integer,integer)'::regprocedure,
			  'kaname.authority_binding_stage_rebase_publication_v5(text,text[],jsonb,bigint,uuid,integer,integer)'::regprocedure)`).Scan(&catalog))
		require.NotEmpty(t, catalog)
		return catalog
	}
	original := predecessors(t, r)
	requireTargetProjectSQLCatalog(t, r, true)

	verify := func(t *testing.T, admit func(*testing.T, protocolRig, pgx.Tx)) {
		t.Helper()
		for _, direction := range []string{"down", "up"} {
			t.Run(direction, func(t *testing.T) {
				r := bindingFunctionalRequestRig(t, r, base)
				reader, err := r.runtime.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
				require.NoError(t, err)
				lifecycleRollback(t, reader)
				readDependency := func() string {
					t.Helper()
					var account string
					require.NoError(t, reader.QueryRow(r.ctx, `SELECT account_id FROM ONLY kaname.projects WHERE id=$1`, project).Scan(&account))
					return account
				}
				require.Equal(t, r.a, readDependency())

				writer, err := r.runtime.Begin(r.ctx)
				require.NoError(t, err)
				lifecycleRollback(t, writer)
				admit(t, r, writer)
				var admitted bool
				require.NoError(t, writer.QueryRow(r.ctx, `SELECT EXISTS (SELECT FROM pg_locks
				WHERE pid=pg_backend_pid() AND locktype='advisory' AND classid=1262569283 AND objid=0
				  AND objsubid=2 AND mode='ShareLock' AND granted)`).Scan(&admitted))
				require.True(t, admitted)

				current, next := previous, step.version
				transition := provider.UpByOne
				if direction == "down" {
					current, next = step.version, previous
					transition = provider.Down
				}
				_, err = transition(r.ctx)
				bindingVerificationSQLState(t, err, "55P03")
				version, err := provider.GetDBVersion(r.ctx)
				require.NoError(t, err)
				require.Equal(t, current, version)
				requireTargetProjectSQLCatalog(t, r, current == step.version)
				require.Equal(t, original, predecessors(t, r))

				require.NoError(t, writer.Commit(r.ctx))
				result, err := transition(r.ctx)
				require.NoError(t, err)
				require.Equal(t, step.version, result.Source.Version)
				version, err = provider.GetDBVersion(r.ctx)
				require.NoError(t, err)
				require.Equal(t, next, version)
				requireTargetProjectSQLCatalog(t, r, next == step.version)
				require.Equal(t, original, predecessors(t, r))
				require.Equal(t, r.a, readDependency())
				require.NoError(t, reader.Commit(r.ctx))
			})
		}
	}
	verify(t, func(t *testing.T, r protocolRig, writer pgx.Tx) {
		_, err := writer.Exec(r.ctx, `SELECT kaname.authority_reconcile_enter_v3()`)
		require.NoError(t, err)
	})
	t.Run("gen1", func(t *testing.T) {
		// Use the same admission statement as the CNPG transition. Bind the
		// account through pgx instead of the psql quoted-literal parameter.
		r := bindingFunctionalRequestRig(t, r, base)
		bundle, err := r.repo.LoadAuthorityBundle(r.ctx, r.bundle.ModelSource())
		require.NoError(t, err)
		require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, bundle))
		lifecycleState(t, r, "active", "strict")
		script, err := os.ReadFile("../../../../operator/test/kind/pg-target-project-writer.sql")
		require.NoError(t, err)
		statement := strings.ReplaceAll(string(script), ":'writer_account'", "$1")
		verify(t, func(t *testing.T, r protocolRig, writer pgx.Tx) {
			tag, err := writer.Exec(r.ctx, statement, r.a)
			require.NoError(t, err)
			require.EqualValues(t, 1, tag.RowsAffected())
			var held bool
			require.NoError(t, writer.QueryRow(r.ctx, `SELECT EXISTS (
				SELECT FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='advisory'
				AND classid=1262569281 AND objid=(hashtext($1)::bigint & 4294967295)::oid
				AND objsubid=2 AND mode='ExclusiveLock' AND granted)`, r.a).Scan(&held))
			require.True(t, held)
		})
		lifecycleState(t, bindingFunctionalRequestRig(t, r, base), "active", "strict")
	})
	repeated, err := provider.Up(t.Context())
	require.NoError(t, err)
	require.Empty(t, repeated)
}

func requireTargetProjectSQLCatalog(t *testing.T, r protocolRig, installed bool) {
	t.Helper()
	for _, routine := range []struct {
		signature, body, volatility string
		public                      bool
	}{
		{
			signature:  "kaname.authority_binding_stage_capture_target_project_v1(jsonb,text[],jsonb,integer,integer)",
			body:       "b8ef6ba9d79ca504774bd85b23776db7c749c166639526d3bad734d4c96d4efb",
			volatility: "v",
			public:     true,
		},
		{
			signature:  "kaname._authority_binding_stage_target_project_coordinates_v1(jsonb,jsonb,jsonb,integer)",
			body:       "4e0944994bf4fbfbfbcc7d7cb3473201d5ea5d22bddbe3fbaf2807e16ea5651b",
			volatility: "i",
		},
	} {
		var exists bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT to_regprocedure($1) IS NOT NULL`, routine.signature).Scan(&exists))
		require.Equal(t, installed, exists, routine.signature)
		if !exists {
			continue
		}
		var owner, definer, executable bool
		var body, volatility string
		var grants, unexpected int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT p.proowner=n.nspowner,p.prosecdef,
			has_function_privilege($2::name,p.oid,'EXECUTE'),encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.provolatile::text,
			(SELECT count(*) FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
			 WHERE a.grantee=0 AND a.grantor=p.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable),
			(SELECT count(*) FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
			FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE p.oid=to_regprocedure($1)`,
			routine.signature, r.role).Scan(&owner, &definer, &executable, &body, &volatility, &grants, &unexpected))
		require.True(t, owner)
		require.Equal(t, routine.public, definer)
		require.Equal(t, routine.public, executable)
		require.Equal(t, routine.body, body)
		require.Equal(t, routine.volatility, volatility)
		if routine.public {
			require.Equal(t, 1, grants)
		} else {
			require.Zero(t, grants)
		}
		require.Equal(t, grants, unexpected)
	}
}

func TestBindingTargetProjectEmptyCensus(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	r := writerProtocolRig(t)
	invitationDeliveryGrantReadiness(t, r)
	f := seedTargetProjectSQLFixture(t, r)
	targetProjectPublishStructure(t, r, f, "")
	subject := f.recipients[0]
	const module = "iam"
	name := domain.RoleName("iam.point_retirement")
	rules := domain.Rules{{Module: module, Resources: []string{"project"}, Verbs: []string{"get"}}}
	projection, err := rolePolicyCatalog(t, r).Facts().ProjectGrantRules(rules, domain.PolicyOfRole(true, module))
	require.NoError(t, err)
	owner := lifecycleOwner(r)
	w, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	role, created, err := w.RolesW().UpsertSystemRole(r.ctx, domain.Role{
		ID: domain.SystemRoleID(name), Name: name, ClusterID: domain.ClusterSingletonID,
		OwnerModule: module, Rules: rules, Permissions: projection.Permissions,
	})
	require.NoError(t, err)
	require.True(t, created)
	require.NoError(t, w.RolesW().ReplaceRuleSelectors(r.ctx, role.ID, projection.Selectors))
	require.NoError(t, w.RolesW().ReplaceRoleVerbs(r.ctx, role.ID, projection.Verbs))
	binding, err := bindingset.Insert(r.ctx, w.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)), RoleID: role.ID,
		ResourceType: "account", ResourceID: f.account, Scope: domain.ScopeAccount,
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(subject),
		Status: domain.AccessBindingStatusActive, GrantedByUserID: domain.UserID(f.issuer),
		Target: domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.project", ID: f.project}}},
	})
	require.NoError(t, err)
	require.NoError(t, w.Commit(r.ctx))
	queue, claim := claimVerificationTarget(t, r, binding.ID)
	// The grant remains active. The retired role removes all selectors before
	// the first sweep, so neither a selected nor a retained member exists.
	retire, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(retire)
	removed, err := retire.RolesW().RetireRole(r.ctx, role.ID, module, "empty project census", f.issuer)
	require.NoError(t, err)
	require.True(t, removed.Marked)
	require.Zero(t, removed.RemovedTargetMembers)
	require.NoError(t, retire.Commit(r.ctx))
	claim.Observation = &seed.BindingObservation{}
	trace := &targetProjectTrace{}
	engine := bindingStageEngine(t, r, trace)
	require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), binding.ID))
	require.Empty(t, trace.point)
	require.Len(t, trace.full, 1)
	verificationFinishClaim(t, r, queue, claim)
	var attempts []seed.BindingAttemptTiming
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT attempts FROM ONLY kaname.binding_reconcile_observation
		WHERE binding_id=$1 AND generation=$2 AND outcome='converged'`, binding.ID, claim.Generation).Scan(&attempts))
	require.Len(t, attempts, 1)
	require.Equal(t, "scoped_v1", attempts[0].ProjectCensus)
	require.Equal(t, new(0), attempts[0].ProjectCoordinates)
	requireTargetProjectWindowObservations(t, r)
	require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, binding.ID, "user:"+subject, "v_get", "project:"+f.project))
	assertTargetProjectChangesRead(t, r, subject, f.project, false)
}
