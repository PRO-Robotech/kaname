// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// Connect as a non-owner, never SET ROLE from the database owner.
func historyMaintenance(t *testing.T, admin *pgxpool.Pool, account string) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	name := "history_" + ids.NewID("opr")
	quoted := pgx.Identifier{name}.Sanitize()
	password := ids.NewID("pwd")
	_, err := admin.Exec(ctx, "CREATE ROLE "+quoted+" LOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS PASSWORD '"+password+"'")
	require.NoError(t, err)
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = admin.Exec(c, "DROP OWNED BY "+quoted)
		_, _ = admin.Exec(c, "DROP ROLE "+quoted)
	})
	_, err = admin.Exec(ctx, "GRANT USAGE ON SCHEMA kaname_history TO "+quoted+"; GRANT EXECUTE ON FUNCTION kaname_history.propose(text,text,text), kaname_history.issue(jsonb,timestamptz), kaname_history.withdraw(uuid) TO "+quoted)
	require.NoError(t, err)
	cfg := admin.Config()
	cfg.ConnConfig.User, cfg.ConnConfig.Password = name, password
	cfg.AfterConnect = nil
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	var login string
	require.NoError(t, pool.QueryRow(ctx, "SELECT session_user").Scan(&login))
	require.Equal(t, name, login)
	_, err = pool.Exec(ctx, "SELECT * FROM kaname_history.grants")
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = pool.Exec(ctx, "DELETE FROM kaname_history.operators")
	requireAccessDefinitionSQLState(t, err, "42501")
	tag, err := admin.Exec(ctx, `INSERT INTO kaname_history.operators(login_oid,login_name,account_id,account_generation)
  SELECT r.oid,r.rolname,nullif($2,''),g.generation FROM pg_roles r
  LEFT JOIN kaname.operation_live_instances g ON g.object_type='iam.account' AND g.object_id=$2
  WHERE r.rolname=$1`, name, account)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	return pool
}

func observerProposal(t *testing.T, operator *pgxpool.Pool, kind, id, user string) string {
	t.Helper()
	var proposal string
	err := operator.QueryRow(t.Context(), "SELECT kaname_history.propose($1,$2,$3)::text", kind, id, user).Scan(&proposal)
	require.NoError(t, err)
	return proposal
}

func issueObservation(t *testing.T, operator *pgxpool.Pool, proposal string) string {
	t.Helper()
	var grant string
	err := operator.QueryRow(t.Context(), "SELECT kaname_history.issue($1::jsonb,now()+interval '1 hour')::text", proposal).Scan(&grant)
	require.NoError(t, err)
	require.NotEmpty(t, grant)
	return grant
}

// The seven lists share one authority implementation. Even an ordinary
// checker that allows every list operation may not confer observer rights.
func TestOperationTarget_HistoryGrantsOnSevenTypes(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	user := l.first.ctx.UserID
	other := l.otherPerson(t, "vb577", 0x6b80)
	observer := other.ctx.UserID
	author := globalOperationLogin(t, ctx, pool, pool, user, "ax771")
	viewer := globalOperationLogin(t, ctx, pool, pool, observer, "vx771")
	account := string(l.a)
	local := historyMaintenance(t, pool, account)
	global := historyMaintenance(t, pool, "")
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	insert := func(s string, args ...any) {
		t.Helper()
		_, err := pool.Exec(ctx, s, args...)
		require.NoError(t, err)
	}
	var p, sa, g, b, r [2]string
	for i, suffix := range []string{"41", "42"} {
		id := ceremonyPad(suffix)
		p[i], sa[i], g[i], b[i] = "prj"+id, "sva"+id, "grp"+id, "acb"+id
		insert("INSERT INTO kaname.projects(id,account_id,name) VALUES ($1,$2,$1)", p[i], account)
		insert("INSERT INTO kaname.groups(id,account_id,name) VALUES ($1,$2,$1)", g[i], account)
		insert("INSERT INTO kaname.service_accounts(id,account_id,name) VALUES ($1,$2,$1)", sa[i], account)
		r[i] = string(seedProjectRole(t, ctx, pool, domain.ProjectID(p[i]), "h_role"+suffix))
		insert(`WITH inserted AS (INSERT INTO kaname.access_bindings (id,subject_type,subject_id,role_id,resource_type,resource_id,scope)
    VALUES ($1,'user',$2,$3,'project',$4,3) RETURNING id,subject_type,subject_id)
    INSERT INTO kaname.access_binding_subjects(binding_id,subject_type,subject_id) SELECT * FROM inserted`, b[i], user, r[i], p[i])
	}
	for _, tc := range []struct {
		kind, id, neighbor string
		m                  proto.Message
	}{
		{"iam.account", account, string(l.b), &iamv1.UpdateAccountMetadata{AccountId: account}},
		{"iam.user", user, observer, &iamv1.UpdateUserMetadata{UserId: user}},
		{"iam.project", p[0], p[1], &iamv1.UpdateProjectMetadata{ProjectId: p[0], AccountId: account}},
		{"iam.group", g[0], g[1], &iamv1.UpdateGroupMetadata{GroupId: g[0], AccountId: account}},
		{"iam.serviceAccount", sa[0], sa[1], &iamv1.UpdateServiceAccountMetadata{ServiceAccountId: sa[0], AccountId: account}},
		{"iam.role", r[0], r[1], &iamv1.UpdateRoleMetadata{RoleId: r[0]}},
		{"iam.accessBinding", b[0], b[1], &iamv1.UpdateAccessBindingMetadata{AccessBindingId: b[0]}},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			op := operationFor(t, author, tc.m)
			require.NoError(t, repo.Create(author, op))
			checker := &operationListCheck{}
			list := shared.NewResourceOperationsUseCase(repo, tc.kind, checker)
			history := func(id string, want codes.Code) []operations.Operation {
				t.Helper()
				got, _, err := shared.ScopedOperationPage(viewer, list, id, true, 5, "")
				require.Equal(t, want, status.Code(err), "%v", err)
				return got
			}
			history(tc.id, codes.PermissionDenied)
			right, wrong := local, global
			if tc.kind == "iam.user" {
				right, wrong = global, local
			}
			_, err := wrong.Exec(ctx, "SELECT kaname_history.propose($1,$2,$3)", tc.kind, tc.id, observer)
			requireAccessDefinitionSQLState(t, err, "42501")
			proposal := observerProposal(t, right, tc.kind, tc.id, observer)
			_, err = right.Exec(ctx, "SELECT kaname_history.issue($1::jsonb,'infinity')", proposal)
			requireAccessDefinitionSQLState(t, err, "42501")
			issued := issueObservation(t, right, proposal)
			rows, _, err := list.Execute(viewer, tc.id, 5, "")
			require.NoError(t, err)
			require.Empty(t, rows)
			checker.deny.Store(true)
			_, _, err = list.Execute(viewer, tc.id, 5, "")
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			got := history(tc.id, codes.OK)
			require.Len(t, got, 1)
			require.Equal(t, op.ID, got[0].ID)
			history(tc.neighbor, codes.PermissionDenied)
			_, err = wrong.Exec(ctx, "SELECT kaname_history.withdraw($1::uuid)", issued)
			requireAccessDefinitionSQLState(t, err, "42501")
			_, err = right.Exec(ctx, "SELECT kaname_history.withdraw($1::uuid)", issued)
			require.NoError(t, err)
			history(tc.id, codes.PermissionDenied)
		})
	}
}

func TestOperationTarget_HistoryGrantIsolatedFromRuntime(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	r, _ := writerProtocolRigBeforePreparation(t)
	for _, sql := range []string{
		"SELECT * FROM kaname_history.operators",
		"INSERT INTO kaname_history.operators(login_oid,login_name) SELECT current_user::regrole::oid,current_user",
		"DELETE FROM kaname_history.grants",
		"SELECT kaname_history.issue('{}',now()+interval '1 hour')",
		"UPDATE kaname.operation_live_instances SET generation=gen_random_uuid() WHERE false",
		"TRUNCATE kaname.operation_live_instances",
	} {
		_, err := r.runtime.Exec(r.ctx, sql)
		requireAccessDefinitionSQLState(t, err, "42501")
	}
}
