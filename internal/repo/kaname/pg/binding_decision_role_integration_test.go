// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"strings"
	"testing"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/testsupport/activewayin"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

type bindingRoleDiscoveryTrace struct {
	role, census, population int
}

func (tr *bindingRoleDiscoveryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	switch {
	case strings.Contains(q.SQL, "FROM kaname.roles WHERE id = $1"):
		tr.role++
	case q.SQL == policyReadRoles:
		tr.census++
	case strings.Contains(q.SQL, "FROM kaname.authority_policy_population_read("):
		tr.population++
	}
	return ctx
}

func (*bindingRoleDiscoveryTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestBindingDecisionReusesRoleOnlyWithinDiscoverySnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := t.Context()
	cfg, err := pgx.ParseConfig(pgtest.NewDB(t))
	require.NoError(t, err)
	var trace bindingRoleDiscoveryTrace
	cfg.Tracer = &trace
	conn, err := pgx.ConnectConfig(ctx, cfg)
	require.NoError(t, err)
	defer conn.Close(ctx)

	seed, err := conn.Begin(ctx)
	require.NoError(t, err)
	defer seed.Rollback(ctx)
	_, err = seed.Exec(ctx, `
		INSERT INTO kaname.clusters (id,name) VALUES ('cluster_root','kacho') ON CONFLICT DO NOTHING;
		INSERT INTO kaname.accounts (id,name,owner_user_id)
		VALUES ('acc-binding-rr-target','rr-target','usr-binding-rr-actor'),
		       ('acc-binding-rr-role','rr-role','usr-binding-rr-recipient');
		INSERT INTO kaname.users (id, account_id, external_id, email, invite_status)
		VALUES ('usr-binding-rr-actor','acc-binding-rr-target','rr-actor','rr-actor@example.invalid','ACTIVE'),
		       ('usr-binding-rr-recipient','acc-binding-rr-role','rr-recipient','rr-recipient@example.invalid','ACTIVE');
		INSERT INTO kaname.projects (id,account_id,name)
		VALUES ('prj-binding-rr-target','acc-binding-rr-target','rr-target'),
		       ('prj-binding-rr-role','acc-binding-rr-role','rr-role');
		INSERT INTO kaname.roles (id,name,permissions,cluster_id,account_id,project_id)
		VALUES ('rol-binding-rr-account','rr_account','["iam.project.*.get"]',NULL,'acc-binding-rr-role',NULL),
		       ('rol-binding-rr-system','rr.system','["iam.project.*.get"]','cluster_root',NULL,NULL),
		       ('rol-binding-rr-project','rr_project','["iam.project.*.get"]',NULL,NULL,'prj-binding-rr-role')`)
	require.NoError(t, err)
	activewayin.Seed(t, ctx, seed)
	require.NoError(t, seed.Commit(ctx))

	openSnapshot := func(t *testing.T) pgx.Tx {
		t.Helper()
		snapshot, e := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		require.NoError(t, e)
		t.Cleanup(func() { _ = snapshot.Rollback(ctx) })
		return snapshot
	}
	writers := &GrantPolicyWriters{repo: &Repository{}}
	subjects := []domain.Subject{{Type: domain.SubjectTypeUser, ID: "usr-binding-rr-recipient"}}
	for _, fixture := range []struct {
		name, account string
		reuse         bool
	}{
		{name: "account", account: "acc-binding-rr-role", reuse: true},
		{name: "system", reuse: true},
		{name: "project", account: "acc-binding-rr-role"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			snapshot := openSnapshot(t)
			roleID := domain.RoleID("rol-binding-rr-" + fixture.name)
			rows, reads, e := bindingRecipientDiscovery(ctx, snapshot, subjects)
			require.NoError(t, e)
			role, e := (&roleReader{tx: snapshot}).Get(ctx, roleID)
			require.NoError(t, e)
			in := policyWriteRequest{
				actor: domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-binding-rr-actor"},
				kind:  kaname.AuthorityBinding,
				owners: []kaname.AuthorityOwnerRef{
					{Kind: "project", ID: "prj-binding-rr-target"},
				},
				readRoles: []domain.RoleID{roleID}, mutationSubjects: subjects, consumedReads: reads,
			}
			trace = bindingRoleDiscoveryTrace{}
			baseline, e := writers.discoverPolicyPlanWithRows(ctx, snapshot, in, rows)
			require.NoError(t, e)
			require.Equal(t, bindingRoleDiscoveryTrace{census: 1, population: 1}, trace)

			trace = bindingRoleDiscoveryTrace{}
			gotRole, witness, e := readOrdinaryBindingRole(ctx, snapshot, roleID)
			require.NoError(t, e)
			require.Equal(t, role, gotRole)
			require.Equal(t, fixture.reuse, witness != nil)
			in.bindingRoleRead = witness
			actual, e := writers.discoverPolicyPlanWithRows(ctx, snapshot, in, rows)
			require.NoError(t, e)
			require.Equal(t, baseline, actual, "same guards, epochs, population and physical read budget")
			require.Equal(t, baseline.intent(nil), actual.intent(nil))
			require.Contains(t, actual.guards, "role:"+string(roleID))
			require.Contains(t, actual.guards, "carrier_latch:role:"+string(roleID))
			if fixture.account != "" {
				require.Contains(t, actual.accounts, fixture.account)
			}
			if !fixture.reuse {
				require.Equal(t, bindingRoleDiscoveryTrace{role: 1, census: 1, population: 1}, trace)
				return
			}
			require.Equal(t, bindingRoleDiscoveryTrace{role: 1, population: 1}, trace)

			exact := &relverdict.AdministrativeReadBudget{}
			require.NoError(t, exact.Charge(rows+actual.nativeBudget.RemainingRows(), actual.nativeBudget.RemainingReads()))
			_, e = writers.discoverPolicyPlanWithRows(ctx, snapshot, in, rows, exact)
			require.NoError(t, e)
			require.Zero(t, exact.RemainingRows())
			require.Zero(t, exact.RemainingReads())

			short := &relverdict.AdministrativeReadBudget{}
			require.NoError(t, short.Charge(rows+actual.nativeBudget.RemainingRows(), actual.nativeBudget.RemainingReads()+1))
			trace = bindingRoleDiscoveryTrace{}
			_, e = writers.discoverPolicyPlanWithRows(ctx, snapshot, in, rows, short)
			require.ErrorIs(t, e, kaname.ErrSourceReadLimit)
			require.Zero(t, trace.population, "the population query must not start after the read budget runs out")

			require.NoError(t, snapshot.Commit(ctx))
			next := openSnapshot(t)
			trace = bindingRoleDiscoveryTrace{}
			nextPlan, e := writers.discoverPolicyPlanWithRows(ctx, next, in, rows)
			require.NoError(t, e)
			require.Equal(t, baseline, nextPlan)
			require.Equal(t, bindingRoleDiscoveryTrace{census: 1, population: 1}, trace, "a new RR cannot reuse the old role witness")
		})
	}
	snapshot := openSnapshot(t)
	_, _, err = readOrdinaryBindingRole(ctx, snapshot, "rol-binding-rr-missing")
	require.ErrorIs(t, err, iamerr.ErrNotFound)
	require.ErrorContains(t, err, "Role rol-binding-rr-missing not found")
}
