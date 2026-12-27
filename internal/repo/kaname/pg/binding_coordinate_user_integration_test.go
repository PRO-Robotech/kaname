// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/activewayin"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// Keep the previous account predicate independent of the production scan spec.
const legacyBindingAccountUserCoordinatePageSQL = `
SELECT id FROM (
    SELECT o.id FROM kaname.users o
    WHERE ($5::text IS NULL OR $5 = ANY(ARRAY(
        SELECT m.account_id FROM kaname.memberships m
        WHERE m.user_id = o.id AND COALESCE(m.account_id, '') <> ''
        ORDER BY m.account_id
    )))
    UNION
    SELECT object_id FROM kaname.access_binding_target_members
    WHERE binding_id = $1 AND object_type = $2
) candidates
WHERE id > $3 ORDER BY id LIMIT $4`

func TestBindingAccountUserCoordinatePages(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx, pool := kac127Setup(t)
	repo := kanamepg.New(pool, nil)
	owner, account, pending := seedInviterAndPendingInvite(t, ctx, repo, "coordinate-user", "coordinate-pending@example.invalid")
	foreignOwner, foreignAccount := bootstrapAdmin(t, ctx, repo, "coordinate-foreign")
	role := seedCustomRole(t, ctx, repo, account, "coordinate_user")
	foreignRole := seedCustomRole(t, ctx, repo, foreignAccount, "coordinate_foreign")
	binding := insertAB(t, ctx, repo, domain.AccessBinding{
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(owner),
		RoleID: role.ID, ResourceType: "account", ResourceID: string(account), GrantedByUserID: owner,
	})
	foreignBinding := insertAB(t, ctx, repo, domain.AccessBinding{
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(foreignOwner),
		RoleID: foreignRole.ID, ResourceType: "account", ResourceID: string(foreignAccount), GrantedByUserID: foreignOwner,
	})

	multi := seedUserInAccount(t, ctx, pool, foreignAccount, "coordinate-multi")
	seedMembership(t, ctx, pool, multi, account, string(domain.MembershipStateActive))
	overlap := seedUserInAccount(t, ctx, pool, account, "coordinate-overlap")
	historical := seedUserInAccount(t, ctx, pool, account, "coordinate-historical")
	removed := seedUserInAccount(t, ctx, pool, account, "coordinate-removed")
	seedMembership(t, ctx, pool, historical, foreignAccount, string(domain.MembershipStateActive))
	seedMembership(t, ctx, pool, removed, foreignAccount, string(domain.MembershipStateActive))

	const objectType = "iam.user"
	const anchorRule = "coordinate-anchor"
	now := time.Now().UTC()
	seedTargetMember(t, ctx, pool, string(binding.ID), string(role.ID), anchorRule, objectType,
		string(overlap), "ACTIVE", now)
	seedTargetMember(t, ctx, pool, string(binding.ID), string(role.ID), anchorRule, objectType,
		string(historical), "ACTIVE", now)
	seedTargetMember(t, ctx, pool, string(foreignBinding.ID), string(foreignRole.ID), anchorRule, objectType,
		string(foreignOwner), "ACTIVE", now)
	seedTargetMember(t, ctx, pool, string(binding.ID), string(role.ID), anchorRule, "iam.account",
		string(account), "ACTIVE", now)

	// Both users keep their legacy home account and a membership elsewhere.
	// Only one of them has a previous coordinate in this binding.
	deleted, err := pool.Exec(ctx, `DELETE FROM kaname.memberships
        WHERE account_id = $1 AND user_id = ANY($2::text[])`, string(account), []string{string(historical), string(removed)})
	require.NoError(t, err)
	require.EqualValues(t, 2, deleted.RowsAffected())

	const pageSize = kanamepg.BindingStagePageForTest
	active := make([]string, pageSize)
	for i := range active {
		active[i] = ids.NewID(domain.PrefixUser)
	}
	_, err = pool.Exec(ctx, activewayin.WithWayIn(`
        INSERT INTO kaname.users (id, account_id, external_id, email, display_name, invite_status)
        SELECT id, $2, 'ext-coordinate-' || id, id || '@example.invalid', 'Coordinate test', 'ACTIVE'
        FROM unnest($1::text[]) AS person(id)`), active, string(account))
	require.NoError(t, err)

	var pendingState domain.MembershipState
	require.NoError(t, pool.QueryRow(ctx, `SELECT state FROM kaname.memberships WHERE user_id = $1 AND account_id = $2`,
		string(pending), string(account)).Scan(&pendingState))
	require.Equal(t, domain.MembershipStatePending, pendingState)
	require.Empty(t, binding.Target.Resources)
	scope := reconcile.BindingScope{
		BindingID: binding.ID,
		Scope:     domain.ScopeAnchor{Type: "account", ID: string(account)},
		Target:    binding.Target,
		Selectors: []domain.RuleSelector{
			{RuleFP: anchorRule, Arm: domain.ArmAnchor, ObjectTypes: []string{objectType}},
		},
	}
	// Assert the exact ordered fixture IDs, including overlap only once. This also
	// excludes the removed user without history, the foreign owner, and other types.
	want := append(active, string(owner), string(pending), string(multi), string(overlap), string(historical))
	slices.Sort(want)

	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()

	after := ""
	for start := 0; ; {
		end := min(start+pageSize, len(want))
		rows, err := tx.Query(ctx, legacyBindingAccountUserCoordinatePageSQL, string(binding.ID), objectType, after, pageSize, string(account))
		require.NoError(t, err)
		legacy, err := pgx.AppendRows(make([]string, 0, pageSize), rows, pgx.RowTo[string])
		require.NoError(t, err)

		got, err := kanamepg.BindingCoordinatePageForTest(ctx, tx, scope, objectType, after)
		require.NoError(t, err)
		require.Equal(t, legacy, got, "page after %q must match the previous query", after)
		require.Equal(t, want[start:end], got, "exact ordered candidates after %q", after)
		if end == start {
			break
		}
		after = got[len(got)-1]
		start = end
	}
}
