// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

type inviteRetirementReport struct {
	database                      string
	primary, countAvailable       bool
	checkedAt                     time.Time
	retiredAt, boundary           *time.Time
	oldRows, unfinishedRows       *int64
	latestCreated, latestModified *time.Time
	blockers                      []string
}

func readInviteRetirementReport(ctx context.Context, tx pgx.Tx, query string) (inviteRetirementReport, error) {
	var r inviteRetirementReport
	err := tx.QueryRow(ctx, query).Scan(&r.database, &r.primary, &r.countAvailable,
		&r.checkedAt, &r.retiredAt, &r.boundary, &r.oldRows, &r.unfinishedRows,
		&r.latestCreated, &r.latestModified, &r.blockers)
	return r, err
}

func TestInviteRetirementReportUsesCompletePrimarySnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	query, err := os.ReadFile("../../../../docs/changes/kn-293/operation-retention-check.sql")
	require.NoError(t, err)
	var database string
	require.NoError(t, pool.QueryRow(ctx, "SELECT current_database()").Scan(&database))

	snapshot := func(t *testing.T, expectedDatabase string) (pgx.Tx, time.Time) {
		t.Helper()
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback(ctx) })
		_, err = tx.Exec(ctx, "SET LOCAL row_security = off")
		require.NoError(t, err)
		var now time.Time
		require.NoError(t, tx.QueryRow(ctx, `SELECT transaction_timestamp(),
			set_config('kaname.invite_expected_database', $1, true)`, expectedDatabase).Scan(&now, nil))
		return tx, now.UTC()
	}
	setRetirement := func(t *testing.T, tx pgx.Tx, input string) {
		t.Helper()
		_, err := tx.Exec(ctx, "SELECT set_config('kaname.invite_writer_retired_at', $1, true)", input)
		require.NoError(t, err)
	}
	report := func(t *testing.T, tx pgx.Tx) inviteRetirementReport {
		t.Helper()
		got, err := readInviteRetirementReport(ctx, tx, string(query))
		require.NoError(t, err)
		require.Equal(t, database, got.database)
		require.True(t, got.primary)
		return got
	}

	repo := operations.NewRepo(pool, "kaname")
	insert := func(t *testing.T, metadata *anypb.Any) operations.Operation {
		t.Helper()
		op, err := operations.NewFromContext(ctx, "iop", "test invite metadata", nil)
		require.NoError(t, err)
		op.Metadata = metadata
		require.NoError(t, repo.Create(ctx, op))
		return op
	}
	current, err := anypb.New(&iamv1.CreateMembershipMetadata{AccountId: ids.NewID(domain.PrefixAccount), UserId: ids.NewID(domain.PrefixUser)})
	require.NoError(t, err)
	insert(t, current)
	for _, tc := range []struct {
		name, input string
		elapsed     time.Duration
		blockers    []string
	}{
		{name: "missing", blockers: []string{"missing_retirement_time"}},
		{name: "malformed", input: "2026-02-31T12:00:00Z", blockers: []string{"invalid_retirement_time"}},
		{name: "future", elapsed: -time.Second, blockers: []string{"retirement_time_in_future"}},
		{name: "before", elapsed: operations.OperationRetention - time.Microsecond, blockers: []string{"retention_time_pending"}},
		{name: "at", elapsed: operations.OperationRetention},
		{name: "after", elapsed: operations.OperationRetention + time.Microsecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, now := snapshot(t, database)
			input := tc.input
			if tc.elapsed != 0 {
				input = now.Add(-tc.elapsed).Format(time.RFC3339Nano)
			}
			setRetirement(t, tx, input)
			got := report(t, tx)
			require.True(t, got.countAvailable)
			require.NotNil(t, got.oldRows)
			require.Zero(t, *got.oldRows)
			require.NotNil(t, got.unfinishedRows)
			require.Zero(t, *got.unfinishedRows)
			require.Nil(t, got.latestCreated)
			require.Nil(t, got.latestModified)
			require.ElementsMatch(t, tc.blockers, got.blockers)
			require.True(t, got.checkedAt.Equal(now))
			if tc.elapsed != 0 {
				require.NotNil(t, got.retiredAt)
				require.NotNil(t, got.boundary)
				require.Equal(t, operations.OperationRetention, got.boundary.Sub(*got.retiredAt))
			}
		})
	}

	const oldType = "kaname.cloud.iam.v1.InviteUserMetadata"
	const oldUser = "usr00000000000000001"
	// Raw snapshots of the archived message, ordering user_id before account_id.
	done := insert(t, &anypb.Any{TypeUrl: "type.googleapis.com/" + oldType, Value: []byte("\x0a\x14" + oldUser + "\x12\x14acc00000000000000001")})
	reply, err := anypb.New(&iamv1.User{Id: oldUser})
	require.NoError(t, err)
	require.NoError(t, repo.MarkDone(ctx, done.ID, reply))
	pending := insert(t, &anypb.Any{TypeUrl: "legacy.example/types/" + oldType, Value: []byte("\x0a\x14usr00000000000000002\x12\x14acc00000000000000002")})

	t.Run("remaining rows block regardless of time", func(t *testing.T) {
		tx, now := snapshot(t, database)
		setRetirement(t, tx, now.Add(-8*24*time.Hour).Format(time.RFC3339Nano))
		got := report(t, tx)
		require.True(t, got.countAvailable)
		require.NotNil(t, got.oldRows)
		require.EqualValues(t, 2, *got.oldRows)
		require.NotNil(t, got.unfinishedRows)
		require.EqualValues(t, 1, *got.unfinishedRows)
		require.NotNil(t, got.latestCreated)
		require.NotNil(t, got.latestModified)
		require.ElementsMatch(t, []string{"old_rows_present", "unfinished_rows_present"}, got.blockers)
		stored, err := repo.Get(ctx, done.ID)
		require.NoError(t, err)
		require.True(t, stored.Done)
		require.True(t, proto.Equal(done.Metadata, stored.Metadata))
		require.True(t, proto.Equal(reply, stored.Response))
		history := shared.HistoryOperationToProto(stored)
		require.Equal(t, "Invite", history.GetDescription())
		require.Nil(t, history.GetMetadata())
		require.True(t, history.GetResponse().MessageIs(&emptypb.Empty{}))
		open, err := repo.Get(ctx, pending.ID)
		require.NoError(t, err)
		require.False(t, open.Done)
		require.True(t, proto.Equal(pending.Metadata, open.Metadata))
	})
	t.Run("wrong database has no count", func(t *testing.T) {
		tx, now := snapshot(t, database+"_elsewhere")
		setRetirement(t, tx, now.Add(-8*24*time.Hour).Format(time.RFC3339Nano))
		got := report(t, tx)
		require.False(t, got.countAvailable)
		require.Nil(t, got.oldRows)
		require.Nil(t, got.unfinishedRows)
		require.ElementsMatch(t, []string{"wrong_database"}, got.blockers)
	})
	t.Run("row filtering cannot give a zero count", func(t *testing.T) {
		role := pgx.Identifier{"invite_retirement_" + ids.NewID("opr")}.Sanitize()
		_, err := pool.Exec(ctx, "CREATE ROLE "+role+" NOLOGIN NOBYPASSRLS")
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := pool.Exec(ctx, "DROP OWNED BY "+role+"; DROP ROLE "+role)
			require.NoError(t, err)
		})
		_, err = pool.Exec(ctx, `ALTER TABLE kaname.operations ENABLE ROW LEVEL SECURITY;
			GRANT USAGE ON SCHEMA kaname TO `+role+`;
			GRANT SELECT ON kaname.operations TO `+role)
		require.NoError(t, err)

		tx, now := snapshot(t, database)
		setRetirement(t, tx, now.Add(-8*24*time.Hour).Format(time.RFC3339Nano))
		_, err = tx.Exec(ctx, "SET LOCAL ROLE "+role+"; SET LOCAL row_security = on")
		require.NoError(t, err)
		got := report(t, tx)
		require.False(t, got.countAvailable)
		require.Nil(t, got.oldRows)
		require.ElementsMatch(t, []string{"row_security_on"}, got.blockers)
		_, err = tx.Exec(ctx, "SET LOCAL row_security = off")
		require.NoError(t, err)
		_, err = readInviteRetirementReport(ctx, tx, string(query))
		requireAccessDefinitionSQLState(t, err, "42501")
	})
}
