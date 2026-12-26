// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package invite_mail_outbox_test

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

const orphanMailArchive = "kaname_delivery_archive.orphan_invite_mail"

func runOrphanMailArchive(t *testing.T, ctx context.Context, dsn string, r terminalMailArchiveRequest, wantSQLState string) {
	t.Helper()
	endpoint, err := url.Parse(dsn)
	require.NoError(t, err)
	password, ok := endpoint.User.Password()
	require.True(t, ok)
	endpoint.User = url.User(endpoint.User.Username())
	cmd := exec.CommandContext(ctx, "psql", "-X", "-w", "--dbname", endpoint.String(),
		"-v", "mail_id="+strconv.FormatInt(r.mailID, 10), "-v", "message_key="+r.messageKey,
		"-v", "pause_generation="+r.generation, "-v", "relay_decision="+r.relayDecision,
		"-v", "review_id="+r.reviewID, "-f", "../../../../../deploy/sql/archive-orphan-invite-mail.sql")
	cmd.Env = append(os.Environ(), "PGPASSWORD="+password)
	output, err := cmd.CombinedOutput()
	if wantSQLState == "" {
		require.NoError(t, err, "%s", output)
		return
	}
	require.Error(t, err, "%s", output)
	require.Contains(t, string(output), wantSQLState)
}

func TestOrphanInviteMailArchiveRequiresOwnerReview(t *testing.T) {
	if testing.Short() {
		t.Skip("real PostgreSQL and psql")
	}
	ctx := t.Context()
	ownerDSN, runtimeDSN, role := terminalMailArchiveRoles(t, pgtest.NewEmptyDB(t))
	cfg, err := pgx.ParseConfig(ownerDSN)
	require.NoError(t, err)
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS, goose.WithTableName("public.goose_db_version"))
	require.NoError(t, err)

	const (
		preRetentionVersion = 20261227065000
		retentionVersion    = 20261227065500
		fenceVersion        = 20261227010000
		legacyVersion       = 20261226210000
	)
	_, err = provider.UpTo(ctx, preRetentionVersion)
	require.NoError(t, err)
	owner, err := pgx.ConnectConfig(ctx, cfg)
	require.NoError(t, err)
	defer owner.Close(context.Background())
	execOwner := func(sql string, args ...any) {
		t.Helper()
		_, err := owner.Exec(ctx, sql, args...)
		require.NoError(t, err)
	}
	execOwner("SELECT kaname.authority_protocol_grant_runtime($1::regrole)", role)
	execOwner(fmt.Sprintf(`
		ALTER DEFAULT PRIVILEGES GRANT USAGE ON SCHEMAS TO PUBLIC,%[1]s;
		ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO PUBLIC,%[1]s;`, role))
	runtime, err := pgxpool.New(ctx, runtimeDSN)
	require.NoError(t, err)
	defer runtime.Close()

	const recipient = "orphan-recipient@example.invalid"
	const code = "synthetic-orphan-code"
	queue := invite_mail_outbox.NewDeliveryQueue(runtime, 3)
	claim := func(user string) *invite_mail_outbox.DeliveryClaim {
		t.Helper()
		require.NoError(t, pgx.BeginFunc(ctx, runtime, func(tx pgx.Tx) error {
			return invite_mail_outbox.EmitRecoveryTx(ctx, tx, user, syntheticAccount, recipient, code, time.Minute)
		}))
		c, err := queue.Claim(ctx, time.Hour, "relay.example.invalid")
		require.NoError(t, err)
		require.NotNil(t, c)
		return c
	}
	deleteSource := func(id int64, want int64) {
		t.Helper()
		tag, err := runtime.Exec(ctx, "DELETE FROM kaname.invite_mail_outbox WHERE id=$1", id)
		require.NoError(t, err)
		require.Equal(t, want, tag.RowsAffected())
	}
	orphan := claim("orphan-review")
	deleteSource(orphan.ID, 1) // The old schema permits a cleaner to leave a stamp behind.
	blocker := claim("orphan-rollback-blocker")
	deleteSource(blocker.ID, 1)
	execOwner("UPDATE kaname.invite_mail_delivery SET lease_until=clock_timestamp()-interval '1 minute' WHERE mail_id=$1", blocker.ID)
	linked := claim("orphan-linked")
	require.NoError(t, queue.Finish(ctx, *linked, invite_mail_outbox.DeliveryInvalid, 0))

	readStamp := func(id int64) string {
		t.Helper()
		var stamp string
		require.NoError(t, owner.QueryRow(ctx, `SELECT (to_jsonb(d)-'lease_token')::text
			FROM kaname.invite_mail_delivery d WHERE mail_id=$1`, id).Scan(&stamp))
		return stamp
	}
	original := readStamp(orphan.ID)
	_, err = provider.UpTo(ctx, retentionVersion)
	require.NoError(t, err)
	require.Equal(t, original, readStamp(orphan.ID))
	deleteSource(linked.ID, 0)

	req := terminalMailArchiveRequest{
		mailID: orphan.ID, messageKey: orphan.MessageKey, generation: orphan.Generation,
		relayDecision: "unknown_retire", reviewID: "0cb3fa10-0c67-4be3-b091-eccacff38825",
	}
	runOrphanMailArchive(t, ctx, ownerDSN, req, "55000") // Still operating.
	stale := req
	require.NoError(t, owner.QueryRow(ctx, `UPDATE ONLY kaname.delivery_protocol
		SET generation=gen_random_uuid(),leased=false,pending=false
		WHERE singleton AND generation=$1 RETURNING generation::text`, stale.generation).Scan(&req.generation))
	runOrphanMailArchive(t, ctx, ownerDSN, stale, "55000")
	runOrphanMailArchive(t, ctx, runtimeDSN, req, "42501")
	runOrphanMailArchive(t, ctx, ownerDSN, req, "55000") // The stamp still holds a live lease during the pause.
	require.Equal(t, original, readStamp(orphan.ID))
	execOwner("UPDATE kaname.invite_mail_delivery SET lease_until=clock_timestamp()-interval '1 minute' WHERE mail_id=$1", orphan.ID)
	original = readStamp(orphan.ID)

	wrongKey := req
	wrongKey.messageKey = linked.MessageKey
	runOrphanMailArchive(t, ctx, ownerDSN, wrongKey, "55000")
	unreviewed := req
	unreviewed.reviewID = "00000000-0000-0000-0000-000000000000"
	runOrphanMailArchive(t, ctx, ownerDSN, unreviewed, "22023")
	unreviewed = req
	unreviewed.relayDecision = "unknown"
	runOrphanMailArchive(t, ctx, ownerDSN, unreviewed, "22023")

	linkedReq := req
	linkedReq.mailID, linkedReq.messageKey = linked.ID, linked.MessageKey
	linkedReq.reviewID = "4b70a7ba-629f-4c8f-a8df-8fafd1332749"
	runOrphanMailArchive(t, ctx, ownerDSN, linkedReq, "55000")
	// The normal owner archive requires both a source and a terminal stamp.
	req.run(t, ctx, ownerDSN, "55000")

	for _, blocker := range []string{
		"SELECT generation FROM kaname.delivery_protocol WHERE singleton FOR SHARE",
		"LOCK TABLE kaname.invite_mail_outbox IN ROW EXCLUSIVE MODE",
		"LOCK TABLE kaname.invite_mail_delivery IN ROW EXCLUSIVE MODE",
	} {
		require.NoError(t, pgx.BeginFunc(ctx, runtime, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, blocker)
			require.NoError(t, err)
			runOrphanMailArchive(t, ctx, ownerDSN, req, "55P03")
			return nil
		}))
	}
	execOwner(`CREATE FUNCTION kaname.test_abort_orphan_mail_archive() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'injected archive failure'; END $$;
		CREATE TRIGGER test_abort_orphan_mail_archive BEFORE DELETE ON kaname.invite_mail_delivery
		FOR EACH ROW EXECUTE FUNCTION kaname.test_abort_orphan_mail_archive()`)
	runOrphanMailArchive(t, ctx, ownerDSN, req, "P0001")
	require.Equal(t, original, readStamp(orphan.ID))
	var archiveExists bool
	require.NoError(t, owner.QueryRow(ctx, "SELECT to_regnamespace('kaname_delivery_archive') IS NOT NULL").Scan(&archiveExists))
	require.False(t, archiveExists, "the archive insert and DDL must roll back with the failed delete")
	execOwner(`DROP TRIGGER test_abort_orphan_mail_archive ON kaname.invite_mail_delivery;
		DROP FUNCTION kaname.test_abort_orphan_mail_archive()`)

	readArchive := func() string {
		t.Helper()
		var archived, stamp string
		var reviewMatches bool
		require.NoError(t, owner.QueryRow(ctx, `SELECT to_jsonb(a)::text,
			(to_jsonb(a)-ARRAY['relay_decision','review_id','pause_generation','archived_at','archived_by'])::text,
			relay_decision=$2 AND review_id=$3 AND pause_generation=$4 AND archived_by=session_user
			FROM `+orphanMailArchive+` a WHERE mail_id=$1`, req.mailID, req.relayDecision, req.reviewID, req.generation).
			Scan(&archived, &stamp, &reviewMatches))
		require.Equal(t, original, stamp)
		require.True(t, reviewMatches)
		require.NotContains(t, archived, recipient)
		require.NotContains(t, archived, code)
		require.NotContains(t, archived, "sent_at")
		require.NotContains(t, archived, "payload")
		require.NotContains(t, archived, "lease_token")
		return archived
	}
	runOrphanMailArchive(t, ctx, ownerDSN, req, "")
	archived := readArchive()
	runOrphanMailArchive(t, ctx, ownerDSN, req, "") // Retry after an ambiguous COMMIT.
	require.Equal(t, archived, readArchive())
	conflict := req
	conflict.relayDecision = "accepted"
	runOrphanMailArchive(t, ctx, ownerDSN, conflict, "55000")

	// Per-column grants must also cause an existing archive to fail closed.
	execOwner("GRANT SELECT (mail_id) ON " + orphanMailArchive + " TO " + role)
	runOrphanMailArchive(t, ctx, ownerDSN, req, "42501")
	execOwner("REVOKE SELECT (mail_id) ON " + orphanMailArchive + " FROM " + role)
	var priv bool
	require.NoError(t, runtime.QueryRow(ctx, `SELECT
		has_schema_privilege(current_user,'kaname_delivery_archive','USAGE,CREATE')
		OR has_table_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname='kaname_delivery_archive' AND c.relname='orphan_invite_mail'`).Scan(&priv))
	require.False(t, priv, "archive creation must remove schema and table default grants")
	_, err = runtime.Exec(ctx, "SELECT * FROM "+orphanMailArchive)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "42501", pgErr.Code)

	// The two owner archives share a protected schema. The reviewed terminal
	// letter follows the existing procedure. The remaining orphan alone
	// makes the migration fence refuse removal.
	linkedReq.run(t, ctx, ownerDSN, "")
	_, err = provider.DownTo(ctx, legacyVersion)
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "55000", pgErr.Code)
	require.ErrorContains(t, err, "resolve pending mail delivery stamps before rollback")
	version, err := provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.EqualValues(t, fenceVersion, version)

	blockerReq := req
	blockerReq.mailID, blockerReq.messageKey = blocker.ID, blocker.MessageKey
	blockerReq.reviewID = "d245fc60-4ea0-4eb8-a3f9-e36fdacbb6b9"
	blockerReq.relayDecision = "not_accepted"
	runOrphanMailArchive(t, ctx, ownerDSN, blockerReq, "")
	_, err = provider.DownTo(ctx, legacyVersion)
	require.NoError(t, err)
	version, err = provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.EqualValues(t, legacyVersion, version)
	require.Equal(t, archived, readArchive())
	var mailExists bool
	require.NoError(t, owner.QueryRow(ctx, "SELECT EXISTS(SELECT FROM kaname.invite_mail_outbox WHERE id=$1)", req.mailID).Scan(&mailExists))
	require.False(t, mailExists)
}
