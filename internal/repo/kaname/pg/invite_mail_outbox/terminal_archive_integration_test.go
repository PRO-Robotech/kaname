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

const terminalMailArchive = "kaname_delivery_archive.terminal_invite_mail"

type terminalMailArchiveRequest struct {
	mailID        int64
	messageKey    string
	generation    string
	relayDecision string
	reviewID      string
}

func (r terminalMailArchiveRequest) run(t *testing.T, ctx context.Context, dsn, wantSQLState string) {
	t.Helper()
	endpoint, err := url.Parse(dsn)
	require.NoError(t, err)
	password, ok := endpoint.User.Password()
	require.True(t, ok)
	endpoint.User = url.User(endpoint.User.Username())
	cmd := exec.CommandContext(ctx, "psql", "-X", "-w", "--dbname", endpoint.String(),
		"-v", "mail_id="+strconv.FormatInt(r.mailID, 10), "-v", "message_key="+r.messageKey,
		"-v", "pause_generation="+r.generation, "-v", "relay_decision="+r.relayDecision,
		"-v", "review_id="+r.reviewID, "-f", "../../../../../deploy/sql/archive-terminal-invite-mail.sql")
	cmd.Env = append(os.Environ(), "PGPASSWORD="+password)
	output, err := cmd.CombinedOutput()
	if wantSQLState == "" {
		require.NoError(t, err, "%s", output)
		return
	}
	require.Error(t, err, "%s", output)
	require.Contains(t, string(output), wantSQLState)
}

func TestTerminalInviteMailArchiveAllowsGuardedRollback(t *testing.T) {
	adminDSN := pgtest.NewEmptyDB(t)
	ownerDSN, runtimeDSN, runtimeRole := terminalMailArchiveRoles(t, adminDSN)

	ownerConfig, err := pgx.ParseConfig(ownerDSN)
	require.NoError(t, err)
	ownerDB := stdlib.OpenDB(*ownerConfig)
	t.Cleanup(func() { require.NoError(t, ownerDB.Close()) })
	provider, err := goose.NewProvider(goose.DialectPostgres, ownerDB, migrations.FS,
		goose.WithTableName("public.goose_db_version"))
	require.NoError(t, err)
	const fenceVersion int64 = 20261228044116
	const legacyVersion int64 = 20261228044111
	_, err = provider.UpTo(t.Context(), fenceVersion)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	owner, err := pgx.ConnectConfig(ctx, ownerConfig)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owner.Close(context.Background())) })
	runtime, err := pgxpool.New(ctx, runtimeDSN)
	require.NoError(t, err)
	t.Cleanup(runtime.Close)

	execOwner := func(sql string, args ...any) {
		t.Helper()
		_, err := owner.Exec(ctx, sql, args...)
		require.NoError(t, err)
	}
	execOwner(fmt.Sprintf(`
GRANT USAGE ON SCHEMA kaname TO %[1]s;
GRANT SELECT, UPDATE(singleton) ON kaname.delivery_protocol TO %[1]s;
GRANT SELECT, INSERT, UPDATE, DELETE ON kaname.invite_mail_outbox,kaname.invite_mail_delivery TO %[1]s;
GRANT USAGE ON SEQUENCE kaname.invite_mail_outbox_id_seq TO %[1]s;
GRANT SELECT (expires_at,consumed_at,code_digest,user_id,created_at) ON kaname.recovery_codes TO %[1]s;
ALTER DEFAULT PRIVILEGES GRANT USAGE ON SCHEMAS TO PUBLIC,%[1]s;
ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO PUBLIC,%[1]s;`, runtimeRole))

	const recipient = "archive-recipient@example.invalid"
	const code = "synthetic-archive-code"
	emit := func(emit recipientEmitter, user string) int64 {
		t.Helper()
		require.NoError(t, pgx.BeginFunc(ctx, runtime, func(tx pgx.Tx) error {
			return emit(ctx, tx, user, recipient)
		}))
		var id int64
		require.NoError(t, owner.QueryRow(ctx, `SELECT id FROM kaname.invite_mail_outbox WHERE resource_id=$1`, user).Scan(&id))
		return id
	}
	queue := invite_mail_outbox.NewDeliveryQueue(runtime, 3)
	terminal := func(user string, outcome invite_mail_outbox.DeliveryOutcome) *invite_mail_outbox.DeliveryClaim {
		t.Helper()
		id := emit(func(ctx context.Context, tx pgx.Tx, user, address string) error {
			return invite_mail_outbox.EmitRecoveryUntilTx(ctx, tx, user, syntheticAccount, address, code, time.Now().Add(-time.Hour))
		}, user)
		claim, err := queue.Claim(ctx, time.Minute, "sender.example.invalid")
		require.NoError(t, err)
		require.NotNil(t, claim)
		require.Equal(t, id, claim.ID)
		require.NoError(t, queue.Finish(ctx, *claim, outcome, 0))
		return claim
	}
	obsolete := terminal("archive-obsolete", invite_mail_outbox.DeliveryObsolete)
	invalid := terminal("archive-invalid", invite_mail_outbox.DeliveryInvalid)
	require.NotEqual(t, obsolete.MessageKey, invalid.MessageKey)

	request := terminalMailArchiveRequest{
		mailID: obsolete.ID, messageKey: obsolete.MessageKey, generation: obsolete.Generation,
		relayDecision: "unknown_retire", reviewID: "563cac25-637e-4db9-9092-4577c50a53b5",
	}
	request.run(t, ctx, ownerDSN, "55000") // Active delivery.
	require.NoError(t, owner.QueryRow(ctx, `UPDATE kaname.delivery_protocol
		SET generation=gen_random_uuid(),leased=false,pending=false WHERE singleton
		RETURNING generation::text`).Scan(&request.generation))
	stale := request
	stale.generation = obsolete.Generation
	stale.run(t, ctx, ownerDSN, "55000")

	// The actual Down sees the debt and keeps the fence.
	_, err = provider.Down(ctx)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "55000", pgErr.Code)
	require.ErrorContains(t, err, "resolve pending mail delivery stamps before rollback")
	version, err := provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, fenceVersion, version)

	assertUnarchived := func() {
		t.Helper()
		var unsent, archiveExists bool
		require.NoError(t, owner.QueryRow(ctx, `SELECT EXISTS(
			SELECT FROM kaname.invite_mail_outbox m JOIN kaname.invite_mail_delivery d ON d.mail_id=m.id
			WHERE m.id=$1 AND m.sent_at IS NULL AND d.message_key=$2 AND d.terminal),
			to_regclass('kaname_delivery_archive.terminal_invite_mail') IS NOT NULL`,
			obsolete.ID, obsolete.MessageKey).Scan(&unsent, &archiveExists))
		require.True(t, unsent)
		require.False(t, archiveExists)
	}
	assertUnarchived()

	// Both the ACK barrier and producer locks fail closed without waiting.
	for _, blocker := range []string{
		`SELECT generation FROM kaname.delivery_protocol WHERE singleton FOR SHARE`,
		`LOCK TABLE kaname.invite_mail_outbox IN ROW EXCLUSIVE MODE`,
		`LOCK TABLE kaname.invite_mail_delivery IN ROW EXCLUSIVE MODE`,
	} {
		require.NoError(t, pgx.BeginFunc(ctx, runtime, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, blocker)
			require.NoError(t, err)
			request.run(t, ctx, ownerDSN, "55P03")
			return nil
		}))
	}
	request.run(t, ctx, runtimeDSN, "42501")
	unreconciled := request
	unreconciled.relayDecision = "unknown"
	unreconciled.run(t, ctx, ownerDSN, "22023")
	mismatched := request
	mismatched.messageKey = invalid.MessageKey
	mismatched.run(t, ctx, ownerDSN, "55000")
	assertUnarchived()

	// Abort after the INSERT and the stamp DELETE. Both live rows, the
	// archive DDL and every archive write must roll back together.
	execOwner(`CREATE FUNCTION kaname.test_abort_mail_archive() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'injected archive failure'; END $$;
		CREATE TRIGGER test_abort_mail_archive BEFORE DELETE ON kaname.invite_mail_outbox
		FOR EACH ROW EXECUTE FUNCTION kaname.test_abort_mail_archive()`)
	request.run(t, ctx, ownerDSN, "P0001")
	assertUnarchived()
	execOwner(`DROP TRIGGER test_abort_mail_archive ON kaname.invite_mail_outbox;
		DROP FUNCTION kaname.test_abort_mail_archive()`)

	request.run(t, ctx, ownerDSN, "")
	request.run(t, ctx, ownerDSN, "") // Retry after an ambiguous COMMIT response.
	conflict := request
	conflict.relayDecision = "not_accepted"
	conflict.run(t, ctx, ownerDSN, "55000")

	// Existing grants (also column-level) are rejected rather than silently
	// reusing an archive that could have been made readable to the runtime.
	execOwner("GRANT SELECT (mail_id) ON " + terminalMailArchive + " TO " + runtimeRole)
	request.run(t, ctx, ownerDSN, "42501")
	execOwner("REVOKE SELECT (mail_id) ON " + terminalMailArchive + " FROM " + runtimeRole)

	second := terminalMailArchiveRequest{
		mailID: invalid.ID, messageKey: invalid.MessageKey, generation: request.generation,
		relayDecision: "accepted", reviewID: "f62c4c26-594e-41d7-bcdb-3efdba61f326",
	}
	second.run(t, ctx, ownerDSN, "")
	pendingID := emit(emitInvitation, "archive-pending")
	_, err = provider.DownTo(ctx, legacyVersion)
	require.NoError(t, err)

	var claimedID int64
	// The legacy claim after Down can still fetch ordinary work.
	require.NoError(t, runtime.QueryRow(ctx, `UPDATE kaname.invite_mail_outbox SET attempt_count=attempt_count+1
		WHERE id IN (SELECT t.id FROM kaname.invite_mail_outbox t WHERE t.sent_at IS NULL AND t.attempt_count<3
		AND NOT EXISTS (SELECT 1 FROM kaname.invite_mail_outbox p WHERE p.sent_at IS NULL AND p.attempt_count<3
		AND p.id<t.id AND p.resource_id=t.resource_id) ORDER BY t.attempt_count,t.id FOR UPDATE OF t SKIP LOCKED LIMIT 1)
		RETURNING id`).Scan(&claimedID))
	require.Equal(t, pendingID, claimedID)
	var liveObligations int
	require.NoError(t, owner.QueryRow(ctx, `SELECT count(*) FROM kaname.invite_mail_outbox WHERE id=ANY($1)`,
		[]int64{obsolete.ID, invalid.ID}).Scan(&liveObligations))
	require.Zero(t, liveObligations)

	for _, sample := range []struct {
		claim  *invite_mail_outbox.DeliveryClaim
		review terminalMailArchiveRequest
		reason string
	}{
		{obsolete, request, "obsolete"},
		{invalid, second, "invalid"},
	} {
		var key, domain, reason, decision, review, generation, archiveJSON string
		var date time.Time
		require.NoError(t, owner.QueryRow(ctx, `SELECT message_key::text,message_domain,message_date,
			terminal_reason,relay_decision,review_id::text,pause_generation::text,to_jsonb(a)::text
			FROM `+terminalMailArchive+` a WHERE mail_id=$1`, sample.claim.ID).
			Scan(&key, &domain, &date, &reason, &decision, &review, &generation, &archiveJSON))
		require.Equal(t, sample.claim.MessageKey, key)
		require.Equal(t, sample.claim.MessageDomain, domain)
		require.True(t, sample.claim.MessageDate.Equal(date))
		require.Equal(t, sample.reason, reason)
		require.Equal(t, sample.review.relayDecision, decision)
		require.Equal(t, sample.review.reviewID, review)
		require.Equal(t, sample.review.generation, generation)
		require.NotContains(t, archiveJSON, recipient)
		require.NotContains(t, archiveJSON, code)
		require.NotContains(t, archiveJSON, "sent_at")
	}
	var priv bool
	require.NoError(t, runtime.QueryRow(ctx, `SELECT
		has_schema_privilege(current_user,'kaname_delivery_archive','USAGE,CREATE')
		OR has_table_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname='kaname_delivery_archive' AND c.relname='terminal_invite_mail'`).Scan(&priv))
	require.False(t, priv, "archive creation must remove schema and table default grants")
	_, err = runtime.Exec(ctx, "SELECT * FROM "+terminalMailArchive)
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "42501", pgErr.Code)
}

func terminalMailArchiveRoles(t *testing.T, adminDSN string) (string, string, string) {
	t.Helper()
	ctx := t.Context()
	admin, err := pgx.Connect(ctx, adminDSN)
	require.NoError(t, err)
	defer admin.Close(context.Background())
	owner := fmt.Sprintf("terminal_mail_owner_%d", admin.PgConn().PID())
	runtime := fmt.Sprintf("terminal_mail_runtime_%d", admin.PgConn().PID())
	ownerRole := pgx.Identifier{owner}.Sanitize()
	runtimeRole := pgx.Identifier{runtime}.Sanitize()
	const password = "terminal-mail-archive-test"
	_, err = admin.Exec(ctx, fmt.Sprintf(`CREATE ROLE %s LOGIN PASSWORD '%s'; CREATE ROLE %s LOGIN NOINHERIT PASSWORD '%s'`,
		ownerRole, password, runtimeRole, password))
	require.NoError(t, err)
	_, err = admin.Exec(ctx, "ALTER DATABASE "+pgx.Identifier{admin.Config().Database}.Sanitize()+" OWNER TO "+ownerRole)
	require.NoError(t, err)

	dsn, err := url.Parse(adminDSN)
	require.NoError(t, err)
	dsn.User = url.UserPassword(owner, password)
	ownerDSN := dsn.String()
	dsn.User = url.UserPassword(runtime, password)
	return ownerDSN, dsn.String(), runtimeRole
}
