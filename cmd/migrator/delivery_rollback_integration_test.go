// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

type deliveryRollbackSnapshot struct {
	version                                int64
	generation                             string
	leased, pending                        bool
	reviewColumn, reviewIndex              bool
	retirementGuard                        bool
	addressColumn, addressTrigger          bool
	fenceTriggers                          int
	auditOutbox, mailOutbox, recoveryQueue bool
}

func TestDeliveryRollbackCLIProtectsTheWholeRequestedRange(t *testing.T) {
	if testing.Short() {
		t.Skip("real PostgreSQL migration rollback")
	}
	ctx := t.Context()
	adminDSN := pgtest.NewEmptyDB(t)
	admin, err := pgx.Connect(ctx, adminDSN)
	require.NoError(t, err)
	defer admin.Close(context.Background())
	ownerName := fmt.Sprintf("delivery_rollback_owner_%d", admin.PgConn().PID())
	runtimeName := fmt.Sprintf("delivery_rollback_runtime_%d", admin.PgConn().PID())
	ownerRole := pgx.Identifier{ownerName}.Sanitize()
	runtimeRole := pgx.Identifier{runtimeName}.Sanitize()
	const password = "delivery-rollback-integration"
	_, err = admin.Exec(ctx, fmt.Sprintf(`CREATE ROLE %s LOGIN PASSWORD '%s'; CREATE ROLE %s LOGIN NOINHERIT PASSWORD '%s'`,
		ownerRole, password, runtimeRole, password))
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, err := pgx.Connect(context.Background(), adminDSN)
		if err == nil {
			defer cleanup.Close(context.Background())
			_, _ = cleanup.Exec(context.Background(), "REASSIGN OWNED BY "+ownerRole+" TO CURRENT_USER; DROP OWNED BY "+ownerRole+", "+runtimeRole+"; DROP ROLE "+ownerRole+", "+runtimeRole)
		}
	})
	dbName := admin.Config().Database
	_, err = admin.Exec(ctx, "ALTER DATABASE "+pgx.Identifier{dbName}.Sanitize()+" OWNER TO "+ownerRole)
	require.NoError(t, err)
	require.NoError(t, admin.Close(ctx))
	ownerURL, err := url.Parse(adminDSN)
	require.NoError(t, err)
	ownerURL.User = url.UserPassword(ownerName, password)
	ownerDSN := ownerURL.String()
	observerURL := *ownerURL
	observerURL.Path, observerURL.RawPath = "/postgres", ""
	runtimeURL := *ownerURL
	runtimeURL.User = url.UserPassword(runtimeName, password)

	// A client Close can return before PostgreSQL removes the backend from
	// pg_stat_activity. Observe it with the migration owner's visibility
	// from a separate database, so the observer stays outside the fence.
	awaitClientExit := func(t *testing.T) {
		t.Helper()
		observer, err := pgx.Connect(ctx, observerURL.String())
		require.NoError(t, err)
		defer observer.Close(context.Background())
		require.EventuallyWithT(t, func(check *assert.CollectT) {
			var clients int
			require.NoError(check, observer.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
WHERE datname=$1
  AND (backend_type='client backend' OR (backend_type IS NULL AND usesysid IS NOT NULL))`, dbName).Scan(&clients))
			require.Zero(check, clients)
		}, 2*time.Second, 20*time.Millisecond)
	}
	cli := func(args ...string) error {
		_, _, err := runCommandFS(t, migrations.FS, append(args, "--dsn", ownerDSN), nil)
		return err
	}
	withOwner := func(action func(*pgx.Conn)) {
		conn, err := pgx.Connect(ctx, ownerDSN)
		require.NoError(t, err)
		defer conn.Close(context.Background())
		action(conn)
	}
	exec := func(query string) int64 {
		var affected int64
		withOwner(func(conn *pgx.Conn) {
			tag, err := conn.Exec(ctx, query)
			require.NoError(t, err)
			affected = tag.RowsAffected()
		})
		return affected
	}
	snapshot := func() deliveryRollbackSnapshot {
		var s deliveryRollbackSnapshot
		withOwner(func(conn *pgx.Conn) {
			err := conn.QueryRow(ctx, `SELECT
    (SELECT max(version_id) FROM goose_db_version WHERE is_applied),
    p.generation::text,p.leased,p.pending,
    EXISTS (SELECT FROM pg_attribute WHERE attrelid='kaname.delivery_protocol'::regclass
            AND attname='response_review_pending' AND NOT attisdropped),
    to_regclass('kaname.operations_pending_response_review') IS NOT NULL,
    EXISTS (SELECT FROM pg_trigger WHERE tgrelid='kaname.token_signing_keys'::regclass
            AND tgname='signing_retirement_observation' AND tgenabled='O'),
    EXISTS (SELECT FROM pg_attribute WHERE attrelid='kaname.users'::regclass
            AND attname='recovery_address_generation' AND NOT attisdropped),
    EXISTS (SELECT FROM pg_trigger WHERE tgrelid='kaname.users'::regclass
            AND tgname='change_recovery_address_generation' AND tgenabled='O'),
    (SELECT count(*) FROM pg_trigger WHERE tgfoid=to_regprocedure('kaname.guard_delivery_fence_v1()') AND tgenabled='O'),
    to_regclass('kaname.audit_outbox') IS NOT NULL,
    to_regclass('kaname.invite_mail_outbox') IS NOT NULL,
    to_regclass('kaname.recovery_dispatch') IS NOT NULL
    FROM kaname.delivery_protocol AS p WHERE singleton`).Scan(&s.version, &s.generation, &s.leased, &s.pending,
				&s.reviewColumn, &s.reviewIndex, &s.retirementGuard, &s.addressColumn, &s.addressTrigger,
				&s.fenceTriggers, &s.auditOutbox, &s.mailOutbox, &s.recoveryQueue)
			require.NoError(t, err)
		})
		return s
	}

	t.Run("historical-rollback-ranges", func(t *testing.T) {
		testDeliveryRollbackHistoricalRanges(t, ownerURL.User)
	})

	// Exercise a true one-step rollback at the signing guard's own head
	// before checking the full range from the current release.
	const signingHead = "20261228044119"
	require.NoError(t, cli("up", "--target", signingHead))
	exec("UPDATE kaname.delivery_protocol SET leased=true,pending=false WHERE singleton")
	initial := snapshot()
	require.EqualValues(t, 20261228044119, initial.version)
	require.True(t, initial.retirementGuard)
	require.True(t, initial.reviewColumn && initial.reviewIndex)
	require.True(t, initial.addressColumn && initial.addressTrigger && initial.leased && !initial.pending)
	require.Equal(t, 3, initial.fenceTriggers)
	t.Run("unblock-authority-barrier-skips-unrelated-step", func(t *testing.T) {
		withOwner(func(conn *pgx.Conn) {
			tx, err := conn.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(context.Background())
			_, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(1262569283,0)")
			require.NoError(t, err)
			require.NoError(t, cli("down"))
		})
	})
	keysOnly := initial
	keysOnly.version = 20261228044118
	keysOnly.retirementGuard = false
	require.Equal(t, keysOnly, snapshot())
	require.NoError(t, cli("down"))
	reviewOnly := keysOnly
	reviewOnly.version = 20261228044117
	reviewOnly.reviewColumn, reviewOnly.reviewIndex = false, false
	require.Equal(t, reviewOnly, snapshot())
	require.NoError(t, cli("down"))
	addressOnly := reviewOnly
	addressOnly.version = deliveryFenceVersion
	addressOnly.addressColumn, addressOnly.addressTrigger = false, false
	require.Equal(t, addressOnly, snapshot(), "plain Down takes only one step without removing the fence")
	require.NoError(t, cli("up", "--target", signingHead))
	require.Equal(t, initial, snapshot())
	dropFence := func(extra ...string) error {
		return cli(append([]string{"down", "--target", "20261228044115"}, extra...)...)
	}
	const confirmed = "--confirm-delivery-workers-stopped"
	const beforeProtocol = "20261228044111"
	const bindingHead = "20261228044256"
	const invitationHead = "20261228044259"
	const providerHead = "20261228044332"
	const executionHead = "20261228044326"
	const emptyAccountHead = "20261228044335"
	const projectProjectionHead = "20261228044338"
	const targetProjectHead = "20261229001342"
	upToEmptyAccount := func() error { return cli("up", "--target", emptyAccountHead) }
	upToProjectProjection := func() error { return cli("up", "--target", projectProjectionHead) }
	upToTargetProject := func() error { return cli("up", "--target", targetProjectHead) }
	downToProjectProjection := func() error { return cli("down", "--target", projectProjectionHead) }
	downToBindingVerification := func() error { return cli("down", "--target", bindingHead) }
	downToEmptyAccount := func() error { return cli("down", "--target", emptyAccountHead) }
	upToProvider := func() error { return cli("up", "--target", providerHead) }
	downToProvider := func() error { return cli("down", "--target", providerHead) }
	downToExecution := func() error { return cli("down", "--target", executionHead) }
	rollbackRange := func() error { return cli("down", "--target", beforeProtocol, confirmed) }
	require.EqualValues(t, 1, exec(`INSERT INTO kaname.operations
    (id,description,done,response_type,response_data,secret_response_state,secret_response_id,
     secret_response_type,secret_response_at,secret_response_hash)
    VALUES ('rollback-review','synthetic response',true,'test.review',''::bytea,1,
            'rollback-review','test.review',now(),pg_catalog.sha256(''::bytea))`))
	exec(`INSERT INTO kaname.audit_outbox (id,event_type,event_payload,status,attempts,sent_at)
VALUES ('evt_00000000000000000000000001','test.rollback','{}','sent',1,now());
INSERT INTO kaname.invite_mail_outbox (id,event_type,payload,resource_id,attempt_count,sent_at)
VALUES (950,'mail.invite.send','{"to":"rollback@example.invalid"}','rollback-recipient',1,now());`)
	receipts := func() string {
		t.Helper()
		var digest string
		withOwner(func(conn *pgx.Conn) {
			require.NoError(t, conn.QueryRow(ctx, `SELECT encode(sha256(convert_to(jsonb_build_array(
    a.xmin::text,to_jsonb(a),m.xmin::text,to_jsonb(m))::text,'UTF8')),'hex')
FROM kaname.audit_outbox a CROSS JOIN kaname.invite_mail_outbox m
WHERE a.id='evt_00000000000000000000000001' AND a.status='sent' AND a.sent_at IS NOT NULL
  AND m.id=950 AND m.sent_at IS NOT NULL`).Scan(&digest))
		})
		return digest
	}
	sentReceipts := receipts()
	type personalCatalogImage struct {
		attributes, bodies string
	}
	personalCatalog := func() personalCatalogImage {
		t.Helper()
		var image personalCatalogImage
		var count int
		withOwner(func(conn *pgx.Conn) {
			require.NoError(t, conn.QueryRow(ctx, `SELECT count(*),
    encode(sha256(convert_to(jsonb_agg(to_jsonb(p)-'prosrc' ORDER BY p.oid)::text,'UTF8')),'hex'),
    encode(sha256(convert_to(jsonb_agg(p.prosrc ORDER BY p.oid)::text,'UTF8')),'hex')
FROM pg_proc p WHERE p.oid IN (
    'kaname._authority_personal_bootstrap_frontier_v1(jsonb)'::regprocedure,
    'kaname.authority_personal_bootstrap_ready_v1()'::regprocedure,
    'kaname._authority_project_create_gen1_dependencies_v1(oid)'::regprocedure,
    'kaname.authority_project_create_gen1_ready_v1(oid,text)'::regprocedure
)`).Scan(&count, &image.attributes, &image.bodies))
		})
		require.Equal(t, 4, count)
		return image
	}
	// Compare ledger row identities, exact stored state and catalog definitions
	// across a failed rollback without ever printing the contents of responses.
	type rollbackImage struct {
		review, receipts string
		personal         personalCatalogImage
	}
	reviewSnapshot := func() rollbackImage {
		t.Helper()
		var image rollbackImage
		withOwner(func(conn *pgx.Conn) {
			require.NoError(t, conn.QueryRow(ctx, `SELECT encode(pg_catalog.sha256(convert_to(jsonb_build_array(
    (SELECT jsonb_agg(to_jsonb(v) ORDER BY v.id) FROM goose_db_version v),
    (SELECT to_jsonb(o) FROM kaname.operations o WHERE id='rollback-review'),
    (SELECT to_jsonb(p) FROM kaname.delivery_protocol p),
    (SELECT jsonb_agg(to_jsonb(k) ORDER BY kid) FROM kaname.token_signing_keys k),
    (SELECT jsonb_agg(jsonb_build_array(a.xmin::text,to_jsonb(a)) ORDER BY a.event_id) FROM kaname.audit_delivery a),
    (SELECT jsonb_agg(jsonb_build_array(m.xmin::text,to_jsonb(m)) ORDER BY m.mail_id) FROM kaname.invite_mail_delivery m),
    (SELECT jsonb_agg(jsonb_build_array(r.xmin::text,to_jsonb(r)) ORDER BY r.id) FROM kaname.recovery_dispatch r),
    (SELECT jsonb_agg(to_jsonb(f) ORDER BY f.oid) FROM pg_proc f
        WHERE f.pronamespace='kaname'::regnamespace
          AND f.proname IN ('_authority_role_gen1_outputs_v1','_authority_output_guards_v1',
                            'authority_sa_key_issue_prewait_v1','authority_sa_key_issue_ready_v1',
                            'authority_sa_key_issue_execute_v1','_authority_registration_siem_take_v1',
                            'authority_binding_verify_empty_account_v1','authority_binding_finalize_empty_account_v1',
                            'authority_binding_stage_capture_scoped_delta_v1','authority_binding_stage_capture_scoped_delta_v2',
                            '_authority_binding_confirm_projection_v1','authority_binding_stage_rebase_publication_v5',
                            '_authority_binding_stage_target_project_coordinates_v1','authority_binding_stage_capture_target_project_v1',
                            'authority_parallel_registration_enter_v1','authority_parallel_registration_enter_v2',
                            '_authority_parallel_registration_epoch_flush_v1','workload_siem_account_event',
                            'workload_siem_account_receipt','workload_siem_after_retention',
                            '_authority_binding_record_publication_delta_v1',
                            'authority_binding_stage_rebase_publication_v3',
                            'authority_binding_stage_rebase_publication_v4',
                            '_authority_binding_record_account_create_v1',
                            '_authority_binding_invite_confirmation_reader_ready_v1',
                            '_authority_binding_invite_confirmation_sources_v1',
                            '_authority_binding_invite_confirmation_capture_v1',
                            '_authority_binding_invite_confirmation_stage_v1',
                            '_authority_binding_record_invite_confirmation_v1',
                            '_authority_binding_invite_confirmation_history_v1',
                            'authority_binding_stage_sequence_capture_v3',
                            '_authority_crud_storage_v3',
                            '_authority_full_contract_storage_v3',
                            'authority_metadata_service_account_access_label_ready_v1',
                            '_authority_metadata_user_exports_v1',
                            'authority_metadata_user_install_v1',
                            '_authority_native_delete_batch_graph_v4')),
    (SELECT to_regclass('kaname_reconcile.binding_invite_confirmation_delta')::oid),
    (SELECT jsonb_agg(jsonb_build_array(pg_get_triggerdef(t.oid),t.tgenabled) ORDER BY t.oid)
       FROM pg_trigger t WHERE (t.tgrelid='kaname.users'::regclass AND t.tgname='binding_epoch_invite_capture')
          OR (t.tgrelid='kaname.authority_binding_epoch'::regclass AND t.tgname='binding_invite_confirmation_delta')),
    (SELECT jsonb_agg(pg_get_indexdef(i.indexrelid) ORDER BY i.indexrelid)
       FROM pg_index i WHERE i.indrelid=to_regclass('kaname_reconcile.binding_invite_confirmation_delta')),
    (SELECT to_regclass('kaname_reconcile.binding_account_create_delta')::oid),
    (SELECT jsonb_agg(jsonb_build_array(pg_get_triggerdef(t.oid),t.tgenabled) ORDER BY t.oid)
       FROM pg_trigger t WHERE t.tgrelid='kaname.authority_binding_epoch'::regclass
          AND t.tgname='binding_account_create_delta'),
    (SELECT jsonb_agg(pg_get_indexdef(i.indexrelid) ORDER BY i.indexrelid) FROM pg_index i
       WHERE i.indexrelid IN (to_regclass('kaname.binding_account_create_mirror_parent'),
                             to_regclass('kaname.binding_account_create_pointer_subject'),
                             to_regclass('kaname_reconcile.binding_account_create_delta_xid'))),
    (SELECT pg_get_functiondef('kaname.guard_signing_retirement_v1()'::regprocedure)),
    (SELECT pg_get_functiondef('kaname._authority_user_unblock_effect_reserve_v1(uuid,text,text)'::regprocedure)),
    (SELECT pg_get_functiondef('kaname._authority_user_unblock_enrollment_storage_v1()'::regprocedure)),
    (SELECT pg_get_functiondef('kaname.authority_binding_epoch_changed()'::regprocedure)),
    (SELECT to_regclass('kaname_reconcile.binding_verification_delta')::oid),
    (SELECT to_regprocedure('kaname.authority_binding_local_epoch_lock_v3(text[],jsonb,bigint,uuid,integer,integer)')::oid),
    (SELECT to_regprocedure('kaname.authority_binding_stage_rebase_publication_v2(text,text[],jsonb,bigint,uuid,integer,integer)')::oid),
    (SELECT jsonb_agg(jsonb_build_array(pg_get_triggerdef(t.oid),t.tgenabled) ORDER BY t.oid)
        FROM pg_trigger t WHERE t.tgrelid='kaname.token_signing_keys'::regclass),
    (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.attnum) FROM pg_attribute a
        WHERE a.attrelid='kaname.token_signing_keys'::regclass AND NOT a.attisdropped),
    (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.attnum) FROM pg_attribute a
        WHERE a.attrelid='kaname.operations'::regclass AND NOT a.attisdropped),
    (SELECT jsonb_agg(pg_get_indexdef(i.indexrelid) ORDER BY i.indexrelid) FROM pg_index i
        WHERE i.indrelid='kaname.operations'::regclass),
    (SELECT jsonb_agg(pg_get_constraintdef(c.oid) ORDER BY c.oid) FROM pg_constraint c
        WHERE c.conrelid='kaname.operations'::regclass),
    (SELECT jsonb_agg(pg_get_triggerdef(t.oid) ORDER BY t.oid) FROM pg_trigger t
        WHERE t.tgrelid='kaname.operations'::regclass)
    )::text, 'UTF8')), 'hex')`).Scan(&image.review))
		})
		image.personal = personalCatalog()
		image.receipts = receipts()
		return image
	}
	intact := reviewSnapshot()
	requireSQLState := func(err error, code string) {
		t.Helper()
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, code, pgErr.Code, "%v", err)
	}
	requireUnchanged := func(err error, state string) {
		t.Helper()
		requireSQLState(err, state)
		require.Equal(t, initial, snapshot())
		require.Equal(t, intact, reviewSnapshot())
	}

	// The oldest possible local timestamp is not an observation of COMMIT.
	// Exercise both the one-step rollback and the full transaction under the
	// same migration owner before any dependent DDL is allowed.
	require.EqualValues(t, 1, exec(`INSERT INTO kaname.token_signing_keys
    (kid,algorithm,state,public_key_pem,private_key_wrapped,created_at,not_after,retired_at)
    VALUES ('rollback-key','EdDSA','RETIRED','fixture',decode('01','hex'),
            now()-interval '10 days',now()+interval '1 day',now()-interval '2 days')`))
	plainDown := func() error { return cli("down") }
	for _, step := range []string{"unseen", "observed"} {
		if step == "observed" {
			require.EqualValues(t, 1, exec(`UPDATE kaname.token_signing_keys
    SET retirement_seen_at=now()-interval '2 days' WHERE kid='rollback-key'`))
		}
		intact = reviewSnapshot()
		for _, down := range []func() error{plainDown, rollbackRange} {
			err := down()
			require.ErrorContains(t, err, "observed signing key retirement window")
			requireUnchanged(err, "55000")
		}
	}
	withOwner(func(conn *pgx.Conn) {
		tx, err := conn.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(context.Background())
		_, err = tx.Exec(ctx, "LOCK TABLE kaname.token_signing_keys IN ROW EXCLUSIVE MODE")
		require.NoError(t, err)
		requireUnchanged(plainDown(), "55P03")
		requireUnchanged(rollbackRange(), "55P03")
	})
	ageRetirement := func() {
		withOwner(func(conn *pgx.Conn) {
			ageDeliveryRollbackSigningObservation(t, conn, "rollback-key")
		})
		require.True(t, snapshot().retirementGuard)
	}
	ageRetirement()
	require.NoError(t, plainDown())
	require.Equal(t, keysOnly, snapshot())
	require.NoError(t, cli("up", "--target", "20261228044120"))
	initial.version = userUnblockReservationVersion
	require.Equal(t, initial, snapshot())
	withOwner(func(conn *pgx.Conn) {
		var preserved bool
		require.NoError(t, conn.QueryRow(ctx, `SELECT state='RETIRED' AND retirement_seen_at IS NULL
            AND retirement_xid IS NULL FROM kaname.token_signing_keys WHERE kid='rollback-key'`).Scan(&preserved))
		require.True(t, preserved)
	})
	ageRetirement()
	intact = reviewSnapshot()

	checkAuthority := func(t *testing.T) {
		withOwner(func(conn *pgx.Conn) {
			tx, err := conn.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(context.Background())
			// The holder already entered authority and also owns a relation
			// lock needed by the group. The authority rejection must win.
			_, err = tx.Exec(ctx, `SET LOCAL idle_in_transaction_session_timeout='10s';
SELECT pg_advisory_xact_lock_shared(1262569283,0);
LOCK TABLE kaname.operations IN ROW EXCLUSIVE MODE`)
			require.NoError(t, err)
			for _, scenario := range []struct {
				name string
				down func() error
			}{{"one-step", plainDown}, {"grouped", rollbackRange}} {
				t.Run(scenario.name, func(t *testing.T) {
					start := time.Now()
					err := scenario.down()
					require.Less(t, time.Since(start), 2*time.Second)
					var busy *pgconn.PgError
					require.ErrorAs(t, err, &busy)
					require.Equal(t, "55P03", busy.Code)
					require.Equal(t, "rollback authority protocol is busy", busy.Message)
					require.Equal(t, initial, snapshot())
					require.Equal(t, intact, reviewSnapshot())
				})
			}
		})
	}
	t.Run("unblock-authority-barrier-refuses-entire-request", checkAuthority)
	require.NoError(t, cli("up", "--target", bindingHead))
	initial.version = bindingVerificationVersion
	require.Equal(t, initial, snapshot())
	intact = reviewSnapshot()
	t.Run("verification-authority-barrier-refuses-entire-request", checkAuthority)
	// An unavailable journal cannot leave either cut half-applied.
	withOwner(func(conn *pgx.Conn) {
		tx, err := conn.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(context.Background())
		_, err = tx.Exec(ctx, "LOCK TABLE kaname_reconcile.binding_verification_delta IN ACCESS SHARE MODE")
		require.NoError(t, err)
		requireUnchanged(plainDown(), "55P03")
	})

	predecessor := personalCatalog()
	require.NoError(t, cli("up", "--target", invitationHead))
	initial.version = invitationDeliveryVersion
	require.Equal(t, initial, snapshot())
	invitation := personalCatalog()
	require.Equal(t, predecessor.attributes, invitation.attributes)
	require.NotEqual(t, predecessor.bodies, invitation.bodies)
	intact = reviewSnapshot()
	t.Run("invitation-authority-barrier-refuses-entire-request", checkAuthority)
	t.Run("invitation-plain-down-restores-predecessor", func(t *testing.T) {
		require.NoError(t, plainDown())
		require.EqualValues(t, bindingVerificationVersion, snapshot().version)
		require.Equal(t, predecessor, personalCatalog())
		require.Equal(t, sentReceipts, receipts())
		require.NoError(t, cli("up", "--target", invitationHead))
		require.Equal(t, initial, snapshot())
		require.Equal(t, invitation, personalCatalog())
	})
	carryBody := func() string {
		t.Helper()
		var body string
		withOwner(func(conn *pgx.Conn) {
			require.NoError(t, conn.QueryRow(ctx, `SELECT string_agg(p.prosrc, '|' ORDER BY p.proname)
FROM pg_proc p WHERE p.oid IN ('kaname.authority_policy_carrier_flush()'::regprocedure,
    'kaname._authority_parallel_registration_epoch_flush_v1()'::regprocedure)
HAVING count(*)=2`).Scan(&body))
		})
		return body
	}
	orderBody := carryBody()
	require.NoError(t, cli("up", "--target", "20261228044305"))
	initial.version = registrationCarrierVersion
	require.Equal(t, initial, snapshot())
	carrierBody := carryBody()
	require.NotEqual(t, orderBody, carrierBody)
	intact = reviewSnapshot()
	t.Run("carrier-authority-barrier-refuses-entire-request", checkAuthority)
	require.Equal(t, carrierBody, carryBody())
	t.Run("carrier-plain-down-restores-predecessor", func(t *testing.T) {
		require.NoError(t, plainDown())
		require.EqualValues(t, registrationOrderVersion, snapshot().version)
		require.Equal(t, orderBody, carryBody())
		require.Equal(t, sentReceipts, receipts())
		require.NoError(t, cli("up", "--target", "20261228044305"))
		require.Equal(t, initial, snapshot())
		require.Equal(t, carrierBody, carryBody())
	})
	t.Run("retention-blocks-downgrade-before-any-DDL", func(t *testing.T) {
		require.NoError(t, cli("up", "--target", "20261228044308"))
		retention := initial
		retention.version = bearerLetterRetentionVersion
		require.Equal(t, retention, snapshot())
		exec(`INSERT INTO kaname.invite_mail_outbox(id,event_type,resource_id,payload) VALUES
			(953,'mail.recovery.send','rollback-letter',
			 jsonb_build_object('to','test@example.invalid','code','synthetic',
			 'code_expires_at',clock_timestamp()+interval '1 hour'))`)
		for _, args := range [][]string{{"down"}, {"down", "--target", invitationHead}} {
			err := cli(args...)
			requireSQLState(err, "55000")
			require.ErrorContains(t, err, "outstanding bearer letters")
			require.Equal(t, retention, snapshot())
			require.Equal(t, carrierBody, carryBody())
			require.Zero(t, exec("DELETE FROM kaname.invite_mail_outbox WHERE id=953"))
		}
		require.EqualValues(t, 1, exec(`UPDATE kaname.invite_mail_outbox SET
			payload=jsonb_set(payload,'{code_expires_at}',to_jsonb(clock_timestamp()-interval '1 hour')) WHERE id=953`))
		require.EqualValues(t, 1, exec("DELETE FROM kaname.invite_mail_outbox WHERE id=953"))
		require.NoError(t, cli("down"))
		require.Equal(t, initial, snapshot())
		// Even after a clean rollback the older product writes absolute
		// recovery deadlines and runs its minutes-only sweep on startup.
		exec(`INSERT INTO kaname.invite_mail_outbox(id,event_type,resource_id,payload)
			VALUES (954,'mail.recovery.send','after-down',jsonb_build_object(
				'to','after-down@example.invalid','code','synthetic','code_expires_at',now()+interval '1 hour'))`)
		require.Zero(t, exec(`DELETE FROM kaname.invite_mail_outbox WHERE id=954
			AND created_at+make_interval(mins=>coalesce((payload->>'code_valid_minutes')::int,0))<=now()`))
		require.EqualValues(t, 1, exec(`UPDATE kaname.invite_mail_outbox SET
			payload=jsonb_set(payload,'{code_expires_at}',to_jsonb(now()-interval '1 hour')) WHERE id=954`))
		require.EqualValues(t, 1, exec("DELETE FROM kaname.invite_mail_outbox WHERE id=954"))
	})
	require.NoError(t, cli("down", "--target", invitationHead))
	initial.version = invitationDeliveryVersion
	require.Equal(t, initial, snapshot())
	require.Equal(t, orderBody, carryBody())
	intact = reviewSnapshot()
	// Rollback must preserve live attempts as well as the sent receipts.
	exec(`BEGIN;
SELECT kaname.mark_delivery_fence_generation_v1(generation,'audit') FROM kaname.delivery_protocol;
INSERT INTO kaname.audit_delivery (event_id,generation,lease_token,lease_until)
SELECT 'cli-predecessor-audit',generation,gen_random_uuid(),now()+interval '1 hour' FROM kaname.delivery_protocol;
INSERT INTO kaname.invite_mail_delivery (mail_id,lease_token,lease_until)
VALUES (952,gen_random_uuid(),now()+interval '1 hour');
COMMIT;`)
	const roleHead = "20261228044311"
	const bindingFullHead = "20261228044314"
	const bindingAccountHead = "20261228044317"
	const bindingInviteConfirmationHead = "20261228044320"
	const bindingAccountCertificateHead = "20261228044323"
	deliveryDebt := func(t *testing.T) string {
		t.Helper()
		var value string
		withOwner(func(conn *pgx.Conn) {
			require.NoError(t, conn.QueryRow(ctx, `SELECT jsonb_build_array(
				a.xmin::text, to_jsonb(a), m.xmin::text, to_jsonb(m))::text
				FROM kaname.audit_delivery a CROSS JOIN kaname.invite_mail_delivery m
				WHERE a.event_id='cli-predecessor-audit' AND m.mail_id=952`).Scan(&value))
		})
		return value
	}
	t.Run("role-output", func(t *testing.T) {
		require.NoError(t, cli("up", "--target", roleHead))
		initial.version = roleOutputReservationVersion
		require.Equal(t, initial, snapshot())
		intact = reviewSnapshot()
		t.Run("authority", checkAuthority)
		t.Run("live-delivery", func(t *testing.T) {
			awaitClientExit(t)
			err := rollbackRange()
			require.ErrorContains(t, err, "resolve outstanding audit attempts")
			requireUnchanged(err, "55000")
		})
		t.Run("unapplied-predecessor", func(t *testing.T) {
			exec("INSERT INTO goose_db_version(version_id,is_applied) VALUES (20261228044308,false)")
			defer exec("DELETE FROM goose_db_version WHERE version_id=20261228044308 AND NOT is_applied")
			before := reviewSnapshot()
			for _, down := range []func() error{plainDown, rollbackRange} {
				result := down()
				requireSQLState(result, "55000")
				require.ErrorContains(t, result, "expected migration history")
				require.Equal(t, initial, snapshot())
				require.Equal(t, before, reviewSnapshot())
			}
		})
		t.Run("plain-down-up", func(t *testing.T) {
			require.Equal(t, intact, reviewSnapshot())
			debt := deliveryDebt(t)
			require.NoError(t, plainDown())
			require.EqualValues(t, bearerLetterRetentionVersion, snapshot().version)
			require.Equal(t, debt, deliveryDebt(t))
			require.NoError(t, cli("up", "--target", roleHead))
			require.Equal(t, initial, snapshot())
			require.Equal(t, sentReceipts, receipts())
			require.Equal(t, debt, deliveryDebt(t))
		})
		require.NoError(t, cli("down", "--target", invitationHead))
		initial.version = invitationDeliveryVersion
		require.Equal(t, initial, snapshot())
	})
	t.Run("binding-suffix", func(t *testing.T) {
		exec("GRANT USAGE ON SCHEMA kaname TO " + runtimeRole +
			"; GRANT SELECT ON kaname.access_bindings, kaname.access_binding_emitted_tuples TO " + runtimeRole)
		bindingState := func(t *testing.T) string {
			t.Helper()
			var digest string
			withOwner(func(conn *pgx.Conn) {
				require.NoError(t, conn.QueryRow(ctx, `SELECT encode(sha256(convert_to(jsonb_build_array(
    (SELECT jsonb_agg(jsonb_build_array(e.xmin::text,to_jsonb(e)) ORDER BY e.scope) FROM kaname.authority_binding_epoch e),
    (SELECT jsonb_agg(jsonb_build_array(b.xmin::text,to_jsonb(b)) ORDER BY b.id) FROM kaname.access_bindings b),
    (SELECT jsonb_agg(jsonb_build_array(e.xmin::text,to_jsonb(e)) ORDER BY to_jsonb(e)::text)
       FROM kaname.access_binding_emitted_tuples e)
)::text,'UTF8')),'hex')`).Scan(&digest))
			})
			return digest
		}
		checkRuntimeReaders := func(t *testing.T, head, predecessor string, predecessorVersion int64) {
			t.Helper()
			const epoch = "SELECT kaname.authority_binding_epoch_read(NULL::text[])::text"
			const bindings = "SELECT count(*)::text FROM kaname.access_bindings"
			const emitted = "SELECT count(*)::text FROM kaname.access_binding_emitted_tuples"
			for _, reader := range []struct {
				name, relation, first, next string
			}{
				{"epoch-then-bindings", "kaname.authority_binding_epoch", epoch, bindings},
				{"bindings-then-emitted", "kaname.access_bindings", bindings, emitted},
			} {
				t.Run(reader.name, func(t *testing.T) {
					before, bindingsBefore, debt := reviewSnapshot(), bindingState(t), deliveryDebt(t)
					conn, err := pgx.Connect(ctx, runtimeURL.String())
					require.NoError(t, err)
					defer conn.Close(context.Background())
					tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
					require.NoError(t, err)
					defer tx.Rollback(context.Background())
					var first string
					require.NoError(t, tx.QueryRow(ctx, reader.first).Scan(&first))
					var holdsRelation, holdsAuthority bool
					require.NoError(t, tx.QueryRow(ctx, `SELECT
    EXISTS (SELECT FROM pg_locks WHERE pid=pg_backend_pid() AND granted
        AND mode='AccessShareLock' AND relation=$1::regclass),
    EXISTS (SELECT FROM pg_locks WHERE pid=pg_backend_pid() AND granted AND locktype='advisory')`,
						reader.relation).Scan(&holdsRelation, &holdsAuthority))
					require.True(t, holdsRelation, "the first read must hold its relation")
					require.False(t, holdsAuthority, "the reader does not enter the authority write protocol")

					// Down must return while the read transaction still holds its first relation.
					start := time.Now()
					err = cli("down", "--target", predecessor)
					require.Less(t, time.Since(start), 2*time.Second)
					var busy *pgconn.PgError
					require.ErrorAs(t, err, &busy)
					require.Equal(t, "55P03", busy.Code)
					require.Equal(t, "rollback authority dependencies are busy", busy.Message)

					require.Equal(t, initial, snapshot())
					require.Equal(t, before, reviewSnapshot())
					require.Equal(t, bindingsBefore, bindingState(t))
					var continued, repeated string
					require.NoError(t, tx.QueryRow(ctx, reader.next).Scan(&continued))
					require.NotEmpty(t, continued)
					require.NoError(t, tx.QueryRow(ctx, reader.first).Scan(&repeated))
					require.Equal(t, first, repeated)
					require.NoError(t, tx.Commit(ctx))
					require.NoError(t, conn.Close(ctx))

					require.NoError(t, cli("down", "--target", predecessor))
					predecessorSnapshot := initial
					predecessorSnapshot.version = predecessorVersion
					require.Equal(t, predecessorSnapshot, snapshot())
					require.Equal(t, bindingsBefore, bindingState(t))
					require.Equal(t, sentReceipts, receipts())
					require.Equal(t, debt, deliveryDebt(t))
					require.NoError(t, cli("up", "--target", head))
					require.Equal(t, initial, snapshot())
					require.Equal(t, bindingsBefore, bindingState(t))
					require.Equal(t, sentReceipts, receipts())
					require.Equal(t, debt, deliveryDebt(t))
				})
			}
		}
		require.NoError(t, cli("up", "--target", bindingFullHead))
		initial.version = bindingPublicationFullVersion
		intact = reviewSnapshot()
		t.Run("publication-authority", checkAuthority)
		t.Run("owner-and-fresh-transaction-required", func(t *testing.T) {
			var guard bytes.Buffer
			writeRollbackAuthority(&guard)
			reader, err := pgx.Connect(ctx, runtimeURL.String())
			require.NoError(t, err)
			defer reader.Close(context.Background())
			_, err = reader.Exec(ctx, guard.String())
			requireUnchanged(err, "42501")
			withOwner(func(conn *pgx.Conn) {
				tx, err := conn.Begin(ctx)
				require.NoError(t, err)
				defer tx.Rollback(context.Background())
				_, err = tx.Exec(ctx, "SELECT pg_current_xact_id()")
				require.NoError(t, err)
				_, err = tx.Exec(ctx, guard.String())
				requireUnchanged(err, "25001")
			})
		})

		require.NoError(t, cli("up", "--target", bindingAccountHead))
		initial.version = bindingAccountCreateVersion
		intact = reviewSnapshot()
		t.Run("account-authority", checkAuthority)
		t.Run("account-runtime-readers", func(t *testing.T) {
			checkRuntimeReaders(t, bindingAccountHead, bindingFullHead, bindingPublicationFullVersion)
		})
		require.NoError(t, cli("up", "--target", bindingInviteConfirmationHead))
		initial.version = bindingInviteConfirmationVersion
		intact = reviewSnapshot()
		t.Run("invite-confirmation-authority", checkAuthority)
		t.Run("invite-confirmation-runtime-readers", func(t *testing.T) {
			checkRuntimeReaders(t, bindingInviteConfirmationHead, bindingAccountHead, bindingAccountCreateVersion)
		})
		intact = reviewSnapshot()
		t.Run("guard-pair-required", func(t *testing.T) {
			exec(`CREATE TRIGGER rollback_extra_guard BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON kaname.accounts
FOR EACH STATEMENT EXECUTE FUNCTION kaname.authority_protocol_statement_guard()`)
			defer exec("DROP TRIGGER rollback_extra_guard ON kaname.accounts")
			err := plainDown()
			requireUnchanged(err, "55000")
			require.ErrorContains(t, err, "authority guards are incomplete or disabled")
		})
		t.Run("grouped-journal-readers", func(t *testing.T) {
			// The earlier step's journal must already be available when the
			// first step starts. The history preflight must still run first.
			for _, journal := range []string{"binding_invite_confirmation_delta", "binding_account_create_delta", "binding_verification_delta"} {
				t.Run(journal, func(t *testing.T) {
					withOwner(func(conn *pgx.Conn) {
						tx, err := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
						require.NoError(t, err)
						defer tx.Rollback(context.Background())
						_, err = tx.Exec(ctx, "SELECT 1 FROM kaname_reconcile."+journal+" LIMIT 1")
						require.NoError(t, err)
						err = rollbackRange()
						requireUnchanged(err, "55P03")
						var busy *pgconn.PgError
						require.ErrorAs(t, err, &busy)
						require.Equal(t, "rollback authority dependencies are busy", busy.Message)
					})
				})
			}
		})
		t.Run("invite-confirmation-unapplied-predecessor", func(t *testing.T) {
			exec("INSERT INTO goose_db_version(version_id,is_applied) VALUES (20261228044317,false)")
			defer exec("DELETE FROM goose_db_version WHERE version_id=20261228044317 AND NOT is_applied")
			before := reviewSnapshot()
			err := plainDown()
			requireSQLState(err, "55000")
			require.ErrorContains(t, err, "expected migration history")
			require.Equal(t, initial, snapshot())
			require.Equal(t, before, reviewSnapshot())
		})
		t.Run("invite-confirmation-group-rollback-is-atomic", func(t *testing.T) {
			exec("CREATE VIEW kaname.rollback_account_view AS SELECT 1 FROM kaname_reconcile.binding_account_create_delta")
			defer exec("DROP VIEW kaname.rollback_account_view")
			requireUnchanged(cli("down", "--target", bindingFullHead), "2BP01")
		})
		t.Run("account-certificate", func(t *testing.T) {
			const metadataInstall = "authority_metadata_user_install_v1(regrole,regrole,boolean)"
			functions := []string{
				"kaname.authority_binding_stage_sequence_capture_v3(jsonb,text[],jsonb,integer,integer)",
				"kaname._authority_crud_storage_v3()",
				"kaname._authority_full_contract_storage_v3()",
				"kaname.authority_metadata_service_account_access_label_ready_v1()",
				"kaname._authority_metadata_user_exports_v1(oid,boolean)",
				"kaname." + metadataInstall,
			}
			type catalogImage struct {
				attributes string
				bodies     []string
			}
			catalog := func(t *testing.T) catalogImage {
				t.Helper()
				var image catalogImage
				withOwner(func(conn *pgx.Conn) {
					require.NoError(t, conn.QueryRow(ctx, `SELECT
    encode(sha256(convert_to(jsonb_agg(to_jsonb(p)-'prosrc' ORDER BY f.position)::text,'UTF8')),'hex'),
    array_agg(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') ORDER BY f.position)
FROM unnest($1::text[]) WITH ORDINALITY AS f(signature,position)
JOIN pg_proc p ON p.oid=to_regprocedure(f.signature)`, functions).Scan(&image.attributes, &image.bodies))
				})
				require.Len(t, image.bodies, len(functions))
				return image
			}
			inviteSnapshot := initial
			inviteCatalog := catalog(t)
			debt := deliveryDebt(t)
			applyCertificate := func() error { return cli("up", "--target", bindingAccountCertificateHead) }
			require.NoError(t, applyCertificate())
			initial.version = bindingAccountCertificateVersion
			require.Equal(t, initial, snapshot())
			certificateCatalog := catalog(t)
			require.Equal(t, inviteCatalog.attributes, certificateCatalog.attributes)
			for i, signature := range functions {
				require.NotEqual(t, inviteCatalog.bodies[i], certificateCatalog.bodies[i], signature)
			}
			intact = reviewSnapshot()
			t.Run("authority", checkAuthority)
			t.Run("unapplied-predecessor", func(t *testing.T) {
				exec("INSERT INTO goose_db_version(version_id,is_applied) VALUES (20261228044320,false)")
				defer exec("DELETE FROM goose_db_version WHERE version_id=20261228044320 AND NOT is_applied")
				before := reviewSnapshot()
				for _, down := range []func() error{
					plainDown,
					func() error { return cli("down", "--target", bindingInviteConfirmationHead) },
					func() error { return cli("down", "--target", bindingFullHead) },
				} {
					err := down()
					requireSQLState(err, "55000")
					require.ErrorContains(t, err, "expected migration history")
					require.Equal(t, initial, snapshot())
					require.Equal(t, before, reviewSnapshot())
				}
			})
			requireRefusalWithChangedBody := func(t *testing.T, signature, message string, changeBody func(string) string, command func() error) {
				t.Helper()
				var definition, body string
				withOwner(func(conn *pgx.Conn) {
					require.NoError(t, conn.QueryRow(ctx, `SELECT pg_get_functiondef(oid),prosrc
FROM pg_proc WHERE oid=$1::regprocedure`, signature).Scan(&definition, &body))
				})
				require.NotEmpty(t, body)
				changed := strings.Replace(definition, body, changeBody(body), 1)
				require.NotEqual(t, definition, changed)
				exec(changed)
				defer exec(definition)
				before, head := reviewSnapshot(), snapshot()
				err := command()
				requireSQLState(err, "55000")
				require.ErrorContains(t, err, message)
				require.Equal(t, head, snapshot())
				require.Equal(t, before, reviewSnapshot())
			}
			t.Run("changed-predecessor", func(t *testing.T) {
				const signature = "kaname._authority_native_delete_batch_graph_v4()"
				const message = "binding account certificate predecessor changed"
				unready := func(string) string { return "BEGIN RETURN false; END;" }
				requireRefusalWithChangedBody(t, signature, message, unready, plainDown)
				require.NoError(t, plainDown())
				requireRefusalWithChangedBody(t, signature, message, unready, applyCertificate)
				require.NoError(t, applyCertificate())
				require.Equal(t, certificateCatalog, catalog(t))
			})
			t.Run("changed-dependency", func(t *testing.T) {
				const message = "binding account certificate dependency changed: " + metadataInstall
				// The final body check runs after the preceding five replacements.
				comment := func(body string) string { return "\n-- synthetic rollback fixture\n" + body }
				requireRefusalWithChangedBody(t, "kaname."+metadataInstall, message, comment, plainDown)
				require.NoError(t, plainDown())
				requireRefusalWithChangedBody(t, "kaname."+metadataInstall, message, comment, applyCertificate)
				require.NoError(t, applyCertificate())
				require.Equal(t, certificateCatalog, catalog(t))
			})
			t.Run("group-rollback-is-atomic", func(t *testing.T) {
				groupDown := func() error { return cli("down", "--target", bindingFullHead) }
				exec("CREATE VIEW kaname.rollback_account_view AS SELECT 1 FROM kaname_reconcile.binding_account_create_delta")
				intact = reviewSnapshot()
				requireUnchanged(groupDown(), "2BP01")
				exec("DROP VIEW kaname.rollback_account_view")
				require.NoError(t, groupDown())
				require.EqualValues(t, bindingPublicationFullVersion, snapshot().version)
				require.Equal(t, inviteCatalog, catalog(t))
				require.NoError(t, applyCertificate())
				require.Equal(t, initial, snapshot())
				require.Equal(t, certificateCatalog, catalog(t))
				require.Equal(t, debt, deliveryDebt(t))
			})
			t.Run("plain-down-up", func(t *testing.T) {
				require.NoError(t, plainDown())
				require.Equal(t, inviteSnapshot, snapshot())
				require.Equal(t, inviteCatalog, catalog(t))
				require.Equal(t, sentReceipts, receipts())
				require.Equal(t, debt, deliveryDebt(t))
				require.NoError(t, applyCertificate())
				require.Equal(t, initial, snapshot())
				require.Equal(t, certificateCatalog, catalog(t))
			})
			t.Run("targeted-down-up", func(t *testing.T) {
				appliedVersions := func() []int64 {
					t.Helper()
					var versions []int64
					withOwner(func(conn *pgx.Conn) {
						require.NoError(t, conn.QueryRow(ctx, `SELECT array_agg(version_id ORDER BY version_id)
FROM (SELECT DISTINCT ON (version_id) version_id, is_applied
      FROM goose_db_version ORDER BY version_id, id DESC) AS latest
WHERE is_applied`).Scan(&versions))
					})
					return versions
				}
				history := appliedVersions()
				require.NotEmpty(t, history)
				require.EqualValues(t, bindingAccountCertificateVersion, history[len(history)-1])
				require.NoError(t, cli("down", "--target", bindingInviteConfirmationHead))
				require.Equal(t, history[:len(history)-1], appliedVersions())
				require.Equal(t, inviteSnapshot, snapshot())
				require.Equal(t, inviteCatalog, catalog(t))
				require.Equal(t, sentReceipts, receipts())
				require.Equal(t, debt, deliveryDebt(t))

				require.NoError(t, applyCertificate())
				require.Equal(t, history, appliedVersions())
				require.Equal(t, initial, snapshot())
				require.Equal(t, certificateCatalog, catalog(t))
				require.Equal(t, sentReceipts, receipts())
				require.Equal(t, debt, deliveryDebt(t))
			})
			t.Run("between-versions-target-keeps-predecessor", func(t *testing.T) {
				require.NoError(t, cli("down", "--target", "20261228044321"))
				require.Equal(t, inviteSnapshot, snapshot())
				require.Equal(t, inviteCatalog, catalog(t))
				require.Equal(t, sentReceipts, receipts())
				require.Equal(t, debt, deliveryDebt(t))
			})
			initial = inviteSnapshot
			intact = reviewSnapshot()
		})
		require.NoError(t, plainDown())
		initial.version = bindingAccountCreateVersion
		require.Equal(t, initial, snapshot())
		intact = reviewSnapshot()
		t.Run("unapplied-predecessor", func(t *testing.T) {
			exec("INSERT INTO goose_db_version(version_id,is_applied) VALUES (20261228044314,false)")
			defer exec("DELETE FROM goose_db_version WHERE version_id=20261228044314 AND NOT is_applied")
			before := reviewSnapshot()
			err := plainDown()
			requireSQLState(err, "55000")
			require.ErrorContains(t, err, "expected migration history")
			require.Equal(t, initial, snapshot())
			require.Equal(t, before, reviewSnapshot())
		})
		t.Run("late-refusal-keeps-both-migrations", func(t *testing.T) {
			exec("CREATE VIEW kaname.rollback_binding_view AS SELECT 1 FROM kaname_reconcile.binding_verification_delta")
			defer exec("DROP VIEW kaname.rollback_binding_view")
			requireUnchanged(cli("down", "--target", "20261228044120"), "2BP01")
		})
		require.NoError(t, plainDown())
		require.EqualValues(t, bindingPublicationFullVersion, snapshot().version)
		require.NoError(t, plainDown())
		require.EqualValues(t, roleOutputReservationVersion, snapshot().version)
		require.NoError(t, cli("up", "--target", bindingAccountHead))
		require.Equal(t, initial, snapshot())
		// The target is between files and keeps the exact preceding version.
		require.NoError(t, cli("down", "--target", "20261228044312"))
		require.EqualValues(t, roleOutputReservationVersion, snapshot().version)
		require.NoError(t, cli("down", "--target", invitationHead))
		initial.version = invitationDeliveryVersion
		require.Equal(t, initial, snapshot())
	})
	for _, command := range []struct {
		name        string
		args        []string
		predecessor int64
	}{
		{"plain-down", []string{"down"}, bindingVerificationVersion},
		{"targeted-down", []string{"down", "--target", bindingHead}, bindingVerificationVersion},
		{"grouped-down", []string{"down", "--target", "20261228044255"}, userUnblockReservationVersion},
	} {
		for _, missing := range []bool{true, false} {
			state := "unapplied"
			if missing {
				state = "missing"
			}
			t.Run("invitation-"+command.name+"-refuses-"+state+"-predecessor", func(t *testing.T) {
				var id int64
				var stamp time.Time
				withOwner(func(conn *pgx.Conn) {
					if missing {
						require.NoError(t, conn.QueryRow(ctx, `DELETE FROM goose_db_version
WHERE version_id=$1 AND is_applied RETURNING id, tstamp`, command.predecessor).Scan(&id, &stamp))
					} else {
						// A newer negative record must supersede the earlier positive record.
						require.NoError(t, conn.QueryRow(ctx, `INSERT INTO goose_db_version
(version_id, is_applied) VALUES ($1, false) RETURNING id`, command.predecessor).Scan(&id))
					}
				})
				var downSucceeded bool
				t.Cleanup(func() {
					withOwner(func(conn *pgx.Conn) {
						if missing {
							_, err := conn.Exec(ctx, `INSERT INTO goose_db_version
(id, version_id, is_applied, tstamp) VALUES ($1, $2, true, $3)`, id, command.predecessor, stamp)
							require.NoError(t, err)
						} else {
							_, err := conn.Exec(ctx, `DELETE FROM goose_db_version WHERE id=$1`, id)
							require.NoError(t, err)
						}
					})
					if downSucceeded {
						// Restore the fixture so each case can report its own failure.
						require.NoError(t, cli("up", "--target", invitationHead))
					}
				})
				before := reviewSnapshot()
				result := cli(command.args...)
				downSucceeded = result == nil
				var pgErr *pgconn.PgError
				require.ErrorAs(t, result, &pgErr)
				require.Equal(t, "55000", pgErr.Code)
				require.Contains(t, pgErr.Message, "expected migration history")
				require.Equal(t, initial, snapshot())
				require.Equal(t, before, reviewSnapshot())
			})
		}
	}
	require.EqualValues(t, 1, exec("DELETE FROM kaname.audit_delivery WHERE event_id='cli-predecessor-audit'"))
	require.EqualValues(t, 1, exec("DELETE FROM kaname.invite_mail_delivery WHERE mail_id=952"))
	t.Run("invitation-between-versions-target-keeps-predecessor", func(t *testing.T) {
		require.NoError(t, cli("down", "--target", "20261228044257"))
		require.EqualValues(t, bindingVerificationVersion, snapshot().version)
		require.Equal(t, predecessor, personalCatalog())
		require.Equal(t, sentReceipts, receipts())
		require.NoError(t, cli("up", "--target", invitationHead))
		require.Equal(t, initial, snapshot())
		require.Equal(t, invitation, personalCatalog())
	})
	intact = reviewSnapshot()

	withOwner(func(conn *pgx.Conn) {
		tx, err := conn.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(context.Background())
		_, err = tx.Exec(ctx, `SET LOCAL idle_in_transaction_session_timeout='15s';
LOCK TABLE goose_db_version IN ACCESS EXCLUSIVE MODE`)
		require.NoError(t, err)
		start := time.Now()
		requireSQLState(cli("down"), "55P03")
		requireSQLState(dropFence(confirmed), "55P03")
		require.Less(t, time.Since(start), 8*time.Second)
	})
	require.Equal(t, initial, snapshot())
	require.Equal(t, intact, reviewSnapshot())
	withOwner(func(conn *pgx.Conn) {
		tx, err := conn.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(context.Background())
		_, err = tx.Exec(ctx, "LOCK TABLE kaname.operations IN ROW EXCLUSIVE MODE")
		require.NoError(t, err)
		requireUnchanged(rollbackRange(), "55P03")
	})
	for _, queues := range [][2]string{{"audit_outbox", "invite_mail_outbox"}, {"invite_mail_outbox", "audit_outbox"}} {
		withOwner(func(conn *pgx.Conn) {
			tx, err := conn.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(context.Background())
			_, err = tx.Exec(ctx, "LOCK TABLE kaname."+queues[0]+" IN ROW EXCLUSIVE MODE")
			require.NoError(t, err)
			requireUnchanged(dropFence(confirmed), "55P03")
			_, err = tx.Exec(ctx, "LOCK TABLE kaname."+queues[1]+" IN ROW EXCLUSIVE MODE NOWAIT")
			require.NoError(t, err, "Down released its locks on refusal")
		})
	}
	for _, debt := range []struct {
		name, seed, cleanup, refusal string
	}{
		{
			"audit-attempt",
			`BEGIN;
SELECT kaname.mark_delivery_fence_generation_v1(generation,'audit') FROM kaname.delivery_protocol;
INSERT INTO kaname.audit_delivery (event_id,generation,lease_token,lease_until)
SELECT 'cli-rollback-audit',generation,gen_random_uuid(),now()+interval '1 hour' FROM kaname.delivery_protocol;
COMMIT;`,
			"DELETE FROM kaname.audit_delivery WHERE event_id='cli-rollback-audit'",
			"resolve outstanding audit attempts",
		},
		{
			"mail-stamp",
			"INSERT INTO kaname.invite_mail_delivery (mail_id) VALUES (951)",
			"DELETE FROM kaname.invite_mail_delivery WHERE mail_id=951",
			"resolve pending mail delivery stamps",
		},
		{
			"mail-attempt",
			`INSERT INTO kaname.invite_mail_delivery (mail_id,lease_token,lease_until)
VALUES (951,gen_random_uuid(),now()+interval '1 hour')`,
			"DELETE FROM kaname.invite_mail_delivery WHERE mail_id=951",
			"resolve pending mail delivery stamps",
		},
		{
			"recovery-request",
			`INSERT INTO kaname.recovery_dispatch (salt,address_witness,requested_at,expires_at,available_at)
VALUES (decode(repeat('00',16),'hex'),decode(repeat('00',32),'hex'),now(),now()+interval '1 hour',now())`,
			"DELETE FROM kaname.recovery_dispatch",
			"drain recovery requests",
		},
	} {
		t.Run("invitation-debt-"+debt.name, func(t *testing.T) {
			exec(debt.seed)
			intact = reviewSnapshot()
			for _, down := range []func() error{func() error { return dropFence(confirmed) }, rollbackRange} {
				err := down()
				require.ErrorContains(t, err, debt.refusal)
				requireUnchanged(err, "55000")
			}
			require.EqualValues(t, 1, exec(debt.cleanup))
		})
	}
	intact = reviewSnapshot()

	// An unexpected DDL dependency in a later step rolls all earlier steps back.
	t.Run("late-refusal-keeps-verification-and-lease", func(t *testing.T) {
		// Produce a witness through the real users transition trigger. The
		// queue key represents an in-flight generation in the same database.
		exec(`BEGIN;
SET CONSTRAINTS ALL DEFERRED;
INSERT INTO kaname.accounts (id,name,owner_user_id)
VALUES ('acc00000000000000mgr','rollback-verify','usr00000000000000mgr');
INSERT INTO kaname.users (id,external_id,email,account_id,invite_status,recovery_path_opened_at)
VALUES ('usr00000000000000mgr','rollback-verify','rollback@example.invalid','acc00000000000000mgr','ACTIVE',now());
UPDATE kaname.users SET email_verified_at=statement_timestamp() WHERE id='usr00000000000000mgr';
INSERT INTO kaname.binding_reconcile_work (binding_id,requested,lease_generation,holder,claimed_at,lease_token,lease_until)
VALUES ('rollback-verification',3,2,'rollback-worker',clock_timestamp(),gen_random_uuid(),clock_timestamp()+interval '5 minutes');
COMMIT;`)
		live := func() string {
			t.Helper()
			var image string
			withOwner(func(conn *pgx.Conn) {
				require.NoError(t, conn.QueryRow(ctx, `SELECT encode(sha256(convert_to(
    jsonb_build_array(d.xmin::text,to_jsonb(d),w.xmin::text,to_jsonb(w))::text,'UTF8')),'hex')
FROM ONLY kaname_reconcile.binding_verification_delta d CROSS JOIN ONLY kaname.binding_reconcile_work w
WHERE d.user_id='usr00000000000000mgr' AND d.account_id='acc00000000000000mgr'
  AND w.binding_id='rollback-verification' AND w.lease_generation=2 AND w.requested=3
  AND w.lease_token IS NOT NULL AND w.lease_until>clock_timestamp()`).Scan(&image))
			})
			return image
		}
		before := live()
		for _, obstacle := range []struct{ name, relation, target string }{
			{"verification-journal", "kaname_reconcile.binding_verification_delta", "20261228044120"},
			{"audit-attempts", "kaname.audit_delivery", "20261228044113"},
		} {
			t.Run(obstacle.name, func(t *testing.T) {
				exec("CREATE VIEW kaname.rollback_dependent_view AS SELECT 1 FROM " + obstacle.relation)
				defer exec("DROP VIEW kaname.rollback_dependent_view")
				for _, down := range []func() error{
					func() error { return cli("down", "--target", obstacle.target, confirmed) },
					rollbackRange,
				} {
					awaitClientExit(t)
					requireUnchanged(down(), "2BP01")
					require.Equal(t, before, live())
				}
			})
		}
		t.Run("role-output-late-refusal", func(t *testing.T) {
			require.NoError(t, cli("up", "--target", roleHead))
			initial.version = roleOutputReservationVersion
			require.Equal(t, initial, snapshot())
			intact = reviewSnapshot()
			exec("CREATE VIEW kaname.rollback_role_view AS SELECT 1 FROM kaname.audit_delivery")
			defer exec("DROP VIEW kaname.rollback_role_view")
			awaitClientExit(t)
			requireUnchanged(rollbackRange(), "2BP01")
			require.Equal(t, before, live())
		})
	})

	awaitClientExit(t)
	err = dropFence()
	require.ErrorContains(t, err, confirmed)
	requireUnchanged(err, "55000")
	t.Run("another-migration-owner-connection-keeps-fence", func(t *testing.T) {
		withOwner(func(conn *pgx.Conn) {
			err := dropFence(confirmed)
			require.ErrorContains(t, err, "close the other database client connections")
			requireUnchanged(err, "55000")
			require.NoError(t, conn.Ping(ctx))
		})
	})
	exec("GRANT USAGE ON SCHEMA kaname TO " + runtimeRole + "; GRANT SELECT, UPDATE ON kaname.audit_outbox TO " + runtimeRole)
	const legacyClaim = `UPDATE kaname.audit_outbox SET attempts=attempts+1 WHERE false`
	legacy, err := pgx.Connect(ctx, runtimeURL.String())
	require.NoError(t, err)
	defer legacy.Close(context.Background())
	withOwner(func(conn *pgx.Conn) {
		var hiddenClient bool
		require.NoError(t, conn.QueryRow(ctx, `SELECT backend_type IS NULL AND usesysid IS NOT NULL
FROM pg_catalog.pg_stat_activity WHERE pid=$1`, legacy.PgConn().PID()).Scan(&hiddenClient))
		require.True(t, hiddenClient)
	})
	_, err = legacy.Exec(ctx, legacyClaim)
	requireSQLState(err, "55000")
	err = dropFence(confirmed)
	require.ErrorContains(t, err, "close the other database client connections")
	requireUnchanged(err, "55000")
	_, err = legacy.Exec(ctx, legacyClaim)
	requireSQLState(err, "55000")
	require.NoError(t, legacy.Close(ctx))

	if !t.Run("unrelated-autovacuum-allows-fence-removal", func(t *testing.T) {
		// Give the launcher dead tuples on an unrelated heap. Keep its scan
		// active with table-local cost settings, without tuning the server.
		const relation = "public.delivery_rollback_autovacuum"
		var relationOID uint32
		withOwner(func(conn *pgx.Conn) {
			_, err := conn.Exec(ctx, `CREATE TABLE `+relation+` (id integer, payload text STORAGE PLAIN)
WITH (autovacuum_vacuum_threshold=0, autovacuum_vacuum_scale_factor=0,
      autovacuum_vacuum_cost_limit=1, autovacuum_vacuum_cost_delay=100);
INSERT INTO `+relation+` SELECT n, repeat('x', 1000) FROM generate_series(1,4096) AS n;
DELETE FROM `+relation+` WHERE id % 2 = 0;
SELECT pg_catalog.pg_stat_force_next_flush();`)
			require.NoError(t, err)
			require.NoError(t, conn.QueryRow(ctx, `SELECT $1::regclass::oid`, relation).Scan(&relationOID))
		})
		awaitClientExit(t)

		// Observe the exact autovacuum from another database. The migration
		// owner sees the same row but lacks access to its progress and type.
		observer, err := pgx.Connect(ctx, observerURL.String())
		require.NoError(t, err)
		defer observer.Close(context.Background())
		observerConfig, err := pgx.ParseConfig(adminDSN)
		require.NoError(t, err)
		observerConfig.Database = observer.Config().Database
		monitor, err := pgx.ConnectConfig(ctx, observerConfig)
		require.NoError(t, err)
		defer monitor.Close(context.Background())
		type vacuumRun struct {
			pid                    int32
			backendStart, txnStart time.Time
		}
		readVacuum := func(ctx context.Context, minUnscannedBlocks int64) (vacuumRun, error) {
			var run vacuumRun
			err := monitor.QueryRow(ctx, `SELECT a.pid, a.backend_start, a.xact_start
FROM pg_catalog.pg_stat_progress_vacuum AS v JOIN pg_catalog.pg_stat_activity AS a USING (pid)
WHERE v.datname=$1 AND v.relid=$2 AND a.backend_type='autovacuum worker'
  AND v.heap_blks_total-v.heap_blks_scanned >= $3`, dbName, relationOID, minUnscannedBlocks).
				Scan(&run.pid, &run.backendStart, &run.txnStart)
			return run, err
		}
		var before vacuumRun
		waitCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		require.EventuallyWithT(t, func(check *assert.CollectT) {
			var err error
			before, err = readVacuum(waitCtx, 128)
			require.NoError(check, err, "wait for an autovacuum with at least 128 heap blocks left to scan")
		}, 90*time.Second, 100*time.Millisecond)
		ownerSeesHiddenVacuum := func() {
			t.Helper()
			var hidden bool
			require.NoError(t, observer.QueryRow(ctx, `SELECT backend_type IS NULL AND usesysid IS NULL
FROM pg_catalog.pg_stat_activity WHERE datname=$1 AND pid=$2`, dbName, before.pid).Scan(&hidden))
			require.True(t, hidden)
		}
		ownerSeesHiddenVacuum()
		started := time.Now()
		downErr := dropFence(confirmed)
		after, err := readVacuum(ctx, 0)
		require.NoError(t, err, "autovacuum must still be running after Down")
		require.Equal(t, before, after, "the same autovacuum transaction overlaps Down")
		ownerSeesHiddenVacuum()
		t.Logf("autovacuum PID %d remained active across Down (%s)", before.pid, time.Since(started))
		require.NoError(t, downErr)
		exec("DROP TABLE " + relation)
	}) {
		return
	}
	require.Equal(t, predecessor, personalCatalog())
	require.Equal(t, sentReceipts, receipts())
	paused := snapshot()
	require.EqualValues(t, 20261228044115, paused.version)
	require.False(t, paused.addressColumn || paused.addressTrigger || paused.leased || paused.pending)
	require.Zero(t, paused.fenceTriggers)
	require.NotEqual(t, initial.generation, paused.generation)
	require.True(t, paused.auditOutbox && paused.mailOutbox && paused.recoveryQueue)
	// A standalone nextval locks the identity sequence but not the queue.
	// Without a DDL bound this can block a Down after it has locked the ledger.
	withOwner(func(conn *pgx.Conn) {
		tx, err := conn.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(context.Background())
		_, err = tx.Exec(ctx, `SET LOCAL idle_in_transaction_session_timeout='15s';
SELECT nextval(pg_get_serial_sequence('kaname.recovery_dispatch','id'))`)
		require.NoError(t, err)
		start := time.Now()
		requireSQLState(cli("down"), "55P03")
		require.Less(t, time.Since(start), 8*time.Second)
		require.Equal(t, paused, snapshot())
	})
	require.NoError(t, upToProvider())
	initial.generation, initial.leased = paused.generation, false
	initial.version = providerReplacementVersion
	require.Equal(t, initial, snapshot(), "reapplying the fence preserves the owner-controlled pause")
	require.Equal(t, invitation, personalCatalog())
	require.Equal(t, sentReceipts, receipts())
	legacy, err = pgx.Connect(ctx, runtimeURL.String())
	require.NoError(t, err)
	defer legacy.Close(context.Background())
	_, err = legacy.Exec(ctx, legacyClaim)
	requireSQLState(err, "55000")
	require.NoError(t, legacy.Close(ctx))

	if !t.Run("registration-siem-queued-v2", func(t *testing.T) {
		const siemHead = "20261228044329"
		const probeApplication = "kaname-delivery-rollback-ddl-probe"
		observer, err := pgx.Connect(ctx, adminDSN)
		require.NoError(t, err)
		defer observer.Close(context.Background())
		// The first schema change of both steps is CREATE OR REPLACE FUNCTION.
		// Count when it starts, even if the surrounding Down subsequently aborts.
		_, err = observer.Exec(ctx, fmt.Sprintf(`
CREATE SEQUENCE public.delivery_rollback_ddl_starts;
GRANT USAGE ON SEQUENCE public.delivery_rollback_ddl_starts TO %s;
CREATE FUNCTION public.delivery_rollback_count_ddl() RETURNS event_trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $fixture$
BEGIN
    IF current_setting('application_name')='%s' THEN
        PERFORM nextval('public.delivery_rollback_ddl_starts');
    END IF;
END
$fixture$;
CREATE EVENT TRIGGER delivery_rollback_count_ddl ON ddl_command_start WHEN TAG IN ('CREATE FUNCTION')
    EXECUTE FUNCTION public.delivery_rollback_count_ddl();`, ownerRole, probeApplication))
		require.NoError(t, err)
		defer func() {
			_, err := observer.Exec(context.Background(), `
DROP EVENT TRIGGER delivery_rollback_count_ddl;
DROP FUNCTION public.delivery_rollback_count_ddl();
DROP SEQUENCE public.delivery_rollback_ddl_starts;`)
			require.NoError(t, err)
		}()
		ddlStarts := func(t *testing.T) int64 {
			t.Helper()
			var n int64
			require.NoError(t, observer.QueryRow(ctx, `
SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM public.delivery_rollback_ddl_starts`).Scan(&n))
			return n
		}
		probeURL := *ownerURL
		params := probeURL.Query()
		params.Set("application_name", probeApplication)
		probeURL.RawQuery = params.Encode()
		probeDown := func(t *testing.T, target string) error {
			t.Helper()
			_, _, err := runCommandFS(t, migrations.FS, []string{"down", "--target", target, "--dsn", probeURL.String()}, nil)
			return err
		}

		const email = "rollback-queued-v2@example.invalid"
		holder, err := pgx.Connect(ctx, ownerDSN)
		require.NoError(t, err)
		defer holder.Close(context.Background())
		block, err := holder.Begin(ctx)
		require.NoError(t, err)
		defer block.Rollback(context.Background())
		_, err = block.Exec(ctx, "SELECT pg_advisory_xact_lock(1262569343,hashtext('email:'||$1))", email)
		require.NoError(t, err)

		queued, err := pgx.Connect(ctx, ownerDSN)
		require.NoError(t, err)
		defer queued.Close(context.Background())
		queuedPID, holderPID := int32(queued.PgConn().PID()), int32(holder.PgConn().PID())
		request, cancel := context.WithTimeout(ctx, 20*time.Second)
		finished := make(chan error, 1)
		go func() {
			_, err := queued.Exec(request, `
SELECT kaname.authority_parallel_registration_enter_v2(
    'usr00000000000000rqd',$1,'own:sub-00000000000000rqd',
    'fixture-model','fixture-catalog','fixture-projector',1)`, email)
			finished <- err
			close(finished)
		}()
		defer func() {
			cancel()
			select {
			case <-finished:
			case <-time.After(5 * time.Second):
				t.Error("queued v2 entry did not release its connection")
			}
		}()
		require.EventuallyWithT(t, func(check *assert.CollectT) {
			var waiting bool
			require.NoError(check, observer.QueryRow(ctx, `
SELECT EXISTS (
  SELECT FROM pg_locks w WHERE w.pid=$1 AND w.locktype='advisory' AND w.classid=1262569343
    AND w.objid=(hashtext('email:'||$2)::bigint & 4294967295)::oid AND w.objsubid=2
    AND NOT w.granted AND w.mode='ExclusiveLock' AND pg_blocking_pids(w.pid)=ARRAY[$3::int]
    AND EXISTS (SELECT FROM pg_locks gate WHERE gate.pid=w.pid AND gate.locktype='advisory'
        AND gate.classid=1262569344 AND gate.objid=0 AND gate.objsubid=2
        AND gate.granted AND gate.mode='ShareLock')
    AND NOT EXISTS (SELECT FROM pg_locks root WHERE root.pid=w.pid AND root.locktype='advisory'
        AND root.classid=1262569283 AND root.objid=0 AND root.objsubid=2))`, queuedPID, email, holderPID).Scan(&waiting))
			require.True(check, waiting, "v2 is queued on its address with the shared entry key and without ROOT")
		}, 5*time.Second, 20*time.Millisecond)

		refusesBeforeDDL := func(t *testing.T) {
			t.Helper()
			before, catalog, ddl := snapshot(), reviewSnapshot(), ddlStarts(t)
			start := time.Now()
			err := probeDown(t, executionHead)
			require.Less(t, time.Since(start), 2*time.Second)
			var busy *pgconn.PgError
			require.ErrorAs(t, err, &busy)
			require.Equal(t, "55P03", busy.Code)
			require.Equal(t, "registration SIEM entry queue is busy", busy.Message)
			require.Equal(t, ddl, ddlStarts(t), "no migration DDL was attempted")
			require.Equal(t, before, snapshot())
			require.Equal(t, catalog, reviewSnapshot())
		}
		require.Zero(t, ddlStarts(t))
		if !t.Run("grouped-210-to-208-refuses-before-ddl", refusesBeforeDDL) {
			return
		}
		if !t.Run("provider-only-210-to-209-keeps-siem", func(t *testing.T) {
			require.NoError(t, probeDown(t, siemHead))
			want := initial
			want.version = registrationSIEMVersion
			require.Equal(t, want, snapshot())
			require.Positive(t, ddlStarts(t), "the witness observes actual provider rollback DDL")
		}) {
			return
		}
		if !t.Run("siem-only-209-to-208-refuses-before-ddl", refusesBeforeDDL) {
			return
		}
		require.NoError(t, block.Rollback(ctx))
		select {
		case err := <-finished:
			requireSQLState(err, "P1036")
		case <-request.Done():
			t.Fatal("v2 did not resume after the address lock was released")
		}
		t.Run("siem-only-209-to-208-after-release", func(t *testing.T) {
			ddl := ddlStarts(t)
			require.NoError(t, probeDown(t, executionHead))
			want := initial
			want.version = operationExecutionVersion
			require.Equal(t, want, snapshot())
			require.Greater(t, ddlStarts(t), ddl)
			require.Equal(t, sentReceipts, receipts())
			require.NoError(t, upToProvider())
			require.Equal(t, initial, snapshot())
		})
	}) {
		return
	}

	t.Run("standalone-up-attaches-only-the-reviewed-original-writer", func(t *testing.T) {
		// The writer CLI authenticates against the complete release ledger.
		// Exercise the same 210 manifest as the targeted installation.
		paths, err := fs.Glob(migrations.FS, "*.sql")
		require.NoError(t, err)
		release := make(fstest.MapFS, len(paths))
		for _, path := range paths {
			version, err := goose.NumericComponent(path)
			require.NoError(t, err)
			if version <= providerReplacementVersion {
				data, err := fs.ReadFile(migrations.FS, path)
				require.NoError(t, err)
				release[path] = &fstest.MapFile{Data: data}
			}
		}
		writer, foreign := strings.Repeat("a", 64), strings.Repeat("b", 64)
		run := func(dsn, binding, action string, extra ...string) (string, error) {
			args := append([]string{"operation-writer", action, "--binding", binding, "--dsn", dsn}, extra...)
			out, _, err := runCommandFS(t, release, args, nil)
			return strings.TrimSpace(out), err
		}
		assertClosed := func(bound bool) {
			withOwner(func(conn *pgx.Conn) {
				var ok bool
				require.NoError(t, conn.QueryRow(ctx, `SELECT response_review_pending AND operation_approved_epoch IS NULL
					AND NOT leased AND NOT pending AND operation_seal IS NULL
					AND CASE WHEN $1 THEN operation_attachment=$2 ELSE operation_attachment IS NULL END
					FROM ONLY kaname.delivery_protocol WHERE singleton`, bound, writer).Scan(&ok))
				require.True(t, ok)
				_, err := conn.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol
					SET leased=true,pending=false,response_review_pending=false WHERE singleton`)
				requireSQLState(err, "23514")
			})
		}
		assertClosed(false)
		_, err = run(runtimeURL.String(), writer, "inspect")
		require.ErrorIs(t, err, errWriterUnconfirmed)
		digest, err := run(ownerDSN, writer, "inspect")
		require.NoError(t, err)
		require.True(t, managedUpDigest(digest))
		_, err = run(ownerDSN, writer, "attach")
		require.Error(t, err)
		_, err = run(ownerDSN, foreign, "attach", "--review", digest)
		require.ErrorIs(t, err, errWriterChanged)
		_, err = run(runtimeURL.String(), writer, "attach", "--review", digest)
		require.ErrorIs(t, err, errWriterUnconfirmed)
		withOwner(func(conn *pgx.Conn) {
			_, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1,$2)", managedUpLockNamespace, managedUpAuthorityLock)
			require.NoError(t, err)
			_, err = run(ownerDSN, writer, "attach", "--review", digest)
			require.ErrorContains(t, err, "handoff is busy")
		})
		awaitClientExit(t)
		exec("UPDATE ONLY kaname.delivery_protocol SET pending=pending WHERE singleton")
		_, err = run(ownerDSN, writer, "attach", "--review", digest)
		require.ErrorIs(t, err, errWriterChanged)
		rowReview, err := run(ownerDSN, writer, "inspect")
		require.NoError(t, err)
		require.NotEqual(t, digest, rowReview)
		exec("INSERT INTO public.goose_db_version(version_id,is_applied) VALUES (20261228044311,false)")
		_, err = run(ownerDSN, writer, "attach", "--review", rowReview)
		require.ErrorIs(t, err, errWriterUnconfirmed)
		exec("DELETE FROM public.goose_db_version WHERE version_id=20261228044311 AND NOT is_applied")
		exec("INSERT INTO public.goose_db_version(version_id,is_applied) VALUES (20261228044311,true)")
		_, err = run(ownerDSN, writer, "attach", "--review", rowReview)
		require.ErrorIs(t, err, errWriterChanged)
		assertClosed(false)
		latest, err := run(ownerDSN, writer, "inspect")
		require.NoError(t, err)
		confirmed, err := run(ownerDSN, writer, "attach", "--review", latest)
		require.NoError(t, err)
		require.Equal(t, "attached", confirmed)
		assertClosed(true)
		after := reviewSnapshot()
		// If the first response was lost, inspect and replay cannot activate or rebind.
		confirmed, err = run(ownerDSN, writer, "inspect")
		require.NoError(t, err)
		require.Equal(t, "attached", confirmed)
		confirmed, err = run(ownerDSN, writer, "attach", "--review", latest)
		require.NoError(t, err)
		require.Equal(t, "attached", confirmed)
		_, err = run(ownerDSN, foreign, "attach", "--review", latest)
		require.ErrorIs(t, err, errWriterUnconfirmed)
		require.Equal(t, after, reviewSnapshot())
		// Remove only the extra ledger entry introduced by this fixture.
		exec("DELETE FROM public.goose_db_version WHERE id=(SELECT max(id) FROM public.goose_db_version WHERE version_id=20261228044311)")
	})

	// Exercise the whole dependent range through the real Goose runner. A
	// second Up must see neither holes nor stale ledger rows from the group.
	// Reinstalling the guard also discarded the previous observation. The
	// grouped rollback must still refuse this key on the paused installation.
	t.Run("invitation-debt-signing-retirement", func(t *testing.T) {
		intact = reviewSnapshot()
		err := rollbackRange()
		require.ErrorContains(t, err, "observed signing key retirement window")
		requireUnchanged(err, "55000")
		// The real observation trigger requires the owner to clear the review
		// barrier. No previous issuer is running on this isolated database.
		require.EqualValues(t, 1, exec("UPDATE ONLY kaname.delivery_protocol SET response_review_pending=false, operation_approved_epoch=operation_epoch WHERE singleton AND operation_attachment=repeat('a',64)"))
		require.EqualValues(t, 1, exec(`UPDATE ONLY kaname.token_signing_keys
SET retirement_seen_at=clock_timestamp() WHERE kid='rollback-key'`))
		require.EqualValues(t, 1, exec("UPDATE ONLY kaname.delivery_protocol SET response_review_pending=true, operation_approved_epoch=NULL WHERE singleton"))
		intact = reviewSnapshot()
		err = rollbackRange()
		require.ErrorContains(t, err, "observed signing key retirement window")
		requireUnchanged(err, "55000")
	})
	ageRetirement()
	t.Run("sealed-source-blocks-every-down", func(t *testing.T) {
		require.EqualValues(t, 1, exec("UPDATE ONLY kaname.delivery_protocol SET operation_seal=gen_random_uuid() WHERE singleton"))
		checkSealed := func(t *testing.T, head deliveryRollbackSnapshot, forms ...func() error) {
			t.Helper()
			before := reviewSnapshot()
			for _, down := range forms {
				err := down()
				require.ErrorContains(t, err, "resolve operation transfer")
				requireSQLState(err, "55000")
				require.Equal(t, head, snapshot())
				require.Equal(t, before, reviewSnapshot())
			}
		}
		checkSealed(t, initial, plainDown, rollbackRange)
		if !t.Run("binding-empty-account", func(t *testing.T) {
			require.NoError(t, upToEmptyAccount())
			head := initial
			head.version = bindingEmptyAccountVersion
			checkSealed(t, head, plainDown, downToProvider, downToExecution, rollbackRange)
		}) {
			return
		}
		if !t.Run("binding-project-projection", func(t *testing.T) {
			require.NoError(t, upToProjectProjection())
			head := initial
			head.version = bindingProjectProjectionVersion
			checkSealed(t, head, plainDown, downToEmptyAccount, downToProvider, downToExecution, rollbackRange)
		}) {
			return
		}
		if !t.Run("binding-target-project", func(t *testing.T) {
			require.NoError(t, upToTargetProject())
			head := initial
			head.version = bindingTargetProjectVersion
			checkSealed(t, head, plainDown, downToProjectProjection, downToBindingVerification, rollbackRange)
		}) {
			return
		}
		require.EqualValues(t, 1, exec("UPDATE ONLY kaname.delivery_protocol SET operation_seal=NULL WHERE singleton AND operation_seal IS NOT NULL"))
		require.NoError(t, downToProvider())
		require.Equal(t, initial, snapshot())
	})
	t.Run("down-first", func(t *testing.T) {
		require.EqualValues(t, 1, exec(`UPDATE ONLY kaname.delivery_protocol
SET response_review_pending=false, operation_approved_epoch=operation_epoch
WHERE singleton AND operation_attachment=repeat('a',64)`))
		defer exec(`UPDATE ONLY kaname.delivery_protocol
SET response_review_pending=true, operation_approved_epoch=NULL WHERE singleton`)
		// Enrol the synthetic runtime through the same protocol as the
		// installed service. Only the CLI operates as the migration owner.
		withOwner(func(conn *pgx.Conn) {
			_, err := conn.Exec(ctx, "SELECT kaname.authority_protocol_grant_runtime($1::regrole)", runtimeName)
			require.NoError(t, err)
			// This login was enrolled after the account-scope migration.
			// Mirror the live transfer fixture for that late runtime login.
			_, err = conn.Exec(ctx, "GRANT EXECUTE ON FUNCTION kaname.operation_hold_active_account(text,uuid) TO "+runtimeRole)
			require.NoError(t, err)
		})
		testDeliveryRollbackDownFirst(t, adminDSN, *ownerURL, runtimeURL, func(t *testing.T) func() {
			before, catalog := snapshot(), reviewSnapshot()
			return func() {
				require.Equal(t, before, snapshot(), "failed Down changed the schema or delivery mode")
				require.Equal(t, catalog, reviewSnapshot(), "failed Down changed the ledger, catalog, or existing results")
			}
		})
	})
	t.Run("execution-debt-blocks-every-down", func(t *testing.T) {
		const id = "rollback-execution"
		const admission = "INSERT INTO kaname.operations (id,description) VALUES ('" + id + "','synthetic pending')"
		// The paused installation cannot accept new work. Reproduce an
		// unfinished admission left by the previous version instead.
		withOwner(func(conn *pgx.Conn) {
			_, err := conn.Exec(ctx, admission)
			requireSQLState(err, "55000")
		})
		for _, want := range []int64{registrationSIEMVersion, operationExecutionVersion, bindingAccountCertificateVersion} {
			require.NoError(t, plainDown())
			require.Equal(t, want, snapshot().version)
		}
		require.EqualValues(t, 1, exec(admission))
		require.NoError(t, upToProvider())
		require.Equal(t, initial, snapshot())
		state := func() string {
			var row string
			withOwner(func(conn *pgx.Conn) {
				require.NoError(t, conn.QueryRow(ctx, `SELECT md5(jsonb_build_array(
					o.xmin::text, to_jsonb(o))::text) FROM ONLY kaname.operations o WHERE id=$1`, id).Scan(&row))
			})
			return row
		}
		intact = reviewSnapshot()
		for _, phase := range []struct{ name, sql string }{
			{"prior", ""},
			{"owned", `execution_token=gen_random_uuid(),execution_started_at=now(),execution_due_at=now()+interval '30 seconds',
				(execution_instance,execution_epoch)=(SELECT operation_instance,operation_epoch
					FROM ONLY kaname.delivery_protocol WHERE singleton)`},
			{"committed", "execution_effect='applied'"},
		} {
			t.Run(phase.name, func(t *testing.T) {
				if phase.sql != "" {
					require.EqualValues(t, 1, exec("UPDATE ONLY kaname.operations SET "+phase.sql+" WHERE id='"+id+"'"))
				}
				before := state()
				for _, down := range []func() error{plainDown, rollbackRange} {
					err := down()
					require.ErrorContains(t, err, "resolve pending operations")
					requireUnchanged(err, "55000")
					require.Equal(t, before, state())
				}
			})
		}
		for _, scenario := range []struct {
			name    string
			version int64
			up      func() error
			forms   []func() error
		}{
			{"binding-empty-account", bindingEmptyAccountVersion, upToEmptyAccount,
				[]func() error{plainDown, downToProvider, downToExecution, rollbackRange}},
			{"binding-project-projection", bindingProjectProjectionVersion, upToProjectProjection,
				[]func() error{plainDown, downToEmptyAccount, downToProvider, downToExecution, rollbackRange}},
			{"binding-target-project", bindingTargetProjectVersion, upToTargetProject,
				[]func() error{plainDown, downToProjectProjection, downToBindingVerification, rollbackRange}},
		} {
			if !t.Run(scenario.name, func(t *testing.T) {
				require.NoError(t, scenario.up())
				head := initial
				head.version = scenario.version
				before, catalog := state(), reviewSnapshot()
				for _, down := range scenario.forms {
					err := down()
					require.ErrorContains(t, err, "resolve pending operations")
					requireSQLState(err, "55000")
					require.Equal(t, head, snapshot())
					require.Equal(t, catalog, reviewSnapshot())
					require.Equal(t, before, state())
				}
			}) {
				return
			}
		}
		require.EqualValues(t, 1, exec("UPDATE ONLY kaname.operations SET done=true WHERE id='"+id+"'"))
		require.NoError(t, downToProvider())
		require.Equal(t, initial, snapshot())
		for _, want := range []int64{registrationSIEMVersion, operationExecutionVersion, bindingAccountCertificateVersion} {
			require.NoError(t, plainDown())
			require.Equal(t, want, snapshot().version)
		}
		require.NoError(t, upToProvider())
		require.Equal(t, initial, snapshot())
	})
	// Both owners selected the same plan. The first commits its entire
	// rollback before the second starts executing the captured SQL.
	stale, err := deliveryRollbackSource(migrations.FS, beforeProtocol, true)
	require.NoError(t, err)
	script, err := fs.ReadFile(stale, "20261228044332_provider_replacement_order.sql")
	require.NoError(t, err)
	parts, ok := migrations.LocateMigrationSections(script)
	require.True(t, ok)
	ledgerPrefix := func() string {
		t.Helper()
		var digest string
		withOwner(func(conn *pgx.Conn) {
			require.NoError(t, conn.QueryRow(ctx, `SELECT encode(sha256(convert_to(
    jsonb_agg(to_jsonb(v) ORDER BY v.id)::text,'UTF8')),'hex')
FROM goose_db_version v WHERE version_id<=20261228044111`).Scan(&digest))
		})
		return digest
	}
	priorLedger := ledgerPrefix()
	awaitClientExit(t)
	require.NoError(t, rollbackRange())
	require.Equal(t, priorLedger, ledgerPrefix())
	require.Equal(t, predecessor, personalCatalog())
	require.Equal(t, sentReceipts, receipts())
	t.Run("stale-plan-detects-history-before-missing-table", func(t *testing.T) {
		withOwner(func(conn *pgx.Conn) {
			history := func() string {
				var ledger string
				require.NoError(t, conn.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(v) ORDER BY id)::text
                    FROM goose_db_version v WHERE to_regclass('kaname.audit_delivery') IS NULL`).Scan(&ledger))
				return ledger
			}
			before := history()
			tx, err := conn.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(context.Background())
			_, err = tx.Exec(ctx, string(script[parts.DownBody:]))
			var pgErr *pgconn.PgError
			require.ErrorAs(t, err, &pgErr)
			require.Equal(t, "55000", pgErr.Code)
			require.Contains(t, pgErr.Message, "expected migration history")
			require.NoError(t, tx.Rollback(ctx))
			require.Equal(t, before, history())
		})
	})
	withOwner(func(conn *pgx.Conn) {
		var consistent bool
		require.NoError(t, conn.QueryRow(ctx, `SELECT
    (SELECT max(version_id) FROM goose_db_version WHERE is_applied)=20261228044111
    AND NOT EXISTS (SELECT FROM goose_db_version WHERE version_id>20261228044111)
    AND to_regclass('kaname.delivery_protocol') IS NULL
    AND to_regclass('kaname.audit_delivery') IS NULL
    AND to_regclass('kaname.invite_mail_delivery') IS NULL
    AND to_regclass('kaname.recovery_dispatch') IS NULL
    AND to_regclass('kaname.operations_pending_response_review') IS NULL
    AND to_regprocedure('kaname.guard_signing_retirement_v1()') IS NULL
    AND EXISTS (SELECT FROM kaname.token_signing_keys WHERE kid='rollback-key' AND state='RETIRED')
    AND EXISTS (SELECT FROM kaname.operations WHERE id='rollback-review' AND response_data=''::bytea)
    AND to_regclass('kaname.audit_outbox') IS NOT NULL
    AND to_regclass('kaname.invite_mail_outbox') IS NOT NULL`).Scan(&consistent))
		require.True(t, consistent, "the original outboxes and cleaned response must survive all steps")
	})
	require.NoError(t, upToProvider())
	require.Equal(t, invitation, personalCatalog())
	require.Equal(t, sentReceipts, receipts())
	restored := snapshot()
	require.NotEqual(t, paused.generation, restored.generation)
	require.Equal(t, initial.version, restored.version)
	require.True(t, restored.addressColumn && restored.addressTrigger && restored.recoveryQueue)
	require.Equal(t, initial.fenceTriggers, restored.fenceTriggers)
	require.True(t, restored.reviewColumn && restored.reviewIndex && restored.retirementGuard)
	withOwner(func(conn *pgx.Conn) {
		var awaitingReview bool
		require.NoError(t, conn.QueryRow(ctx, `SELECT p.response_review_pending
    AND EXISTS (SELECT FROM kaname.token_signing_keys WHERE kid='rollback-key' AND state='RETIRED'
                AND retirement_seen_at IS NULL AND retirement_xid IS NULL)
    AND o.response_data=''::bytea AND o.secret_response_state IS NULL AND o.secret_response_id IS NULL
    AND o.secret_response_type IS NULL AND o.secret_response_at IS NULL AND o.secret_response_hash IS NULL
    FROM kaname.operations o CROSS JOIN kaname.delivery_protocol p
    WHERE o.id='rollback-review' AND p.singleton`).Scan(&awaitingReview))
		require.True(t, awaitingReview)
	})
	ledger := func(t *testing.T, through int64) string {
		t.Helper()
		var digest string
		withOwner(func(conn *pgx.Conn) {
			require.NoError(t, conn.QueryRow(ctx, `SELECT md5(jsonb_agg(jsonb_build_array(v.xmin::text,to_jsonb(v)) ORDER BY v.id)::text)
FROM ONLY goose_db_version v WHERE version_id<=$1`, through).Scan(&digest))
		})
		return digest
	}
	emptyAccountFunctions := []string{
		"kaname.authority_binding_verify_empty_account_v1(text,text[],jsonb,bigint,uuid,boolean,integer,integer)",
		"kaname.authority_binding_finalize_empty_account_v1(text,text[],jsonb,bigint,uuid,integer,integer)",
	}
	const projectionVerifier = "kaname._authority_binding_confirm_projection_v1(text,jsonb,integer,integer)"
	projectProjectionFunctions := []string{
		"kaname.authority_binding_stage_capture_scoped_delta_v2(jsonb,text[],jsonb,integer,integer)",
		projectionVerifier,
		"kaname.authority_binding_stage_rebase_publication_v5(text,text[],jsonb,bigint,uuid,integer,integer)",
	}
	functionCatalog := func(t *testing.T, signatures []string) string {
		t.Helper()
		var digest string
		withOwner(func(conn *pgx.Conn) {
			require.NoError(t, conn.QueryRow(ctx, `SELECT CASE count(*)
    WHEN 0 THEN ''
    WHEN $2 THEN md5(jsonb_agg(jsonb_build_array(pg_get_functiondef(p.oid),p.proowner,p.proacl) ORDER BY arg.position)::text)
    END
    FROM unnest($1::text[]) WITH ORDINALITY AS arg(signature,position)
    JOIN pg_proc p ON p.oid=to_regprocedure(arg.signature)`, signatures, len(signatures)).Scan(&digest))
		})
		return digest
	}
	type bindingRoundTrip struct {
		name    string
		version int64
		down    func() error
	}
	roundTrips := func(t *testing.T, head int64, up func() error, signatures []string, forms []bindingRoundTrip, targetCheck func(*testing.T, int64)) {
		t.Helper()
		installed := functionCatalog(t, signatures)
		require.NotEmpty(t, installed)
		for _, form := range forms {
			if !t.Run(form.name, func(t *testing.T) {
				if form.version < deliveryProtocolVersion {
					ageRetirement()
				}
				before := ledger(t, form.version)
				if form.version < deliveryProtocolVersion {
					awaitClientExit(t)
				}
				require.NoError(t, form.down())
				var current int64
				var suffixCleared bool
				withOwner(func(conn *pgx.Conn) {
					require.NoError(t, conn.QueryRow(ctx, `SELECT max(version_id) FILTER (WHERE is_applied),
    NOT EXISTS (SELECT FROM ONLY goose_db_version WHERE version_id>$1)
    FROM ONLY goose_db_version`, form.version).Scan(&current, &suffixCleared))
				})
				require.Equal(t, form.version, current)
				require.True(t, suffixCleared, "Down left extra entries in the Goose ledger")
				require.Empty(t, functionCatalog(t, signatures))
				require.Equal(t, before, ledger(t, form.version))
				require.Equal(t, sentReceipts, receipts())
				if targetCheck != nil {
					targetCheck(t, form.version)
				}
				require.NoError(t, up())
				require.Equal(t, head, snapshot().version)
				require.Equal(t, installed, functionCatalog(t, signatures), "Up restored different SQL, owner, or ACL")
				require.Equal(t, before, ledger(t, form.version))
				require.Equal(t, sentReceipts, receipts())
			}) {
				return
			}
		}
	}
	if !t.Run("binding-empty-account-round-trips", func(t *testing.T) {
		require.Empty(t, functionCatalog(t, emptyAccountFunctions))
		require.NoError(t, upToEmptyAccount())
		head := restored
		head.version = bindingEmptyAccountVersion
		require.Equal(t, head, snapshot())
		roundTrips(t, head.version, upToEmptyAccount, emptyAccountFunctions, []bindingRoundTrip{
			{"plain-211-to-210", providerReplacementVersion, plainDown},
			{"target-211-to-210", providerReplacementVersion, downToProvider},
			{"grouped-211-to-208", operationExecutionVersion, downToExecution},
			{"grouped-211-to-188", 20261228044111, rollbackRange},
		}, nil)
	}) {
		return
	}
	checkBindingReaders := func(t *testing.T, previous, next int64, target string, signatures []string, checkPredecessor func()) {
		t.Helper()
		installed := functionCatalog(t, signatures)
		before := ledger(t, previous)
		withOwner(func(conn *pgx.Conn) {
			_, err := conn.Exec(ctx, "SELECT kaname.authority_protocol_grant_runtime($1::regrole)", runtimeName)
			require.NoError(t, err)
		})
		const firstRead = `SELECT pg_current_snapshot()::text, md5(jsonb_build_array(
    kaname.authority_binding_epoch_read(NULL::text[]),
    (SELECT jsonb_agg(jsonb_build_array(m.xmin::text,to_jsonb(m)) ORDER BY to_jsonb(m)::text)
        FROM ONLY kaname.access_binding_target_members m),
    (SELECT jsonb_agg(jsonb_build_array(j.xmin::text,to_jsonb(j)) ORDER BY j.slot)
        FROM ONLY kaname_reconcile.binding_invite_confirmation_delta j)
)::text)`
		const nextRead = `SELECT coalesce(jsonb_agg(jsonb_build_array(b.xmin::text,to_jsonb(b)) ORDER BY b.id),'[]')::text
FROM ONLY kaname.access_bindings b`
		migrate := func(request context.Context, args []string) error {
			cmd := newRootCmd(migrations.FS)
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs(append([]string{"--dsn", ownerDSN}, args...))
			return cmd.ExecuteContext(request)
		}
		checkTransition := func(args []string, target int64, catalog, message string, timeout time.Duration) {
			t.Helper()
			original, image := snapshot(), reviewSnapshot()
			withOwner(func(conn *pgx.Conn) {
				var expectedBindings string
				require.NoError(t, conn.QueryRow(ctx, nextRead).Scan(&expectedBindings))
				reader, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
				require.NoError(t, err)
				defer reader.Rollback(context.Background())
				var mvcc, dependencies string
				require.NoError(t, reader.QueryRow(ctx, firstRead).Scan(&mvcc, &dependencies))
				readBindings := func() {
					t.Helper()
					read, cancel := context.WithTimeout(t.Context(), 2*time.Second)
					defer cancel()
					var bindings string
					require.NoError(t, reader.QueryRow(read, nextRead).Scan(&bindings))
					require.Equal(t, expectedBindings, bindings)
				}

				writerConn, err := pgx.Connect(ctx, runtimeURL.String())
				require.NoError(t, err)
				defer writerConn.Close(context.Background())
				writer, err := writerConn.Begin(ctx)
				require.NoError(t, err)
				defer writer.Rollback(context.Background())
				_, err = writer.Exec(ctx, "SELECT kaname.authority_reconcile_enter_v3()")
				require.NoError(t, err)
				var admitted bool
				require.NoError(t, writer.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_locks
WHERE pid=pg_backend_pid() AND locktype='advisory' AND classid=1262569283 AND objid=0
  AND objsubid=2 AND mode='ShareLock' AND granted)`).Scan(&admitted))
				require.True(t, admitted, "the admitted writer must hold AUTH")

				request, cancel := context.WithTimeout(t.Context(), timeout)
				result := make(chan error, 1)
				go func() {
					defer close(result)
					result <- migrate(request, args)
				}()
				defer func() {
					cancel()
					<-result
				}()
				up := args[0] == "up"
				if up {
					require.EventuallyWithT(t, func(check *assert.CollectT) {
						var waiting bool
						require.NoError(check, reader.QueryRow(request, `SELECT EXISTS (SELECT FROM pg_locks w
WHERE w.locktype='advisory' AND w.classid=1262569283 AND w.objid=0 AND w.objsubid=2
  AND w.mode='ExclusiveLock' AND NOT w.granted AND $1::integer=ANY(pg_blocking_pids(w.pid)))`,
							int32(writerConn.PgConn().PID())).Scan(&waiting))
						require.True(check, waiting, "Up must queue behind the admitted writer on AUTH")
					}, 3*time.Second, 10*time.Millisecond)
					readBindings()
					require.Empty(t, result, "the reader must proceed while Up is still waiting for AUTH")
				}
				err = <-result
				var busy *pgconn.PgError
				require.ErrorAs(t, err, &busy)
				require.Equal(t, "55P03", busy.Code)
				require.Equal(t, message, busy.Message)
				if up {
					require.ErrorContains(t, err, "SELECT pg_catalog.pg_advisory_xact_lock(1262569283,0)")
				} else {
					readBindings()
				}
				require.Equal(t, original, snapshot())
				require.Equal(t, image, reviewSnapshot(), "AUTH refusal must preserve the catalog and ledger")

				// Retry with the same snapshot open after the writer leaves AUTH.
				require.NoError(t, writer.Commit(ctx))
				retry, stop := context.WithTimeout(t.Context(), 15*time.Second)
				defer stop()
				require.NoError(t, migrate(retry, args))
				readBindings()
				var repeatedMVCC, repeatedDependencies string
				require.NoError(t, reader.QueryRow(ctx, firstRead).Scan(&repeatedMVCC, &repeatedDependencies))
				require.Equal(t, mvcc, repeatedMVCC)
				require.Equal(t, dependencies, repeatedDependencies)
				require.NoError(t, reader.Commit(ctx))
			})
			original.version = target
			require.Equal(t, original, snapshot())
			require.Equal(t, catalog, functionCatalog(t, signatures))
			checkPredecessor()
			require.Equal(t, before, ledger(t, previous))
			require.Equal(t, sentReceipts, receipts())
		}
		checkTransition([]string{"down"}, previous, "", "rollback authority protocol is busy", 2*time.Second)
		checkTransition([]string{"up", "--target", target}, next,
			installed, "canceling statement due to lock timeout", 15*time.Second)
	}
	if !t.Run("binding-project-projection-round-trips", func(t *testing.T) {
		predecessorFunctions := append([]string{
			"kaname.authority_binding_stage_capture_scoped_delta_v1(jsonb,text[],jsonb,integer,integer)",
			"kaname.authority_binding_stage_rebase_publication_v4(text,text[],jsonb,bigint,uuid,integer,integer)",
		}, emptyAccountFunctions...)
		predecessorCatalog := func(t *testing.T) string {
			t.Helper()
			var digest string
			withOwner(func(conn *pgx.Conn) {
				require.NoError(t, conn.QueryRow(ctx, `SELECT md5(jsonb_agg(to_jsonb(p) ORDER BY arg.position)::text)
FROM unnest($1::text[]) WITH ORDINALITY AS arg(signature,position)
JOIN pg_proc p ON p.oid=to_regprocedure(arg.signature)
HAVING count(*)=$2`, predecessorFunctions, len(predecessorFunctions)).Scan(&digest))
			})
			return digest
		}
		head := snapshot()
		require.EqualValues(t, bindingEmptyAccountVersion, head.version)
		require.Empty(t, functionCatalog(t, projectProjectionFunctions))
		oldCatalog := predecessorCatalog(t)
		require.NoError(t, upToProjectProjection())
		head.version = bindingProjectProjectionVersion
		require.Equal(t, head, snapshot())
		require.Equal(t, oldCatalog, predecessorCatalog(t), "Up preserves existing binding function identities and definitions")
		withOwner(func(conn *pgx.Conn) {
			var private bool
			require.NoError(t, conn.QueryRow(ctx, `SELECT NOT EXISTS(
    SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
    WHERE a.grantee<>p.proowner AND a.privilege_type='EXECUTE')
FROM pg_proc p WHERE p.oid=to_regprocedure($1)`, projectionVerifier).Scan(&private))
			require.True(t, private, "only the owner can call the internal projection verifier")
		})
		initial, intact = head, reviewSnapshot()
		t.Run("authority", checkAuthority)
		if !t.Run("independent-binding-readers", func(t *testing.T) {
			checkBindingReaders(t, bindingEmptyAccountVersion, bindingProjectProjectionVersion, projectProjectionHead, projectProjectionFunctions, func() {
				require.Equal(t, oldCatalog, predecessorCatalog(t))
			})
		}) {
			return
		}
		roundTrips(t, head.version, upToProjectProjection, projectProjectionFunctions, []bindingRoundTrip{
			{"plain-212-to-211", bindingEmptyAccountVersion, plainDown},
			{"target-212-to-211", bindingEmptyAccountVersion, downToEmptyAccount},
			{"grouped-212-to-210", providerReplacementVersion, downToProvider},
			{"grouped-212-to-208", operationExecutionVersion, downToExecution},
			{"grouped-212-to-188", 20261228044111, rollbackRange},
		}, func(t *testing.T, version int64) {
			if version == bindingEmptyAccountVersion {
				require.Equal(t, oldCatalog, predecessorCatalog(t), "Down preserves existing binding function identities and definitions")
			}
		})
	}) {
		return
	}
	t.Run("binding-target-project-round-trips", func(t *testing.T) {
		const capture = "kaname.authority_binding_stage_capture_target_project_v1(jsonb,text[],jsonb,integer,integer)"
		const coordinates = "kaname._authority_binding_stage_target_project_coordinates_v1(jsonb,jsonb,jsonb,integer)"
		signatures := []string{capture, coordinates}
		head := snapshot()
		require.EqualValues(t, bindingProjectProjectionVersion, head.version)
		previous := functionCatalog(t, projectProjectionFunctions)
		require.NotEmpty(t, previous)
		require.Empty(t, functionCatalog(t, signatures))
		require.NoError(t, upToTargetProject())
		head.version = bindingTargetProjectVersion
		require.Equal(t, head, snapshot())
		require.Equal(t, previous, functionCatalog(t, projectProjectionFunctions))
		withOwner(func(conn *pgx.Conn) {
			var eligible, private bool
			require.NoError(t, conn.QueryRow(ctx, `SELECT
    has_function_privilege($1::name,$2,'EXECUTE') AND p.prosecdef AND p.proowner=current_user::regrole,
    NOT i.prosecdef AND i.proowner=current_user::regrole AND NOT EXISTS (
      SELECT FROM aclexplode(coalesce(i.proacl,acldefault('f',i.proowner))) a
      WHERE a.grantee<>i.proowner AND a.privilege_type='EXECUTE')
    FROM pg_proc p CROSS JOIN pg_proc i
    WHERE p.oid=to_regprocedure($2) AND i.oid=to_regprocedure($3)`, runtimeName, capture, coordinates).Scan(&eligible, &private))
			require.True(t, eligible)
			require.True(t, private)
		})
		initial, intact = head, reviewSnapshot()
		t.Run("authority", checkAuthority)
		if !t.Run("independent-binding-readers", func(t *testing.T) {
			checkBindingReaders(t, bindingProjectProjectionVersion, bindingTargetProjectVersion, targetProjectHead, signatures, func() {
				require.Equal(t, previous, functionCatalog(t, projectProjectionFunctions))
			})
		}) {
			return
		}
		roundTrips(t, head.version, upToTargetProject, signatures, []bindingRoundTrip{
			{"plain-213-to-212", bindingProjectProjectionVersion, plainDown},
			{"target-213-to-212", bindingProjectProjectionVersion, downToProjectProjection},
			{"grouped-213-to-198", bindingVerificationVersion, downToBindingVerification},
			{"grouped-213-to-188", 20261228044111, rollbackRange},
		}, func(t *testing.T, version int64) {
			if version == bindingProjectProjectionVersion {
				require.Equal(t, previous, functionCatalog(t, projectProjectionFunctions))
			}
		})
	})
}
