// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
)

const (
	rangeBase    int64 = 20261228044111
	rangeAddress int64 = 20261228044117
	rangeReview  int64 = 20261228044118
	rangeSigning int64 = 20261228044119
)

// Build a historical fixture in one transaction. No client holds a JWT for
// this synthetic key. The original trigger is enabled before the fixture commits.
func ageDeliveryRollbackSigningObservation(t *testing.T, conn *pgx.Conn, kid string) {
	t.Helper()
	ctx := t.Context()
	tx, err := conn.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(context.Background())
	_, err = tx.Exec(ctx, `LOCK TABLE kaname.token_signing_keys IN ACCESS EXCLUSIVE MODE;
ALTER TABLE kaname.token_signing_keys DISABLE TRIGGER signing_retirement_observation`)
	require.NoError(t, err)
	tag, err := tx.Exec(ctx, `UPDATE ONLY kaname.token_signing_keys SET retirement_seen_at=now()-interval '3 hours' WHERE kid=$1`, kid)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	_, err = tx.Exec(ctx, "ALTER TABLE kaname.token_signing_keys ENABLE TRIGGER signing_retirement_observation")
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))
	var ready bool
	require.NoError(t, conn.QueryRow(ctx, `SELECT EXISTS (
  SELECT FROM pg_trigger WHERE tgrelid='kaname.token_signing_keys'::regclass
    AND tgname='signing_retirement_observation' AND tgenabled='O'
    AND tgfoid='kaname.guard_signing_retirement_v1()'::regprocedure
) AND (SELECT retirement_seen_at < clock_timestamp()-interval '105 minutes'
       FROM ONLY kaname.token_signing_keys WHERE kid=$1)`, kid).Scan(&ready))
	require.True(t, ready)
}

func testDeliveryRollbackHistoricalRanges(t *testing.T, owner *url.Userinfo) {
	t.Helper()
	ctx := t.Context()
	adminDSN := pgtest.NewEmptyDB(t)
	admin, err := pgx.Connect(ctx, adminDSN)
	require.NoError(t, err)
	defer admin.Close(context.Background())
	dbName := admin.Config().Database
	_, err = admin.Exec(ctx, "ALTER DATABASE "+pgx.Identifier{dbName}.Sanitize()+" OWNER TO "+pgx.Identifier{owner.Username()}.Sanitize())
	require.NoError(t, err)
	var major int
	require.NoError(t, admin.QueryRow(ctx, "SELECT current_setting('server_version_num')::integer/10000").Scan(&major))
	require.Equal(t, 16, major)
	managedUpTestExec(t, admin, `
CREATE SEQUENCE public.historical_rollback_ddl_events;
CREATE FUNCTION public.historical_rollback_ddl_probe() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $probe$
DECLARE application text := current_setting('application_name');
BEGIN
    IF application NOT IN ('r06-historical-down','k06-historical-down') THEN
        RETURN;
    END IF;
    CASE nextval('public.historical_rollback_ddl_events')
      WHEN 1 THEN
        IF TG_EVENT='ddl_command_start' THEN RETURN; END IF;
      WHEN 2 THEN
        IF TG_EVENT='ddl_command_end' AND (
          (application='r06-historical-down' AND TG_TAG='ALTER TABLE' AND NOT EXISTS (
            SELECT FROM pg_attribute WHERE attrelid='kaname.delivery_protocol'::regclass
              AND attname='response_review_pending' AND NOT attisdropped))
          OR (application='k06-historical-down' AND TG_TAG='DROP TRIGGER' AND NOT EXISTS (
            SELECT FROM pg_trigger WHERE tgrelid='kaname.token_signing_keys'::regclass
              AND tgname='signing_retirement_observation'))
        ) THEN RETURN; END IF;
      WHEN 3 THEN
        IF TG_EVENT='ddl_command_start' THEN
            RAISE EXCEPTION 'historical rollback fixture refused second DDL' USING ERRCODE='P0001';
        END IF;
      ELSE NULL;
    END CASE;
    RAISE EXCEPTION 'historical rollback fixture saw unexpected DDL order';
END
$probe$;
CREATE EVENT TRIGGER historical_rollback_ddl_start ON ddl_command_start
    EXECUTE FUNCTION public.historical_rollback_ddl_probe();
CREATE EVENT TRIGGER historical_rollback_ddl_end ON ddl_command_end
    EXECUTE FUNCTION public.historical_rollback_ddl_probe();`)
	require.NoError(t, admin.Close(ctx))
	ownerURL, err := url.Parse(adminDSN)
	require.NoError(t, err)
	ownerURL.User = owner
	controlURL := *ownerURL
	controlURL.Path, controlURL.RawPath = "/postgres", ""
	control := managedUpTestConn(t, controlURL.String())
	awaitIdle := func(t *testing.T) {
		t.Helper()
		require.EventuallyWithT(t, func(check *assert.CollectT) {
			var clients int
			require.NoError(check, control.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=$1
AND (backend_type='client backend' OR (backend_type IS NULL AND usesysid IS NOT NULL))`, dbName).Scan(&clients))
			require.Zero(check, clients)
		}, 2*time.Second, 20*time.Millisecond)
	}
	for _, scenario := range []struct {
		name   string
		head   int64
		target int64
	}{
		{"r06-195-to-194", rangeReview, rangeAddress},
		{"r06-195-to-188", rangeReview, rangeBase},
		{"k06-196-to-195", rangeSigning, rangeReview},
		{"k06-196-to-188", rangeSigning, rangeBase},
	} {
		if !t.Run(scenario.name, func(t *testing.T) {
			ctx := t.Context()
			grouped := scenario.target == rangeBase
			signing := scenario.head == rangeSigning
			withConn := func(dsn string, run func(*pgx.Conn)) {
				t.Helper()
				conn, err := pgx.Connect(ctx, dsn)
				require.NoError(t, err)
				defer conn.Close(context.Background())
				run(conn)
			}
			sql := func(query string, args ...any) {
				t.Helper()
				withConn(ownerURL.String(), func(conn *pgx.Conn) {
					_, err := conn.Exec(ctx, query, args...)
					require.NoError(t, err)
				})
			}
			read := func(query string, args []any, out ...any) {
				t.Helper()
				withConn(ownerURL.String(), func(conn *pgx.Conn) {
					require.NoError(t, conn.QueryRow(ctx, query, args...).Scan(out...))
				})
			}
			cli := func(dsn string, args ...string) error {
				t.Helper()
				_, _, err := runCommandFS(t, migrations.FS, append(args, "--dsn", dsn), nil)
				return err
			}
			up := func() {
				t.Helper()
				require.NoError(t, cli(ownerURL.String(), "up", "--target", strconv.FormatInt(scenario.head, 10)))
			}
			up()
			assertHistoricalRollbackStep(t, read, scenario.head)
			sql("UPDATE ONLY kaname.delivery_protocol SET leased=false,pending=false,response_review_pending=true WHERE singleton")
			probeURL := *ownerURL
			params := probeURL.Query()
			if signing {
				params.Set("application_name", "k06-historical-down")
			} else {
				params.Set("application_name", "r06-historical-down")
			}
			probeURL.RawQuery = params.Encode()
			withConn(adminDSN, func(conn *pgx.Conn) {
				managedUpTestExec(t, conn, "ALTER SEQUENCE public.historical_rollback_ddl_events RESTART")
			})
			events := func() int64 {
				t.Helper()
				var n int64
				withConn(adminDSN, func(conn *pgx.Conn) {
					require.NoError(t, conn.QueryRow(ctx, `SELECT CASE WHEN is_called THEN last_value ELSE 0 END
FROM public.historical_rollback_ddl_events`).Scan(&n))
				})
				return n
			}
			down := func(dsn string, confirm bool) error {
				t.Helper()
				args := []string{"down"}
				if grouped {
					args = append(args, "--target", strconv.FormatInt(scenario.target, 10))
					if confirm {
						args = append(args, "--confirm-delivery-workers-stopped")
					}
				}
				return cli(dsn, args...)
			}
			image := func() string {
				t.Helper()
				var digest string
				read(historicalRollbackFailureImage, nil, &digest)
				return digest
			}
			refuse := func(state, reason string, ddl int64, run func() error) {
				t.Helper()
				before := image()
				err := run()
				var pgErr *pgconn.PgError
				require.ErrorAs(t, err, &pgErr)
				require.Equal(t, state, pgErr.Code)
				require.Contains(t, pgErr.Message, reason)
				require.Equal(t, ddl, events(), "DDL progress at refusal")
				require.Equal(t, before, image(), "refusal changed schema, ledger, mode, or stored rows")
			}
			defer sql("DELETE FROM ONLY kaname.operations WHERE id IN ('historical-clean','historical-debt'); DELETE FROM ONLY kaname.token_signing_keys WHERE kid IN ('historical-retired','historical-published')")
			var responseCheck func()
			if signing {
				sql(`INSERT INTO kaname.token_signing_keys
 (kid,algorithm,state,public_key_pem,private_key_wrapped,created_at,not_after,retired_at)
 VALUES ('historical-retired','EdDSA','RETIRED','synthetic',decode('01','hex'),
         now()-interval '10 days',now()+interval '1 day',now()-interval '2 days'),
        ('historical-published','EdDSA','PUBLISHED','synthetic',decode('02','hex'),
         now()-interval '10 days',now()+interval '1 day',NULL)`)
				rejectDebt := func() {
					refuse("55000", "observed signing key retirement window", 0, func() error {
						awaitIdle(t)
						return down(probeURL.String(), true)
					})
				}
				rejectDebt()
				sql(`BEGIN;
UPDATE ONLY kaname.delivery_protocol SET response_review_pending=false WHERE singleton;
UPDATE ONLY kaname.token_signing_keys SET retirement_seen_at=now() WHERE kid='historical-retired';
UPDATE ONLY kaname.delivery_protocol SET response_review_pending=true WHERE singleton;
COMMIT;`)
				var observed bool
				read("SELECT retirement_seen_at IS NOT NULL AND retirement_xid IS NOT NULL FROM ONLY kaname.token_signing_keys WHERE kid='historical-retired'", nil, &observed)
				require.True(t, observed)
				rejectDebt()
				withConn(ownerURL.String(), func(conn *pgx.Conn) { ageDeliveryRollbackSigningObservation(t, conn, "historical-retired") })
			} else {
				responseCheck = prepareHistoricalResponseRollback(t, ownerURL.String(), sql, read)
			}

			busy := []string{"operations"}
			if signing {
				busy = []string{"token_signing_keys"}
			}
			if grouped {
				if signing {
					busy = append(busy, "operations")
				}
				busy = append(busy, "audit_outbox", "invite_mail_outbox")
			}
			for _, table := range busy {
				refuse("55P03", "could not obtain lock", 0, func() error {
					awaitIdle(t)
					var err error
					withConn(ownerURL.String(), func(conn *pgx.Conn) {
						tx, txErr := conn.Begin(ctx)
						require.NoError(t, txErr)
						defer tx.Rollback(context.Background())
						_, txErr = tx.Exec(ctx, "LOCK TABLE kaname."+table+" IN ROW EXCLUSIVE MODE")
						require.NoError(t, txErr)
						err = down(probeURL.String(), true)
					})
					return err
				})
			}
			if grouped {
				refuse("55000", "close the other database client connections", 0, func() error {
					var err error
					withConn(ownerURL.String(), func(conn *pgx.Conn) { err = down(probeURL.String(), true) })
					return err
				})
				refuse("55000", "--confirm-delivery-workers-stopped", 0, func() error {
					awaitIdle(t)
					return down(probeURL.String(), false)
				})
				for _, debt := range historicalRollbackDeliveryDebts {
					sql(debt.seed)
					refuse("55000", debt.reason, 0, func() error {
						awaitIdle(t)
						return down(probeURL.String(), true)
					})
					sql(debt.finish)
				}
			}
			refuse("P0001", "historical rollback fixture refused second DDL", 3, func() error {
				awaitIdle(t)
				return down(probeURL.String(), true)
			})

			stable := func() string {
				t.Helper()
				var digest string
				read(historicalRollbackPreservedRows, nil, &digest)
				return digest
			}
			prefix := func() string {
				t.Helper()
				var ledger string
				read(`SELECT jsonb_agg(jsonb_build_array(xmin::text,to_jsonb(v)) ORDER BY id)::text
FROM goose_db_version v WHERE version_id <= $1`, []any{scenario.target}, &ledger)
				return ledger
			}
			var definitionsBefore string
			read(historicalRollbackDefinitions, nil, &definitionsBefore)
			priorRows, priorLedger := stable(), prefix()
			awaitIdle(t)
			require.NoError(t, down(ownerURL.String(), true))
			assertHistoricalRollbackStep(t, read, scenario.target)
			require.Equal(t, priorLedger, prefix())
			require.Equal(t, priorRows, stable(), "Down changed preexisting operation, key or source receipts")
			up()
			assertHistoricalRollbackStep(t, read, scenario.head)
			require.Equal(t, priorLedger, prefix())
			require.Equal(t, priorRows, stable(), "Up changed preexisting operation, key or source receipts")
			var definitionsAfter string
			read(historicalRollbackDefinitions, nil, &definitionsAfter)
			require.Equal(t, definitionsBefore, definitionsAfter, "Up restored different catalog definitions")
			var paused bool
			read("SELECT NOT leased AND response_review_pending FROM ONLY kaname.delivery_protocol WHERE singleton", nil, &paused)
			require.True(t, paused, "returning to the new schema must preserve the owner's pause")
			if signing {
				var awaiting bool
				read(`SELECT retirement_seen_at IS NULL AND retirement_xid IS NULL
FROM ONLY kaname.token_signing_keys WHERE kid='historical-retired'`, nil, &awaiting)
				require.True(t, awaiting, "remaining retired keys must be observed again")
				refuse("55000", "observed signing key retirement window", 3, func() error {
					awaitIdle(t)
					return down(probeURL.String(), true)
				})
			} else {
				responseCheck()
			}
			if grouped {
				sql(`DELETE FROM ONLY kaname.audit_outbox WHERE id='evt_00000000000000000000000128';
DELETE FROM ONLY kaname.invite_mail_outbox WHERE id=1288`)
			}
		}) {
			return
		}
	}
}

func assertHistoricalRollbackStep(t *testing.T, read func(string, []any, ...any), head int64) {
	t.Helper()
	var suffix []int64
	var review, signing, delivery int
	var applied, manifest bool
	read(`
SELECT ARRAY(SELECT version_id FROM goose_db_version WHERE version_id>$1 ORDER BY version_id),
    NOT EXISTS (SELECT FROM goose_db_version WHERE version_id>$1 AND NOT is_applied),
    (to_regclass('kaname.operations_pending_response_review') IS NOT NULL)::integer
      + (SELECT count(*) FROM pg_constraint WHERE conrelid='kaname.operations'::regclass
         AND conname='operations_response_review_complete')
      + (SELECT count(*) FROM pg_attribute
         WHERE attrelid='kaname.operations'::regclass AND attname LIKE 'secret_response_%' AND NOT attisdropped)
      + (SELECT count(*) FROM pg_attribute WHERE attrelid=to_regclass('kaname.delivery_protocol')
         AND attname='response_review_pending' AND NOT attisdropped),
    (to_regprocedure('kaname.guard_signing_retirement_v1()') IS NOT NULL)::integer
      + (SELECT count(*) FROM pg_trigger WHERE tgrelid='kaname.token_signing_keys'::regclass
         AND tgname='signing_retirement_observation' AND tgenabled='O')
      + (SELECT count(*) FROM pg_attribute WHERE attrelid='kaname.token_signing_keys'::regclass
         AND attname IN ('retirement_seen_at','retirement_xid') AND NOT attisdropped),
    (SELECT count(*) FROM pg_class WHERE oid IN (to_regclass('kaname.delivery_protocol'),
       to_regclass('kaname.invite_mail_delivery'),to_regclass('kaname.audit_delivery'),to_regclass('kaname.recovery_dispatch')))
      + (SELECT count(*) FROM pg_trigger WHERE tgfoid=to_regprocedure('kaname.guard_delivery_fence_v1()') AND tgenabled='O')
      + (SELECT count(*) FROM pg_trigger WHERE tgrelid='kaname.users'::regclass
         AND tgname='change_recovery_address_generation' AND tgenabled='O')
      + (SELECT count(*) FROM pg_attribute WHERE attrelid='kaname.users'::regclass
         AND attname='recovery_address_generation' AND NOT attisdropped),
    kaname._authority_metadata_user_operation_triggers_v1()`,
		[]any{rangeBase}, &suffix, &applied, &review, &signing, &delivery, &manifest)
	want := make([]int64, 0, head-rangeBase)
	for version := rangeBase + 1; version <= head; version++ {
		want = append(want, version)
	}
	require.Equal(t, want, suffix, "the ledger must contain exactly the requested migration suffix")
	require.True(t, applied)
	objects := map[int64][3]int{
		rangeBase:    {0, 0, 0},
		rangeAddress: {0, 0, 9},
		rangeReview:  {8, 0, 9},
		rangeSigning: {8, 4, 9},
	}
	require.Equal(t, objects[head], [3]int{review, signing, delivery}, "response, signing and delivery schema objects")
	require.True(t, manifest)
}

func prepareHistoricalResponseRollback(t *testing.T, dsn string, exec func(string, ...any), read func(string, []any, ...any)) func() {
	t.Helper()
	ctx := t.Context()
	private, err := anypb.New(&iamv1.IssueSAKeyResponse{ClientId: "historical-client", ClientSecret: "synthetic"})
	require.NoError(t, err)
	public, err := anypb.New(&iamv1.IssueSAKeyResponse{ClientId: "historical-client"})
	require.NoError(t, err)
	exec(`INSERT INTO kaname.operations(id,description,created_at,modified_at,done,response_type,response_data)
VALUES ('historical-clean','synthetic legacy response',now()-interval '25 hours',now()-interval '25 hours',true,$1,$2),
       ('historical-debt','synthetic legacy response',now()-interval '24 hours',now()-interval '24 hours',true,$1,$2)`, private.TypeUrl, private.Value)
	sweep := func(limit int) pg.SecretSweepResult {
		t.Helper()
		pool, err := pgxpool.New(ctx, dsn)
		require.NoError(t, err)
		defer pool.Close()
		result, err := pg.NewOpsResponseRedactor(pool, "kaname").SweepStrandedSecrets(ctx, pg.SecretSweepSpec{
			Targets: []pg.SecretSweepTarget{{ResponseType: private.TypeUrl, Fields: []string{"private_key_pem", "client_secret"}}},
			Settled: time.Minute, Limit: limit,
		})
		require.NoError(t, err)
		return result
	}
	check := func(id string, body *anypb.Any, checked bool) {
		t.Helper()
		var state, data bool
		read(`SELECT response_type=$2 AND response_data=$3,
    CASE WHEN $4 THEN secret_response_state=1 AND secret_response_id=id
                       AND secret_response_type=response_type AND secret_response_at=modified_at
                       AND secret_response_hash=pg_catalog.sha256(response_data)
         ELSE secret_response_state IS NULL AND secret_response_id IS NULL AND secret_response_type IS NULL
                       AND secret_response_at IS NULL AND secret_response_hash IS NULL END
FROM ONLY kaname.operations WHERE id=$1`, []any{id, body.TypeUrl, body.Value, checked}, &data, &state)
		require.True(t, data, "stored response bytes changed for %s", id)
		require.True(t, state, "unexpected review mark for %s", id)
	}
	setReviewPending := func(pending bool) {
		exec("UPDATE ONLY kaname.delivery_protocol SET response_review_pending=$1 WHERE singleton", pending)
	}
	setReviewPending(false)
	require.Equal(t, pg.SecretSweepResult{Scanned: 1, Redacted: 1}, sweep(1))
	check("historical-clean", public, true)
	check("historical-debt", private, false)
	setReviewPending(true)
	return func() {
		check("historical-clean", public, false)
		check("historical-debt", private, false)
		require.Zero(t, sweep(2), "Up must not approve review workers")
		setReviewPending(false)
		defer setReviewPending(true)
		require.Equal(t, pg.SecretSweepResult{Scanned: 2, Redacted: 1}, sweep(2))
		check("historical-clean", public, true)
		check("historical-debt", public, true)
		require.Zero(t, sweep(2), "repeat review must neither rescan nor strip a second time")
	}
}

var historicalRollbackDeliveryDebts = []struct{ seed, finish, reason string }{
	{
		seed: `BEGIN;
INSERT INTO kaname.audit_outbox (id,event_type,event_payload,status,attempts)
VALUES ('evt_00000000000000000000000128','test.historical.rollback','{}','pending',0);
SELECT kaname.mark_delivery_fence_generation_v1(generation,'audit') FROM kaname.delivery_protocol;
INSERT INTO kaname.audit_delivery (event_id,generation,lease_token,lease_until)
SELECT 'evt_00000000000000000000000128',generation,'00000000-0000-0000-0000-000000001288',now()+interval '1 hour'
FROM kaname.delivery_protocol;
COMMIT;`,
		finish: `BEGIN;
SELECT kaname.mark_delivery_fence_generation_v1(generation,'audit') FROM kaname.delivery_protocol;
UPDATE ONLY kaname.audit_outbox SET attempts=1,status='sent',sent_at=now()
WHERE id='evt_00000000000000000000000128' AND EXISTS (
 SELECT FROM ONLY kaname.audit_delivery WHERE event_id=kaname.audit_outbox.id
   AND lease_token='00000000-0000-0000-0000-000000001288');
DELETE FROM ONLY kaname.audit_delivery WHERE event_id='evt_00000000000000000000000128' AND EXISTS (
 SELECT FROM ONLY kaname.audit_outbox WHERE id=event_id AND status='sent' AND sent_at IS NOT NULL);
COMMIT;`,
		reason: "resolve outstanding audit attempts",
	},
	{
		seed: `INSERT INTO kaname.invite_mail_outbox (id,event_type,payload,resource_id,attempt_count)
VALUES (1288,'mail.invite.send','{"to":"historical@example.invalid"}','historical-recipient',0);
INSERT INTO kaname.invite_mail_delivery (mail_id,lease_token,lease_until)
VALUES (1288,'00000000-0000-0000-0000-000000001289',now()+interval '1 hour');`,
		finish: `BEGIN;
SELECT kaname.mark_delivery_fence_generation_v1(generation,'mail') FROM kaname.delivery_protocol;
UPDATE ONLY kaname.invite_mail_outbox SET attempt_count=1,sent_at=now()
WHERE id=1288 AND EXISTS (SELECT FROM ONLY kaname.invite_mail_delivery WHERE mail_id=1288
                          AND lease_token='00000000-0000-0000-0000-000000001289');
DELETE FROM ONLY kaname.invite_mail_delivery WHERE mail_id=1288 AND EXISTS (
 SELECT FROM ONLY kaname.invite_mail_outbox WHERE id=mail_id AND sent_at IS NOT NULL);
COMMIT;`,
		reason: "resolve pending mail delivery stamps",
	},
}

const historicalRollbackPreservedRows = `
SELECT md5(jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(o)-ARRAY['secret_response_state','secret_response_id','secret_response_type',
                                     'secret_response_at','secret_response_hash'] ORDER BY id)
  FROM ONLY kaname.operations o WHERE id IN ('historical-clean','historical-debt')),
 (SELECT jsonb_agg(to_jsonb(k)-ARRAY['retirement_seen_at','retirement_xid'] ORDER BY kid)
  FROM ONLY kaname.token_signing_keys k WHERE kid IN ('historical-retired','historical-published')),
 (SELECT jsonb_build_array(a.xmin::text,to_jsonb(a)) FROM ONLY kaname.audit_outbox a WHERE id='evt_00000000000000000000000128'),
 (SELECT jsonb_build_array(m.xmin::text,to_jsonb(m)) FROM ONLY kaname.invite_mail_outbox m WHERE id=1288),
 (SELECT jsonb_agg(jsonb_build_array(pg_get_triggerdef(oid),tgenabled) ORDER BY tgname)
  FROM pg_trigger WHERE tgrelid='kaname.operations'::regclass AND NOT tgisinternal)
)::text)`

const historicalRollbackFailureImage = `
WITH relations AS (
 SELECT c.oid FROM pg_class c WHERE c.relnamespace='kaname'::regnamespace AND c.relname IN (
   'operations','users','token_signing_keys','delivery_protocol','audit_outbox','invite_mail_outbox',
   'audit_delivery','invite_mail_delivery','recovery_dispatch','operations_pending_response_review')
)
SELECT md5(jsonb_build_array(
 (SELECT jsonb_agg(jsonb_build_array(v.xmin::text,to_jsonb(v)) ORDER BY id) FROM goose_db_version v),
 (SELECT jsonb_agg(jsonb_build_array(o.xmin::text,to_jsonb(o)) ORDER BY id) FROM ONLY kaname.operations o),
 (SELECT jsonb_agg(jsonb_build_array(k.xmin::text,to_jsonb(k)) ORDER BY kid) FROM ONLY kaname.token_signing_keys k),
 (SELECT jsonb_build_array(p.xmin::text,to_jsonb(p)) FROM ONLY kaname.delivery_protocol p WHERE singleton),
 (SELECT jsonb_agg(jsonb_build_array(a.xmin::text,to_jsonb(a)) ORDER BY event_id) FROM ONLY kaname.audit_delivery a),
 (SELECT jsonb_agg(jsonb_build_array(m.xmin::text,to_jsonb(m)) ORDER BY mail_id) FROM ONLY kaname.invite_mail_delivery m),
 (SELECT jsonb_agg(jsonb_build_array(r.xmin::text,to_jsonb(r)) ORDER BY id) FROM ONLY kaname.recovery_dispatch r),
 (SELECT jsonb_build_array(a.xmin::text,to_jsonb(a)) FROM ONLY kaname.audit_outbox a WHERE id='evt_00000000000000000000000128'),
 (SELECT jsonb_build_array(m.xmin::text,to_jsonb(m)) FROM ONLY kaname.invite_mail_outbox m WHERE id=1288),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.oid) FROM pg_class c WHERE c.oid IN (SELECT oid FROM relations)),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY attrelid,attnum) FROM pg_attribute a WHERE attrelid IN (SELECT oid FROM relations)),
 (SELECT jsonb_agg(jsonb_build_array(to_jsonb(c),pg_get_constraintdef(oid)) ORDER BY oid)
  FROM pg_constraint c WHERE conrelid IN (SELECT oid FROM relations)),
 (SELECT jsonb_agg(jsonb_build_array(to_jsonb(i),pg_get_indexdef(indexrelid)) ORDER BY indexrelid)
  FROM pg_index i WHERE indrelid IN (SELECT oid FROM relations)),
 (SELECT jsonb_agg(jsonb_build_array(to_jsonb(t),pg_get_triggerdef(oid)) ORDER BY oid)
  FROM pg_trigger t WHERE tgrelid IN (SELECT oid FROM relations)),
 (SELECT jsonb_agg(to_jsonb(p) ORDER BY p.oid) FROM pg_proc p WHERE
    p.oid IN (SELECT tgfoid FROM pg_trigger WHERE tgrelid IN (SELECT oid FROM relations))
    OR p.oid=to_regprocedure('kaname.mark_delivery_fence_generation_v1(uuid,text)'))
)::text)`

const historicalRollbackDefinitions = `
SELECT md5(jsonb_build_array(
 pg_get_indexdef('kaname.operations_pending_response_review'::regclass),
 (SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='kaname.operations'::regclass
  AND conname='operations_response_review_complete'),
 (SELECT attstattarget FROM pg_attribute WHERE attrelid='kaname.operations'::regclass
  AND attname='secret_response_hash' AND NOT attisdropped),
 (SELECT jsonb_agg(jsonb_build_array(pg_get_triggerdef(t.oid),t.tgenabled,pg_get_functiondef(t.tgfoid))
          ORDER BY n.nspname,c.relname,t.tgname)
  FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='kaname' AND t.tgname IN ('signing_retirement_observation','delivery_protocol_owner',
       'change_recovery_address_generation','delivery_fence_audit_attempt','delivery_fence_mail_attempt',
       'delivery_fence_audit_claim')),
 pg_get_functiondef('kaname.mark_delivery_fence_generation_v1(uuid,text)'::regprocedure)
)::text)`
