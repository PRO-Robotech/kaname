// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/audit"
	"github.com/PRO-Robotech/corelib/pgtest"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// Neither a new UPDATE trigger nor a change in an existing trigger's
// definition may silently disable the signed metadata writers.
func responseReviewManifest(t *testing.T, r protocolRig) string {
	t.Helper()
	var ok bool
	var definitions string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT kaname._authority_metadata_user_operation_triggers_v1(),
		jsonb_build_array(pg_get_functiondef('kaname._authority_metadata_user_operation_triggers_v1()'::regprocedure),
		(SELECT jsonb_agg(jsonb_build_array(pg_get_triggerdef(oid),tgenabled) ORDER BY tgname)
		 FROM pg_trigger WHERE tgrelid='kaname.operations'::regclass AND NOT tgisinternal))::text`).
		Scan(&ok, &definitions))
	require.True(t, ok)
	return definitions
}

func requireReviewPending(t *testing.T, r protocolRig, want bool) {
	t.Helper()
	var pending bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT response_review_pending
		FROM kaname.delivery_protocol WHERE singleton`).Scan(&pending))
	require.Equal(t, want, pending)
	_, err := r.runtime.Exec(r.ctx, `UPDATE kaname.delivery_protocol SET response_review_pending=NOT response_review_pending`)
	requireAccessDefinitionSQLState(t, err, "42501")
}

// R01. Stop 11f8531's algorithm between its two separate SQL statements.
// The old connection is idle, so the schema change really can commit.
func TestOperationResponseReviewUpgrade(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16 and two independent installations")
	}
	stage, previous := historicalMigrationStage(t, "_operation_response_review.sql")
	require.EqualValues(t, 20261227020000, previous)
	ctx := t.Context()
	control, err := pgx.Connect(ctx, pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, control.Close(context.Background())) })
	migrator := activeActiveUpgradeCreateLogin(t, ctx, control, "review_owner")
	runtime := activeActiveUpgradeCreateLogin(t, ctx, control, "review_worker")
	writer := activeActiveUpgradeCreateLogin(t, ctx, control, "review_writer")
	t.Run("old-writer-after-ddl", func(t *testing.T) {
		r, upgrade := activeActiveUpgradeDatabase(t, ctx, control, migrator, runtime, stage)
		fresh, install := activeActiveUpgradeDatabase(t, ctx, control, migrator, runtime, stage)
		_, err := install.UpTo(ctx, stage.version)
		require.NoError(t, err)
		fresh = activeActiveUpgradePrepare(t, fresh, writer.name, false)
		requireReviewPending(t, fresh, false)
		_, err = upgrade.UpTo(ctx, previous)
		require.NoError(t, err)
		r = activeActiveUpgradePrepare(t, r, writer.name, false)
		r.a = "acc1a18042d81fb438d6"
		before := deliveryProtocolRead(t, ctx, r.admin)
		require.True(t, before.leased && !before.pending)
		manifest := responseReviewManifest(t, r)
		at := secretSweepAt(t, ctx, r.admin).Add(23 * time.Hour)
		private := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "original", ClientSecret: "synthetic"})
		public := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "original"})
		newer := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "replacement", ClientSecret: "synthetic"})
		result := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "replacement"})
		secretSweepInsert(t, ctx, r.runtime, "old", at, true, private)
		secretSweepInsert(t, ctx, r.runtime, "peer", at, true, private)
		secretSweepInsert(t, ctx, r.runtime, "running", at, false, private)
		legacy, err := pgx.ConnectConfig(ctx, r.runtime.Config().ConnConfig.Copy())
		require.NoError(t, err)
		defer legacy.Close(context.Background())
		var oldType string
		var oldData []byte
		require.NoError(t, legacy.QueryRow(ctx, `SELECT response_type, response_data FROM kaname.operations WHERE id=$1`, "old").Scan(&oldType, &oldData))
		require.Equal(t, private.TypeUrl, oldType)
		require.True(t, bytes.Equal(oldData, private.Value))

		applied, err := upgrade.UpTo(ctx, stage.version)
		require.NoError(t, err)
		activeActiveUpgradeApplied(t, []int64{stage.version}, applied)
		require.Equal(t, manifest, responseReviewManifest(t, r))
		activeActiveUpgradeEqualSchema(t, activeActiveUpgradeSchema(t, fresh), activeActiveUpgradeSchema(t, r))
		requireReviewPending(t, r, true)
		require.Equal(t, before, deliveryProtocolRead(t, ctx, r.admin))
		var valid bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT
			(SELECT attstattarget=0 FROM pg_attribute WHERE attrelid='kaname.operations'::regclass
			 AND attname='secret_response_hash' AND NOT attisdropped)
			AND (SELECT indisvalid AND indisready AND pg_get_expr(indpred,indrelid) LIKE '%sha256(response_data)%'
			 AND pg_get_indexdef(indexrelid) LIKE '%(response_type, modified_at, id)%'
			 FROM pg_index WHERE indexrelid='kaname.operations_pending_response_review'::regclass)
			AND NOT EXISTS (SELECT FROM pg_class c, LATERAL aclexplode(c.relacl) p
			 WHERE c.oid IN ('kaname.operations'::regclass,'kaname.delivery_protocol'::regclass) AND grantee=0)`).Scan(&valid))
		require.True(t, valid)
		sweep := kanamepg.NewOpsResponseRedactor(r.runtime, "kaname")
		spec := kanamepg.SecretSweepSpec{Targets: saKeySweepTargets(t), Settled: time.Minute, Limit: 200}
		denied := func() {
			t.Helper()
			n, err := sweep.SweepStrandedSecrets(ctx, spec)
			require.NoError(t, err)
			require.Zero(t, n)
			secretSweepRequireRaw(t, ctx, r.admin, "peer", 0, private.Value)
		}
		denied()
		secretSweepRequireRaw(t, ctx, r.admin, "old", 0, private.Value)
		// Mail and audit keep their previous generation and can still commit
		// while the response writer has not yet retired.
		_, err = r.admin.Exec(ctx, `UPDATE kaname.audit_outbox SET next_attempt_at=now()+interval '1 day' WHERE sent_at IS NULL`)
		require.NoError(t, err)
		event := auditEvent(t, r, 1282)
		mail := seedDeliveryFenceMail(t, r)
		queue := invite_mail_outbox.NewDeliveryQueue(r.runtime, 3)
		claim, err := queue.Claim(ctx, 30*time.Second, "sender.example.invalid")
		require.NoError(t, err)
		require.NotNil(t, claim)
		require.Equal(t, mail, claim.ID)
		require.Equal(t, before.generation, claim.Generation)
		require.NoError(t, queue.Finish(ctx, *claim, invite_mail_outbox.DeliveryAccepted, 0))
		sent, err := auditWorker(t, r, func(_ context.Context, record audit.Record) error {
			require.Equal(t, event, record.ID)
			return nil
		}).DeliverOne(ctx)
		require.NoError(t, err)
		require.True(t, sent)
		auditSentCounts(t, r, []string{event}, 1)
		requireReviewPending(t, r, true)

		tag, err := legacy.Exec(ctx, `UPDATE kaname.operations SET response_data=$2 WHERE id=$1`, "old", public.Value)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		denied()
		secretSweepRequireRaw(t, ctx, r.admin, "old", 0, public.Value)
		require.NoError(t, legacy.Close(ctx))
		require.True(t, legacy.IsClosed())
		tag, err = r.admin.Exec(ctx, `UPDATE kaname.delivery_protocol SET response_review_pending=false
			WHERE singleton AND leased AND NOT pending AND response_review_pending AND generation=$1::uuid`, before.generation)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		require.Equal(t, before, deliveryProtocolRead(t, ctx, r.admin))
		_, err = r.runtime.Exec(ctx, `UPDATE kaname.operations SET response_data=$1 WHERE id='old'`, newer.Value)
		require.NoError(t, err)
		n, err := sweep.SweepStrandedSecrets(ctx, spec)
		require.NoError(t, err)
		require.Equal(t, kanamepg.SecretSweepResult{Scanned: 2, Redacted: 2}, n)
		n, err = sweep.SweepStrandedSecrets(ctx, spec)
		require.NoError(t, err)
		require.Zero(t, n)
		secretSweepRequireRaw(t, ctx, r.admin, "old", 1, result.Value)
		secretSweepRequireRaw(t, ctx, r.admin, "peer", 1, public.Value)
		secretSweepRequireRaw(t, ctx, r.admin, "running", 0, private.Value)
		_, err = upgrade.Down(ctx)
		require.NoError(t, err)
		require.Equal(t, manifest, responseReviewManifest(t, r))
		var after []byte
		require.NoError(t, r.runtime.QueryRow(ctx, `SELECT response_data FROM kaname.operations WHERE id='old'`).Scan(&after))
		require.True(t, bytes.Equal(after, result.Value))
		// A legacy launcher took its approval before an independent CLI Up.
		// Retaining the generation is required for mail and audit, but its
		// old xmin must no longer authorize the pre-review UPDATE.
		var oldVersion string
		require.NoError(t, r.admin.QueryRow(ctx, `UPDATE ONLY kaname.delivery_protocol
			SET leased=false, pending=true WHERE singleton RETURNING xmin::text`).Scan(&oldVersion))
		_, err = upgrade.UpTo(ctx, stage.version)
		require.NoError(t, err)
		tag, err = r.admin.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol
			SET leased=true, pending=false WHERE singleton AND pending AND NOT leased
			AND generation=$1::uuid AND xmin=$2::text::xid`, before.generation, oldVersion)
		require.NoError(t, err)
		require.Zero(t, tag.RowsAffected(), "approval taken before the review migration must expire at commit")
		before.leased, before.pending = false, true
		require.Equal(t, before, deliveryProtocolRead(t, ctx, r.admin))
		requireReviewPending(t, r, true)
		secretSweepRequireRaw(t, ctx, r.admin, "old", 0, result.Value)
	})
}

func TestOperationResponseReviewBindsStoredVersion(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	sweep := kanamepg.NewOpsResponseRedactor(runtime, "kaname")
	clean := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{})
	token := secretSweepMessage(t, &iamv1.IssueUserTokenResponse{})
	targets := append(saKeySweepTargets(t), kanamepg.SecretSweepTarget{ResponseType: token.TypeUrl, Fields: []string{"private_key_pem", "secret"}})
	spec := kanamepg.SecretSweepSpec{Targets: targets, Settled: time.Minute, Limit: 200}
	at := secretSweepAt(t, ctx, owner)
	run := func(t *testing.T, want int) {
		t.Helper()
		n, err := sweep.SweepStrandedSecrets(ctx, spec)
		require.NoError(t, err)
		require.Equal(t, want, n.Scanned)
	}
	for _, state := range []int16{1, 2} {
		for _, change := range []struct{ field, assignment string }{
			{"id", "id=id||'-new'"},
			{"type", "response_type=$2"},
			{"bytes", "response_data=$2"},
			{"time", "modified_at=modified_at+interval '1 microsecond'"},
			{"running", "done=false, modified_at=modified_at+interval '1 microsecond'"},
			{"unchanged", "response_data=response_data"},
		} {
			t.Run(fmt.Sprintf("%d-%s", state, change.field), func(t *testing.T) {
				id := fmt.Sprintf("review-%d-%s", state, change.field)
				body := secretSweepMessage(t, &iamv1.IssueSAKeyResponse{})
				if state == 2 {
					body.Value = []byte{0xff}
				}
				secretSweepInsert(t, ctx, runtime, id, at, true, body)
				run(t, 1)
				secretSweepRequireRaw(t, ctx, owner, id, state, body.Value)
				args := []any{id}
				switch change.field {
				case "type":
					args = append(args, token.TypeUrl)
				case "bytes":
					args = append(args, secretSweepMessage(t, &iamv1.IssueSAKeyResponse{ClientId: "changed"}).Value)
				}
				tag, err := runtime.Exec(ctx, "UPDATE kaname.operations SET "+change.assignment+" WHERE id=$1", args...)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
				if change.field == "id" {
					id += "-new"
				}
				if change.field == "unchanged" {
					run(t, 0)
				} else {
					if change.field == "running" {
						run(t, 0)
						_, err = runtime.Exec(ctx, `UPDATE kaname.operations SET done=true WHERE id=$1`, id)
						require.NoError(t, err)
					}
					old, _ := secretSweepRead(t, ctx, owner, id)
					require.Nil(t, old)
					run(t, 1)
				}
				want := state
				if change.field == "bytes" {
					want = 1
				}
				actual, _ := secretSweepRead(t, ctx, owner, id)
				require.NotNil(t, actual)
				require.Equal(t, want, *actual)
				run(t, 0)
				for _, invalid := range []string{"secret_response_state=0", "secret_response_state=3", "secret_response_state=NULL", "secret_response_hash=NULL", "secret_response_hash=''::bytea"} {
					_, err = runtime.Exec(ctx, "UPDATE kaname.operations SET "+invalid+" WHERE id=$1", id)
					requireAccessDefinitionSQLState(t, err, "23514")
				}
				run(t, 0)
			})
		}
	}
	// A new field policy invalidates one type only after its legacy writers
	// have been drained. Both decisions for the other type remain intact.
	var count int
	require.NoError(t, owner.QueryRow(ctx, `WITH reset AS (UPDATE kaname.operations
		SET secret_response_state=NULL, secret_response_id=NULL, secret_response_type=NULL,
		    secret_response_at=NULL, secret_response_hash=NULL WHERE response_type=$1 RETURNING 1)
		SELECT count(*) FROM reset`, clean.TypeUrl).Scan(&count))
	require.Equal(t, 10, count)
	run(t, count)
	run(t, 0)
}
