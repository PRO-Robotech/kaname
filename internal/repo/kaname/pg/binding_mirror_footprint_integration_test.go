// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func mirrorLocalityFixture(t *testing.T) (protocolRig, domain.AccessBindingID, string, string) {
	t.Helper()
	r := writerProtocolRig(t)
	r.ctx = context.WithoutCancel(r.ctx)
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	setup := r
	setup.ctx = ctx
	uid := seedMemberUser(t, ctx, r.admin, r.a, "mirror-locality-"+ids.NewID("usr"))
	_, err := r.admin.Exec(ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, uid)
	require.NoError(t, err)
	binding := groupLifecycleBinding(t, setup, r.a, uid, "mirror_"+ids.NewID("rol"), domain.Rule{Module: "vpc", Resources: []string{"network"}, Verbs: []string{"get"}})
	id := ids.NewID("net")
	// Посев выполняет владелец схемы через каноническую команду зеркала.
	// Native grant читает записанные командой рёбра project → account.
	// Посев не создаёт событий для целевого объекта в FGA outbox.
	project := seedProject(t, ctx, lifecycleOwner(setup), domain.AccountID(r.a), "mirror-locality")
	tx, err := r.admin.Begin(ctx)
	require.NoError(t, err)
	defer mirrorLocalityRollback(t, tx)
	applied, _, err := kanamepg.NewResourceMirrorEmitter().UpsertTx(ctx, tx, service.ResourceMirrorRow{
		ObjectType: "vpc.network", ObjectID: id,
		ParentProjectID: string(project.ID), ParentAccountID: r.a,
		ParentChain: []string{"project:" + string(project.ID), "account:" + r.a},
	})
	require.NoError(t, err)
	require.True(t, applied)
	_, err = tx.Exec(ctx, `INSERT INTO kaname.resource_registration_scope(object_type,object_id,project_id,account_id) VALUES('vpc_network',$1,$2,$3)`, id, string(project.ID), r.a)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))
	var outboxes int
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*) FROM kaname.fga_outbox WHERE payload->>'object'='vpc_network:'||$1`, id).Scan(&outboxes))
	require.Zero(t, outboxes)
	return r, binding, id, uid
}

func mirrorLocalityRollback(t *testing.T, tx pgx.Tx) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := tx.Rollback(ctx)
	if err != pgx.ErrTxClosed {
		require.NoError(t, err)
	}
}
func mirrorLocalityError(t *testing.T, err error, code string) {
	t.Helper()
	var pgerr *pgconn.PgError
	require.ErrorAs(t, err, &pgerr)
	require.Equal(t, code, pgerr.Code)
}

func TestBindingMirrorLocalityFullCurrentRetainedAndDeleted(t *testing.T) {
	for _, shape := range []string{"same", "retained_foreign", "current_foreign", "deleted_retained"} {
		t.Run(shape, func(t *testing.T) {
			r, binding, id, uid := mirrorLocalityFixture(t)
			ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
			defer cancel()
			setup := r
			setup.ctx = ctx
			engine := bindingStageEngine(t, setup, nil)
			// OLD claims настоящие: создаются исходным runtime reconciler до move/delete.
			require.NoError(t, engine.ReconcileBinding(ctx, binding))
			require.True(t, ledgerHasTuple(t, ctx, r.runtime, binding, "user:"+uid, "v_get", "vpc_network:"+id))
			// Владелец задаёт точные расхождения current/retained для проверки
			// локальности. Сам reconcile и чтение результата идут через runtime.
			var err error
			switch shape {
			case "retained_foreign":
				_, err = r.admin.Exec(ctx, `INSERT INTO kaname.resource_registration_scope VALUES('vpc_network',$1,'',$2)`, id, r.b)
			case "current_foreign":
				_, err = r.admin.Exec(ctx, `UPDATE kaname.resource_mirror SET parent_account_id=$2 WHERE object_type='vpc.network' AND object_id=$1`, id, r.b)
			case "deleted_retained":
				_, err = r.admin.Exec(ctx, `DELETE FROM kaname.resource_mirror WHERE object_type='vpc.network' AND object_id=$1`, id)
			}
			require.NoError(t, err)
			global := shape == "retained_foreign" || shape == "current_foreign"
			// Дифференциал actual RR источников проводится с owner LOGIN только
			// ради прямого вызова private pure helper, без изменения ACL.
			tx, err := r.admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
			require.NoError(t, err)
			func() {
				defer mirrorLocalityRollback(t, tx)
				kanamepg.BindingMirrorLocalityDifferentialForTest(t, ctx, tx, r.bundle, binding, id, !global)
			}()
			r.repo, _ = fullContractActivate(t, setup)
			want := []string{r.a}
			if global {
				want = nil
			}
			kanamepg.BindingMirrorStageForTest(t, ctx, r.repo, r.bundle, binding, global, want, nil, false)
			engine = bindingStageEngine(t, r, nil)
			require.NoError(t, engine.ReconcileBinding(ctx, binding))
			if shape == "deleted_retained" || shape == "current_foreign" {
				require.False(t, ledgerHasTuple(t, ctx, r.runtime, binding, "user:"+uid, "v_get", "vpc_network:"+id))
			} else {
				require.True(t, ledgerHasTuple(t, ctx, r.runtime, binding, "user:"+uid, "v_get", "vpc_network:"+id))
				allow, e := (delegationNativeDoor{r}).Check(ctx, "user:"+uid, "v_get", "vpc_network:"+id)
				require.NoError(t, e)
				if !allow {
					mirrorLogPublicVGet(t, ctx, r, binding, uid, id, allow)
				}
				require.True(t, allow)
			}
		})
	}
}

func TestBindingMirrorLocalityRetainedWritesCheckAdmissionAndInvalidateRoot(t *testing.T) {
	for _, change := range []string{"insert_foreign", "delete_last", "move", "aba", "truncate"} {
		t.Run(change, func(t *testing.T) {
			r, binding, id, _ := mirrorLocalityFixture(t)
			ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
			defer cancel()
			mutate := func(pool *pgxpool.Pool) error {
				var err error
				switch change {
				case "insert_foreign":
					_, err = pool.Exec(ctx, `INSERT INTO kaname.resource_registration_scope VALUES('vpc_network',$1,'',$2)`, id, r.b)
				case "delete_last":
					_, err = pool.Exec(ctx, `DELETE FROM kaname.resource_registration_scope WHERE object_type='vpc_network' AND object_id=$1`, id)
				case "move", "aba":
					_, err = pool.Exec(ctx, `UPDATE kaname.resource_registration_scope SET account_id=$2 WHERE object_type='vpc_network' AND object_id=$1`, id, r.b)
					if change == "aba" && err == nil {
						_, err = pool.Exec(ctx, `UPDATE kaname.resource_registration_scope SET account_id=$2 WHERE object_type='vpc_network' AND object_id=$1`, id, r.a)
					}
				case "truncate":
					// Truncate both sides of the custody FK so PostgreSQL can reach
					// the authorization and retained-scope epoch checks.
					_, err = pool.Exec(ctx, `TRUNCATE kaname.resource_registration_scope, kaname.authority_resource_withdrawal_custody`)
				}
				return err
			}
			kanamepg.BindingMirrorStageForTest(t, ctx, r.repo, r.bundle, binding, false, []string{r.a}, func() {
				mirrorLocalityError(t, mutate(r.runtime), "42501")
			}, false)
			kanamepg.BindingMirrorStageForTest(t, ctx, r.repo, r.bundle, binding, false, []string{r.a}, func() {
				require.NoError(t, mutate(r.admin))
			}, true)
		})
	}
}

func TestBindingMirrorLocalityUnsignedRRRemainsDeniedAfterBarrier(t *testing.T) {
	r, binding, id, _ := mirrorLocalityFixture(t)
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	setup := r
	setup.ctx = ctx
	require.NoError(t, bindingStageEngine(t, setup, nil).ReconcileBinding(ctx, binding))
	_, err := r.admin.Exec(ctx, `DELETE FROM kaname.resource_mirror WHERE object_type='vpc.network' AND object_id=$1`, id)
	require.NoError(t, err)
	_, err = r.admin.Exec(ctx, `DELETE FROM kaname.resource_registration_scope WHERE object_type='vpc_network' AND object_id=$1`, id)
	require.NoError(t, err)
	old, err := r.runtime.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	require.NoError(t, err)
	defer mirrorLocalityRollback(t, old)
	const countRetained = `SELECT count(*) FROM kaname.resource_registration_scope WHERE object_type='vpc_network' AND object_id=$1`
	var count int
	require.NoError(t, old.QueryRow(ctx, countRetained, id).Scan(&count))
	require.Zero(t, count, "RR установлен до нового owner и compatibility barrier")
	writer, err := r.admin.Begin(ctx)
	require.NoError(t, err)
	defer mirrorLocalityRollback(t, writer)
	// Owner provisions the newer image under the actual admission barrier.
	const stampSQL = `SELECT kaname.authority_binding_insert_stamp_v3($1)`
	var ownerStamp *time.Time
	require.NoError(t, writer.QueryRow(ctx, stampSQL, ids.NewID("acb")).Scan(&ownerStamp))
	require.Nil(t, ownerStamp)
	_, err = writer.Exec(ctx, `INSERT INTO kaname.resource_registration_scope VALUES('vpc_network',$1,'',$2)`, id, r.a)
	require.NoError(t, err)
	// Только existing public NULL stamp получает настоящий unsigned barrier.
	// Private attestation runtime не вызывается и прав ему не выдаётся.
	pid := old.Conn().PgConn().PID()
	type stampResult struct {
		stamp *time.Time
		err   error
	}
	done := make(chan stampResult, 1)
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		var result stampResult
		result.err = old.QueryRow(ctx, stampSQL, ids.NewID("acb")).Scan(&result.stamp)
		done <- result
	}()
	defer func() {
		cancel()
		select {
		case <-joined:
		case <-time.After(5 * time.Second):
			t.Error("unsigned barrier worker did not stop")
		}
	}()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock' AND wait_event='advisory')`, pid).Scan(&waiting))
		if waiting {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	require.NoError(t, writer.Commit(ctx))
	select {
	case result := <-done:
		require.NoError(t, result.err)
		require.Nil(t, result.stamp)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.NoError(t, old.QueryRow(ctx, countRetained, id).Scan(&count))
	require.Zero(t, count, "старый RR сохраняет исходный снимок после коммита владельца")

	// После barrier старый RR не получает права писать неподписанный образ.
	// Отказ не меняет поколение, захваченное новым stage.
	kanamepg.BindingMirrorStageForTest(t, ctx, r.repo, r.bundle, binding, false, []string{r.a}, func() {
		_, err := old.Exec(ctx, `INSERT INTO kaname.resource_registration_scope VALUES('vpc_network',$1,'',$2)`, id, r.b)
		mirrorLocalityError(t, err, "42501")
		mirrorLocalityRollback(t, old)
	}, false)
	var foreign int
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*) FROM kaname.resource_registration_scope WHERE object_id=$1 AND account_id=$2`, id, r.b).Scan(&foreign))
	require.Zero(t, foreign)
}

func TestBindingMirrorLocalitySignedNonManifestRetainedDenied(t *testing.T) {
	r, _, id, _ := mirrorLocalityFixture(t)
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	tx, err := r.runtime.Begin(ctx)
	require.NoError(t, err)
	intent := r.intent(r.a)
	intent.Plan.Mode = kaname.AuthorityFenceGlobal
	intent.Plan.Accounts = nil
	intent.Owners = nil
	_, err = protocolEnter(ctx, tx, intent, "participant")
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `INSERT INTO kaname.resource_registration_scope VALUES('vpc_network',$1,'',$2)`, id, r.b)
	mirrorLocalityRollback(t, tx)
	mirrorLocalityError(t, err, "42501")
	var pgerr *pgconn.PgError
	require.ErrorAs(t, err, &pgerr)
	require.Equal(t, "registration storage requires a signed write program", pgerr.Message)
	var count int
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*) FROM kaname.resource_registration_scope WHERE object_id=$1 AND account_id=$2`, id, r.b).Scan(&count))
	require.Zero(t, count)
}

func TestBindingMirrorLocalityFullRegistrationInvalidatesPreparedFootprint(t *testing.T) {
	trace := &fullMeasurementTrace{}
	f := fullMeasurementResourceFixture(t, trace, "registry", "registries")
	ctx, cancel := fullMeasurementContext(f.ctx, "")
	defer cancel()
	a, b := f.scenes[0], f.scenes[1]
	id, retainedID := ids.NewID("reg"), ids.NewID("reg")
	version := time.Now().UTC().Truncate(time.Microsecond)
	withdrawAt, registerBAt := version.Add(time.Microsecond), version.Add(2*time.Microsecond)
	var permanent bool
	require.NoError(t, f.r.admin.QueryRow(ctx, `SELECT permanent_project FROM ONLY kaname.catalog_resource
WHERE dotted=$1 AND object_type=$2 AND live`, f.dottedType, f.modelType).Scan(&permanent))
	require.False(t, permanent, "the transfer requires a movable Registry type")

	tracedMutation := func(label string, call func(context.Context) error) []*fullMeasurementAttempt {
		t.Helper()
		callCtx, stop := fullMeasurementContext(f.ctx, label)
		defer stop()
		began := time.Now()
		err := call(callCtx)
		attempts := fullMeasurementReport(t, trace, label, time.Since(began), err == nil)
		require.NoError(t, err)
		return attempts
	}
	registerA := tracedMutation("mirror_register_a", func(callCtx context.Context) error {
		return f.uc.Register(callCtx, f.request(0, id, version))
	})
	fullMeasurementRequireSignedRegistration(t, registerA, fullMeasurementFirstRegistrationEntry, fullMeasurementFirstRegistrationApply)
	// Keep a live A source in the staged binding after the tested Registry is withdrawn.
	require.NoError(t, f.uc.Register(ctx, f.request(0, retainedID, version)))
	engine := bindingStageEngine(t, f.r, nil)
	require.NoError(t, engine.ReconcileBinding(ctx, f.bindings[0]))
	f.native(t, ctx, 0, id, true)
	f.native(t, ctx, 1, id, false)
	f.native(t, ctx, 0, retainedID, true)

	withdraw := tracedMutation("mirror_withdraw_a", func(callCtx context.Context) error {
		return f.uc.Unregister(callCtx, &iamv1.UnregisterResourceRequest{
			SubjectId: "project:" + a.Project, Relation: "project", Object: f.modelType + ":" + id,
			ParentProjectId: a.Project, SourceVersion: timestamppb.New(withdrawAt),
		})
	})
	require.True(t, slices.ContainsFunc(withdraw, func(attempt *fullMeasurementAttempt) bool {
		return attempt.committedCall("kaname.authority_resource_finalize_v2(") &&
			attempt.committedCall("DELETE FROM ONLY kaname.resource_mirror")
	}), "withdrawal must commit the signed mirror deletion")
	var liveMirror, custody bool
	require.NoError(t, f.r.admin.QueryRow(ctx, `SELECT
 EXISTS(SELECT FROM ONLY kaname.resource_mirror WHERE (object_type,object_id)=($1,$3)),
 EXISTS(SELECT FROM ONLY kaname.authority_resource_withdrawal_custody
        WHERE (catalog_type,object_type,object_id,project_id,account_id,removed_version,delete_through)=($1,$2,$3,$4,$5,$6,$7))`,
		f.dottedType, f.modelType, id, a.Project, a.Account, version, withdrawAt).Scan(&liveMirror, &custody))
	require.False(t, liveMirror)
	require.True(t, custody)
	f.native(t, ctx, 0, id, false)
	f.native(t, ctx, 1, id, false)

	epoch := func(scope string) int64 {
		t.Helper()
		var revision int64
		require.NoError(t, f.r.admin.QueryRow(ctx, `SELECT revision FROM ONLY kaname.authority_binding_epoch WHERE scope=$1`, scope).Scan(&revision))
		return revision
	}
	beforeRoot, beforeA, beforeB := epoch(""), epoch(a.Account), epoch(b.Account)
	// The callback runs after local capture and before entry. Only signed
	// re-registration runs here, so the stale 40001 tests its epoch writes.
	kanamepg.BindingMirrorStageForTest(t, ctx, f.r.repo, f.r.bundle, f.bindings[0], false, []string{a.Account}, func() {
		registerB := tracedMutation("mirror_register_b", func(callCtx context.Context) error {
			return f.uc.Register(callCtx, f.request(1, id, registerBAt))
		})
		fullMeasurementRequireSignedRegistration(t, registerB, fullMeasurementOrdinaryRegistrationEntry, fullMeasurementOrdinaryRegistrationApply)
	}, true)
	require.Equal(t, beforeRoot, epoch(""), "signed output preserves the root binding epoch")
	require.Greater(t, epoch(a.Account), beforeA, "the retired scope invalidates the source-account capture")
	require.Greater(t, epoch(b.Account), beforeB, "the new scope invalidates the destination account")
	require.NoError(t, f.r.admin.QueryRow(ctx, `SELECT
 EXISTS(SELECT FROM ONLY kaname.resource_mirror
        WHERE (object_type,object_id,parent_project_id,parent_account_id,source_version)=($1,$3,$4,$5,$6)),
 EXISTS(SELECT FROM ONLY kaname.authority_resource_withdrawal_custody WHERE (object_type,object_id)=($2,$3))`,
		f.dottedType, f.modelType, id, b.Project, b.Account, registerBAt).Scan(&liveMirror, &custody))
	require.True(t, liveMirror)
	require.False(t, custody)
	require.NoError(t, engine.ReconcileBinding(ctx, f.bindings[1]))
	f.native(t, ctx, 0, id, false)
	f.native(t, ctx, 1, id, true)
	f.native(t, ctx, 0, retainedID, true)
}

func TestBindingMirrorLocalityAbsentOwnerFailsBeforeEntry(t *testing.T) {
	r, binding, id, uid := mirrorLocalityFixture(t)
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	setup := r
	setup.ctx = ctx
	require.NoError(t, bindingStageEngine(t, setup, nil).ReconcileBinding(ctx, binding))
	// Владелец удаляет записи current и retained. Проба runtime проверяет отказ при сохранённом ledger.
	_, err := r.admin.Exec(ctx, `DELETE FROM kaname.resource_mirror WHERE object_type='vpc.network' AND object_id=$1`, id)
	require.NoError(t, err)
	_, err = r.admin.Exec(ctx, `DELETE FROM kaname.resource_registration_scope WHERE object_type='vpc_network' AND object_id=$1`, id)
	require.NoError(t, err)
	trace := &fullMeasurementTrace{}
	r = fullMeasurementPool(t, r, trace)
	engine := bindingStageEngine(t, r, nil)
	call, stop := fullMeasurementContext(ctx, "missing_owner")
	defer stop()
	err = engine.ReconcileBinding(call, binding)
	require.Error(t, err)
	for _, query := range trace.get("missing_owner") {
		require.False(t, fullMeasurementIsEntry(query.SQL), "неполный owner не превращается в GLOBAL")
	}
	require.True(t, ledgerHasTuple(t, ctx, r.runtime, binding, "user:"+uid, "v_get", "vpc_network:"+id), "refusal не частично удаляет OLD claims")
}

func TestBindingMirrorLocalityClosureRejectsTriggerAndPrivateHelperTamper(t *testing.T) {
	r := writerProtocolRig(t)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 30*time.Second)
	defer cancel()
	const signature = `kaname._authority_binding_mirror_locality_v3(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb)`
	for _, fault := range []string{"missing_trigger", "disabled_trigger", "extra_trigger", "body", "public_acl", "nonowner_acl", "search_path", "owner", "strict", "apply_body", "receipt_acl", "epoch_lock_body"} {
		t.Run(fault, func(t *testing.T) {
			tx, err := r.admin.Begin(ctx)
			require.NoError(t, err)
			defer mirrorLocalityRollback(t, tx)
			var good bool
			require.NoError(t, tx.QueryRow(ctx, `SELECT kaname._authority_full_contract_storage_v3()`).Scan(&good))
			require.True(t, good)
			var sql string
			switch fault {
			case "missing_trigger":
				sql = `DROP TRIGGER binding_epoch_insert ON kaname.resource_registration_scope`
			case "disabled_trigger":
				sql = `ALTER TABLE kaname.resource_registration_scope DISABLE TRIGGER binding_epoch_update`
			case "extra_trigger":
				sql = `CREATE TRIGGER extra_binding_epoch AFTER DELETE ON kaname.resource_registration_scope REFERENCING OLD TABLE AS old_epoch_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname.authority_binding_epoch_changed()`
			case "body":
				sql = `CREATE OR REPLACE FUNCTION kaname._authority_binding_mirror_locality_v3(p_index jsonb,p_catalog jsonb,p_graph jsonb,p_binding jsonb,p_coordinate jsonb,p_ledger jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fault$ BEGIN RETURN true;END $fault$`
			case "public_acl":
				sql = `GRANT EXECUTE ON FUNCTION ` + signature + ` TO PUBLIC`
			case "nonowner_acl":
				sql = `GRANT EXECUTE ON FUNCTION ` + signature + ` TO ` + pgx.Identifier{r.role}.Sanitize()
			case "search_path":
				sql = `ALTER FUNCTION ` + signature + ` SET search_path=pg_catalog,kaname,pg_temp`
			case "owner":
				sql = `ALTER FUNCTION ` + signature + ` OWNER TO ` + pgx.Identifier{r.role}.Sanitize()
			case "strict":
				sql = `ALTER FUNCTION ` + signature + ` STRICT`
			case "apply_body":
				sql = `CREATE OR REPLACE FUNCTION kaname._authority_binding_mirror_before_write_v3(p_table text,p_operation text,p_old jsonb,p_new jsonb) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fault$ BEGIN RETURN true;END $fault$`
			case "receipt_acl":
				sql = `GRANT EXECUTE ON FUNCTION kaname._authority_binding_mirror_epoch_v3(text[],jsonb,timestamptz) TO PUBLIC`
			case "epoch_lock_body":
				sql = `CREATE OR REPLACE FUNCTION kaname.authority_binding_epoch_lock(p_accounts text[],p_expected jsonb) RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fault$ BEGIN RETURN clock_timestamp();END $fault$`
			}
			_, err = tx.Exec(ctx, sql)
			require.NoError(t, err)
			require.NoError(t, tx.QueryRow(ctx, `SELECT kaname._authority_full_contract_storage_v3()`).Scan(&good))
			require.False(t, good, fault)
		})
	}
	var good bool
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT kaname._authority_full_contract_storage_v3()`).Scan(&good))
	require.True(t, good, "rollback восстанавливает точный closure")
	var granted bool
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT has_function_privilege(current_user,$1,'EXECUTE')`, signature).Scan(&granted))
	require.False(t, granted)
}

func TestBindingMirrorLocalityPreparedApplyRejectsForgedImages(t *testing.T) {
	r, binding, id, uid := mirrorLocalityFixture(t)
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	setup := r
	setup.ctx = ctx
	other := groupLifecycleBinding(t, setup, r.a, uid, "other_"+ids.NewID("rol"), domain.Rule{Module: "vpc", Resources: []string{"network"}, Verbs: []string{"get"}})
	r.repo, _ = fullContractActivate(t, setup)
	kanamepg.BindingMirrorPreparedApplyForTest(t, ctx, r.repo, r.bundle, binding, other, r.a)
	var members int
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*) FROM kaname.access_binding_target_members WHERE binding_id=$1`, string(binding)).Scan(&members))
	require.Zero(t, members, "independent connection sees rolled-back actual apply")
	require.False(t, ledgerHasTuple(t, ctx, r.runtime, binding, "user:"+uid, "v_get", "vpc_network:"+id))
	require.NoError(t, bindingStageEngine(t, r, nil).ReconcileBinding(ctx, binding))
	require.True(t, ledgerHasTuple(t, ctx, r.runtime, binding, "user:"+uid, "v_get", "vpc_network:"+id))
	allow, err := (delegationNativeDoor{r}).Check(ctx, "user:"+uid, "v_get", "vpc_network:"+id)
	require.NoError(t, err)
	require.True(t, allow)
}

// Отдельный backend читает persisted состояние после actual COMMIT/rollback.
// Перед каждым сценарием новая база; outbox-фильтр не включает setup binding.
func mirrorProgramPersistedState(t *testing.T, r protocolRig, binding domain.AccessBindingID, object string) (string, int, int, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	var state string
	var members, ledger, outboxes int
	err := r.runtime.QueryRow(ctx, `WITH m AS (
 SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text),'[]'::jsonb) images FROM kaname.access_binding_target_members t WHERE binding_id=$1
), l AS (
 SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text),'[]'::jsonb) images FROM kaname.access_binding_emitted_tuples t WHERE binding_id=$1
), f AS (
 SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text),'[]'::jsonb) images FROM kaname.relation_fact t WHERE object_type='vpc_network' AND object_id=$2
), o AS (
 SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY t.id),'[]'::jsonb) images FROM kaname.fga_outbox t WHERE payload->>'object'='vpc_network:'||$2
) SELECT jsonb_build_object('members',m.images,'ledger',l.images,'facts',f.images,'outbox',o.images)::text,
 jsonb_array_length(m.images),jsonb_array_length(l.images),jsonb_array_length(o.images) FROM m,l,f,o`, string(binding), object).Scan(&state, &members, &ledger, &outboxes)
	require.NoError(t, err)
	return state, members, ledger, outboxes
}

func TestBindingMirrorPreparedProgramRequiresCompleteOrderedConsumption(t *testing.T) {
	for _, mutation := range []string{"complete", "omit_required_members", "replay_record", "record_before_members"} {
		t.Run(mutation, func(t *testing.T) {
			r, binding, id, uid := mirrorLocalityFixture(t)
			setup, cancelSetup := context.WithTimeout(r.ctx, 30*time.Second)
			prepared := r
			prepared.ctx = setup
			r.repo, _ = fullContractActivate(t, prepared)
			cancelSetup()
			before, memberBefore, ledgerBefore, outboxBefore := mirrorProgramPersistedState(t, r, binding, id)
			require.Zero(t, memberBefore)
			require.Zero(t, ledgerBefore)
			require.Zero(t, outboxBefore)
			ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
			err := kanamepg.BindingMirrorProgramCommitForTest(t, ctx, r.repo, r.bundle, binding, r.a, mutation)
			cancel()
			// Читаем observer даже при неожиданном successful COMMIT на R1.
			after, members, ledger, outboxes := mirrorProgramPersistedState(t, r, binding, id)
			if mutation == "complete" {
				require.NoError(t, err)
				require.Positive(t, members)
				require.Positive(t, ledger)
				require.Positive(t, outboxes)
				check, stop := context.WithTimeout(r.ctx, 30*time.Second)
				defer stop()
				allow, checkErr := (delegationNativeDoor{r}).Check(check, "user:"+uid, "v_get", "vpc_network:"+id)
				require.NoError(t, checkErr)
				if !allow {
					mirrorLogPublicVGet(t, check, r, binding, uid, id, allow)
				}
				require.True(t, allow)
				return
			}
			if err == nil {
				t.Errorf("%s: actual COMMIT accepted incomplete/replayed/reordered owner program; persisted members=%d ledger=%d outboxes=%d", mutation, members, ledger, outboxes)
			} else {
				var pgerr *pgconn.PgError
				require.ErrorAs(t, err, &pgerr, "timeout/cancellation/transport failure не доказывает semantic refusal")
				require.Contains(t, []string{"42501", "P1036"}, pgerr.Code, "только закрытый authorization/completion отказ")
			}
			require.JSONEq(t, before, after, "member/ledger/fact/outbox должны полностью откатиться")
		})
	}
}
