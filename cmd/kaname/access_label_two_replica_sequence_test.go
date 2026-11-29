// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

type nativeAccessLabelReadTime struct {
	DurationNS       int64 `json:"duration_ns"`
	AfterRevokeAckNS int64 `json:"after_revoke_ack_ns,omitempty"`
}

func measureAccessLabelRead(started, finished, acknowledged time.Time) nativeAccessLabelReadTime {
	result := nativeAccessLabelReadTime{DurationNS: finished.Sub(started).Nanoseconds()}
	if !acknowledged.IsZero() {
		result.AfterRevokeAckNS = finished.Sub(acknowledged).Nanoseconds()
	}
	return result
}

type nativeAccessLabelListPage struct {
	Status        int  `json:"status"`
	Rows          int  `json:"rows"`
	TargetPresent bool `json:"target_present"`
}

type nativeAccessLabelList struct {
	Pages []nativeAccessLabelListPage `json:"pages"`
	Time  nativeAccessLabelReadTime   `json:"time"`
}

type nativeAccessLabelDecision struct {
	CheckTime        map[string]nativeAccessLabelReadTime `json:"check_time"`
	List             nativeAccessLabelList                `json:"list"`
	VGet             bool                                 `json:"v_get"`
	VGetStatus       int                                  `json:"v_get_status"`
	CatalogGet       bool                                 `json:"catalog_get"`
	CatalogGetStatus int                                  `json:"catalog_get_status"`
	Viewer           bool                                 `json:"viewer"`
	ViewerStatus     int                                  `json:"viewer_status"`
	GetStatus        int                                  `json:"get_status"`
}
type nativeAccessLabelBaseline struct {
	nativeAccessLabelDecision
	ActiveMembers int `json:"active_members"`
	LedgerHolders int `json:"ledger_holders"`
}
type nativeAccessLabelRetained struct {
	nativeAccessLabelDecision
	LosingHolderPresent  bool `json:"losing_holder_present"`
	KeepingHolderPresent bool `json:"keeping_holder_present"`
}
type nativeAccessLabelPending struct {
	nativeAccessLabelDecision
	DirtyViewerSubjects       int    `json:"dirty_viewer_subjects"`
	DirtyFacts                int    `json:"dirty_facts"`
	OldPhysicalCandidateFacts int    `json:"old_physical_candidate_facts"`
	FactRelation              string `json:"fact_relation"`
	PhysicalFactPresent       bool   `json:"physical_fact_present"`
	DirtyFactPresent          bool   `json:"dirty_fact_present"`
	FactFresh                 bool   `json:"fact_fresh"`
}

// Накопительный счётчик только одного входа PostgreSQL. total_time включает
// вложенные вызовы проверок, но не ожидание транспорта, Go и опрос Operation.
type nativeAccessLabelPreflight struct {
	Calls   int64   `json:"calls"`
	TotalMS float64 `json:"total_ms"`
}

func enableNativeAccessLabelPreflightTracking(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	// База и оба LOGIN принадлежат только этому стенду. PostgreSQL измеряет
	// время штатной проверки в сессиях новых реплик без изменения их полномочий.
	_, err := pool.Exec(ctx, `ALTER DATABASE kaname SET track_functions='pl'`)
	require.NoError(t, err)
}

func readNativeAccessLabelPreflight(t *testing.T, ctx context.Context, pool *pgxpool.Pool, stage string, previous nativeAccessLabelPreflight) nativeAccessLabelPreflight {
	t.Helper()
	var current nativeAccessLabelPreflight
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		poll, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		err := pool.QueryRow(poll, `SELECT calls,total_time FROM pg_catalog.pg_stat_user_functions
 WHERE funcid='kaname.authority_metadata_access_label_preflight_v2(jsonb,text,text,text,integer,integer,integer)'::regprocedure`).
			Scan(&current.Calls, &current.TotalMS)
		require.NoError(c, err, "%s: строка статистики PostgreSQL для metadata preflight", stage)
		require.Greater(c, current.Calls, previous.Calls, "%s: нет нового завершённого вызова metadata preflight", stage)
		require.Greater(c, current.TotalMS, previous.TotalMS, "%s: время metadata preflight не выросло", stage)
	}, 10*time.Second, 50*time.Millisecond, "%s: PostgreSQL должен учесть завершённый metadata preflight", stage)
	return current
}

type nativeAccessLabelSequenceObservation struct {
	PreflightAfterInitial        nativeAccessLabelPreflight `json:"preflight_after_initial"`
	PreflightAfterRetained       nativeAccessLabelPreflight `json:"preflight_after_retained"`
	PreflightAfterRevoke         nativeAccessLabelPreflight `json:"preflight_after_revoke"`
	ConfiguredSubjects           int                        `json:"configured_subjects"`
	RetainedUpdateNS             int64                      `json:"retained_update_ns"`
	RevokeAfterWriterUnblockedNS int64                      `json:"revoke_after_writer_unblocked_ns"`
	RevokeAcknowledgedAt         time.Time                  `json:"revoke_acknowledged_at"`
	Recovered                    nativeAccessLabelDecision  `json:"recovered"`
	Baseline                     nativeAccessLabelBaseline  `json:"baseline"`
	Retained                     nativeAccessLabelRetained  `json:"retained"`
	Pending                      nativeAccessLabelPending   `json:"pending"`
}

// Сценарий начинается с двух работающих процессов, отдельного читателя и двух
// материализованных привязок к аккаунту с {team:before,keep:yes}.
// assertSameProcesses сверяет исходные PID, конфигурации и владельцев портов.
func runAccessLabelTwoReplicaSequence(t *testing.T, ctx context.Context,
	writerA, readerB *installruntime.Wire, ownerObserver *pgxpool.Pool,
	writerBearer, readerBearer, rootID, readerID, losingBinding, keepingBinding string, subjectCount int,
	assertSameProcesses func(), recordFailure func(string, string)) nativeAccessLabelSequenceObservation {
	t.Helper()
	observations := nativeAccessLabelSequenceObservation{ConfiguredSubjects: subjectCount}
	var acknowledged time.Time
	require.NotNil(t, assertSameProcesses)
	subject := "user:" + readerID
	path := "/iam/v1/accounts/" + url.PathEscape(rootID)
	const factRelation = "viewer"
	check := func(callCtx context.Context, stage string, allowed, pending bool) nativeAccessLabelDecision {
		observed := nativeAccessLabelDecision{CheckTime: make(map[string]nativeAccessLabelReadTime)}
		t.Helper()
		assertSameProcesses()
		for _, relation := range []string{"v_get", "", factRelation} {
			request := map[string]any{
				"subject": subject, "resource": map[string]string{"type": "account", "id": rootID},
				"action": "iam.account.get",
			}
			if relation != "" {
				request["requiredRelation"] = relation
			}
			var result struct {
				Allowed bool `json:"allowed"`
				Code    int  `json:"code"`
			}
			started := time.Now()
			code, err := readerB.JSON(callCtx, http.MethodPost, "/iam/v1/authorize:check", readerBearer, request, &result)
			finished := time.Now()
			key := relation
			if key == "" {
				key = "catalog_get"
			}
			observed.CheckTime[key] = measureAccessLabelRead(started, finished, acknowledged)
			require.NoError(t, err)
			if pending && code == http.StatusServiceUnavailable {
				require.Equal(t, int(codes.Unavailable), result.Code, "%s: Authorize.Check, requiredRelation=%q", stage, relation)
				require.False(t, result.Allowed)
			} else {
				require.Equal(t, http.StatusOK, code, "%s: Authorize.Check, requiredRelation=%q", stage, relation)
				require.Equal(t, allowed, result.Allowed, "%s: Authorize.Check, requiredRelation=%q", stage, relation)
			}
			switch relation {
			case "v_get":
				observed.VGet, observed.VGetStatus = result.Allowed, code
			case "":
				observed.CatalogGet, observed.CatalogGetStatus = result.Allowed, code
			case factRelation:
				observed.Viewer, observed.ViewerStatus = result.Allowed, code
			}
		}
		var result struct {
			Code int `json:"code"`
		}
		code, err := readerB.JSON(callCtx, http.MethodGet, path, readerBearer, nil, &result)
		require.NoError(t, err)
		switch {
		case allowed:
			require.Equal(t, http.StatusOK, code, "%s: Account.Get", stage)
		case pending && code == http.StatusServiceUnavailable:
			require.Equal(t, int(codes.Unavailable), result.Code, "%s: Account.Get", stage)
		default:
			require.Equal(t, http.StatusNotFound, code, "%s: Account.Get", stage)
			require.Equal(t, int(codes.NotFound), result.Code, "%s: Account.Get", stage)
		}
		observed.GetStatus = code
		observed.List = checkNativeAccessLabelAccountList(t, callCtx, readerB, readerBearer, rootID, stage, allowed, pending, acknowledged)
		return observed
	}
	startUpdate := func(callCtx context.Context, labels map[string]string) installruntime.Operation {
		t.Helper()
		var operation installruntime.Operation
		code, err := writerA.JSON(callCtx, http.MethodPatch, path, writerBearer, map[string]any{
			"accountId": rootID, "accessLabels": labels, "updateMask": "accessLabels",
		}, &operation)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, code)
		require.NotEmpty(t, operation.ID)
		return operation
	}
	finishUpdate := func(callCtx context.Context, operation installruntime.Operation) time.Time {
		t.Helper()
		operation, err := writerA.AwaitOperation(callCtx, writerBearer, operation)
		finished := time.Now()
		require.NoError(t, err)
		require.True(t, operation.Done)
		require.Nil(t, operation.Error)
		assertSameProcesses()
		return finished
	}
	observations.Baseline.nativeAccessLabelDecision = check(ctx, "baseline", true, false)
	observations.PreflightAfterInitial = readNativeAccessLabelPreflight(t, ctx, ownerObserver, "initial", nativeAccessLabelPreflight{})
	var previousEvent int64
	require.NoError(t, ownerObserver.QueryRow(ctx, `SELECT coalesce(max(id),0)
 FROM ONLY kaname.resource_reconcile_outbox
 WHERE object_type='iam.account' AND object_id=$1 AND event_type='mirror.upsert'`, rootID).Scan(&previousEvent))
	started := time.Now()
	retained := finishUpdate(ctx, startUpdate(ctx, map[string]string{"team": "after", "keep": "yes"}))
	observations.RetainedUpdateNS = retained.Sub(started).Nanoseconds()
	check(ctx, "retained-after-update", true, false)
	// Подтверждение outbox наступает после обработки предыдущего изменения.
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var losingPresent, keepingPresent, reconciled, clean bool
		err := ownerObserver.QueryRow(ctx, `WITH events AS (
 SELECT sent_at FROM ONLY kaname.resource_reconcile_outbox
 WHERE id>$5 AND object_type='iam.account' AND object_id=$3 AND event_type='mirror.upsert'
 ) SELECT
   EXISTS(SELECT 1 FROM kaname.access_binding_emitted_tuples WHERE binding_id=$1
    AND member_object_type='iam.account' AND member_object_id=$3 AND object='account:'||$3
    AND relation='v_get' AND fga_user=$4)
   , EXISTS(SELECT 1 FROM kaname.access_binding_emitted_tuples WHERE binding_id=$2
    AND member_object_type='iam.account' AND member_object_id=$3 AND object='account:'||$3
    AND relation='v_get' AND fga_user=$4)
   , EXISTS(SELECT FROM events) AND NOT EXISTS(SELECT FROM events WHERE sent_at IS NULL)
   , NOT EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root
    WHERE root_type='iam.account' AND root_id=$3)`, losingBinding, keepingBinding, rootID, subject, previousEvent).
			Scan(&losingPresent, &keepingPresent, &reconciled, &clean)
		require.NoError(c, err)
		require.False(c, losingPresent, "отозванный держатель предыдущего изменения ещё присутствует")
		require.True(c, keepingPresent, "независимый держатель предыдущего изменения отсутствует")
		require.True(c, reconciled, "воркер не подтвердил новое событие пересчёта")
		require.True(c, clean, "предыдущее поколение пересчёта не снято")
		observations.Retained.LosingHolderPresent = losingPresent
		observations.Retained.KeepingHolderPresent = keepingPresent
	}, 45*time.Second, 50*time.Millisecond)
	observations.Retained.nativeAccessLabelDecision = check(ctx, "retained", true, false)
	observations.PreflightAfterRetained = readNativeAccessLabelPreflight(t, ctx, ownerObserver, "retained", observations.PreflightAfterInitial)

	pendingCtx, cancelPending := context.WithTimeout(ctx, 60*time.Second)
	defer cancelPending()
	rollback := func(tx pgx.Tx) {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}
	var pendingOperation installruntime.Operation
	defer func() {
		if t.Failed() && pendingOperation.ID != "" {
			recordFailure("pending", pendingOperation.ID)
		}
	}()

	// Сначала пропускаем настоящий Update через захват общей блокировки
	// производителя. Блокировка таблицы задерживает только его физическую
	// запись. Пока Update ждёт её, рабочий пересчёт не может занять очередь
	// раньше производителя и удержать общую блокировку.
	staging, err := ownerObserver.BeginTx(pendingCtx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	require.NoError(t, err)
	defer rollback(staging)
	_, err = staging.Exec(pendingCtx, `SET LOCAL lock_timeout='2s'; SET LOCAL idle_in_transaction_session_timeout='0';
		LOCK TABLE ONLY kaname.accounts IN SHARE MODE`)
	require.NoError(t, err)
	var stagingPID int32
	require.NoError(t, staging.QueryRow(pendingCtx, `SELECT pg_backend_pid()`).Scan(&stagingPID))
	pendingOperation = startUpdate(pendingCtx, map[string]string{"team": "after", "keep": "no"})
	require.False(t, pendingOperation.Done)
	var waiting, done bool
	var statusCode int
	require.Eventually(t, func() bool {
		err := ownerObserver.QueryRow(pendingCtx, `SELECT
			(SELECT count(*)=1
			FROM pg_catalog.pg_locks AS account_lock
			JOIN pg_catalog.pg_locks AS producer_lock USING(pid,database)
			JOIN pg_catalog.pg_stat_activity AS session ON session.pid=account_lock.pid
			WHERE account_lock.relation='kaname.accounts'::regclass
			AND account_lock.locktype='relation' AND account_lock.mode='RowExclusiveLock' AND NOT account_lock.granted
			AND producer_lock.relation='kaname.authority_producer_population_latch'::regclass
			AND producer_lock.locktype='relation' AND producer_lock.mode='ShareLock' AND producer_lock.granted
			AND $1=ANY(pg_catalog.pg_blocking_pids(account_lock.pid))
			AND session.application_name='writer-a' AND session.state='active' AND session.wait_event_type='Lock'
			AND session.query='SELECT kaname.authority_metadata_access_label_retention_inputs_v1($1::jsonb,$2,$3,$4,$5)'
			AND NOT op.done), op.done, coalesce(op.error_code,0)
			FROM ONLY kaname.operations op WHERE op.id=$2`,
			stagingPID, pendingOperation.ID).Scan(&waiting, &done, &statusCode)
		return err == nil && (waiting || done)
	}, 15*time.Second, 40*time.Millisecond, "Update должен ждать физической записи после захвата блокировки производителя")
	require.True(t, waiting, "Update завершился до ожидаемой физической блокировки, код gRPC %d", statusCode)

	// Удерживаем поколение и материальный viewer только после доказанной
	// остановки производителя. Два захвата нужны для разных путей пересчёта.
	barrier, err := ownerObserver.BeginTx(pendingCtx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	require.NoError(t, err)
	defer rollback(barrier)
	// Время жизни барьера задаёт pendingCtx. Отдельный таймер бездействия
	// PostgreSQL мог снять защитную блокировку посреди штатной операции.
	_, err = barrier.Exec(pendingCtx, `SET LOCAL lock_timeout='2s'; SET LOCAL idle_in_transaction_session_timeout='0'`)
	require.NoError(t, err)
	var generationLocked bool
	require.NoError(t, barrier.QueryRow(pendingCtx, `SELECT pg_try_advisory_xact_lock(
		1262569306,hashtext(jsonb_build_array('iam.account'::text,$1::text)::text COLLATE "C"))`,
		rootID).Scan(&generationLocked))
	require.True(t, generationLocked, "пересчёт не должен получить поколение раньше удержанного производителя")
	var factXmin, factCTID string
	var initiallyFresh, retainedHolder bool
	require.NoError(t, barrier.QueryRow(pendingCtx, `SELECT f.xmin::text,f.ctid::text,
  kaname.authority_access_label_fact_fresh_v1(f.object_type,f.object_id,f.relation,f.subject),
  EXISTS (SELECT FROM ONLY kaname.access_binding_emitted_tuples et
    WHERE et.binding_id=$4 AND et.member_object_type='iam.account' AND et.member_object_id=f.object_id
      AND et.object='account:'||f.object_id AND et.relation=f.relation AND et.fga_user=f.subject)
 FROM ONLY kaname.relation_fact f
 WHERE f.object_type='account' AND f.object_id=$1 AND f.relation=$3 AND f.subject=$2
 FOR KEY SHARE OF f`, rootID, subject, factRelation, keepingBinding).Scan(&factXmin, &factCTID, &initiallyFresh, &retainedHolder),
		"должен существовать физический факт viewer")
	require.True(t, initiallyFresh)
	require.True(t, retainedHolder, "оставшаяся выдача должна держать этот факт viewer")
	// Считаем действительные OLD-координаты обоих селекторов до допуска записи.
	require.NoError(t, barrier.QueryRow(pendingCtx, `SELECT count(*)
 FROM kaname.relation_fact f WHERE EXISTS (
   SELECT FROM kaname.access_binding_emitted_tuples e
   WHERE e.binding_id=ANY($1::text[]) AND e.member_object_type='iam.account' AND e.member_object_id=$2
     AND e.object=f.object_type||':'||f.object_id AND e.relation=f.relation AND e.fga_user=f.subject)`,
		[]string{losingBinding, keepingBinding}, rootID).Scan(&observations.Pending.OldPhysicalCandidateFacts))
	unblocked := time.Now()
	require.NoError(t, staging.Rollback(pendingCtx))
	acknowledged = finishUpdate(pendingCtx, pendingOperation)
	observations.RevokeAcknowledgedAt = acknowledged.UTC()
	observations.RevokeAfterWriterUnblockedNS = acknowledged.Sub(unblocked).Nanoseconds()
	var physical, dirty, fresh bool
	require.NoError(t, barrier.QueryRow(pendingCtx, `SELECT
  EXISTS(SELECT FROM ONLY kaname.relation_fact f WHERE f.object_type='account' AND f.object_id=$1
   AND f.relation=$3 AND f.subject=$2 AND f.xmin::text=$4 AND f.ctid::text=$5),
  EXISTS(SELECT 1 FROM kaname.authority_access_label_dirty_fact d
   JOIN kaname.authority_access_label_dirty_root r USING(root_type,root_id,generation)
   WHERE d.root_type='iam.account' AND d.root_id=$1 AND d.object_type='account' AND d.object_id=$1 AND d.relation=$3 AND d.subject=$2
    AND r.new_labels='{"team":"after","keep":"no"}'::jsonb),
  kaname.authority_access_label_fact_fresh_v1('account',$1,$3,$2)`, rootID, subject, factRelation, factXmin, factCTID).Scan(&physical, &dirty, &fresh))
	require.True(t, physical, "the stale physical fact is deliberately still present")
	require.True(t, dirty, "the exact committed metadata generation is pending")
	require.False(t, fresh)
	require.NoError(t, barrier.QueryRow(pendingCtx, `SELECT count(*),
  count(DISTINCT d.subject) FILTER (WHERE d.object_type='account' AND d.object_id=$1 AND d.relation='viewer')
 FROM kaname.authority_access_label_dirty_fact d JOIN kaname.authority_access_label_dirty_root r USING(root_type,root_id,generation)
 WHERE r.root_type='iam.account' AND r.root_id=$1 AND r.new_labels='{"team":"after","keep":"no"}'::jsonb`, rootID).
		Scan(&observations.Pending.DirtyFacts, &observations.Pending.DirtyViewerSubjects))
	require.Equal(t, subjectCount, observations.Pending.DirtyViewerSubjects)
	require.GreaterOrEqual(t, observations.Pending.DirtyFacts, subjectCount)
	require.GreaterOrEqual(t, observations.Pending.OldPhysicalCandidateFacts, observations.Pending.DirtyViewerSubjects)
	// Только при подтверждённой незавершённой проекции допустимо Unavailable.
	observations.Pending.nativeAccessLabelDecision = check(pendingCtx, "pending", false, true)
	observations.Pending.FactRelation = factRelation
	observations.Pending.PhysicalFactPresent, observations.Pending.DirtyFactPresent, observations.Pending.FactFresh = physical, dirty, fresh
	require.NoError(t, barrier.Rollback(pendingCtx))
	// Только штатные рабочие могут убрать поколение, все держатели и старый viewer.
	require.Eventually(t, func() bool {
		var complete bool
		err := ownerObserver.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT FROM kaname.authority_access_label_dirty_root WHERE root_type='iam.account' AND root_id=$1)
 AND NOT EXISTS(SELECT FROM kaname.access_binding_emitted_tuples WHERE binding_id=ANY($2::text[])
   AND member_object_type='iam.account' AND member_object_id=$1 AND relation='viewer')
 AND NOT EXISTS(SELECT FROM kaname.relation_fact WHERE object_type='account' AND object_id=$1 AND relation='viewer' AND subject=$3)`,
			rootID, []string{losingBinding, keepingBinding}, subject).Scan(&complete)
		return err == nil && complete
	}, 60*time.Second, 50*time.Millisecond)
	observations.Recovered = check(ctx, "recovered", false, false)
	observations.PreflightAfterRevoke = readNativeAccessLabelPreflight(t, ctx, ownerObserver, "revoke", observations.PreflightAfterRetained)
	assertSameProcesses()
	return observations
}

// Читаем до конца, в том числе если первая страница содержит другой аккаунт.
// При незавершённой проекции даже успешный префикс не может выдать старый доступ.
func checkNativeAccessLabelAccountList(t *testing.T, ctx context.Context, wire *installruntime.Wire,
	bearer, rootID, stage string, allowed, pending bool, acknowledged time.Time) nativeAccessLabelList {
	t.Helper()
	var observed nativeAccessLabelList
	query := url.Values{"pageSize": {"1"}}
	seen := map[string]bool{}
	found := 0
	started := time.Now()
	for {
		var response struct {
			Accounts []struct {
				ID string `json:"id"`
			} `json:"accounts"`
			Next string `json:"nextPageToken"`
			Code int    `json:"code"`
		}
		code, err := wire.JSON(ctx, http.MethodGet, "/iam/v1/accounts?"+query.Encode(), bearer, nil, &response)
		finished := time.Now()
		require.NoError(t, err, "%s: Account.List", stage)
		page := nativeAccessLabelListPage{Status: code, Rows: len(response.Accounts)}
		require.LessOrEqual(t, page.Rows, 1, "%s: Account.List page size", stage)
		for _, account := range response.Accounts {
			require.NotEmpty(t, account.ID)
			if account.ID == rootID {
				page.TargetPresent = true
				found++
				require.True(t, allowed, "%s: Account.List returned revoked account", stage)
			}
		}
		observed.Pages = append(observed.Pages, page)
		observed.Time = measureAccessLabelRead(started, finished, acknowledged)
		if pending && code == http.StatusServiceUnavailable {
			require.Equal(t, int(codes.Unavailable), response.Code)
			require.Empty(t, response.Accounts)
			require.Empty(t, response.Next)
			break
		}
		require.Equal(t, http.StatusOK, code, "%s: Account.List", stage)
		if response.Next == "" {
			break
		}
		require.False(t, seen[response.Next], "%s: Account.List repeated cursor", stage)
		seen[response.Next] = true
		query.Set("pageToken", response.Next)
	}
	if allowed {
		require.Equal(t, 1, found, "%s: Account.List", stage)
	}
	return observed
}
