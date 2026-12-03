// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

type nestedCheck struct {
	Status  int                       `json:"status"`
	Allowed bool                      `json:"allowed"`
	Time    nativeAccessLabelReadTime `json:"time"`
}

type nestedDecision struct {
	Checks map[string]nestedCheck `json:"checks"`
	List   nestedList             `json:"list"`
}

type nestedList struct {
	Pages    []nestedListPage          `json:"pages"`
	Complete bool                      `json:"complete"`
	Time     nativeAccessLabelReadTime `json:"time"`
}

type nestedListPage struct {
	Status   int `json:"status"`
	Rows     int `json:"rows"`
	Cohort   int `json:"revoked_cohort"`
	Controls int `json:"unchanged_controls"`
}

type nestedFact struct {
	Relation        string `json:"relation"`
	Xmin            string `json:"xmin"`
	CTID            string `json:"ctid"`
	FreshBefore     bool   `json:"fresh_before"`
	FreshWhileDirty bool   `json:"fresh_while_dirty"`
}

type nestedObservation struct {
	Baseline             nestedDecision `json:"baseline"`
	Pending              nestedDecision `json:"pending"`
	Recovered            nestedDecision `json:"recovered"`
	Operation            string         `json:"operation"`
	Generation           string         `json:"generation"`
	BlockedWriterPID     int32          `json:"blocked_writer_pg_pid"`
	StaleFacts           []nestedFact   `json:"physically_pinned_facts"`
	DirtyChildSubjects   int            `json:"dirty_child_subjects"`
	OldCandidateFacts    int            `json:"old_physical_candidate_facts"`
	RevokeAfterUnblockNS int64          `json:"revoke_after_writer_unblocked_ns"`
	RecoveredAfterAckNS  int64          `json:"recovered_after_ack_ns"`

	PreflightAfterInitial nativeAccessLabelPreflight `json:"preflight_after_initial"`
	PreflightAfterRevoke  nativeAccessLabelPreflight `json:"preflight_after_revoke"`
	RevokePreflight       nativeAccessLabelPreflight `json:"revoke_preflight"`
	WriterProof           nestedMirrorWriterProof    `json:"writer_proof"`
}

type nestedMirrorWriterCost struct {
	Rows  int `json:"rows"`
	Reads int `json:"reads"`
}

type nestedMirrorWriterProof struct {
	OperationID                   string                            `json:"operation_id"`
	Attempts                      int                               `json:"attempts"`
	RRCandidateBindings           int                               `json:"rr_candidate_bindings"`
	VerifiedBindings              int                               `json:"verified_bindings"`
	CompletedBindings             int                               `json:"completed_bindings"`
	ChangedBindings               int                               `json:"changed_bindings"`
	RecipientPairs                int                               `json:"recipient_pairs"`
	ChangedRecipientPairs         int                               `json:"changed_recipient_pairs"`
	ProtectedWorkAllAttempts      int                               `json:"protected_work_all_attempts"`
	ProtectedWorkCommittedAttempt int                               `json:"protected_work_committed_attempt"`
	GrantProofNS                  int64                             `json:"grant_proof_ns"`
	WriterWallNS                  int64                             `json:"writer_wall_ns"`
	Charged                       map[string]nestedMirrorWriterCost `json:"charged"`
}

func (s *nestedReplicaScene) writerProof(t *testing.T, operation string) nestedMirrorWriterProof {
	t.Helper()
	s.writer.assertContinuing(t)
	stream, err := os.Open(s.writer.process.StdoutPath)
	require.NoError(t, err)
	defer stream.Close()
	lines := bufio.NewScanner(stream)
	lines.Buffer(make([]byte, 4096), 1024*1024)
	var matched nestedMirrorWriterProof
	for lines.Scan() {
		var record struct {
			Message string `json:"msg"`
			Level   string `json:"level"`
			nestedMirrorWriterProof
		}
		if json.Unmarshal(lines.Bytes(), &record) != nil || record.Message != "protected mirror metadata proof committed" || record.OperationID != operation {
			continue
		}
		require.Equal(t, "DEBUG", record.Level)
		require.Empty(t, matched.OperationID, "one committed writer proof per operation")
		matched = record.nestedMirrorWriterProof
	}
	require.NoError(t, lines.Err())
	require.Equal(t, operation, matched.OperationID)
	require.Positive(t, matched.Attempts)
	require.Equal(t, 1, matched.ChangedBindings)
	require.Equal(t, len(s.subjects), matched.ChangedRecipientPairs)
	require.GreaterOrEqual(t, matched.CompletedBindings, 2, "the fixture has a changed binding and independent coverage")
	require.GreaterOrEqual(t, matched.RecipientPairs, len(s.subjects)+len(s.controls))
	require.LessOrEqual(t, matched.CompletedBindings, matched.VerifiedBindings)
	require.LessOrEqual(t, matched.VerifiedBindings, matched.RRCandidateBindings)
	require.Positive(t, matched.ProtectedWorkCommittedAttempt)
	require.LessOrEqual(t, matched.ProtectedWorkCommittedAttempt, matched.ProtectedWorkAllAttempts)
	require.Positive(t, matched.GrantProofNS)
	require.LessOrEqual(t, matched.GrantProofNS, matched.WriterWallNS)
	var sum nestedMirrorWriterCost
	for _, phase := range []string{"earlier_attempts", "rr_stage", "rc_before_grant_proof", "grant_proof", "rc_after_grant_proof", "apply_commit"} {
		cost, ok := matched.Charged[phase]
		require.True(t, ok, "budget checkpoint %s", phase)
		require.GreaterOrEqual(t, cost.Rows, 0, phase)
		require.GreaterOrEqual(t, cost.Reads, 0, phase)
		sum.Rows += cost.Rows
		sum.Reads += cost.Reads
	}
	require.Positive(t, sum.Rows)
	require.Positive(t, sum.Reads)
	require.Equal(t, sum, matched.Charged["all_attempts"])
	return matched
}

func (s *nestedReplicaScene) decision(t *testing.T, ctx context.Context, allowed, pending bool, ack time.Time) nestedDecision {
	t.Helper()
	return s.repositoryDecision(t, ctx, s.repository, s.controls, allowed, pending, ack)
}

func (s *nestedReplicaScene) repositoryDecision(t *testing.T, ctx context.Context, repository string, controlIDs []string, allowed, pending bool, ack time.Time) nestedDecision {
	t.Helper()
	s.processes(t)
	out := nestedDecision{Checks: map[string]nestedCheck{}}
	subject := "user:" + s.subjects[0]
	object := map[string]string{"type": "registry_repository", "id": repository}
	for _, relation := range []string{"v_get", "viewer", ""} {
		req := map[string]any{"subject": subject, "resource": object, "action": "registry.repositories.get"}
		key := relation
		if relation != "" {
			req["requiredRelation"] = relation
		} else {
			key = "catalog_get"
		}
		var response struct {
			Allowed bool
			Code    int
		}
		start := time.Now()
		code, err := s.reader.wire.JSON(ctx, http.MethodPost, "/iam/v1/authorize:check", s.readerBearer, req, &response)
		out.Checks[key] = nestedCheck{Status: code, Allowed: response.Allowed, Time: measureAccessLabelRead(start, time.Now(), ack)}
		require.NoError(t, err)
		if pending && code == http.StatusServiceUnavailable {
			require.Equal(t, int(codes.Unavailable), response.Code)
			require.False(t, response.Allowed)
			continue
		}
		require.Equal(t, http.StatusOK, code, "Check(%s)", key)
		require.Equal(t, allowed, response.Allowed, "Check(%s)", key)
	}
	// Даже успешный префикс перед отказом не должен раскрыть ни одного отозванного субъекта.
	losing := map[string]bool{}
	for _, id := range s.subjects {
		losing["user:"+id] = true
	}
	controls := map[string]bool{}
	for _, id := range controlIDs {
		controls["user:"+id] = true
	}
	seen, tokens := map[string]bool{}, map[string]bool{}
	token := ""
	listStarted := time.Now()
	for {
		require.False(t, tokens[token], "повтор page token")
		tokens[token] = true
		req := map[string]any{"resource": object, "action": "registry.repositories.get", "subjectTypeFilter": "user", "pageSize": 1, "pageToken": token}
		var page struct {
			Subjects      []string
			NextPageToken string
			Code          int
		}
		code, err := s.reader.wire.JSON(ctx, http.MethodPost, "/iam/v1/authorize:listSubjects", s.f.operator.Bearer(), req, &page)
		require.NoError(t, err)
		require.LessOrEqual(t, len(page.Subjects), 1)
		counts := nestedListPage{Status: code, Rows: len(page.Subjects)}
		for _, id := range page.Subjects {
			if losing[id] {
				counts.Cohort++
			}
			if controls[id] {
				counts.Controls++
			}
		}
		out.List.Pages = append(out.List.Pages, counts)
		if pending && code == http.StatusServiceUnavailable {
			require.Empty(t, page.Subjects)
			require.Equal(t, int(codes.Unavailable), page.Code)
			break
		}
		require.Equal(t, http.StatusOK, code, "ListSubjects")
		for _, id := range page.Subjects {
			require.False(t, seen[id], "двойной субъект на разных страницах")
			seen[id] = true
			if !allowed {
				require.False(t, losing[id], "ListSubjects выдал старое право %s", id)
			}
		}
		token = page.NextPageToken
		if token == "" {
			out.List.Complete = true
			require.GreaterOrEqual(t, len(out.List.Pages), len(controlIDs), "независимые выдачи требуют продолжения списка")
			for _, id := range controlIDs {
				require.True(t, seen["user:"+id], "сохранённая выдача %s", id)
			}
			for id := range losing {
				require.Equal(t, allowed, seen[id], "ListSubjects(%s)", id)
			}
			break
		}
	}
	out.List.Time = measureAccessLabelRead(listStarted, time.Now(), ack)
	return out
}

func (s *nestedReplicaScene) run(t *testing.T) nestedObservation {
	t.Helper()
	ctx, pool := s.f.given.ctx, s.f.given.pool
	var out nestedObservation
	losingSubjects := make([]string, 0, len(s.subjects))
	for _, id := range s.subjects {
		losingSubjects = append(losingSubjects, "user:"+id)
	}
	controlSubjects := make([]string, 0, len(s.controls))
	for _, id := range s.controls {
		controlSubjects = append(controlSubjects, "user:"+id)
	}
	subject := losingSubjects[0]
	// Create acknowledges the two bindings before their independent projection passes finish.
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		poll, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		var members, ledgerVerb, ledgerViewer, physicalVerb, physicalViewer, controls int
		require.NoError(c, pool.QueryRow(poll, `WITH holders AS (
 SELECT relation,count(DISTINCT fga_user) AS subjects FROM ONLY kaname.access_binding_emitted_tuples
 WHERE binding_id=$1 AND member_object_type='registry.repositories' AND member_object_id=$3
  AND object='registry_repository:'||$3 AND relation IN ('v_get','viewer') AND fga_user=ANY($4::text[])
 GROUP BY relation
), control_holders AS (
 SELECT count(DISTINCT e.fga_user) AS subjects
 FROM ONLY kaname.access_binding_emitted_tuples e
 JOIN ONLY kaname.relation_fact f ON f.subject=e.fga_user AND f.relation=e.relation
  AND f.object_type=split_part(e.object,':',1) AND f.object_id=split_part(e.object,':',2)
 WHERE e.binding_id=$5 AND e.fga_user=ANY($6::text[]) AND e.relation IN ('v_get','viewer')
  AND ((f.object_type='registry_registry' AND f.object_id=$2) OR (f.object_type='registry_repository' AND f.object_id=$3))
)
SELECT
 (SELECT count(DISTINCT(object_type,object_id)) FROM kaname.access_binding_target_members
   WHERE binding_id=$1 AND verification_status='ACTIVE'
    AND ((object_type='registry.registries' AND object_id=$2) OR (object_type='registry.repositories' AND object_id=$3))),
 coalesce((SELECT subjects FROM holders WHERE relation='v_get'),0),
 coalesce((SELECT subjects FROM holders WHERE relation='viewer'),0),
 count(DISTINCT subject) FILTER (WHERE relation='v_get'),
 count(DISTINCT subject) FILTER (WHERE relation='viewer'),
 (SELECT subjects FROM control_holders)
 FROM ONLY kaname.relation_fact WHERE object_type='registry_repository' AND object_id=$3
 AND relation IN ('v_get','viewer') AND subject=ANY($4::text[])`,
			s.binding, s.registry, s.repository, losingSubjects, s.controlBinding, controlSubjects).
			Scan(&members, &ledgerVerb, &ledgerViewer, &physicalVerb, &physicalViewer, &controls))
		want := len(losingSubjects)
		ready := members == 2 && ledgerVerb == want && ledgerViewer == want && physicalVerb == 0 && physicalViewer == want && controls == len(controlSubjects)
		const counts = "binding=%s active_members=%d/2 ledger_v_get=%d/%d ledger_viewer=%d/%d physical_v_get=%d/0 physical_viewer=%d/%d control_binding=%s physical_controls=%d/%d"
		assert.True(c, ready, counts,
			s.binding, members, ledgerVerb, want, ledgerViewer, want, physicalVerb, physicalViewer, want, s.controlBinding, controls, len(controlSubjects))
	}, 45*time.Second, 50*time.Millisecond, "штатная вложенная выдача должна материализоваться до измерения")
	out.Baseline = s.decision(t, ctx, true, false, time.Time{})
	out.PreflightAfterInitial = readNativeAccessLabelPreflight(t, ctx, pool, "nested initial", nativeAccessLabelPreflight{})
	pending, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	rollback := func(tx pgx.Tx) {
		cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer done()
		_ = tx.Rollback(cleanup)
	}
	staging, err := pool.BeginTx(pending, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	require.NoError(t, err)
	defer rollback(staging)
	// Внешний writer запрашивает RX на resource_mirror с NOWAIT. Ожидающая
	// блокировка есть в подготовке поколения при _authority_metadata_access_label_carry_v1.
	_, err = staging.Exec(pending, `SET LOCAL lock_timeout='2s'; SET LOCAL idle_in_transaction_session_timeout='0';
 LOCK TABLE ONLY kaname.authority_access_label_dirty_root IN SHARE MODE`)
	require.NoError(t, err)
	key, ok := kanamerepo.MirrorMetadataOperationKey(domain.ResourceRef{Type: "registry.registries", ID: s.registry})
	require.True(t, ok)
	var stagingPID int32
	require.NoError(t, staging.QueryRow(pending, `SELECT pg_backend_pid()`).Scan(&stagingPID))
	var previousPending int
	require.NoError(t, staging.QueryRow(pending, `SELECT count(*) FROM ONLY kaname.operations WHERE resource_id=$1 AND NOT done`, key).Scan(&previousPending))
	require.Zero(t, previousPending)
	type updateResult struct {
		code int
		op   struct {
			installruntime.Operation
			RPCCode codes.Code `json:"code"`
		}
		err          error
		acknowledged time.Time
	}
	replied := make(chan updateResult, 1)
	go func() {
		var r updateResult
		r.op.RPCCode = codes.Unknown
		r.code, r.err = s.writer.wire.JSON(pending, http.MethodPatch, s.metadataPath(), s.f.operator.Bearer(), map[string]any{
			"updateMask": "accessLabels", "accessLabels": map[string]string{"team": "after"},
		}, &r.op)
		r.acknowledged = time.Now()
		replied <- r
	}()
	// PATCH возвращает уже завершённую Operation. Находим созданную именно
	// этим вызовом pending запись и сохраняем ID для сверки обоих HTTP-ответов.
	await, cancelAwait := context.WithTimeout(pending, 12*time.Second)
	defer cancelAwait()
	for {
		err = pool.QueryRow(await, `SELECT a.pid,o.id FROM pg_catalog.pg_stat_activity a
 JOIN pg_catalog.pg_locks w ON w.pid=a.pid AND w.relation='kaname.authority_access_label_dirty_root'::regclass
   AND w.locktype='relation' AND w.mode='RowExclusiveLock' AND NOT w.granted
 JOIN pg_catalog.pg_locks held ON held.pid=a.pid AND held.database=w.database AND held.locktype='relation'
   AND held.relation='kaname.authority_producer_population_latch'::regclass AND held.mode='ShareLock' AND held.granted
 CROSS JOIN ONLY kaname.operations o
 WHERE a.application_name='writer-a' AND a.state='active' AND a.wait_event_type='Lock'
 AND a.query LIKE '%FROM kaname.authority_metadata_access_label_preflight_v2($1::jsonb,$2,$3,$4,$5,$6,$7)%'
 AND $3=ANY(pg_catalog.pg_blocking_pids(a.pid))
 AND o.resource_id=$1 AND o.principal_type='user' AND o.principal_id=$2 AND NOT o.done`, key, s.f.operator.UserID(), stagingPID).Scan(&out.BlockedWriterPID, &out.Operation)
		if err == nil {
			break
		}
		require.ErrorIs(t, err, pgx.ErrNoRows, "внешний производитель не дошёл до ожидающего preflight")
		select {
		case r := <-replied:
			recordNativeAccessLabelMutationFailure(t, s.f, "nested-protected-revoke-before-barrier", r.op.ID)
			t.Fatalf("PATCH завершился до подтверждённого барьера, HTTP %d, gRPC %s, ошибка %v", r.code, r.op.RPCCode, r.err)
		case <-await.Done():
			t.Fatal("владелец не увидел ожидающий FULL preflight с соответствующей операцией")
		case <-time.After(35 * time.Millisecond):
		}
	}
	barrier, err := pool.BeginTx(pending, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	require.NoError(t, err)
	defer rollback(barrier)
	_, err = barrier.Exec(pending, `SET LOCAL lock_timeout='2s'; SET LOCAL idle_in_transaction_session_timeout='0'`)
	require.NoError(t, err)
	var locked bool
	require.NoError(t, barrier.QueryRow(pending, `SELECT pg_try_advisory_xact_lock(1262569306,
 hashtext(jsonb_build_array('registry.registries'::text,$1::text)::text COLLATE "C"))`, s.registry).Scan(&locked))
	require.True(t, locked)
	// Ordinary bindings keep v_get in the member ledger. The folded viewer
	// supplies the physical row held across the reader's pending checks.
	assertDerivedVerb := func() {
		t.Helper()
		var folded bool
		require.NoError(t, barrier.QueryRow(pending, `SELECT EXISTS(SELECT FROM ONLY kaname.relation_fact f
 WHERE f.object_type='registry_repository' AND f.object_id=$1 AND f.relation='v_get'
 AND f.subject=ANY($2::text[]))`, s.repository, losingSubjects).Scan(&folded))
		require.False(t, folded, "v_get этой выдачи выводится из селектора и хранится в журнале членов")
	}
	assertDerivedVerb()
	fact := nestedFact{Relation: "viewer"}
	var holder bool
	require.NoError(t, barrier.QueryRow(pending, `SELECT f.xmin::text,f.ctid::text,
 kaname.authority_access_label_fact_fresh_v1(f.object_type,f.object_id,f.relation,f.subject),
 EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples e
  WHERE e.binding_id=$4 AND e.member_object_type='registry.repositories' AND e.member_object_id=f.object_id
   AND e.object=f.object_type||':'||f.object_id AND e.relation=f.relation AND e.fga_user=f.subject)
 FROM ONLY kaname.relation_fact f WHERE f.object_type='registry_repository' AND f.object_id=$1
 AND f.relation=$2 AND f.subject=$3 FOR KEY SHARE OF f`, s.repository, fact.Relation, subject, s.binding).Scan(&fact.Xmin, &fact.CTID, &fact.FreshBefore, &holder))
	require.True(t, fact.FreshBefore)
	require.True(t, holder)
	out.StaleFacts = append(out.StaleFacts, fact)
	unblocked := time.Now()
	require.NoError(t, staging.Rollback(pending))
	var update updateResult
	select {
	case update = <-replied:
	case <-pending.Done():
		t.Fatal("PATCH не вернулся после выпуска производителя")
	}
	if update.err != nil || update.code != http.StatusOK {
		recordNativeAccessLabelMutationFailure(t, s.f, "nested-protected-revoke-after-barrier", out.Operation)
	}
	require.NoError(t, update.err)
	require.Equal(t, http.StatusOK, update.code, "PATCH после выпуска FULL preflight, gRPC %s", update.op.RPCCode)
	require.Equal(t, out.Operation, update.op.ID)
	require.True(t, update.op.Done)
	require.Nil(t, update.op.Error)
	out.RevokeAfterUnblockNS = update.acknowledged.Sub(unblocked).Nanoseconds()
	op, err := s.reader.wire.AwaitOperation(pending, s.f.operator.Bearer(), installruntime.Operation{ID: out.Operation})
	require.NoError(t, err)
	require.Equal(t, out.Operation, op.ID)
	require.True(t, op.Done)
	require.Nil(t, op.Error)
	s.assertMetadata(t, "after")
	dirty := func() {
		t.Helper()
		assertDerivedVerb()
		for i := range out.StaleFacts {
			fact := &out.StaleFacts[i]
			var gen string
			err := barrier.QueryRow(pending, `SELECT r.generation::text,
 kaname.authority_access_label_fact_fresh_v1(f.object_type,f.object_id,f.relation,f.subject)
 FROM ONLY kaname.relation_fact f
 JOIN kaname.authority_access_label_dirty_fact d USING(object_type,object_id,relation,subject)
 JOIN kaname.authority_access_label_dirty_root r USING(root_type,root_id,generation)
 WHERE d.root_type='registry.registries' AND d.root_id=$1 AND r.new_labels='{"team":"after"}'::jsonb
 AND f.object_type='registry_repository' AND f.object_id=$2 AND f.relation=$3 AND f.subject=$4
 AND f.xmin::text=$5 AND f.ctid::text=$6`, s.registry, s.repository, fact.Relation, subject, fact.Xmin, fact.CTID).Scan(&gen, &fact.FreshWhileDirty)
			require.NoError(t, err, "старый материализованный факт и поколение должны существовать одновременно")
			require.False(t, fact.FreshWhileDirty)
			if out.Generation == "" {
				out.Generation = gen
			}
			require.Equal(t, out.Generation, gen)
		}
	}
	dirty()
	require.NoError(t, barrier.QueryRow(pending, `SELECT count(DISTINCT subject)
 FROM kaname.authority_access_label_dirty_fact WHERE root_type='registry.registries' AND root_id=$1 AND generation=$2::uuid
 AND object_type='registry_repository' AND object_id=$3 AND relation='viewer' AND subject=ANY($4::text[])`, s.registry, out.Generation, s.repository, losingSubjects).Scan(&out.DirtyChildSubjects))
	require.Equal(t, len(s.subjects), out.DirtyChildSubjects)
	require.NoError(t, barrier.QueryRow(pending, `SELECT count(DISTINCT (f.relation,f.subject))
 FROM ONLY kaname.relation_fact f
 JOIN kaname.authority_access_label_dirty_fact d USING(object_type,object_id,relation,subject)
 WHERE d.root_type='registry.registries' AND d.root_id=$1 AND d.generation=$2::uuid
 AND f.object_type='registry_repository' AND f.object_id=$3 AND f.relation='viewer'
 AND f.subject=ANY($4::text[])`, s.registry, out.Generation, s.repository, losingSubjects).Scan(&out.OldCandidateFacts))
	require.Equal(t, len(s.subjects), out.OldCandidateFacts)
	out.Pending = s.decision(t, pending, false, true, update.acknowledged)
	dirty()
	require.NoError(t, barrier.Rollback(pending))
	require.Eventually(t, func() bool {
		var recovered bool
		err := pool.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT FROM kaname.authority_access_label_dirty_root WHERE root_type='registry.registries' AND root_id=$1)
 AND NOT EXISTS(SELECT FROM kaname.access_binding_emitted_tuples WHERE binding_id=$2 AND member_object_type='registry.repositories' AND member_object_id=$3)
 AND NOT EXISTS(SELECT FROM kaname.relation_fact WHERE object_type='registry_repository' AND object_id=$3 AND subject=ANY($4::text[]) AND relation IN ('v_get','viewer'))`, s.registry, s.binding, s.repository, losingSubjects).Scan(&recovered)
		return err == nil && recovered
	}, 60*time.Second, 50*time.Millisecond, "проекция должна завершить отзыв после выпуска")
	out.Recovered = s.decision(t, ctx, false, false, update.acknowledged)
	out.RecoveredAfterAckNS = time.Since(update.acknowledged).Nanoseconds()
	// Считываем после проверок читателя. Время внутри PostgreSQL включает
	// ожидание тестовой блокировки dirty_root в самом preflight.
	out.PreflightAfterRevoke = readNativeAccessLabelPreflight(t, ctx, pool, "nested revoke", out.PreflightAfterInitial)
	out.RevokePreflight = nativeAccessLabelPreflight{
		Calls:   out.PreflightAfterRevoke.Calls - out.PreflightAfterInitial.Calls,
		TotalMS: out.PreflightAfterRevoke.TotalMS - out.PreflightAfterInitial.TotalMS,
	}
	out.WriterProof = s.writerProof(t, out.Operation)
	return out
}
