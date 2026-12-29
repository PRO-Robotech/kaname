// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	ab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

type bindingProjectAdmissionForwardKey struct{}
type bindingProjectAdmissionGrantKey struct{}

type bindingProjectAdmissionForwardResult struct {
	id                  string
	grantDone           time.Time
	grantErr, objectErr error
	finished            chan struct{}
}

type bindingProjectAdmissionForward struct{ *reconcile.Reconciler }

func (f bindingProjectAdmissionForward) ReconcileBindingForward(ctx context.Context, id domain.AccessBindingID) error {
	err := f.Reconciler.ReconcileBindingForward(context.WithValue(ctx, bindingProjectAdmissionGrantKey{}, true), id)
	if result, ok := ctx.Value(bindingProjectAdmissionForwardKey{}).(*bindingProjectAdmissionForwardResult); ok {
		result.grantDone, result.grantErr = time.Now(), err
	}
	return err
}

func (f bindingProjectAdmissionForward) ReconcileObjectForwardNoStale(ctx context.Context, typ, id string) error {
	err := f.Reconciler.ReconcileObjectForwardNoStale(ctx, typ, id)
	if result, ok := ctx.Value(bindingProjectAdmissionForwardKey{}).(*bindingProjectAdmissionForwardResult); ok {
		result.id, result.objectErr = id, err
		close(result.finished)
	}
	return err
}

type bindingProjectAdmissionLane struct{}
type bindingProjectAdmissionDecisions struct{ *kanamepg.GrantPolicyWriters }

func (d bindingProjectAdmissionDecisions) RunBindingAuthorizationDecision(ctx context.Context, actor domain.Subject,
	binding domain.AccessBinding, create, delegated bool, tuples func(domain.AccessBinding, domain.Role) []ab.RelationTuple,
	apply func(context.Context, kaname.SemanticAuthorityWriter, domain.AccessBinding, domain.Role) error) error {
	return d.GrantPolicyWriters.RunBindingAuthorizationDecision(context.WithValue(ctx, bindingProjectAdmissionLane{}, "check"),
		actor, binding, create, delegated, tuples, apply)
}

func (d bindingProjectAdmissionDecisions) RunBindingDecision(ctx context.Context, actor domain.Subject, binding domain.AccessBinding,
	create bool, tuples func(domain.AccessBinding, domain.Role) []ab.RelationTuple,
	apply func(context.Context, kaname.SemanticAuthorityWriter, domain.AccessBinding, domain.Role) error) error {
	return d.GrantPolicyWriters.RunBindingDecision(context.WithValue(ctx, bindingProjectAdmissionLane{}, "write"),
		actor, binding, create, tuples, apply)
}

type bindingProjectAdmissionEvent struct {
	label, lane     string
	start, end      time.Time
	pid             uint32
	ok, coordinates bool
	binding         string
	profile         bindingProjectSQLCategory
	roleQuery       string
	sqlState        string
}

type bindingProjectAdmissionSample struct {
	mu            sync.Mutex
	events        []bindingProjectAdmissionEvent
	operationTx   map[uint32]string
	beforeCheckRC func()
}

func newBindingProjectAdmissionSample() *bindingProjectAdmissionSample {
	return &bindingProjectAdmissionSample{
		events:      make([]bindingProjectAdmissionEvent, 0, 128),
		operationTx: make(map[uint32]string),
	}
}

type bindingProjectAdmissionTrace struct {
	active           atomic.Pointer[bindingProjectAdmissionSample]
	account, project string
}

type bindingProjectAdmissionQueryKey struct{}
type bindingProjectAdmissionQuery struct {
	sample *bindingProjectAdmissionSample
	event  bindingProjectAdmissionEvent
}

func (tr *bindingProjectAdmissionTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	sample := tr.active.Load()
	if sample == nil {
		return ctx
	}
	event := bindingProjectAdmissionEvent{start: time.Now(), pid: conn.PgConn().PID()}
	event.lane, _ = ctx.Value(bindingProjectAdmissionLane{}).(string)
	grant, _ := ctx.Value(bindingProjectAdmissionGrantKey{}).(bool)
	switch {
	case q.SQL == "commit" || q.SQL == "rollback":
		event.label = q.SQL
	case grant && strings.Contains(q.SQL, pointCaptureCall):
		event.label = "point"
		// Retain only the binding key and whether the two expected coordinates match.
		if len(q.Args) == 0 {
			break
		}
		var proposal struct {
			Binding     string `json:"binding"`
			Coordinates []struct {
				Type string `json:"type"`
				ID   string `json:"id"`
			} `json:"coordinates"`
		}
		if raw, ok := q.Args[0].([]byte); ok && json.Unmarshal(raw, &proposal) == nil {
			pair := proposal.Coordinates
			event.coordinates = len(pair) == 2 &&
				pair[0].Type == "iam.account" && pair[0].ID == tr.account &&
				pair[1].Type == "iam.project" && pair[1].ID == tr.project
			event.binding = proposal.Binding
		}
	case grant && (strings.Contains(q.SQL, fullCaptureCall) || strings.Contains(q.SQL, verificationCapture)):
		event.label = "full-capture"
	case strings.Contains(q.SQL, "INSERT INTO kaname.operation_admissions"):
		event.label = "admit-row"
	case strings.Contains(q.SQL, "SET execution_token=$2, execution_started_at"):
		event.label = "claim-row"
	case strings.Contains(q.SQL, "SET done=true, modified_at=a.observed"):
		event.label = "ack"
	case event.lane != "":
		switch {
		case q.SQL == "begin isolation level repeatable read read only":
			event.label = "begin-rr"
		case q.SQL == "begin isolation level read committed":
			event.label = "begin-rc"
			if event.lane == "check" && sample.beforeCheckRC != nil {
				change := sample.beforeCheckRC
				sample.beforeCheckRC = nil
				change()
			}
		case strings.HasPrefix(q.SQL, "SELECT kaname.authority_protocol_enter_full_v2("):
			event.label = "authority_protocol_enter_full_v2"
		case strings.HasPrefix(q.SQL, "SELECT kaname.authority_protocol_enter_full_v3("):
			event.label = "authority_protocol_enter_full_v3"
		case strings.HasPrefix(q.SQL, "SELECT kaname.authority_policy_reserved_enter_v1("):
			event.label = "authority_policy_reserved_enter_v1"
		case strings.HasPrefix(q.SQL, "SELECT kaname.authority_binding_sequence_finalize_v3("):
			event.label = "finalize-decision"
		case strings.Contains(q.SQL, "SET execution_effect='applied'") || strings.HasPrefix(q.SQL, "SELECT kaname.record_operation_effect_v1("):
			event.label = "record-effect"
		case strings.Contains(q.SQL, "FROM kaname.roles WHERE id = $1"):
			event.roleQuery = "qualified"
		case strings.Contains(q.SQL, "FROM roles WHERE id = $1"):
			event.roleQuery = "unqualified"
		case strings.HasPrefix(q.SQL, "SELECT r.id,coalesce(kaname.authority_protocol_row_account('roles',to_jsonb(r))"):
			event.roleQuery = "census"
		}
	}
	// Include unlabeled commands inside an explicit transaction. Idle
	// queries from the concurrent reader need no extra trace event.
	begin := q.SQL == "begin" || strings.HasPrefix(q.SQL, "begin ")
	if event.label == "" && event.lane == "" && !begin && conn.PgConn().TxStatus() == 'I' {
		return ctx
	}
	event.profile = bindingProjectSQLBucket(q.SQL, event.label, begin)
	return context.WithValue(ctx, bindingProjectAdmissionQueryKey{}, bindingProjectAdmissionQuery{sample, event})
}

func (*bindingProjectAdmissionTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	query, ok := ctx.Value(bindingProjectAdmissionQueryKey{}).(bindingProjectAdmissionQuery)
	if !ok {
		return
	}
	s, event := query.sample, query.event
	event.end, event.ok = time.Now(), q.Err == nil
	if event.lane != "" && q.Err != nil {
		var sqlErr *pgconn.PgError
		if errors.As(q.Err, &sqlErr) {
			event.sqlState = sqlErr.Code
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch event.label {
	case "admit-row", "claim-row":
		s.operationTx[event.pid] = strings.TrimSuffix(event.label, "-row")
	case "commit", "rollback":
		tx, operation := s.operationTx[event.pid]
		delete(s.operationTx, event.pid)
		event.ok = event.ok && q.CommandTag.String() == strings.ToUpper(event.label)
		if operation {
			event.ok = event.ok && event.label == "commit"
			event.label = tx
		} else if event.lane == "" {
			event.label = ""
		}
	}
	s.events = append(s.events, event)
}

func (s *bindingProjectAdmissionSample) checkRoleDiscoveries(t *testing.T, checkAttempts int) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, lane := range []string{"check", "write"} {
		want := 1
		if lane == "check" {
			want = checkAttempts
		}
		var reads []string
		var inSnapshot bool
		var snapshots int
		for _, event := range s.events {
			if event.lane != lane {
				continue
			}
			switch {
			case event.label == "begin-rr":
				require.False(t, inSnapshot, "%s began another RR before closing discovery", lane)
				require.True(t, event.ok, "%s opened discovery", lane)
				inSnapshot = true
				reads = nil
			case inSnapshot && event.label == "commit":
				require.True(t, event.ok, "%s committed discovery", lane)
				require.Equal(t, []string{"qualified"}, reads, "%s discovery %d reused its sole role read", lane, snapshots+1)
				inSnapshot = false
				snapshots++
			case inSnapshot && event.roleQuery != "":
				require.True(t, event.ok, "%s successfully read role data", lane)
				reads = append(reads, event.roleQuery)
			}
		}
		require.False(t, inSnapshot, "%s closed every discovery snapshot", lane)
		require.Equal(t, want, snapshots, "%s discovery snapshots", lane)
	}
}

func (s *bindingProjectAdmissionSample) checkRoleChangeRetry(t *testing.T, entry string) {
	t.Helper()
	s.checkRoleDiscoveries(t, 2)
	s.mu.Lock()
	defer s.mu.Unlock()
	var phases, conflicts []string
	for _, event := range s.events {
		if event.lane != "check" {
			continue
		}
		if event.sqlState != "" {
			conflicts = append(conflicts, event.sqlState)
		}
		switch event.label {
		case "begin-rr", "commit", "begin-rc", "rollback", "finalize-decision":
			require.True(t, event.ok)
			phases = append(phases, event.label)
		}
		if event.label == entry {
			require.True(t, event.ok, "signed entry inside the selected writer profile")
		}
	}
	require.Equal(t, []string{"40001"}, conflicts, "the changed role rejects the first discovery")
	require.Equal(t, []string{"begin-rr", "commit", "begin-rc", "rollback",
		"begin-rr", "commit", "begin-rc", "finalize-decision", "rollback"}, phases,
		"the stale attempt rolls back before finalization and fresh discovery")
}

func (s *bindingProjectAdmissionSample) check(t *testing.T, entry, binding string, start, accepted, terminalSeen, grantDone time.Time, visibility bindingProjectAdmissionVisibility) {
	t.Helper()
	s.checkRoleDiscoveries(t, 1)
	s.mu.Lock()
	defer s.mu.Unlock()
	lanes := map[string][]bindingProjectAdmissionEvent{}
	operation := map[string][]bindingProjectAdmissionEvent{}
	for _, e := range s.events {
		if e.label == "" {
			continue
		}
		require.True(t, e.ok, "successful PostgreSQL statement or transaction outcome (%s %s)", e.lane, e.label)
		if e.lane != "" {
			lanes[e.lane] = append(lanes[e.lane], e)
		} else {
			operation[e.label] = append(operation[e.label], e)
		}
	}
	checkLane := func(name string, labels ...string) []bindingProjectAdmissionEvent {
		t.Helper()
		events := lanes[name]
		var got []string
		for _, e := range events {
			got = append(got, e.label)
			require.Equal(t, events[0].pid, e.pid, "RR and RC share the %s backend", name)
		}
		require.Equal(t, labels, got, "one %s decision with confirmed RR and RC outcomes", name)
		return events
	}
	check := checkLane("check", "begin-rr", "commit", "begin-rc", entry, "finalize-decision", "rollback")
	write := checkLane("write", "begin-rr", "commit", "begin-rc", entry, "finalize-decision", "record-effect", "commit")
	one := func(label string) bindingProjectAdmissionEvent {
		t.Helper()
		require.Len(t, operation[label], 1, "expected one %s", label)
		return operation[label][0]
	}
	admit, claim, ack := one("admit"), one("claim"), one("ack")
	point := one("point")
	require.Empty(t, operation["full-capture"], "first staged reconciliation used the point path")
	require.True(t, point.coordinates && point.binding == binding, "SQL received the two expected Go coordinates for this binding")
	checkEnd, effect := check[len(check)-1].end, write[len(write)-1]
	require.False(t, admit.start.Before(checkEnd), "signed check rolls back before admission commit")
	require.False(t, claim.start.Before(admit.end), "claim begins after admission commit")
	require.False(t, write[0].start.Before(claim.end), "new RR follows claim commit")
	require.False(t, accepted.Before(admit.end), "RPC reply follows admission commit")
	require.False(t, ack.start.Before(effect.end), "terminal ACK follows effect commit")
	require.False(t, point.start.Before(effect.end), "point reconciliation follows effect commit")
	require.False(t, grantDone.Before(point.end), "grant reconciliation completes after the point read")
	require.False(t, terminalSeen.Before(ack.end), "public terminal read follows the acknowledged operation")
	// The native project verdict can use the committed binding before the
	// contribution ledger is reconciled. PG can expose a commit before pgx
	// receives the command tag, so the send time is the causal lower bound.
	require.False(t, visibility.upper.Before(effect.start), "project access follows submission of the effect commit")
	t.Logf("route=213 create_rpc=%s check_rollback=%s admission_commit=%s claim_commit=%s effect_send=%s effect_commit=%s terminal_ack=%s public_terminal=%s first_grant_reconcile=%s project_visibility_lower=%s project_visibility_upper=%s",
		accepted.Sub(start), checkEnd.Sub(start), admit.end.Sub(start), claim.end.Sub(start), effect.start.Sub(start), effect.end.Sub(start),
		ack.end.Sub(start), terminalSeen.Sub(start), grantDone.Sub(start), visibility.lower.Sub(start), visibility.upper.Sub(start))
	s.logSQLProfile(t, start, check, write, admit, claim, point, grantDone)
}

type bindingProjectSQLCategory uint8

const (
	bindingSQLBegin bindingProjectSQLCategory = iota
	bindingSQLCommit
	bindingSQLRollback
	bindingSQLDiscover
	bindingSQLEntry
	bindingSQLPolicyLock
	bindingSQLPrepare
	bindingSQLFinalize
	bindingSQLRecord
	bindingSQLAdmissionHold
	bindingSQLAdmissionInsert
	bindingSQLClaim
	bindingSQLOther
	bindingSQLCategories
)

// Match only fixed call sites for diagnostic buckets. All statements in the
// measured transactions are counted, including those that fall into "other".
func bindingProjectSQLBucket(sql, label string, begin bool) bindingProjectSQLCategory {
	switch {
	case begin:
		return bindingSQLBegin
	case label == "commit":
		return bindingSQLCommit
	case label == "rollback":
		return bindingSQLRollback
	case label == "authority_protocol_enter_full_v2", label == "authority_protocol_enter_full_v3", label == "authority_policy_reserved_enter_v1":
		return bindingSQLEntry
	case label == "finalize-decision":
		return bindingSQLFinalize
	case label == "record-effect":
		return bindingSQLRecord
	case label == "admit-row":
		return bindingSQLAdmissionInsert
	case label == "claim-row":
		return bindingSQLClaim
	case strings.Contains(sql, "kaname.operation_hold_active_account("):
		return bindingSQLAdmissionHold
	case strings.Contains(sql, "kaname.authority_protocol_discover("), strings.Contains(sql, "kaname.authority_policy_epoch_read("):
		return bindingSQLDiscover
	case strings.Contains(sql, "kaname.authority_policy_epoch_lock_full_v2("):
		return bindingSQLPolicyLock
	case strings.Contains(sql, "kaname.authority_binding_sequence_prepare_v3("), strings.Contains(sql, "kaname.authority_grant_mutation_preflight("):
		return bindingSQLPrepare
	default:
		return bindingSQLOther
	}
}

func (s *bindingProjectAdmissionSample) profileBegin(t *testing.T, close bindingProjectAdmissionEvent) bindingProjectAdmissionEvent {
	t.Helper()
	for i := len(s.events) - 1; i >= 0; i-- {
		e := s.events[i]
		if e.pid != close.pid || e.end.After(close.start) {
			continue
		}
		switch e.profile {
		case bindingSQLBegin:
			return e
		case bindingSQLCommit, bindingSQLRollback:
			t.Fatal("missing SQL profile BEGIN for the confirmed transaction")
			return bindingProjectAdmissionEvent{}
		}
	}
	t.Fatal("missing SQL profile BEGIN for the confirmed transaction")
	return bindingProjectAdmissionEvent{}
}

// QueryTracer measures top-level pgx Exec/Query calls, including result
// consumption. The timings include network and driver work as well as
// PostgreSQL execution. Server-side statements and wire frames are outside
// this count. This method runs after the measured work, with the sample held.
func (s *bindingProjectAdmissionSample) logSQLProfile(t *testing.T, start time.Time,
	check, write []bindingProjectAdmissionEvent, admit, claim, point bindingProjectAdmissionEvent, grantDone time.Time) {
	t.Helper()
	bucketNames := [bindingSQLCategories]string{
		"begin", "commit", "rollback", "discover", "entry", "policy_lock", "prepare", "finalize",
		"record", "admission_hold", "admission_insert", "claim", "other",
	}
	phases := []struct {
		name        string
		open, close bindingProjectAdmissionEvent
	}{
		{"admission_rr", check[0], check[1]},
		{"admission_rc", check[2], check[len(check)-1]},
		{"admission_insert", s.profileBegin(t, admit), admit},
		{"claim", s.profileBegin(t, claim), claim},
		{"effect_rr", write[0], write[1]},
		{"effect_rc", write[2], write[len(write)-1]},
	}

	var line strings.Builder
	line.WriteString("sql_profile=1")
	for _, phase := range phases {
		var buckets [bindingSQLCategories]struct {
			count int
			time  time.Duration
		}
		var commands, failures int
		var driver time.Duration
		for _, e := range s.events {
			if e.pid != phase.open.pid || e.start.Before(phase.open.start) || e.end.After(phase.close.end) {
				continue
			}
			elapsed := e.end.Sub(e.start)
			commands++
			if !e.ok {
				failures++
			}
			driver += elapsed
			buckets[e.profile].count++
			buckets[e.profile].time += elapsed
		}
		elapsed := phase.close.end.Sub(phase.open.start)
		// Phase tuple: offset, elapsed, calls, driver elapsed, between calls, failures.
		fmt.Fprintf(&line, " %s=%d,%d,%d,%d,%d,%d", phase.name, phase.open.start.Sub(start).Nanoseconds(),
			elapsed.Nanoseconds(), commands, driver.Nanoseconds(), (elapsed - driver).Nanoseconds(), failures)
		for i, bucket := range buckets {
			if bucket.count > 0 {
				fmt.Fprintf(&line, " %s.%s=%d,%d", phase.name, bucketNames[i], bucket.count, bucket.time.Nanoseconds())
			}
		}
	}
	fmt.Fprintf(&line, " grant_point=%d,%d grant_after_point=%d", point.start.Sub(start).Nanoseconds(),
		point.end.Sub(point.start).Nanoseconds(), grantDone.Sub(point.end).Nanoseconds())
	t.Log(line.String())
}
