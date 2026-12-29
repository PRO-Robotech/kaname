// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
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
}

type bindingProjectAdmissionSample struct {
	mu          sync.Mutex
	events      []bindingProjectAdmissionEvent
	operationTx map[uint32]string
}

func newBindingProjectAdmissionSample() *bindingProjectAdmissionSample {
	return &bindingProjectAdmissionSample{operationTx: make(map[uint32]string)}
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
		}
	}
	if event.label == "" {
		return ctx
	}
	return context.WithValue(ctx, bindingProjectAdmissionQueryKey{}, bindingProjectAdmissionQuery{sample, event})
}

func (*bindingProjectAdmissionTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	query, ok := ctx.Value(bindingProjectAdmissionQueryKey{}).(bindingProjectAdmissionQuery)
	if !ok {
		return
	}
	s, event := query.sample, query.event
	event.end, event.ok = time.Now(), q.Err == nil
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
			return
		}
	}
	s.events = append(s.events, event)
}

func (s *bindingProjectAdmissionSample) check(t *testing.T, entry, binding string, start, accepted, terminalSeen, grantDone time.Time, visibility bindingProjectAdmissionVisibility) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	lanes := map[string][]bindingProjectAdmissionEvent{}
	operation := map[string][]bindingProjectAdmissionEvent{}
	for _, e := range s.events {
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
}
