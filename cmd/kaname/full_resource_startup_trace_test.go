// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type resourceStartupTraceScope struct{}
type resourceStartupTraceQuery struct{}
type resourceStartupTraceSeatScope struct{}

type resourceStartupQueryMeta struct {
	Sequence uint64 `json:"sequence"`
	Backend  uint32 `json:"backend_pid"`
	Family   string `json:"query_family"`
	SQLHash  string `json:"sql_sha256"`
	Seat     string `json:"seat,omitempty"`
	Phase    string `json:"phase,omitempty"`
}
type resourceStartupQueryTail struct {
	resourceStartupQueryMeta
	Failed bool  `json:"failed"`
	Rows   int64 `json:"rows_affected"`
}
type resourceStartupSeatProgress struct {
	Queries           uint64                     `json:"queries_started"`
	ReadSnapshots     uint64                     `json:"repeatable_read_started"`
	WriteTransactions uint64                     `json:"read_committed_started"`
	Recent            []resourceStartupQueryTail `json:"recent_queries"`
}
type resourceStartupQueryError struct {
	resourceStartupQueryMeta
	Code        string   `json:"sqlstate,omitempty"`
	ErrorType   string   `json:"error_type"`
	Message     string   `json:"message"`
	MessageHash string   `json:"message_sha256,omitempty"`
	Where       []string `json:"where_frames,omitempty"`
	WhereHash   string   `json:"where_sha256,omitempty"`
}
type resourceStartupCommandCount struct {
	Started           uint64 `json:"started"`
	Completed         uint64 `json:"completed"`
	Errors            uint64 `json:"errors"`
	CommitTagRollback uint64 `json:"commit_tag_rollback"`
}
type resourceStartupSignedCalls struct {
	enterV2            uint64
	enterV3            uint64
	finalize           uint64
	publicationPrepare uint64
	publicationClock   uint64
	publicationApply   uint64
	ordinaryPrepared   uint64
	ordinaryClocked    uint64
	ordinaryApply      uint64
}

type resourceStartupQueryTrace struct {
	mu           sync.Mutex
	Queries      uint64                                  `json:"queries_started"`
	Errors       uint64                                  `json:"query_errors_total"`
	Omitted      uint64                                  `json:"query_errors_omitted"`
	Transactions map[string]*resourceStartupCommandCount `json:"observed_transaction_commands"`
	Failures     []resourceStartupQueryError             `json:"query_errors"`
	Seats        map[string]*resourceStartupSeatProgress `json:"seat_progress,omitempty"`
	RPCStatus    string                                  `json:"rpc_status,omitempty"`
	runtimeUser  string
	signed       resourceStartupSignedCalls
}

func (q *resourceStartupQueryTrace) observeRegistration(ctx context.Context, req any, _ *grpc.UnaryServerInfo, call grpc.UnaryHandler) (any, error) {
	if in, ok := req.(*iamv1.RegisterResourceRequest); ok && in.GetSourceVersion() != nil {
		ctx = context.WithValue(ctx, resourceStartupTraceScope{}, q)
	}
	return call(ctx, req)
}

func (q *resourceStartupQueryTrace) signedCalls() resourceStartupSignedCalls {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.signed
}

// Config() возвращает Copy: credentials, role, hooks и pool limits остаются
// прежними. Старый pool закрыт до открытия нового, параллельного owner fallback нет.
func resourceStartupObservedPool(t *testing.T, ctx context.Context, original *pgxpool.Pool) (*pgxpool.Pool, *resourceStartupQueryTrace) {
	t.Helper()
	cfg := original.Config()
	trace := &resourceStartupQueryTrace{
		Transactions: make(map[string]*resourceStartupCommandCount),
		runtimeUser:  cfg.ConnConfig.User,
	}
	if previous := cfg.ConnConfig.Tracer; previous != nil {
		// pgx multitracer сохраняет также Batch/Copy/Prepare/Connect и pool interfaces.
		cfg.ConnConfig.Tracer = multitracer.New(previous, trace)
	} else {
		cfg.ConnConfig.Tracer = trace
	}
	original.Close()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool, trace
}

func resourceStartupFamily(sql string) string {
	normal := strings.ToLower(strings.TrimSpace(sql))
	if normal == "commit" || normal == "rollback" {
		return normal
	}
	fields := strings.Fields(normal)
	if len(fields) == 0 {
		return "other"
	}
	switch fields[0] {
	case "begin", "select", "insert", "update", "delete":
		return fields[0]
	default:
		return "other"
	}
}

func resourceStartupPhase(sql string) string {
	sql = strings.Join(strings.Fields(strings.ToLower(sql)), " ")
	if strings.HasPrefix(sql, "begin") {
		switch {
		case strings.Contains(sql, "repeatable read"):
			return "capture_begin"
		case strings.Contains(sql, "read committed"):
			return "write_begin"
		}
	}
	for _, phase := range []struct{ marker, name string }{
		{"kaname.authority_resource_prewait_v2(", "runtime_prewait"},
		{"kaname._authority_ordinary_registration_prepare_v1(", "ordinary_prepare"},
		{"kaname._authority_ordinary_registration_clock_v1(", "ordinary_clock"},
		{"kaname.authority_resource_ordinary_registration_apply_v1(", "ordinary_apply"},
		{"kaname.authority_resource_finalize_v2(", "runtime_clock"},
		{"kaname.authority_policy_epoch_read(", "issuer_epoch_read"},
		{"kaname.authority_policy_population_read(", "issuer_population_read"},
		{"kaname.producer_source_receipt", "producer_sources"},
		{"kaname.relation_fact", "relation_facts"},
		{"kaname.access_binding_emitted_tuples", "relation_holders"},
		{"kaname.access_bindings", "access_bindings"},
		{"kaname.role_rule_selectors", "role_projection"},
		{"kaname.resource_registration_scope", "registration_scope"},
		{"kaname.resource_parent_edge", "registration_ancestry"},
		{"kaname.resource_mirror", "mirror"},
		{"kaname.accounts r where r.id=$1", "account_projection"},
		{"kaname.projects r where r.id=$1", "project_projection"},
		{"kaname.users r where r.id=$1", "user_projection"},
		{"kaname.clusters r where r.id=$1", "cluster_projection"},
		{"kaname.catalog_resource", "catalog"},
	} {
		if strings.Contains(sql, phase.marker) {
			return phase.name
		}
	}
	return ""
}

func (q *resourceStartupQueryTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if ctx.Value(resourceStartupTraceScope{}) != q {
		return ctx
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.Queries++
	switch {
	case strings.Contains(data.SQL, "kaname.authority_resource_enter_v2("), strings.Contains(data.SQL, "kaname.authority_resource_source_enter_v2("):
		q.signed.enterV2++
	case strings.Contains(data.SQL, "kaname.authority_resource_enter_v3("), strings.Contains(data.SQL, "kaname.authority_resource_source_enter_v3("):
		q.signed.enterV3++
	case strings.Contains(data.SQL, "kaname.authority_resource_finalize_v2("):
		q.signed.finalize++
	case strings.Contains(data.SQL, "kaname.authority_resource_publication_prepare_v1("):
		q.signed.publicationPrepare++
	case strings.Contains(data.SQL, "kaname.authority_resource_publication_clock_v1("):
		q.signed.publicationClock++
	case strings.Contains(data.SQL, "kaname.authority_resource_publication_apply_v1("):
		q.signed.publicationApply++
	}
	meta := resourceStartupQueryMeta{Sequence: q.Queries, Backend: conn.PgConn().PID(),
		Family: resourceStartupFamily(data.SQL), SQLHash: fmt.Sprintf("%x", sha256.Sum256([]byte(data.SQL)))}
	if ctx.Value(resourceStartupTraceSeatScope{}) == q {
		// The finite pool inherits this tracer from the primary configuration.
		// The LOGIN is used only to classify its connection into a fixed seat.
		meta.Seat = "runtime"
		if conn.Config().User != q.runtimeUser {
			meta.Seat = "finite_grant"
		}
		meta.Phase = resourceStartupPhase(data.SQL)
		if q.Seats == nil {
			q.Seats = make(map[string]*resourceStartupSeatProgress)
		}
		seat := q.Seats[meta.Seat]
		if seat == nil {
			seat = &resourceStartupSeatProgress{}
			q.Seats[meta.Seat] = seat
		}
		seat.Queries++
		switch meta.Phase {
		case "capture_begin":
			seat.ReadSnapshots++
		case "write_begin":
			seat.WriteTransactions++
		case "ordinary_apply":
			q.signed.ordinaryApply++
		}
	}
	if meta.Family == "begin" || meta.Family == "commit" || meta.Family == "rollback" {
		if q.Transactions[meta.Family] == nil {
			q.Transactions[meta.Family] = &resourceStartupCommandCount{}
		}
		q.Transactions[meta.Family].Started++
	}
	// SQL/Args не сохраняются и не печатаются. Context несёт только bounded metadata.
	return context.WithValue(ctx, resourceStartupTraceQuery{}, meta)
}

var resourceStartupWhereFrame = regexp.MustCompile(`(?m)^PL/pgSQL function ((?:kaname\.)?_?authority_[a-zA-Z0-9_]+)\([^\n]*\) line ([0-9]+) at ([A-Za-z ]+)$`)

func resourceStartupSafeMessage(message string) string {
	// Только дословные static diagnostics из текущего SQL; неизвестное сообщение
	// сопоставляется с SOURCE по digest без утечки подставленных значений.
	switch message {
	case "signed retained write requires prepared resource manifest",
		"resource private admission required", "resource private manifest missing",
		"resource private manifest mismatch", "resource producer requires body state",
		"authority transaction attestation required", "authority transaction attestation mismatch":
		return message
	default:
		return "[redacted; compare message_sha256 with SOURCE]"
	}
}

func (q *resourceStartupQueryTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	meta, ok := ctx.Value(resourceStartupTraceQuery{}).(resourceStartupQueryMeta)
	if !ok || ctx.Value(resourceStartupTraceScope{}) != q {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if seat := q.Seats[meta.Seat]; seat != nil {
		const tail = 12
		if len(seat.Recent) == tail {
			copy(seat.Recent, seat.Recent[1:])
			seat.Recent = seat.Recent[:tail-1]
		}
		seat.Recent = append(seat.Recent, resourceStartupQueryTail{
			resourceStartupQueryMeta: meta, Failed: data.Err != nil, Rows: data.CommandTag.RowsAffected(),
		})
	}
	if count := q.Transactions[meta.Family]; count != nil {
		count.Completed++
		if data.Err != nil {
			count.Errors++
		}
		if meta.Family == "commit" && data.CommandTag.String() == "ROLLBACK" {
			count.CommitTagRollback++
		}
	}
	if data.Err == nil {
		switch meta.Phase {
		case "ordinary_prepare":
			q.signed.ordinaryPrepared++
		case "ordinary_clock":
			q.signed.ordinaryClocked++
		}
		return
	}
	q.Errors++
	if len(q.Failures) >= 16 {
		q.Omitted++
		return
	}
	failure := resourceStartupQueryError{resourceStartupQueryMeta: meta, ErrorType: fmt.Sprintf("%T", data.Err), Message: "[non-PG error text redacted]"}
	var pgerr *pgconn.PgError
	if errors.As(data.Err, &pgerr) {
		failure.Code = pgerr.Code
		failure.Message = resourceStartupSafeMessage(pgerr.Message)
		failure.MessageHash = fmt.Sprintf("%x", sha256.Sum256([]byte(pgerr.Message)))
		failure.WhereHash = fmt.Sprintf("%x", sha256.Sum256([]byte(pgerr.Where)))
		for _, frame := range resourceStartupWhereFrame.FindAllStringSubmatch(pgerr.Where, 8) {
			failure.Where = append(failure.Where, frame[1]+" line "+frame[2]+" at "+frame[3])
		}
	}
	q.Failures = append(q.Failures, failure)
}

func (q *resourceStartupQueryTrace) report(t *testing.T) {
	t.Helper()
	q.mu.Lock()
	defer q.mu.Unlock()
	// Один fixture public call не равен числу внутренних попыток. Здесь только
	// наблюдённые SQL begin/commit/rollback; inferred attempt count не выводится.
	payload, err := json.Marshal(q)
	if err != nil {
		t.Logf("RESOURCE_STARTUP_QUERY_TRACE encoding_error_type=%T", err)
		return
	}
	t.Logf("RESOURCE_STARTUP_QUERY_TRACE public_calls=1 %s", payload)
}
