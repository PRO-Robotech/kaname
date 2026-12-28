// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package metrics

import (
	"slices"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/PRO-Robotech/corelib/operations"
)

const LROExecutionReviewAddedMetric = Namespace + "_lro_execution_review_added_total"

// LROExecutionReviewReasons returns the fixed labels for newly reviewed operations.
func LROExecutionReviewReasons() [4]string {
	return [...]string{"legacy", "unknown", "unreadable", "conflict"}
}

// LRORecorder is the Prometheus implementation of operations.Recorder. Without it
// the operations default-registry keeps a NopRecorder, so the live LRO-worker
// signals (terminal-write retries/failures, the in-flight gauge, orphan recovery,
// reconcile runs/errors) — the exact signals for a stranding operation — are
// invisible on /metrics. Wired once at the composition root via ConfigureDefault.
type LRORecorder struct {
	terminalRetries      *prometheus.CounterVec
	terminalFailures     *prometheus.CounterVec
	inflight             prometheus.Gauge
	orphansRecovered     *prometheus.CounterVec
	executionReviewAdded *prometheus.CounterVec
	reconcileRuns        prometheus.Counter
	reconcileErrors      prometheus.Counter
	protocolUnavailable  prometheus.Counter
}

var _ operations.Recorder = (*LRORecorder)(nil)

// NewLRORecorder registers the LRO collectors in this registry and returns the
// operations.Recorder adapter. Call once at boot.
func (r *Registry) NewLRORecorder() *LRORecorder {
	l := &LRORecorder{
		terminalRetries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: Namespace + "_lro_terminal_write_retries_total",
			Help: "Retries of the durable terminal write (MarkDone/MarkError) by operation type.",
		}, []string{"op_type"}),
		terminalFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: Namespace + "_lro_terminal_write_failures_total",
			Help: "Terminal writes that exhausted their retry budget by operation type — a stranded operation.",
		}, []string{"op_type"}),
		inflight: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: Namespace + "_lro_inflight",
			Help: "Operations currently dispatched to the worker pool.",
		}),
		orphansRecovered: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: Namespace + "_lro_orphans_recovered_total",
			Help: "Orphaned operations (done=false past their lease) recovered by the reconciler, by outcome.",
		}, []string{"outcome"}),
		executionReviewAdded: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: LROExecutionReviewAddedMetric,
			Help: "Operations assigned to execution review by a confirmed recovery transaction, by reason.",
		}, []string{"reason"}),
		reconcileRuns: prometheus.NewCounter(prometheus.CounterOpts{
			Name: Namespace + "_lro_reconcile_runs_total",
			Help: "Reconciler sweep runs.",
		}),
		reconcileErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: Namespace + "_lro_reconcile_errors_total",
			Help: "Reconciler errors, counting each rejected row and each error that stops a pass.",
		}),
		protocolUnavailable: prometheus.NewCounter(prometheus.CounterOpts{
			Name: Namespace + "_lro_reconcile_protocol_unavailable_total",
			Help: "Reconciler passes stopped because the protocol row for a selected operation was locked or changed.",
		}),
	}
	for _, reason := range LROExecutionReviewReasons() {
		l.executionReviewAdded.WithLabelValues(reason)
	}
	r.reg.MustRegister(l.terminalRetries, l.terminalFailures, l.inflight,
		l.orphansRecovered, l.executionReviewAdded, l.reconcileRuns, l.reconcileErrors, l.protocolUnavailable)
	return l
}

// IncTerminalWriteRetries — operations.Recorder.
func (l *LRORecorder) IncTerminalWriteRetries(opType string) {
	l.terminalRetries.WithLabelValues(opType).Inc()
}

// IncTerminalWriteFailures — operations.Recorder.
func (l *LRORecorder) IncTerminalWriteFailures(opType string) {
	l.terminalFailures.WithLabelValues(opType).Inc()
}

// SetInflight — operations.Recorder.
func (l *LRORecorder) SetInflight(n float64) { l.inflight.Set(n) }

// IncOrphansRecovered — operations.Recorder.
func (l *LRORecorder) IncOrphansRecovered(outcome string) {
	l.orphansRecovered.WithLabelValues(outcome).Inc()
}

// IncExecutionReviewAdded counts a committed transition into operator review.
func (l *LRORecorder) IncExecutionReviewAdded(reason string) {
	reasons := LROExecutionReviewReasons()
	if slices.Contains(reasons[:], reason) {
		l.executionReviewAdded.WithLabelValues(reason).Inc()
	}
}

// IncReconcileRuns — operations.Recorder.
func (l *LRORecorder) IncReconcileRuns() { l.reconcileRuns.Inc() }

// IncReconcileErrors — operations.Recorder.
func (l *LRORecorder) IncReconcileErrors() { l.reconcileErrors.Inc() }

// IncReconcileProtocolUnavailable counts a pass stopped before a transition.
func (l *LRORecorder) IncReconcileProtocolUnavailable() { l.protocolUnavailable.Inc() }
