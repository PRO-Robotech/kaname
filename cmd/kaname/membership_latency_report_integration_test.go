// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

const membershipLatencyOptIn = "KANAME_MEMBERSHIP_LATENCY"

type membershipLatencySettings struct {
	mode, authority, outputPath                  string
	samples, parallel, wave, reads, loadSlots    int
	runtimeMaxConns                              int
	timeout, poll, maxProbeGap, steady, rpcLimit time.Duration
}

func membershipLatencyOptions(t *testing.T) membershipLatencySettings {
	t.Helper()
	settings := membershipLatencySettings{
		mode: os.Getenv(membershipLatencyOptIn), authority: os.Getenv("KANAME_MEMBERSHIP_LATENCY_AUTHORITY"),
		outputPath: os.Getenv("KANAME_MEMBERSHIP_LATENCY_OUTPUT"),
		timeout:    20 * time.Minute, poll: 100 * time.Millisecond, maxProbeGap: time.Second,
		steady: 5 * time.Second, rpcLimit: 2 * time.Second,
	}
	minParallel, minReads := 1, 0
	switch settings.mode {
	case "pilot":
		settings.samples, settings.parallel, settings.wave = 8, 2, 8
	case "normal":
		minParallel, minReads = 8, 25
		settings.samples, settings.parallel, settings.wave, settings.reads = 1000, 12, 48, minReads
	case "peak":
		minParallel, minReads = 20, 100
		settings.samples, settings.parallel, settings.wave, settings.reads = 1000, minParallel, 48, minReads
	default:
		t.Fatalf("%s must be pilot, normal or peak", membershipLatencyOptIn)
	}
	if settings.authority == "" {
		settings.authority = "published-full"
	}
	require.Contains(t, []string{"gen1", "published-full"}, settings.authority)
	settings.samples = membershipLatencyInt(t, "SAMPLES", settings.samples, 1, 2000)
	settings.parallel = membershipLatencyInt(t, "PARALLEL", settings.parallel, minParallel, 32)
	settings.wave = membershipLatencyInt(t, "WAVE", settings.wave, settings.parallel, 128)
	settings.reads = membershipLatencyInt(t, "BACKGROUND_RPS", settings.reads, minReads, 500)
	settings.runtimeMaxConns = membershipLatencyInt(t, "RUNTIME_MAX_CONNS", 0, 0, 128)
	// This budget covers one RPC deadline worth of scheduled calls at the configured rate.
	loadSlots := max(1, int(time.Duration(settings.reads)*settings.rpcLimit/time.Second))
	settings.loadSlots = membershipLatencyInt(t, "BACKGROUND_INFLIGHT", loadSlots, 1, 1000)
	minutes := membershipLatencyInt(t, "TIMEOUT_MINUTES", int(settings.timeout/time.Minute), 1, 60)
	settings.timeout = time.Duration(minutes) * time.Minute
	if settings.mode == "pilot" {
		require.LessOrEqual(t, settings.samples, 100, "pilot sample limit")
	} else {
		require.GreaterOrEqual(t, settings.samples, 1000, "at least 1000 independent revocations per load")
	}
	return settings
}

func membershipLatencyInt(t *testing.T, option string, fallback, low, high int) int {
	t.Helper()
	name := membershipLatencyOptIn + "_" + option
	if raw := os.Getenv(name); raw != "" {
		value, err := strconv.Atoi(raw)
		require.NoError(t, err, "%s must be an integer", name)
		require.GreaterOrEqual(t, value, low, name)
		require.LessOrEqual(t, value, high, name)
		return value
	}
	return fallback
}

// The maximum RPC duration and the largest gap may come from different
// requests. Keep both parts of each missed observation interval together.
type membershipLatencyProbeGap struct {
	ReplyNS int64 `json:"reply_ns"`
	IdleNS  int64 `json:"idle_ns"`
	RPCNS   int64 `json:"rpc_ns"`
}

type membershipLatencyReplica struct {
	BaselineAReplyNS      int64                       `json:"baseline_a_reply_ns,omitempty"`
	LastSuccessNS         int64                       `json:"last_success_ns"`
	FirstObservedDenialNS *int64                      `json:"first_observed_denial_ns,omitempty"`
	FirstDenialNS         int64                       `json:"first_sustained_denial_ns"`
	FirstDenialStartedNS  int64                       `json:"first_sustained_denial_started_ns"`
	LastDenialNS          int64                       `json:"last_consecutive_denial_ns"`
	LastBSuccessStartedNS int64                       `json:"last_b_success_started_ns"`
	MaxProbeGapNS         int64                       `json:"max_a_probe_gap_ns"`
	ProbeGaps             int                         `json:"a_probe_gaps_over_limit"`
	GapDetails            []membershipLatencyProbeGap `json:"a_probe_gap_details,omitempty"`
	MaxARPCTimeNS         int64                       `json:"max_a_rpc_ns"`
	MaxBRPCTimeNS         int64                       `json:"max_b_rpc_ns"`
	AProbes               int                         `json:"a_probe_responses"`
	OtherA                int                         `json:"unexpected_a_responses"`
	AErrors               map[string]int              `json:"a_error_codes,omitempty"`
	PositiveB             int                         `json:"positive_b_responses"`
	OtherB                int                         `json:"unexpected_b_responses"`
	BErrors               map[string]int              `json:"b_error_codes,omitempty"`
	previousAReplyNS      int64
}

type membershipLatencySample struct {
	Index           int                         `json:"index"`
	Operation       string                      `json:"operation_id,omitempty"`
	Witness         string                      `json:"witnessed_operation_id,omitempty"`
	CommitLowerNS   int64                       `json:"commit_lower_ns"`
	CommitUpperNS   int64                       `json:"commit_upper_ns"`
	CommitEventNS   *int64                      `json:"commit_event_reply_ns,omitempty"`
	CommitReceiptNS *int64                      `json:"commit_terminal_reply_ns,omitempty"`
	MaxCommitReadNS int64                       `json:"max_commit_read_ns"`
	CommitReads     int                         `json:"commit_event_probes"`
	WorstUpperNS    int64                       `json:"worst_replica_upper_bound_ns"`
	Failure         string                      `json:"failure,omitempty"`
	OtherFailures   []string                    `json:"additional_failures,omitempty"`
	Replicas        [2]membershipLatencyReplica `json:"replicas"`
}

type membershipLatencySummary struct {
	Count  int     `json:"count"`
	P50    float64 `json:"p50_ms"`
	P95    float64 `json:"p95_ms"`
	P99    float64 `json:"p99_ms"`
	Max    float64 `json:"max_ms"`
	Over5S int     `json:"over_5s"`
}

type membershipLatencyReport struct {
	Mode             string                    `json:"mode"`
	Authority        string                    `json:"authority"`
	SourceRevision   string                    `json:"source_revision"`
	SourceModified   string                    `json:"source_modified"`
	PostgresVersion  string                    `json:"postgres_version"`
	ReplicaPools     []membershipLatencyPools  `json:"replica_pools"`
	ModelID          string                    `json:"model_id"`
	CatalogID        string                    `json:"catalog_id"`
	Projector        string                    `json:"projector_version"`
	Publication      int64                     `json:"publication_revision"`
	Digest           string                    `json:"publication_digest,omitempty"`
	Route            string                    `json:"route"`
	Topology         string                    `json:"topology"`
	StartedAt        time.Time                 `json:"started_at"`
	RequestedSamples int                       `json:"requested_samples"`
	Concurrent       int                       `json:"concurrent_samples"`
	WaveSize         int                       `json:"wave_size"`
	BackgroundRPS    int                       `json:"background_rps"`
	BackgroundSlots  int                       `json:"background_inflight"`
	PollMS           int64                     `json:"poll_ms"`
	MaxProbeGapMS    int64                     `json:"max_a_probe_gap_ms"`
	SustainedMS      int64                     `json:"sustained_ms"`
	TimeoutMS        int64                     `json:"timeout_ms"`
	AuditMatched     int                       `json:"matching_operation_admission_transition_invalidation_audit"`
	Recorded         int                       `json:"recorded"`
	FailureFraction  float64                   `json:"failure_fraction_of_requested"`
	Completed        bool                      `json:"completed"`
	BackgroundMet    bool                      `json:"background_profile_met"`
	Traffic          membershipLatencyLoad     `json:"background_traffic"`
	LoadWindows      []membershipLatencyWindow `json:"background_windows,omitempty"`
	Summary          membershipLatencySummary  `json:"latency_upper_bound"`
	Samples          []membershipLatencySample `json:"samples"`
}

func TestMembershipLatencyPrimaryProjectGet(t *testing.T) {
	if testing.Short() || os.Getenv(membershipLatencyOptIn) == "" {
		t.Skipf("manual PostgreSQL measurement. Set %s=pilot, normal or peak", membershipLatencyOptIn)
	}
	settings := membershipLatencyOptions(t)
	dir, err := os.MkdirTemp(settings.outputPath, "kaname-membership-latency-")
	require.NoError(t, err)
	t.Logf("measurement artifacts %s", dir)
	report := membershipLatencyReport{
		Mode: settings.mode, Authority: settings.authority, StartedAt: time.Now().UTC(),
		Route:            "public gRPC Membership.Suspend -> Project.Get on PostgreSQL primary",
		Topology:         "two loopback gRPC listeners with independent startup, pools and caches, synthetic issuer and database",
		RequestedSamples: settings.samples, Concurrent: settings.parallel, WaveSize: settings.wave, BackgroundRPS: settings.reads,
		BackgroundSlots: settings.loadSlots, PollMS: settings.poll.Milliseconds(), MaxProbeGapMS: settings.maxProbeGap.Milliseconds(),
		SustainedMS: settings.steady.Milliseconds(), TimeoutMS: settings.timeout.Milliseconds(),
	}
	if build, ok := debug.ReadBuildInfo(); ok {
		for _, field := range build.Settings {
			switch field.Key {
			case "vcs.revision":
				report.SourceRevision = field.Value
			case "vcs.modified":
				report.SourceModified = field.Value
			}
		}
	}
	checkpoint := func() {
		t.Helper()
		report.summarize()
		if err := writeMembershipLatencyReport(dir, report); err != nil {
			t.Errorf("write measurement report: %v", err)
		}
	}
	t.Cleanup(checkpoint)
	checkpoint()
	ctx, cancel := context.WithTimeout(t.Context(), settings.timeout)
	defer cancel()
	_, owner, _, logger := bootRolesOnLiveBase(t)
	world := newMembershipLatencyWorld(t, ctx, owner, logger, settings)
	identity := world.enrollment.Bundle.Identity()
	report.PostgresVersion = world.postgresVersion
	report.ReplicaPools = world.pools
	report.ModelID, report.CatalogID, report.Projector = identity.ModelID, identity.CatalogID, identity.ProjectorVersion
	report.Publication, report.Digest = world.enrollment.Revision, world.enrollment.Digest
	for start := 0; start < settings.samples && ctx.Err() == nil; start += settings.wave {
		end := min(start+settings.wave, settings.samples)
		bearers := make([]string, end-start)
		for i := range bearers {
			bearers[i] = world.bearer(t, ctx, world.targets[start+i].user, false)
		}
		background := world.bearer(t, ctx, world.targets[settings.samples].user, false)
		operator := world.bearer(t, ctx, world.actor, true)
		// Finish this wave comfortably before the 300-second administrative factor boundary.
		wave, stopWave := context.WithTimeout(ctx, 3*time.Minute)
		traffic := world.startMembershipLatencyTraffic(wave, background, settings)
		ready := traffic.waitReady(wave, settings.rpcLimit)
		measuringAt := time.Now()
		var results []membershipLatencySample
		if ready {
			results = world.measureMembershipLatencyWave(wave, start, bearers, operator, settings)
		}
		measurementEnd := time.Now()
		load := traffic.finish(measurementEnd, measuringAt, start, ready)
		stopWave()
		report.Samples = append(report.Samples, results...)
		if settings.reads > 0 {
			report.LoadWindows = append(report.LoadWindows, load)
			checkpoint()
			require.True(t, load.balanced(), "background scheduler metrics do not balance")
			require.True(t, ready, "background B never became ready on both replicas")
		}
		operations := make([]string, 0, len(results))
		for _, result := range results {
			switch {
			case result.Operation != "":
				operations = append(operations, result.Operation)
			case result.Witness != "":
				operations = append(operations, result.Witness)
			}
		}
		auditCtx, stopAudit := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		matched, err := world.membershipLatencyEvidence(auditCtx, operations)
		stopAudit()
		require.NoError(t, err)
		report.AuditMatched += matched
		checkpoint()
		t.Logf("recorded %d/%d, with %d matching committed journal and audit records", len(report.Samples), settings.samples, report.AuditMatched)
	}
	report.Completed = ctx.Err() == nil && len(report.Samples) == settings.samples
	checkpoint()
	require.True(t, report.Completed, "measurement did not reach its declared sample budget")
	require.Equal(t, settings.samples, report.Summary.Count, "some revocations or controls could not be confirmed")
	require.Equal(t, settings.samples, report.AuditMatched, "every sample needs one operation-bound audit and invalidation")
	if settings.mode != "pilot" {
		require.Positive(t, report.Traffic.Sent, "background driver ran during the measurement")
		require.Zero(t, report.Traffic.Dropped, "background driver fell short of the declared offered load")
		require.Zero(t, report.Traffic.Failed, "background B reads failed")
		require.True(t, report.BackgroundMet, "background profile was not observed on both replicas for every wave")
		require.LessOrEqual(t, report.Summary.P99, float64(5000), "E03.3 upper bound for this route and load")
	}
}

func (w *membershipLatencyWorld) measureMembershipLatencyWave(ctx context.Context, start int, bearers []string,
	operator string, settings membershipLatencySettings,
) []membershipLatencySample {
	results := make([]membershipLatencySample, len(bearers))
	var done sync.WaitGroup
	slots := make(chan struct{}, settings.parallel)
	for offset, bearer := range bearers {
		select {
		case slots <- struct{}{}:
			done.Add(1)
			go func(offset int, bearer string) {
				defer done.Done()
				defer func() { <-slots }()
				index := start + offset
				results[offset] = w.measureMembershipLatency(ctx, index, bearer, operator, settings)
			}(offset, bearer)
		case <-ctx.Done():
			results[offset] = membershipLatencySample{Index: start + offset, Failure: "wave deadline before dispatch"}
		}
	}
	done.Wait()
	return results
}

type membershipLatencyMutation struct {
	id, failure    string
	sent, received time.Time
}

func (w *membershipLatencyWorld) measureMembershipLatency(ctx context.Context, index int, bearer, operator string,
	settings membershipLatencySettings,
) membershipLatencySample {
	sample := membershipLatencySample{Index: index, CommitUpperNS: -1, WorstUpperNS: -1}
	var baselineA [2]time.Time
	for i := range sample.Replicas {
		sample.Replicas[i] = membershipLatencyReplica{
			LastSuccessNS: -1, FirstDenialNS: -1, FirstDenialStartedNS: -1, LastDenialNS: -1, LastBSuccessStartedNS: -1,
		}
	}
	for i, replica := range w.nodes {
		if read := getMembershipLatencyProject(ctx, replica, bearer, w.projectA, settings.rpcLimit); read != codes.OK {
			sample.Failure = fmt.Sprintf("replica %d baseline A: %s", i, read)
			return sample
		}
		baselineA[i] = time.Now()
		if read := getMembershipLatencyProject(ctx, replica, bearer, w.projectB, settings.rpcLimit); read != codes.OK {
			sample.Failure = fmt.Sprintf("replica %d baseline B: %s", i, read)
			return sample
		}
	}

	target := w.targets[index]
	measurement, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	started := time.Now()
	for i, observed := range baselineA {
		baseline := observed.Sub(started).Nanoseconds()
		sample.Replicas[i].BaselineAReplyNS = baseline
		sample.Replicas[i].LastSuccessNS = baseline
	}
	stop, observations := w.observeMembershipLatency(measurement, target, bearer, settings)
	result := make(chan membershipLatencyMutation, 1)
	go func(reply chan<- membershipLatencyMutation) {
		reply <- w.suspendMembershipForLatency(measurement, index, target, operator, settings)
	}(result)

	for sample.Failure == "" && !sample.sustainedFor(settings.steady) {
		select {
		case mutation := <-result:
			result = nil
			sample.recordMutation(started, mutation)
		case observation, open := <-observations:
			if open {
				sample.recordObservation(started, observation, settings.maxProbeGap)
			} else {
				sample.fail("observers stopped before a committed effect and sustained denial")
			}
		case <-measurement.Done():
			sample.fail("measurement deadline before a committed effect and sustained denial")
		}
	}
	stop()
	if sample.Failure != "" {
		cancel()
	}
	confirmed := sample.Failure == ""
	// Drain in-flight outcomes on their original deadlines. A late NotFound
	// adds to the diagnostics without replacing a window already confirmed.
	for observation := range observations {
		if confirmed && observation.kind == membershipLatencyObserveA {
			switch observation.code {
			case codes.NotFound:
				sample.Replicas[observation.replica].countAProbe(observation.finished.Sub(started).Nanoseconds(),
					observation.finished.Sub(observation.started).Nanoseconds(), settings.maxProbeGap.Nanoseconds())
				continue
			case codes.OK:
				sample.fail("in-flight probe allowed A after sustained denial")
			}
		}
		sample.recordObservation(started, observation, settings.maxProbeGap)
	}
	if result != nil {
		sample.recordMutation(started, <-result)
	}
	if sample.Failure != "" {
		return sample
	}
	for _, replica := range sample.Replicas {
		if replica.FirstDenialNS < sample.CommitLowerNS {
			sample.fail("denial preceded the last snapshot without a committed event")
			return sample
		}
	}
	sample.WorstUpperNS = max(sample.Replicas[0].FirstDenialNS, sample.Replicas[1].FirstDenialNS) - sample.CommitLowerNS
	return sample
}

func (w *membershipLatencyWorld) observeMembershipLatency(ctx context.Context, target membershipLatencyTarget, bearer string,
	settings membershipLatencySettings,
) (func(), <-chan membershipLatencyObservation) {
	observers := make([]membershipLatencyObserver, 0, 1+2*len(w.nodes))
	observers = append(observers, membershipLatencyObserver{read: func(ctx context.Context) membershipLatencyObservation {
		read, cancel := context.WithTimeout(ctx, settings.rpcLimit)
		defer cancel()
		var operation string
		err := w.owner.QueryRow(read, `SELECT operation_id FROM ONLY kaname_history.membership_access_events
 WHERE account_id=$1 AND user_id=$2 AND revision=1 AND suspended`, w.account, target.user).Scan(&operation)
		return membershipLatencyObservation{
			kind: membershipLatencyObserveCommit, operation: operation, err: err, terminal: !errors.Is(err, pgx.ErrNoRows),
		}
	}})
	for i, node := range w.nodes {
		observers = append(observers, membershipLatencyObserver{read: func(ctx context.Context) membershipLatencyObservation {
			return membershipLatencyObservation{kind: membershipLatencyObserveA, replica: i,
				code: getMembershipLatencyProject(ctx, node, bearer, w.projectA, settings.rpcLimit)}
		}}, membershipLatencyObserver{delay: settings.poll / 2, read: func(ctx context.Context) membershipLatencyObservation {
			return membershipLatencyObservation{kind: membershipLatencyObserveB, replica: i,
				code: getMembershipLatencyProject(ctx, node, bearer, w.projectB, settings.rpcLimit)}
		}})
	}
	return runMembershipLatencyObservers(ctx, settings.poll, observers...)
}

func (s *membershipLatencySample) fail(reason string) {
	if s.Failure == "" {
		s.Failure = reason
	} else if s.Failure != reason && !slices.Contains(s.OtherFailures, reason) {
		s.OtherFailures = append(s.OtherFailures, reason)
	}
}

func (s *membershipLatencySample) recordMutation(origin time.Time, result membershipLatencyMutation) {
	s.Operation = result.id
	if !result.sent.IsZero() {
		s.CommitLowerNS = max(s.CommitLowerNS, result.sent.Sub(origin).Nanoseconds())
	}
	if result.failure != "" {
		s.fail(result.failure)
	} else {
		received := result.received.Sub(origin).Nanoseconds()
		s.CommitReceiptNS = &received
		s.boundCommit(received)
	}
	s.verifyCommit()
}

func (s *membershipLatencySample) recordObservation(origin time.Time, observation membershipLatencyObservation, maxGap time.Duration) {
	started := observation.started.Sub(origin).Nanoseconds()
	finished := observation.finished.Sub(origin).Nanoseconds()
	rpcDuration := finished - started
	switch observation.kind {
	case membershipLatencyObserveA:
		replica := &s.Replicas[observation.replica]
		replica.recordAProbe(observation.code, finished, rpcDuration, maxGap.Nanoseconds())
		if replica.FirstDenialNS == finished && observation.code == codes.NotFound {
			replica.FirstDenialStartedNS = started
		} else if replica.FirstDenialNS < 0 {
			replica.FirstDenialStartedNS = -1
		}
	case membershipLatencyObserveB:
		replica := &s.Replicas[observation.replica]
		replica.MaxBRPCTimeNS = max(replica.MaxBRPCTimeNS, rpcDuration)
		if observation.code == codes.OK {
			replica.PositiveB++
			replica.LastBSuccessStartedNS = started
		} else {
			replica.OtherB++
			recordMembershipProbeError(&replica.BErrors, observation.code)
		}
	case membershipLatencyObserveCommit:
		s.CommitReads++
		s.MaxCommitReadNS = max(s.MaxCommitReadNS, rpcDuration)
		switch {
		case observation.err == nil && observation.operation == "":
			s.fail("authoritative event lookup omitted the operation id")
		case observation.err == nil:
			s.Witness = observation.operation
			s.CommitEventNS = &finished
			s.boundCommit(finished)
		case errors.Is(observation.err, pgx.ErrNoRows):
			s.CommitLowerNS = max(s.CommitLowerNS, started)
		default:
			s.fail("authoritative event lookup failed")
		}
		s.verifyCommit()
	}
}

func recordMembershipProbeError(counts *map[string]int, code codes.Code) {
	if *counts == nil {
		*counts = make(map[string]int)
	}
	(*counts)[code.String()]++
}

func (s *membershipLatencySample) verifyCommit() {
	if s.CommitUpperNS >= 0 && s.CommitLowerNS > s.CommitUpperNS {
		s.fail("terminal reply preceded an authoritative snapshot without its event")
	}
	if s.Operation != "" && s.Witness != "" && s.Operation != s.Witness {
		s.fail("terminal receipt and durable event name different operations")
	}
}

func (w *membershipLatencyWorld) suspendMembershipForLatency(ctx context.Context, index int, target membershipLatencyTarget,
	operator string, settings membershipLatencySettings,
) membershipLatencyMutation {
	node := w.nodes[index%len(w.nodes)]
	call := membershipProfileBearer(ctx, operator)
	result := membershipLatencyMutation{sent: time.Now()}
	op, err := node.membership.Suspend(call, &iamv1.SuspendMembershipRequest{
		AccountId: w.account, MembershipId: target.membership, Reason: iamv1.SuspendMembershipRequest_REASON_ABUSE,
		IdempotencyKey: ids.NewID("lat"),
	})
	if err != nil || op.GetId() == "" {
		result.failure = "suspend acknowledgement: " + status.Code(err).String()
		return result
	}
	id := op.GetId()
	result.id = id
	for !op.GetDone() {
		select {
		case <-ctx.Done():
			result.failure = "poll deadline"
			return result
		case <-time.After(settings.poll):
		}
		op, err = node.operations.Get(call, &operationpb.GetOperationRequest{OperationId: id})
		if err != nil || op.GetId() != id {
			result.failure = "operation polling: " + status.Code(err).String()
			return result
		}
	}
	if e := op.GetError(); e != nil {
		result.failure = "terminal operation: " + codes.Code(e.GetCode()).String()
		return result
	}
	if !op.GetResponse().MessageIs(&emptypb.Empty{}) {
		result.failure = "unexpected operation result type"
		return result
	}
	result.received = time.Now()
	return result
}

func getMembershipLatencyProject(ctx context.Context, node membershipLatencyNode, bearer, project string, limit time.Duration) codes.Code {
	call, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	out, err := node.projects.Get(membershipProfileBearer(call, bearer), &iamv1.GetProjectRequest{ProjectId: project})
	if err == nil && out.GetId() != project {
		return codes.DataLoss
	}
	return status.Code(err)
}

func (r *membershipLatencyReplica) countAProbe(finished, rpcDuration, maxGap int64) bool {
	gap := finished - r.previousAReplyNS
	r.MaxProbeGapNS = max(r.MaxProbeGapNS, gap)
	r.MaxARPCTimeNS = max(r.MaxARPCTimeNS, rpcDuration)
	r.previousAReplyNS = finished
	r.AProbes++
	if gap > maxGap {
		r.ProbeGaps++
		r.GapDetails = append(r.GapDetails, membershipLatencyProbeGap{
			ReplyNS: finished, IdleNS: gap - rpcDuration, RPCNS: rpcDuration,
		})
		return true
	}
	return false
}

func (r *membershipLatencyReplica) recordAProbe(code codes.Code, finished, rpcDuration, maxGap int64) {
	if r.countAProbe(finished, rpcDuration, maxGap) {
		r.FirstDenialNS, r.LastDenialNS = -1, -1
	}
	switch code {
	case codes.OK:
		r.LastSuccessNS = finished
		r.FirstDenialNS, r.LastDenialNS = -1, -1
	case codes.NotFound:
		if r.FirstObservedDenialNS == nil {
			r.FirstObservedDenialNS = &finished
		}
		if r.FirstDenialNS < 0 {
			r.FirstDenialNS = finished
		}
		r.LastDenialNS = finished
	default:
		r.OtherA++
		recordMembershipProbeError(&r.AErrors, code)
		r.FirstDenialNS, r.LastDenialNS = -1, -1
	}
}

func (s *membershipLatencySample) boundCommit(upper int64) {
	if s.CommitUpperNS < 0 || upper < s.CommitUpperNS {
		s.CommitUpperNS = upper
	}
}

func (s *membershipLatencySample) sustainedFor(window time.Duration) bool {
	if s.CommitReceiptNS == nil || s.Witness == "" {
		return false
	}
	start := s.CommitUpperNS
	for _, replica := range s.Replicas {
		if replica.FirstDenialNS < 0 {
			return false
		}
		start = max(start, replica.FirstDenialNS)
	}
	end := start + window.Nanoseconds()
	for _, replica := range s.Replicas {
		// Independent observers must cover the same continuous denial window.
		// B uses the same bearer and must still allow a request after that window.
		if replica.LastDenialNS < end || replica.LastBSuccessStartedNS < end {
			return false
		}
	}
	return true
}

func (w *membershipLatencyWorld) membershipLatencyEvidence(ctx context.Context, ids []string) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	const query = `WITH candidate AS MATERIALIZED (
 SELECT c.* FROM ONLY kaname_history.membership_changes c WHERE c.operation_id=ANY($1) AND c.account_id=$2
), audit AS (
 SELECT a.event_payload->>'operation_id' op, count(*) n
 FROM ONLY kaname.audit_outbox a JOIN candidate c ON a.event_payload->>'operation_id'=c.operation_id
 WHERE a.tenant_account_id=$2 AND a.event_type='iam.membership.suspended'
    AND a.event_payload->>'membership_id'=c.membership_id AND a.event_payload->>'revision'=c.revision::text
    AND a.event_payload->>'operator_id'=c.operator_id AND a.event_payload->>'result'='applied'
 GROUP BY a.event_payload->>'operation_id'
)
SELECT count(*) FROM candidate c
 JOIN ONLY kaname_history.membership_access_events e USING(operation_id,account_id,user_id,incarnation,revision,suspended)
 JOIN ONLY kaname_history.membership_commands m USING(operation_id,account_id,user_id,incarnation)
 JOIN ONLY kaname.operations o ON o.id=c.operation_id AND o.done AND o.error_code IS NULL
   AND o.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.SuspendMembershipMetadata'
   AND o.response_type='type.googleapis.com/google.protobuf.Empty' AND o.response_data=''::bytea
 JOIN ONLY kaname.operation_admissions a ON a.operation_id=c.operation_id AND a.account_id=c.account_id
   AND a.account_generation=e.account_generation AND a.execution_login=m.execution_login AND a.metadata_type=o.metadata_type
 JOIN audit ON audit.op=c.operation_id AND audit.n=1
 WHERE c.suspended AND c.before_revision=0 AND c.revision=1 AND e.changed_at=c.confirmed_at
   AND m.suspend AND m.membership_id=c.membership_id AND m.before_revision=c.before_revision`
	var matched int
	err := w.owner.QueryRow(ctx, query, ids, w.account).Scan(&matched)
	return matched, err
}

func (r *membershipLatencyReport) summarize() {
	r.Recorded = len(r.Samples)
	r.Traffic = membershipLatencyLoad{}
	r.BackgroundMet = r.BackgroundRPS > 0 && r.Completed && len(r.LoadWindows) > 0
	for _, window := range r.LoadWindows {
		r.Traffic.add(window.membershipLatencyLoad)
		r.BackgroundMet = r.BackgroundMet && window.profileMet()
	}
	latencies := make([]int64, 0, r.Recorded)
	r.Summary = membershipLatencySummary{}
	for _, sample := range r.Samples {
		if sample.Failure != "" || sample.WorstUpperNS < 0 || sample.Replicas[0].OtherA+sample.Replicas[1].OtherA+
			sample.Replicas[0].OtherB+sample.Replicas[1].OtherB != 0 {
			continue
		}
		latencies = append(latencies, sample.WorstUpperNS)
		if sample.WorstUpperNS > (5 * time.Second).Nanoseconds() {
			r.Summary.Over5S++
		}
	}
	r.FailureFraction = float64(r.RequestedSamples-len(latencies)) / float64(r.RequestedSamples)
	r.Summary.Count = len(latencies)
	if len(latencies) == 0 {
		return
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	ms := func(n int) float64 { return float64(latencies[n-1]) / float64(time.Millisecond) }
	percentile := func(p int) float64 { return ms((len(latencies)*p + 99) / 100) }
	r.Summary.P50, r.Summary.P95, r.Summary.P99, r.Summary.Max = percentile(50), percentile(95), percentile(99), ms(len(latencies))
}

func writeMembershipLatencyReport(dir string, report membershipLatencyReport) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	partial := filepath.Join(dir, "report.json.partial")
	if err := os.WriteFile(partial, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(partial, filepath.Join(dir, "report.json"))
}
