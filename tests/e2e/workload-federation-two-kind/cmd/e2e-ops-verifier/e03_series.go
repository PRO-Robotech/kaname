// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

func seedE03IndependentProviders(ctx context.Context, pool *pgxpool.Pool, repo *kanamepg.WorkloadFederationRepo, owner domain.UserID, account domain.AccountID, project domain.ProjectID, class, load string, n int) ([]revItem, error) {
	key, err := generateEC256()
	if err != nil {
		return nil, err
	}
	mode := workloadfed.TrustModePinned
	if class == "snapshot_expiry" {
		mode = workloadfed.TrustModeManagedPush
	}
	slug := strings.ReplaceAll(class, "_", "-")
	sas := make([]domain.ServiceAccountID, (n+4)/5)
	for i := range sas {
		sas[i], err = seedServiceAccountWithProjectRead(ctx, pool, account, project, fmt.Sprintf("sa-%s-%s-%04d", slug, load, i))
		if err != nil {
			return nil, err
		}
	}
	items := make([]revItem, n)
	for i := range items {
		name := fmt.Sprintf("%s-%s-%04d", slug, load, i)
		providerID := "wip_e03_" + name
		provider, policy, err := repo.CreateIssuerWithPolicy(ctx, workloadfed.ExternalIssuer{
			ID: providerID, AccountID: string(account), Name: name, Issuer: "https://" + name + ".test",
			Profile: workloadfed.ProfileKubernetes, AssertionAudience: "https://kaname.local/r4/" + providerID,
		}, workloadfed.IssuerPolicy{
			TrustMode: mode, SourceConfig: map[string]any{"source": "e03"}, AllowedAlgorithms: []string{"ES256"},
			MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		}, string(owner))
		if err != nil {
			return nil, err
		}
		const kid = "e03-key"
		if _, err := repo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
			ProviderID: provider.ID, PolicyVersion: policy.Version,
			Keys: []workloadfed.IssuerKey{{KID: kid, Algorithm: "ES256", PublicKeyPEM: key.pem}}, Actor: string(owner),
		}); err != nil {
			return nil, err
		}
		const subject = "system:serviceaccount:e03:probe"
		if _, err := repo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
			CredentialID: domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient)), SvaID: sas[i%len(sas)],
			CreatedByUserID: owner, Name: name, DeclaredAudiences: []string{ownAudience}, ProviderID: provider.ID,
			PolicyVersion: policy.Version, PolicyDigest: policy.Digest, Subject: subject, Actor: string(owner),
		}); err != nil {
			return nil, err
		}
		assertion, err := signWorkloadJWTFor(key.priv, kid, provider.Issuer, subject, provider.AssertionAudience, 25*time.Minute)
		if err != nil {
			return nil, err
		}
		item := revItem{subjectJWT: assertion, objectID: provider.ID}
		if class == "snapshot_expiry" {
			item.expirePolicy = policy.Version
		} else {
			item.kind = workloadfed.InvalidationProviderDisabled
			item.revokeFn = func(ctx context.Context) error {
				_, err := repo.DisableIssuer(ctx, provider.ID, string(owner))
				return err
			}
		}
		items[i] = item
	}
	return items, nil
}

type e03Control struct {
	assertion, project string
}

type controlSession struct {
	accessToken string
	probes      [len(e03Paths)]e03Probe
	stream      *openStreamHandle
}

func openE03Control(ctx context.Context, clients *opsClients, replica e03Replica, control e03Control) (controlSession, error) {
	call, cancel := context.WithTimeout(ctx, e03ProbeTimeout)
	status, token, reason, err := clients.exchangeToken(call, replica.issuance, control.assertion)
	cancel()
	if err != nil || status != http.StatusOK || token == "" {
		return controlSession{}, fmt.Errorf("%s positive control exchange HTTP %d (%s): %v", replica.name, status, reason, err)
	}
	session := controlSession{accessToken: token, probes: clients.e03Probes(replica, control.project, token, control.assertion)}
	session.stream, err = openActiveStream(ctx, replica.stream.baseURL, token)
	if err != nil {
		return controlSession{}, err
	}
	if err := session.verify(ctx, replica.name); err != nil {
		session.stream.cancel()
		return controlSession{}, err
	}
	return session, nil
}

func (s controlSession) verify(ctx context.Context, replica string) error {
	select {
	case closed := <-s.stream.closedCh:
		return fmt.Errorf("%s unrelated stream closed: %s", replica, closed.reason)
	case err := <-s.stream.errCh:
		return fmt.Errorf("%s unrelated stream error: %w", replica, err)
	default:
	}
	if time.Since(*s.stream.lastProtected.Load()) > workloadfed.MaxR4FreshnessWindow+e03ProbeTimeout {
		return fmt.Errorf("%s unrelated stream stopped delivering protected frames", replica)
	}
	for _, path := range []int{e03Direct, e03Introspect, e03Exchange} {
		if allowed, err := probeE03(ctx, s.probes[path]); err != nil || !allowed {
			return fmt.Errorf("%s positive control %s failed: %v", replica, e03Paths[path], err)
		}
	}
	return nil
}

func runE03Series(ctx context.Context, pool *pgxpool.Pool, clients *opsClients, replicas []e03Replica, controls []e03Control, items []revItem, project, class, load string, concurrency int, report *e03MultiProcessReport) error {
	sessions := make([][]controlSession, len(replicas))
	for i, replica := range replicas {
		for _, control := range controls {
			session, err := openE03Control(ctx, clients, replica, control)
			if err != nil {
				return err
			}
			defer session.stream.cancel()
			sessions[i] = append(sessions[i], session)
		}
	}

	loadCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var background sync.WaitGroup
	var requests, failures atomic.Int64
	if load == "peak" {
		for i := range replicas {
			probes := sessions[i][1].probes
			for worker := 0; worker < 6; worker++ {
				path := []int{e03Direct, e03Introspect, e03Exchange}[worker%3]
				background.Go(func() {
					poll := time.NewTicker(20 * time.Millisecond)
					defer poll.Stop()
					for loadCtx.Err() == nil {
						allowed, err := probeE03(loadCtx, probes[path])
						if loadCtx.Err() != nil {
							return
						}
						requests.Add(1)
						if err != nil || !allowed {
							failures.Add(1)
						}
						select {
						case <-loadCtx.Done():
						case <-poll.C:
						}
					}
				})
			}
		}
	}

	type sample struct {
		paths [][]e03Observation
		err   error
	}
	samples := make([]sample, len(items))
	sem := make(chan struct{}, concurrency)
	var batch sync.WaitGroup
	for i := range items {
		sem <- struct{}{}
		batch.Go(func() {
			defer func() { <-sem }()
			samples[i].paths, samples[i].err = measureE03(ctx, pool, clients, replicas, items[i], project)
		})
	}
	batch.Wait()
	cancel()
	background.Wait()
	report.PeakBackgroundRequests += requests.Load()
	report.PeakBackgroundErrors += failures.Load()

	var seriesErr error
	for r, replica := range replicas {
		for p, path := range e03Paths {
			var latencies []time.Duration
			var transportErrors int64
			var firstError string
			for i, sample := range samples {
				var obs e03Observation
				if sample.err != nil {
					obs.Error = sample.err.Error()
				} else {
					obs = sample.paths[r][p]
				}
				obs.Sample, obs.Class, obs.Load, obs.Replica, obs.Path = i+1, class, load, replica.name, path
				report.Observations = append(report.Observations, obs)
				transportErrors += obs.TransportErrors
				if firstError == "" {
					firstError = obs.Error
					if firstError == "" {
						firstError = obs.LastProbeError
					}
				}
				if obs.ConfirmedAt != nil && obs.Error == "" {
					latencies = append(latencies, obs.ConfirmedAt.Sub(obs.Start.Earliest))
				}
			}
			cell := computeCellStats(class, path, load, latencies, transportErrors, len(items), e03SLALimit)
			cell.Replica, cell.Missing = replica.name, len(items)-cell.Count
			report.Cells = append(report.Cells, cell)
			report.TotalObservations += cell.Count
			report.TotalTransportErrors += cell.TransportErrors
			log.Printf("  %s %s/%s/%s: n=%d missing=%d p99=%.1fms max=%.1fms transport_errors=%d", replica.name, class, path, load, cell.Count, cell.Missing, cell.P99Ms, cell.MaxMs, cell.TransportErrors)
			if !cell.Passed && seriesErr == nil {
				seriesErr = fmt.Errorf("E03 cell failed: %+v, first sample error: %s", cell, firstError)
			}
		}
	}
	for i, replica := range replicas {
		for _, session := range sessions[i] {
			if err := session.verify(ctx, replica.name); err != nil {
				return errors.Join(seriesErr, err)
			}
		}
	}
	if load == "peak" && requests.Load() == 0 {
		return errors.Join(seriesErr, errors.New("peak background workers did not complete any probes"))
	}
	if failures.Load() > 0 {
		return errors.Join(seriesErr, fmt.Errorf("peak background requests failed: %d of %d", failures.Load(), requests.Load()))
	}
	return seriesErr
}

func writeE03Report(path string, report e03MultiProcessReport) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304,G703 -- CLI report path
	if err != nil {
		return err
	}
	err = json.NewEncoder(file).Encode(report)
	return errors.Join(err, file.Close())
}

func verifyE03Faults(ctx context.Context, pool *pgxpool.Pool, clients *opsClients, replicas []e03Replica, controls []e03Control, item revItem, report *e03MultiProcessReport) error {
	targets := make([]controlSession, len(replicas))
	independent := make([]controlSession, len(replicas))
	for i, replica := range replicas {
		target, err := openE03Control(ctx, clients, replica, e03Control{assertion: item.subjectJWT, project: controls[0].project})
		if err != nil {
			return err
		}
		targets[i] = target
		defer target.stream.cancel()
		control, err := openE03Control(ctx, clients, replica, controls[0])
		if err != nil {
			return err
		}
		independent[i] = control
		defer control.stream.cancel()
	}

	// Deliberately omit the invalidation event for a single fixture so expiry
	// of the previously confirmed result is the only signal the reader gets.
	start := time.Now()
	tag, err := pool.Exec(ctx, `DELETE FROM kaname.service_account_oauth_clients WHERE id = $1`, item.objectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("missed invalidation fixture was not deleted")
	}
	var emitted bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (
SELECT 1 FROM kaname.federation_invalidation_events WHERE object_id = $1 AND kind = $2
)`, item.objectID, string(workloadfed.InvalidationBindingRevoked)).Scan(&emitted); err != nil {
		return err
	}
	if emitted {
		return errors.New("missed invalidation fixture unexpectedly emitted a revocation event")
	}
	observeClose := func(stream *openStreamHandle, cause string, start time.Time) (float64, error) {
		deadline, cancel := context.WithDeadline(ctx, start.Add(e03SLALimit))
		defer cancel()
		select {
		case closed := <-stream.closedCh:
			elapsed := closed.observed.Sub(start)
			if closed.reason != cause || elapsed < 0 || elapsed > e03SLALimit {
				return 0, fmt.Errorf("stream closed after %s with reason %q, want %q", elapsed, closed.reason, cause)
			}
			return float64(elapsed.Microseconds()) / 1000, nil
		case err := <-stream.errCh:
			return 0, err
		case <-deadline.Done():
			return 0, fmt.Errorf("stream did not close with %q: %w", cause, deadline.Err())
		}
	}
	for i, replica := range replicas {
		latency, err := observeClose(targets[i].stream, "revoked", start)
		if err != nil {
			return fmt.Errorf("%s missed invalidation: %w", replica.name, err)
		}
		report.MissedInvalidationLatencyMs = max(report.MissedInvalidationLatencyMs, latency)
		if err := independent[i].verify(ctx, replica.name); err != nil {
			return err
		}
	}

	outage := time.Now()
	for _, replica := range replicas {
		replica.stream.introspectErr.Store(true)
	}
	for i, replica := range replicas {
		latency, err := observeClose(independent[i].stream, "fresh_until_expired", outage)
		if err != nil {
			return fmt.Errorf("%s simulated receiver introspection outage: %w", replica.name, err)
		}
		if latency > float64((workloadfed.MaxR4FreshnessWindow + e03ProbeTimeout).Milliseconds()) {
			return fmt.Errorf("%s receiver missed its freshness deadline: %.1fms", replica.name, latency)
		}
		report.FreshUntilStreamCloseMs = max(report.FreshUntilStreamCloseMs, latency)
	}
	for i, replica := range replicas {
		// Start an independent receiver without stream or authorization state.
		restarted, err := startStreamEdgeServer(clients, replica.introspection, 200*time.Millisecond)
		if err != nil {
			return err
		}
		defer restarted.Close()
		replica.stream = restarted
		for _, control := range controls {
			session, err := openE03Control(ctx, clients, replica, control)
			if err != nil {
				return fmt.Errorf("%s positive control after receiver restart: %w", replica.name, err)
			}
			session.stream.cancel()
		}
		stream, err := openActiveStream(ctx, replica.stream.baseURL, targets[i].accessToken)
		var statusErr streamStatusError
		if err == nil {
			stream.cancel()
		}
		if !errors.As(err, &statusErr) || statusErr.status != http.StatusUnauthorized {
			return fmt.Errorf("%s restarted receiver must reject the old revoked stream: %v", replica.name, err)
		}
		for _, path := range []int{e03Direct, e03Introspect, e03Exchange} {
			if allowed, err := probeE03(ctx, targets[i].probes[path]); err != nil || allowed {
				return fmt.Errorf("%s prior revoked token after receiver restart on %s: allow=%v err=%v", replica.name, e03Paths[path], allowed, err)
			}
		}
	}
	return nil
}
