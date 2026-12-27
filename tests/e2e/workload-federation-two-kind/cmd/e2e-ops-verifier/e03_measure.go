// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

const (
	// Budget an individual HTTP round trip up to the acceptance limit. The
	// sample still starts at commit and includes the entire time spent waiting.
	e03ProbeTimeout   = e03SLALimit
	e03SampleWindow   = 8 * time.Second
	e03ProbeInterval  = 50 * time.Millisecond
	e03ExpiryLeadTime = 500 * time.Millisecond
	e03ClockTolerance = 5 * time.Millisecond
)

const (
	e03Direct = iota
	e03Introspect
	e03Stream
	e03Exchange
)

var e03Paths = [...]string{"direct_project_api", "introspect", "open_stream", "new_exchange"}

type e03Replica struct {
	name, rest, issuance, introspection string
	stream                              *streamEdgeServer
}

type commitEvidence struct {
	AuthoritativeAt time.Time `json:"authoritative_at"`
	Earliest        time.Time `json:"earliest_local"`
	Latest          time.Time `json:"latest_local"`
}

type revItem struct {
	subjectJWT   string
	revokeFn     func(context.Context) error
	kind         workloadfed.InvalidationKind
	objectID     string
	expirePolicy int64
}

// start records a PostgreSQL commit timestamp from the transaction's
// invalidation row. Local timings use the early edge of the commit bracket to
// avoid understating latency even if the host and database clocks diverge.
func (item revItem) start(ctx context.Context, pool *pgxpool.Pool) (commitEvidence, error) {
	started := time.Now()
	if item.expirePolicy != 0 {
		var deadline, dbNow time.Time
		err := pool.QueryRow(ctx, `
WITH boundary AS (SELECT clock_timestamp() AS db_now)
UPDATE kaname.external_issuer_keyset_snapshots s
   SET stale_after = boundary.db_now + ($3::bigint * interval '1 millisecond')
  FROM boundary
 WHERE s.provider_id = $1 AND s.policy_version = $2 AND s.generation = 1
RETURNING s.stale_after, boundary.db_now`, item.objectID, item.expirePolicy, e03ExpiryLeadTime.Milliseconds()).Scan(&deadline, &dbNow)
		if err != nil {
			return commitEvidence{}, fmt.Errorf("schedule snapshot expiry: %w", err)
		}
		delay := deadline.Sub(dbNow)
		return commitEvidence{AuthoritativeAt: deadline, Earliest: started.Add(delay - e03ClockTolerance), Latest: time.Now().Add(delay + e03ClockTolerance)}, nil
	}
	if err := item.revokeFn(ctx); err != nil {
		return commitEvidence{}, err
	}
	finished := time.Now()
	var committedAt *time.Time
	var dbNow time.Time
	readStart := time.Now()
	if err := pool.QueryRow(ctx, `
SELECT pg_xact_commit_timestamp(xmin), clock_timestamp()
  FROM kaname.federation_invalidation_events
 WHERE object_id = $1 AND kind = $2
 ORDER BY object_revision DESC LIMIT 1`, item.objectID, string(item.kind)).Scan(&committedAt, &dbNow); err != nil {
		return commitEvidence{}, fmt.Errorf("read authoritative %s commit for %s: %w", item.kind, item.objectID, err)
	}
	if committedAt == nil {
		return commitEvidence{}, errors.New("commit timestamp unavailable; enable track_commit_timestamp on the test database")
	}
	// Map the primary's elapsed time since commit onto the local monotonic
	// clock using the full timestamp-query round trip. Retain the proven
	// mutation bounds if the two clock intervals do not overlap.
	afterRead := time.Now()
	offset := committedAt.Sub(dbNow)
	earliest := readStart.Add(offset - e03ClockTolerance)
	if earliest.Before(started) {
		earliest = started
	}
	latest := afterRead.Add(offset + e03ClockTolerance)
	if latest.After(finished) {
		latest = finished
	}
	if earliest.After(latest) {
		earliest, latest = started, finished
	}
	return commitEvidence{AuthoritativeAt: *committedAt, Earliest: earliest, Latest: latest}, nil
}

type e03Observation struct {
	Sample          int            `json:"sample"`
	Class           string         `json:"class"`
	Load            string         `json:"load"`
	Replica         string         `json:"replica"`
	Path            string         `json:"path"`
	Start           commitEvidence `json:"start"`
	LastAllowedAt   time.Time      `json:"last_allowed_at"`
	FirstDeniedAt   *time.Time     `json:"first_denied_at,omitempty"`
	ConfirmedAt     *time.Time     `json:"confirmed_at,omitempty"`
	TransportErrors int64          `json:"transport_errors"`
	Error           string         `json:"error,omitempty"`
	LastProbeError  string         `json:"last_probe_error,omitempty"`
}

func (o *e03Observation) deny(first, confirmed time.Time) {
	o.FirstDeniedAt = &first
	o.ConfirmedAt = &confirmed
}

type e03Probe func(context.Context) (allowed bool, err error)

func probeE03(ctx context.Context, check e03Probe) (bool, error) {
	callCtx, cancel := context.WithTimeout(ctx, e03ProbeTimeout)
	defer cancel()
	return check(callCtx)
}

func observeE03(ctx context.Context, boundary commitEvidence, o *e03Observation, probe e03Probe) {
	probeCtx, cancel := context.WithDeadline(ctx, boundary.Earliest.Add(e03SampleWindow))
	defer cancel()
	var firstDeny time.Time
	poll := time.NewTicker(e03ProbeInterval)
	defer poll.Stop()
	for probeCtx.Err() == nil {
		started := time.Now()
		allowed, err := probeE03(probeCtx, probe)
		observed := time.Now()
		switch {
		case err != nil:
			o.TransportErrors++
			o.LastProbeError = err.Error()
			firstDeny = time.Time{}
		case allowed:
			o.LastAllowedAt = observed
			firstDeny = time.Time{}
		case started.Before(boundary.Latest):
			firstDeny = time.Time{}
		case firstDeny.IsZero():
			firstDeny = observed
		case observed.Sub(firstDeny) >= e03ProbeInterval && observed.Before(boundary.Earliest.Add(e03SampleWindow)):
			o.deny(firstDeny, observed)
			return
		}
		select {
		case <-probeCtx.Done():
		case <-poll.C:
		}
	}
	o.Error = "sustained denial not observed before the sample deadline"
}

func (c *opsClients) e03Probes(replica e03Replica, projectID, accessToken, subjectToken string) [len(e03Paths)]e03Probe {
	return [len(e03Paths)]e03Probe{
		e03Direct: func(ctx context.Context) (bool, error) {
			status, err := c.projectGet(ctx, replica.rest, accessToken, projectID)
			if err != nil {
				return false, err
			}
			switch status {
			case http.StatusOK:
				return true, nil
			case http.StatusUnauthorized, http.StatusForbidden:
				return false, nil
			default:
				return false, fmt.Errorf("unexpected Project.Get HTTP %d", status)
			}
		},
		e03Introspect: func(ctx context.Context) (bool, error) {
			result, err := c.introspect(ctx, replica.introspection, accessToken)
			if err != nil {
				return false, err
			}
			if result.HTTPStatus != http.StatusOK {
				return false, fmt.Errorf("unexpected introspection HTTP %d", result.HTTPStatus)
			}
			return result.Active, nil
		},
		e03Exchange: func(ctx context.Context) (bool, error) {
			status, token, reason, err := c.exchangeToken(ctx, replica.issuance, subjectToken)
			if err != nil {
				return false, err
			}
			if status == http.StatusOK && token != "" {
				return true, nil
			}
			if status == http.StatusBadRequest && token == "" && reason == "invalid_request" {
				return false, nil
			}
			return false, fmt.Errorf("unexpected token exchange HTTP %d (%s)", status, reason)
		},
	}
}

func measureE03(ctx context.Context, pool *pgxpool.Pool, clients *opsClients, replicas []e03Replica, item revItem, project string) ([][]e03Observation, error) {
	type readyReplica struct {
		probes [len(e03Paths)]e03Probe
		stream *openStreamHandle
	}
	out := make([][]e03Observation, len(replicas))
	ready := make([]readyReplica, len(replicas))
	for i, replica := range replicas {
		out[i] = make([]e03Observation, len(e03Paths))
		call, cancel := context.WithTimeout(ctx, e03ProbeTimeout)
		status, accessToken, reason, err := clients.exchangeToken(call, replica.issuance, item.subjectJWT)
		cancel()
		if err != nil || status != http.StatusOK || accessToken == "" {
			return nil, fmt.Errorf("%s pre-revoke exchange: HTTP %d (%s), %v", replica.name, status, reason, err)
		}
		expires, err := tokenExpiresAt(accessToken)
		if err != nil || !time.Now().Add(e03SampleWindow+2*e03ProbeTimeout).Before(expires) {
			return nil, fmt.Errorf("%s pre-revoke token does not cover the sample window: %v", replica.name, err)
		}
		out[i][e03Exchange].LastAllowedAt = time.Now()
		ready[i].probes = clients.e03Probes(replica, project, accessToken, item.subjectJWT)
		for _, path := range []int{e03Direct, e03Introspect} {
			allowed, err := probeE03(ctx, ready[i].probes[path])
			if err != nil || !allowed {
				return nil, fmt.Errorf("%s %s pre-revoke did not allow: %v", replica.name, e03Paths[path], err)
			}
			out[i][path].LastAllowedAt = time.Now()
		}
		stream, err := openActiveStream(ctx, replica.stream.baseURL, accessToken)
		if err != nil {
			return nil, fmt.Errorf("%s pre-revoke protected stream: %w", replica.name, err)
		}
		defer stream.cancel()
		ready[i].stream = stream
	}

	boundary, err := item.start(ctx, pool)
	if err != nil {
		return nil, fmt.Errorf("start revocation measurement: %w", err)
	}

	var wg sync.WaitGroup
	for i := range replicas {
		for path := range e03Paths {
			obs := &out[i][path]
			obs.Start = boundary
			wg.Go(func() {
				if path != e03Stream {
					observeE03(ctx, boundary, obs, ready[i].probes[path])
					return
				}
				stream := ready[i].stream
				defer func() { obs.LastAllowedAt = *stream.lastProtected.Load() }()
				streamCtx, cancel := context.WithDeadline(ctx, boundary.Earliest.Add(e03SampleWindow))
				defer cancel()
				select {
				case frame := <-stream.closedCh:
					if frame.reason != "revoked" || frame.observed.Before(boundary.Earliest) || !frame.observed.Before(boundary.Earliest.Add(e03SampleWindow)) {
						obs.TransportErrors++
						obs.Error = fmt.Sprintf("unexpected stream closure: %s", frame.reason)
						return
					}
					obs.deny(frame.observed, frame.observed)
				case streamErr := <-stream.errCh:
					obs.TransportErrors++
					obs.Error = streamErr.Error()
				case <-streamCtx.Done():
					obs.Error = "stream did not close with revocation before the sample deadline"
				}
			})
		}
	}
	wg.Wait()
	return out, nil
}
