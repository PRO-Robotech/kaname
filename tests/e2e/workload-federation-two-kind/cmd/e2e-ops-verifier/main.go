// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command e2e-ops-verifier runs live operational verification suites against
// real multi-process Kaname instances and real PostgreSQL 16 topologies:
//   - e03-multiprocess: >= 1,000 independent revocations per (class x path x load)
//     cell across >= 2 real Kaname OS processes (direct_project_api, introspect,
//     real active open_stream with <= 1s recheck + fresh_until, new_exchange),
//     tracking transport errors separately from revocations and exercising receiver faults;
//   - replica-rotation: K1 -> K1+K2 -> K2 + emergency RevokeKey(K1) across 2 real
//     Kaname OS processes with a real lagging PostgreSQL 16 streaming standby replica
//     (pg_wal_replay_pause / pg_wal_replay_resume);
//   - dr-pitr-verify: verification phases for real external PostgreSQL 16 physical
//     pg_basebackup + WAL archive PITR restore to both latest (T2) and earlier (T1)
//     points, including safe stop-exchange startup, reconciliation, and audience
//     non-collision.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
	"github.com/PRO-Robotech/kaname/internal/domain"
	repoab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

const (
	ownAudience = "https://kaname.local"
	e03SLALimit = 5 * time.Second
)

func main() {
	if len(os.Args) < 2 {
		log.Fatalf("usage: e2e-ops-verifier <e03-multiprocess|replica-rotation|dr-pitr-seed|dr-pitr-post-t1|dr-pitr-check-t2|dr-pitr-check-t1> [flags]")
	}
	sub := os.Args[1]
	args := os.Args[2:]
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	var err error
	switch sub {
	case "e03-multiprocess":
		err = runE03MultiProcess(ctx, args)
	case "replica-rotation":
		err = runReplicaRotation(ctx, args)
	case "dr-pitr-seed":
		err = runDRPITRSeed(ctx, args)
	case "dr-pitr-post-t1":
		err = runDRPITRPostT1(ctx, args)
	case "dr-pitr-check-t2":
		err = runDRPITRCheckT2(ctx, args)
	case "dr-pitr-check-t1":
		err = runDRPITRCheckT1(ctx, args)
	default:
		err = fmt.Errorf("unknown subcommand %q", sub)
	}
	if err != nil {
		log.Fatalf("e2e-ops-verifier %q failed: %q", sub, err.Error())
	}
}

// ── shared TLS / HTTP / crypto / PG helpers ──────────────────────────────────

type opsClients struct {
	serverTLS *http.Client
	mtls      *http.Client
}

func buildOpsClients(pkiDir string) (*opsClients, error) {
	caPEM, err := os.ReadFile(filepath.Join(pkiDir, "ca.crt")) // #nosec G304,G703 -- каталог PKI задан оператором прогона
	if err != nil {
		return nil, fmt.Errorf("read ca.crt: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("parse ca.crt failed")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(pkiDir, "srv.crt"), filepath.Join(pkiDir, "srv.key"))
	if err != nil {
		return nil, fmt.Errorf("load client cert: %w", err)
	}

	makeTransport := func(withClientCert bool) *http.Transport {
		tcfg := &tls.Config{
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
			ServerName: "localhost",
		}
		if withClientCert {
			tcfg.Certificates = []tls.Certificate{cert}
		}
		return &http.Transport{
			TLSClientConfig:     tcfg,
			MaxIdleConns:        256,
			MaxIdleConnsPerHost: 256,
			IdleConnTimeout:     60 * time.Second,
		}
	}
	return &opsClients{
		serverTLS: &http.Client{Timeout: 8 * time.Second, Transport: makeTransport(false)},
		mtls:      &http.Client{Timeout: 8 * time.Second, Transport: makeTransport(true)},
	}, nil
}

type ecKeyPair struct {
	priv *ecdsa.PrivateKey
	pem  string
}

func generateEC256() (ecKeyPair, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return ecKeyPair{}, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return ecKeyPair{}, err
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	return ecKeyPair{priv: priv, pem: pubPEM}, nil
}

func signWorkloadJWT(priv *ecdsa.PrivateKey, kid, iss, sub, aud string) (string, error) {
	return signWorkloadJWTFor(priv, kid, iss, sub, aud, 5*time.Minute)
}

func signWorkloadJWTFor(priv *ecdsa.PrivateKey, kid, iss, sub, aud string, lifetime time.Duration) (string, error) {
	now := time.Now().UTC()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": iss,
		"sub": sub,
		"aud": aud,
		"iat": now.Add(-2 * time.Second).Unix(),
		"exp": now.Add(lifetime).Unix(),
	})
	tok.Header["kid"] = kid
	return tok.SignedString(priv)
}

func (c *opsClients) exchangeToken(ctx context.Context, issuanceURL, subjectJWT string) (int, string, string, error) {
	form := url.Values{
		"grant_type":         {workloadfed.RFC8693GrantExchange},
		"subject_token":      {subjectJWT},
		"subject_token_type": {workloadfed.RFC8693SubjectJWT},
		"audience":           {ownAudience},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(issuanceURL, "/")+"/iam/v1/token", strings.NewReader(form.Encode()))
	if err != nil {
		return 0, "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.serverTLS.Do(req) // #nosec G704 -- локальный стендовый endpoint Kaname
	if err != nil {
		return 0, "", "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, "", "", err
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	_ = json.Unmarshal(raw, &parsed)
	return resp.StatusCode, parsed.AccessToken, parsed.Error, nil
}

func (c *opsClients) projectGet(ctx context.Context, restURL, bearer, projectID string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(restURL, "/")+"/iam/v1/projects/"+url.PathEscape(projectID), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := c.serverTLS.Do(req) // #nosec G704 -- локальный стендовый endpoint Kaname
	if err != nil {
		return 0, err
	}
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	return resp.StatusCode, err
}

type introspectResult struct {
	HTTPStatus int
	Active     bool
	FreshUntil time.Time
}

func (c *opsClients) introspect(ctx context.Context, jwksURL, token string) (introspectResult, error) {
	form := url.Values{"token": {token}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(jwksURL, "/")+"/internal/tokens/introspect", strings.NewReader(form.Encode()))
	if err != nil {
		return introspectResult{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.mtls.Do(req) // #nosec G704 -- локальный mTLS endpoint Kaname
	if err != nil {
		return introspectResult{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return introspectResult{HTTPStatus: resp.StatusCode}, err
	}
	out := introspectResult{HTTPStatus: resp.StatusCode}
	if resp.StatusCode != http.StatusOK {
		return out, nil
	}
	var doc struct {
		Active     *bool  `json:"active"`
		FreshUntil string `json:"fresh_until"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return out, fmt.Errorf("decode introspect response: %w", err)
	}
	if doc.Active == nil {
		return out, errors.New("introspection response omitted active")
	}
	out.Active = *doc.Active
	if doc.FreshUntil != "" {
		if ts, perr := time.Parse(time.RFC3339Nano, doc.FreshUntil); perr == nil {
			out.FreshUntil = ts.UTC()
		}
	}
	return out, nil
}

// ── real open-stream edge server (<= 1s introspect recheck + fresh_until) ───

type streamEdgeServer struct {
	server        *http.Server
	baseURL       string
	introspectErr atomic.Bool
}

func startStreamEdgeServer(clients *opsClients, replicaJWKSURL string, recheckInterval time.Duration) (*streamEdgeServer, error) {
	if recheckInterval <= 0 || recheckInterval > time.Second {
		recheckInterval = 250 * time.Millisecond
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	edge := &streamEdgeServer{baseURL: "http://" + ln.Addr().String()}
	mux := http.NewServeMux()
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(auth, "Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		tok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		check := func(timeout time.Duration) (introspectResult, error) {
			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer cancel()
			return clients.introspect(ctx, replicaJWKSURL, tok)
		}
		res, err := check(e03ProbeTimeout)
		if err != nil || res.HTTPStatus != http.StatusOK {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if !res.Active || !time.Now().Before(res.FreshUntil) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		emit := func(event, reason string) {
			_ = json.NewEncoder(w).Encode(streamEvent{Event: event, Reason: reason})
			flusher.Flush()
		}
		// These frames stand for protected deliveries from the test receiver.
		// Their timestamps are recorded by the client when it receives them.
		emit("protected", "")

		freshUntil := res.FreshUntil
		ticker := time.NewTicker(recheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				if !edge.introspectErr.Load() {
					// A stalled recheck must not extend an existing lease.
					current, err := check(min(time.Second, time.Until(freshUntil)))
					if err == nil && current.HTTPStatus == http.StatusOK {
						if !current.Active {
							emit("closed", "revoked")
							return
						}
						if time.Now().Before(current.FreshUntil) {
							freshUntil = current.FreshUntil
							emit("protected", "")
							continue
						}
					}
				}
				if !time.Now().Before(freshUntil) {
					emit("closed", "fresh_until_expired")
					return
				}
			}
		}
	})
	edge.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = edge.server.Serve(ln) }()
	return edge, nil
}

func (e *streamEdgeServer) Close() {
	if e != nil && e.server != nil {
		_ = e.server.Close()
	}
}

type streamEvent struct {
	Event  string `json:"event"`
	Reason string `json:"reason,omitempty"`
}

type streamClose struct {
	reason   string
	observed time.Time
}

type streamStatusError struct{ status int }

func (e streamStatusError) Error() string {
	return fmt.Sprintf("stream open returned HTTP %d", e.status)
}

type openStreamHandle struct {
	closedCh      chan streamClose
	errCh         chan error
	cancel        context.CancelFunc
	lastProtected atomic.Pointer[time.Time]
}

func openActiveStream(parent context.Context, edgeBaseURL, bearer string) (*openStreamHandle, error) {
	ctx, cancel := context.WithCancel(parent)
	openTimer := time.AfterFunc(e03ProbeTimeout, cancel)
	defer openTimer.Stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, edgeBaseURL+"/stream", nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	// #nosec G704 -- локальный loopback стенд E03
	resp, err := http.DefaultClient.Do(req) //nolint:bodyclose // closed in reader goroutine and error branches
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancel()
		return nil, streamStatusError{status: resp.StatusCode}
	}
	sc := bufio.NewScanner(resp.Body)
	var first streamEvent
	if !sc.Scan() || json.Unmarshal(sc.Bytes(), &first) != nil || first.Event != "protected" {
		_ = resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("stream did not deliver an initial protected frame: %v", sc.Err())
	}
	h := &openStreamHandle{
		closedCh: make(chan streamClose, 1),
		errCh:    make(chan error, 1),
		cancel:   cancel,
	}
	now := time.Now()
	h.lastProtected.Store(&now)
	go func() {
		defer func() { _ = resp.Body.Close() }()
		for sc.Scan() {
			observed := time.Now()
			var frame streamEvent
			if err := json.Unmarshal(sc.Bytes(), &frame); err != nil {
				h.errCh <- fmt.Errorf("invalid stream frame: %w", err)
				return
			}
			switch frame.Event {
			case "protected":
				h.lastProtected.Store(&observed)
			case "closed":
				if sc.Scan() {
					h.errCh <- errors.New("stream delivered an additional frame after closure")
					return
				}
				if err := sc.Err(); err != nil {
					h.errCh <- err
					return
				}
				h.closedCh <- streamClose{reason: frame.Reason, observed: time.Now()}
				return
			default:
				h.errCh <- fmt.Errorf("unexpected stream frame: %q", frame.Event)
				return
			}
		}
		if ctx.Err() == nil {
			err := sc.Err()
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			h.errCh <- err
		}
	}()
	return h, nil
}

// ── percentile statistics ────────────────────────────────────────────────────

type cellStats struct {
	Replica         string  `json:"replica"`
	Missing         int     `json:"missing"`
	Class           string  `json:"class"`
	Path            string  `json:"path"`
	Load            string  `json:"load"`
	Count           int     `json:"count"`
	P50Ms           float64 `json:"p50_ms"`
	P95Ms           float64 `json:"p95_ms"`
	P99Ms           float64 `json:"p99_ms"`
	MaxMs           float64 `json:"max_ms"`
	TransportErrors int64   `json:"transport_errors"`
	Passed          bool    `json:"passed"`
}

func computeCellStats(class, path, load string, latencies []time.Duration, transportErrs int64, minN int, maxP99 time.Duration) cellStats {
	sorted := slices.Clone(latencies)
	slices.Sort(sorted)
	pct := func(q float64) float64 {
		if len(sorted) == 0 {
			return 0
		}
		idx := int(math.Ceil(float64(len(sorted))*q)) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(sorted) {
			idx = len(sorted) - 1
		}
		return float64(sorted[idx].Microseconds()) / 1000.0
	}
	st := cellStats{
		Class:           class,
		Path:            path,
		Load:            load,
		Count:           len(sorted),
		P50Ms:           pct(0.50),
		P95Ms:           pct(0.95),
		P99Ms:           pct(0.99),
		MaxMs:           pct(1.00),
		TransportErrors: transportErrs,
	}
	st.Passed = (st.Count >= minN && st.TransportErrors == 0 && st.P99Ms <= float64(maxP99.Milliseconds()))
	return st
}

// ── seed helpers against PostgreSQL 16 ───────────────────────────────────────

func seedUser(ctx context.Context, pool *pgxpool.Pool, tag string) (domain.UserID, error) {
	uid := domain.UserID(ids.NewID(domain.PrefixUser))
	seedAccID := domain.AccountID(ids.NewID(domain.PrefixAccount))
	tx, err := pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
INSERT INTO kaname.users (id, account_id, external_id, email, display_name, invite_status, recovery_path_opened_at)
VALUES ($1, $2, $3, $4, $5, 'ACTIVE', now())`,
		string(uid), string(seedAccID), fmt.Sprintf("ext-%s-%s", tag, string(uid)),
		fmt.Sprintf("%s-%s@e2e.local", tag, string(uid)), "Ops "+tag); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `
INSERT INTO kaname.accounts (id, name, owner_user_id, labels)
VALUES ($1, $2, $3, '{}'::jsonb)`,
		string(seedAccID), fmt.Sprintf("seed-acc-%s-%s", tag, string(seedAccID)[len(seedAccID)-6:]), string(uid)); err != nil {
		return "", err
	}
	return uid, tx.Commit(ctx)
}

func seedAccountAndProject(ctx context.Context, pool *pgxpool.Pool, ownerID domain.UserID, accName, prjName string) (domain.AccountID, domain.ProjectID, error) {
	repo := kanamepg.New(pool, nil)
	w, err := repo.Writer(ctx)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = w.Rollback(ctx) }()
	accOut, err := w.AccountsW().Insert(ctx, domain.Account{
		ID:          domain.AccountID(ids.NewID(domain.PrefixAccount)),
		Name:        domain.AccountName(accName),
		Description: domain.Description("ops-verifier account"),
		Labels:      domain.Labels{},
		OwnerUserID: ownerID,
	})
	if err != nil {
		return "", "", err
	}
	prjOut, err := w.ProjectsW().Insert(ctx, domain.Project{
		ID:          domain.ProjectID(ids.NewID(domain.PrefixProject)),
		AccountID:   accOut.ID,
		Name:        domain.ProjectName(prjName),
		Description: domain.Description("ops-verifier project"),
		Labels:      domain.Labels{},
	})
	if err != nil {
		return "", "", err
	}
	if err := w.Commit(ctx); err != nil {
		return "", "", err
	}
	return accOut.ID, prjOut.ID, nil
}

func seedServiceAccountWithProjectRead(ctx context.Context, pool *pgxpool.Pool, accID domain.AccountID, prjID domain.ProjectID, name string) (domain.ServiceAccountID, error) {
	saID := domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount))
	if _, err := pool.Exec(ctx, `
INSERT INTO kaname.service_accounts (id, account_id, name, enabled)
VALUES ($1, $2, $3, true)`, string(saID), string(accID), name); err != nil {
		return "", err
	}
	repo := kanamepg.New(pool, nil)
	w, err := repo.Writer(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = w.Rollback(ctx) }()
	if err := w.AccessBindingsW().EmitRelationWrite(ctx, []repoab.RelationTuple{
		{
			User:     "account:" + string(accID),
			Relation: "account",
			Object:   "project:" + string(prjID),
		},
		{
			User:     "service_account:" + string(saID),
			Relation: "admin",
			Object:   "account:" + string(accID),
		},
	}); err != nil {
		return "", err
	}
	if err := w.Commit(ctx); err != nil {
		return "", err
	}
	return saID, nil
}

// ── Subcommand 1: e03-multiprocess ───────────────────────────────────────────

type e03MultiProcessReport struct {
	AcceptanceSeries            bool             `json:"acceptance_series"`
	StreamReceiver              string           `json:"stream_receiver"`
	Observations                []e03Observation `json:"observations"`
	Error                       string           `json:"error,omitempty"`
	MeasuredAtUTC               string           `json:"measured_at_utc"`
	GitSHA                      string           `json:"git_sha"`
	KanameBinarySHA256          string           `json:"kaname_binary_sha256"`
	ReplicaProcesses            int              `json:"replica_processes"`
	PerCellTarget               int              `json:"per_cell_target"`
	TotalObservations           int              `json:"total_observations"`
	TotalTransportErrors        int64            `json:"total_transport_errors"`
	PeakBackgroundRequests      int64            `json:"peak_background_requests"`
	PeakBackgroundErrors        int64            `json:"peak_background_errors"`
	MissedInvalidationLatencyMs float64          `json:"missed_invalidation_cache_ttl_latency_ms"`
	FreshUntilStreamCloseMs     float64          `json:"fresh_until_outage_stream_close_ms"`
	PositiveControlsOK          bool             `json:"positive_controls_ok"`
	Cells                       []cellStats      `json:"cells"`
	Verdict                     string           `json:"verdict"`
}

func runE03MultiProcess(ctx context.Context, args []string) (runErr error) {
	fs := flag.NewFlagSet("e03-multiprocess", flag.ContinueOnError)
	pgDSN := fs.String("pg-dsn", "", "PostgreSQL 16 DSN")
	r1Rest := fs.String("replica1-rest", "", "Replica 1 public REST URL")
	r1Iss := fs.String("replica1-issuance", "", "Replica 1 token issuance URL")
	r1JWKS := fs.String("replica1-jwks", "", "Replica 1 JWKS/introspect URL")
	r2Rest := fs.String("replica2-rest", "", "Replica 2 public REST URL")
	r2Iss := fs.String("replica2-issuance", "", "Replica 2 token issuance URL")
	r2JWKS := fs.String("replica2-jwks", "", "Replica 2 JWKS/introspect URL")
	pkiDir := fs.String("pki-dir", "", "PKI directory")
	perCell := fs.Int("per-cell", 1000, "Observations per (class x path x load) cell")
	gitSHA := fs.String("git-sha", "", "Git SHA")
	binSHA := fs.String("kaname-binary-sha256", "", "Kaname binary SHA-256")
	reportPath := fs.String("report-path", "", "JSON report output path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pgDSN == "" || *r1Rest == "" || *r1Iss == "" || *r1JWKS == "" || *r2Rest == "" || *r2Iss == "" || *r2JWKS == "" || *pkiDir == "" || *perCell < 1 {
		return errors.New("both replicas, database, PKI and a positive sample count are required")
	}
	if *r1Rest == *r2Rest || *r1Iss == *r2Iss || *r1JWKS == *r2JWKS {
		return errors.New("the two Kaname processes must have independent endpoints")
	}
	report := e03MultiProcessReport{
		MeasuredAtUTC:      time.Now().UTC().Format(time.RFC3339),
		GitSHA:             *gitSHA,
		KanameBinarySHA256: *binSHA,
		ReplicaProcesses:   2,
		PerCellTarget:      *perCell,
		AcceptanceSeries:   *perCell >= 1000,
		StreamReceiver:     "test HTTP receiver using each Kaname process's live introspection",
	}
	defer func() {
		report.Verdict = "PASS"
		if runErr != nil {
			report.Verdict, report.Error = "FAIL", runErr.Error()
		} else if !report.AcceptanceSeries {
			report.Verdict = "SMOKE_PASS"
		}
		if *reportPath != "" {
			runErr = errors.Join(runErr, writeE03Report(*reportPath, report))
		}
	}()
	clients, err := buildOpsClients(*pkiDir)
	if err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, *pgDSN)
	if err != nil {
		return err
	}
	defer pool.Close()

	// Raise service-account credential ceiling temporarily if needed? Keep default 10 and use enough SAs!
	wfRepo := kanamepg.NewWorkloadFederationRepo(pool)

	ownerA, err := seedUser(ctx, pool, "e03a")
	if err != nil {
		return err
	}
	accA, prjA, err := seedAccountAndProject(ctx, pool, ownerA, "acc-e03-mp-a", "prj-e03-mp-a")
	if err != nil {
		return err
	}
	ownerB, err := seedUser(ctx, pool, "e03b")
	if err != nil {
		return err
	}
	accB, prjB, err := seedAccountAndProject(ctx, pool, ownerB, "acc-e03-mp-b", "prj-e03-mp-b")
	if err != nil {
		return err
	}

	replicas := []e03Replica{
		{name: "replica-1", rest: *r1Rest, issuance: *r1Iss, introspection: *r1JWKS},
		{name: "replica-2", rest: *r2Rest, issuance: *r2Iss, introspection: *r2JWKS},
	}
	for i := range replicas {
		replicas[i].stream, err = startStreamEdgeServer(clients, replicas[i].introspection, 200*time.Millisecond)
		if err != nil {
			return fmt.Errorf("start stream receiver for %s: %w", replicas[i].name, err)
		}
		defer replicas[i].stream.Close()
	}

	// Seed positive controls: sibling binding on SA ctrlA + separate SA on Account B.
	ctrlKey, err := generateEC256()
	if err != nil {
		return err
	}
	ctrlProvA, ctrlPolA, err := wfRepo.CreateIssuerWithPolicy(ctx,
		workloadfed.ExternalIssuer{
			ID: "wip_e03_ctrl_a", AccountID: string(accA), Name: "e03-ctrl-a",
			Issuer: "https://e03-ctrl-a.test", Profile: workloadfed.ProfileKubernetes,
			AssertionAudience: "https://kaname.local/r4/wip_e03_ctrl_a",
		},
		workloadfed.IssuerPolicy{
			TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
			AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		}, string(ownerA))
	if err != nil {
		return err
	}
	if _, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: ctrlProvA.ID, PolicyVersion: ctrlPolA.Version, ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{{KID: "ctrl-a-k1", Algorithm: "ES256", PublicKeyPEM: ctrlKey.pem}}, Actor: string(ownerA),
	}); err != nil {
		return err
	}
	ctrlSAA, err := seedServiceAccountWithProjectRead(ctx, pool, accA, prjA, "sa-e03-ctrl-a")
	if err != nil {
		return err
	}
	if _, err := wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID: domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient)), SvaID: ctrlSAA, CreatedByUserID: ownerA,
		Name: "ctrl-a-bind", DeclaredAudiences: []string{ownAudience}, ProviderID: ctrlProvA.ID, PolicyVersion: ctrlPolA.Version,
		PolicyDigest: ctrlPolA.Digest, Subject: "system:serviceaccount:e03:ctrl-a", Actor: string(ownerA),
	}); err != nil {
		return err
	}

	ctrlProvB, ctrlPolB, err := wfRepo.CreateIssuerWithPolicy(ctx,
		workloadfed.ExternalIssuer{
			ID: "wip_e03_ctrl_b", AccountID: string(accB), Name: "e03-ctrl-b",
			Issuer: "https://e03-ctrl-b.test", Profile: workloadfed.ProfileKubernetes,
			AssertionAudience: "https://kaname.local/r4/wip_e03_ctrl_b",
		},
		workloadfed.IssuerPolicy{
			TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
			AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		}, string(ownerB))
	if err != nil {
		return err
	}
	if _, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: ctrlProvB.ID, PolicyVersion: ctrlPolB.Version, ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{{KID: "ctrl-b-k1", Algorithm: "ES256", PublicKeyPEM: ctrlKey.pem}}, Actor: string(ownerB),
	}); err != nil {
		return err
	}
	ctrlSAB, err := seedServiceAccountWithProjectRead(ctx, pool, accB, prjB, "sa-e03-ctrl-b")
	if err != nil {
		return err
	}
	if _, err := wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID: domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient)), SvaID: ctrlSAB, CreatedByUserID: ownerB,
		Name: "ctrl-b-bind", DeclaredAudiences: []string{ownAudience}, ProviderID: ctrlProvB.ID, PolicyVersion: ctrlPolB.Version,
		PolicyDigest: ctrlPolB.Digest, Subject: "system:serviceaccount:e03:ctrl-b", Actor: string(ownerB),
	}); err != nil {
		return err
	}

	// Verify positive controls work across BOTH Replica 1 and Replica 2 before starting.
	ctrlJWTA, err := signWorkloadJWTFor(ctrlKey.priv, "ctrl-a-k1", ctrlProvA.Issuer, "system:serviceaccount:e03:ctrl-a", ctrlProvA.AssertionAudience, 45*time.Minute)
	if err != nil {
		return err
	}
	ctrlJWTB, err := signWorkloadJWTFor(ctrlKey.priv, "ctrl-b-k1", ctrlProvB.Issuer, "system:serviceaccount:e03:ctrl-b", ctrlProvB.AssertionAudience, 45*time.Minute)
	if err != nil {
		return err
	}
	controls := []e03Control{{assertion: ctrlJWTA, project: string(prjA)}, {assertion: ctrlJWTB, project: string(prjB)}}

	// Build batches of N independent revocation items per class & load.
	buildClassItems := func(className, loadTag string, n int) ([]revItem, error) {
		switch className {
		case "binding_revoke":
			kp, kerr := generateEC256()
			if kerr != nil {
				return nil, kerr
			}
			provID := fmt.Sprintf("wip_e03_br_%s", loadTag)
			prov, pol, perr := wfRepo.CreateIssuerWithPolicy(ctx,
				workloadfed.ExternalIssuer{
					ID: provID, AccountID: string(accA), Name: "e03-br-" + loadTag,
					Issuer: "https://e03-br-" + loadTag + ".test", Profile: workloadfed.ProfileKubernetes,
					AssertionAudience: "https://kaname.local/r4/" + provID,
				},
				workloadfed.IssuerPolicy{
					TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
					AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
				}, string(ownerA))
			if perr != nil {
				return nil, perr
			}
			if _, perr := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
				ProviderID: prov.ID, PolicyVersion: pol.Version, ExpectedGeneration: 0,
				Keys: []workloadfed.IssuerKey{{KID: "br-k1", Algorithm: "ES256", PublicKeyPEM: kp.pem}}, Actor: string(ownerA),
			}); perr != nil {
				return nil, perr
			}
			// Pool of enough SAs so each SA holds <= 5 credentials (well under default ceiling 10).
			saCount := max((n+4)/5, 1)
			saPool := make([]domain.ServiceAccountID, saCount)
			for s := 0; s < saCount; s++ {
				id, serr := seedServiceAccountWithProjectRead(ctx, pool, accA, prjA, fmt.Sprintf("sa-br-%s-%03d", loadTag, s))
				if serr != nil {
					return nil, serr
				}
				saPool[s] = id
			}
			items := make([]revItem, n)
			for i := 0; i < n; i++ {
				saID := saPool[i%saCount]
				credID := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
				sub := fmt.Sprintf("system:serviceaccount:e03:br-%s-%04d", loadTag, i)
				if _, berr := wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
					CredentialID: credID, SvaID: saID, CreatedByUserID: ownerA,
					Name: fmt.Sprintf("br-%s-%04d", loadTag, i), DeclaredAudiences: []string{ownAudience},
					ProviderID: prov.ID, PolicyVersion: pol.Version, PolicyDigest: pol.Digest,
					Subject: sub, Actor: string(ownerA),
				}); berr != nil {
					return nil, berr
				}
				jwtStr, jerr := signWorkloadJWTFor(kp.priv, "br-k1", prov.Issuer, sub, prov.AssertionAudience, 25*time.Minute)
				if jerr != nil {
					return nil, jerr
				}
				items[i] = revItem{
					subjectJWT: jwtStr,
					kind:       workloadfed.InvalidationBindingRevoked,
					objectID:   string(credID),
					revokeFn: func(rctx context.Context) error {
						_, rerr := wfRepo.RevokeProviderRefBinding(rctx, saID, credID, string(ownerA), time.Hour)
						return rerr
					},
				}
			}
			return items, nil

		case "key_revoke":
			const keysPerProvider = 25 // <= workloadfed.MaxKeysPerSnapshot (32)
			numProviders := max((n+keysPerProvider-1)/keysPerProvider, 1)
			saCount := max((n+4)/5, 1)
			saPool := make([]domain.ServiceAccountID, saCount)
			for s := 0; s < saCount; s++ {
				id, serr := seedServiceAccountWithProjectRead(ctx, pool, accA, prjA, fmt.Sprintf("sa-kr-%s-%03d", loadTag, s))
				if serr != nil {
					return nil, serr
				}
				saPool[s] = id
			}
			items := make([]revItem, 0, n)
			for p := 0; p < numProviders && len(items) < n; p++ {
				batchK := min(keysPerProvider, n-len(items))
				provID := fmt.Sprintf("wip_e03_kr_%s_%02d", loadTag, p)
				prov, pol, perr := wfRepo.CreateIssuerWithPolicy(ctx,
					workloadfed.ExternalIssuer{
						ID: provID, AccountID: string(accA), Name: fmt.Sprintf("e03-kr-%s-%02d", loadTag, p),
						Issuer: fmt.Sprintf("https://e03-kr-%s-%02d.test", loadTag, p), Profile: workloadfed.ProfileKubernetes,
						AssertionAudience: "https://kaname.local/r4/" + provID,
					},
					workloadfed.IssuerPolicy{
						TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
						AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
					}, string(ownerA))
				if perr != nil {
					return nil, perr
				}
				kps := make([]ecKeyPair, batchK)
				pubKeys := make([]workloadfed.IssuerKey, batchK)
				for j := 0; j < batchK; j++ {
					kp, kerr := generateEC256()
					if kerr != nil {
						return nil, kerr
					}
					kps[j] = kp
					pubKeys[j] = workloadfed.IssuerKey{
						KID:          fmt.Sprintf("kr-%02d-%02d", p, j),
						Algorithm:    "ES256",
						PublicKeyPEM: kp.pem,
					}
				}
				snap, serr := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
					ProviderID: prov.ID, PolicyVersion: pol.Version, ExpectedGeneration: 0,
					Keys: pubKeys, Actor: string(ownerA),
				})
				if serr != nil {
					return nil, serr
				}
				keyIDByKID := make(map[string]string, len(snap.Keys))
				for _, sk := range snap.Keys {
					keyIDByKID[sk.KID] = sk.ID
				}
				for j := 0; j < batchK; j++ {
					idx := len(items)
					saID := saPool[idx%saCount]
					credID := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
					kid := pubKeys[j].KID
					keyID := keyIDByKID[kid]
					sub := fmt.Sprintf("system:serviceaccount:e03:kr-%s-%04d", loadTag, idx)
					if _, berr := wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
						CredentialID: credID, SvaID: saID, CreatedByUserID: ownerA,
						Name: fmt.Sprintf("kr-%s-%04d", loadTag, idx), DeclaredAudiences: []string{ownAudience},
						ProviderID: prov.ID, PolicyVersion: pol.Version, PolicyDigest: pol.Digest,
						Subject: sub, Actor: string(ownerA),
					}); berr != nil {
						return nil, berr
					}
					jwtStr, jerr := signWorkloadJWTFor(kps[j].priv, kid, prov.Issuer, sub, prov.AssertionAudience, 25*time.Minute)
					if jerr != nil {
						return nil, jerr
					}
					pID := prov.ID
					items = append(items, revItem{
						subjectJWT: jwtStr,
						kind:       workloadfed.InvalidationKeyRevoked,
						objectID:   keyID,
						revokeFn: func(rctx context.Context) error {
							_, rerr := wfRepo.RevokeIssuerKey(rctx, "wkr_"+strings.TrimPrefix(ids.NewID("wkr"), "wkr"), pID, keyID, "e03_key_revoke", string(ownerA), 24*time.Hour)
							return rerr
						},
					})
				}
			}
			return items, nil

		case "sa_disable":
			kp, kerr := generateEC256()
			if kerr != nil {
				return nil, kerr
			}
			provID := fmt.Sprintf("wip_e03_sd_%s", loadTag)
			prov, pol, perr := wfRepo.CreateIssuerWithPolicy(ctx,
				workloadfed.ExternalIssuer{
					ID: provID, AccountID: string(accA), Name: "e03-sd-" + loadTag,
					Issuer: "https://e03-sd-" + loadTag + ".test", Profile: workloadfed.ProfileKubernetes,
					AssertionAudience: "https://kaname.local/r4/" + provID,
				},
				workloadfed.IssuerPolicy{
					TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
					AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
				}, string(ownerA))
			if perr != nil {
				return nil, perr
			}
			if _, perr := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
				ProviderID: prov.ID, PolicyVersion: pol.Version, ExpectedGeneration: 0,
				Keys: []workloadfed.IssuerKey{{KID: "sd-k1", Algorithm: "ES256", PublicKeyPEM: kp.pem}}, Actor: string(ownerA),
			}); perr != nil {
				return nil, perr
			}
			items := make([]revItem, n)
			for i := 0; i < n; i++ {
				saID, serr := seedServiceAccountWithProjectRead(ctx, pool, accA, prjA, fmt.Sprintf("sa-sd-%s-%04d", loadTag, i))
				if serr != nil {
					return nil, serr
				}
				credID := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
				sub := fmt.Sprintf("system:serviceaccount:e03:sd-%s-%04d", loadTag, i)
				if _, berr := wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
					CredentialID: credID, SvaID: saID, CreatedByUserID: ownerA,
					Name: fmt.Sprintf("sd-%s-%04d", loadTag, i), DeclaredAudiences: []string{ownAudience},
					ProviderID: prov.ID, PolicyVersion: pol.Version, PolicyDigest: pol.Digest,
					Subject: sub, Actor: string(ownerA),
				}); berr != nil {
					return nil, berr
				}
				jwtStr, jerr := signWorkloadJWTFor(kp.priv, "sd-k1", prov.Issuer, sub, prov.AssertionAudience, 25*time.Minute)
				if jerr != nil {
					return nil, jerr
				}
				targetSA := saID
				items[i] = revItem{
					subjectJWT: jwtStr,
					kind:       workloadfed.InvalidationSADisabled,
					objectID:   string(targetSA),
					revokeFn: func(rctx context.Context) error {
						_, uerr := pool.Exec(rctx, `UPDATE kaname.service_accounts SET enabled = false WHERE id = $1`, string(targetSA))
						return uerr
					},
				}
			}
			return items, nil
		case "provider_disable", "snapshot_expiry":
			return seedE03IndependentProviders(ctx, pool, wfRepo, ownerA, accA, prjA, className, loadTag, n)
		default:
			return nil, fmt.Errorf("unknown class %s", className)
		}
	}

	for _, load := range []struct {
		name        string
		concurrency int
	}{{"normal", 16}, {"peak", 32}} {
		for _, class := range []string{"binding_revoke", "key_revoke", "sa_disable", "provider_disable", "snapshot_expiry"} {
			log.Printf("[e03-multiprocess] seeding %d independent items for %s/%s", *perCell, class, load.name)
			items, err := buildClassItems(class, load.name, *perCell)
			if err != nil {
				return fmt.Errorf("build items (%s/%s): %w", class, load.name, err)
			}
			if err := runE03Series(ctx, pool, clients, replicas, controls, items, string(prjA), class, load.name, load.concurrency, &report); err != nil {
				return err
			}
		}
	}

	missedItems, err := buildClassItems("binding_revoke", "fi1", 1)
	if err != nil {
		return err
	}
	if err := verifyE03Faults(ctx, pool, clients, replicas, controls, missedItems[0], &report); err != nil {
		return err
	}
	report.PositiveControlsOK = true
	log.Printf("[e03-multiprocess] completed %d cells, %d confirmed observations, 0 transport errors, smoke=%v", len(report.Cells), report.TotalObservations, !report.AcceptanceSeries)
	return nil
}

// ── Subcommand 2: replica-rotation (real PG 16 Primary + Lagging Standby) ───

type replicaRotationReport struct {
	ActiveK1AllowedAfterRoutineExit bool   `json:"active_k1_allowed_after_routine_exit"`
	MeasuredAtUTC                   string `json:"measured_at_utc"`
	GitSHA                          string `json:"git_sha"`
	KanameBinarySHA256              string `json:"kaname_binary_sha256"`
	PrimaryInRecovery               bool   `json:"primary_in_recovery"`
	StandbyInRecovery               bool   `json:"standby_in_recovery"`
	StandbyLagVerifiedGen1          bool   `json:"standby_lag_verified_during_k1_plus_k2"`
	K1AndK2AcceptedDuringLag        bool   `json:"k1_and_k2_accepted_across_both_instances_during_lag"`
	StandbyCaughtUpGen2             bool   `json:"standby_caught_up_to_k1_plus_k2"`
	StandbyLagVerifiedDuringBan     bool   `json:"standby_lag_verified_during_k1_emergency_ban"`
	K1DeniedDuringStandbyLag        bool   `json:"k1_denied_across_both_instances_while_standby_lagging"`
	K2AllowedDuringStandbyLag       bool   `json:"k2_allowed_across_both_instances_while_standby_lagging"`
	StandbyCaughtUpGen3AndBan       bool   `json:"standby_caught_up_to_k2_and_ban"`
	Verdict                         string `json:"verdict"`
}

func runReplicaRotation(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("replica-rotation", flag.ContinueOnError)
	primaryDSN := fs.String("primary-dsn", "", "PG 16 Primary DSN")
	standbyDSN := fs.String("standby-dsn", "", "PG 16 Streaming Standby DSN")
	r1Rest := fs.String("replica1-rest", "", "Replica 1 REST URL")
	r1Iss := fs.String("replica1-issuance", "", "Replica 1 issuance URL")
	r1JWKS := fs.String("replica1-jwks", "", "Replica 1 introspect URL")
	r2Rest := fs.String("replica2-rest", "", "Replica 2 REST URL")
	r2Iss := fs.String("replica2-issuance", "", "Replica 2 issuance URL")
	r2JWKS := fs.String("replica2-jwks", "", "Replica 2 JWKS/introspect URL")
	pkiDir := fs.String("pki-dir", "", "PKI directory")
	gitSHA := fs.String("git-sha", "", "Git SHA")
	binSHA := fs.String("kaname-binary-sha256", "", "Kaname binary SHA-256")
	reportPath := fs.String("report-path", "", "JSON report output path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	clients, err := buildOpsClients(*pkiDir)
	if err != nil {
		return err
	}
	primaryPool, err := pgxpool.New(ctx, *primaryDSN)
	if err != nil {
		return err
	}
	defer primaryPool.Close()
	standbyPool, err := pgxpool.New(ctx, *standbyDSN)
	if err != nil {
		return err
	}
	defer standbyPool.Close()

	var primRec, stbyRec bool
	if err := primaryPool.QueryRow(ctx, `SELECT pg_is_in_recovery()`).Scan(&primRec); err != nil {
		return err
	}
	if err := standbyPool.QueryRow(ctx, `SELECT pg_is_in_recovery()`).Scan(&stbyRec); err != nil {
		return err
	}
	if primRec || !stbyRec {
		return fmt.Errorf("expected primary_in_recovery=false & standby_in_recovery=true, got primary=%v standby=%v", primRec, stbyRec)
	}

	wfRepo := kanamepg.NewWorkloadFederationRepo(primaryPool)
	owner, err := seedUser(ctx, primaryPool, "reprot")
	if err != nil {
		return err
	}
	acc, prj, err := seedAccountAndProject(ctx, primaryPool, owner, "acc-reprot", "prj-reprot")
	if err != nil {
		return err
	}
	saID, err := seedServiceAccountWithProjectRead(ctx, primaryPool, acc, prj, "sa-reprot")
	if err != nil {
		return err
	}

	k1, err := generateEC256()
	if err != nil {
		return err
	}
	k2, err := generateEC256()
	if err != nil {
		return err
	}
	prov, pol, err := wfRepo.CreateIssuerWithPolicy(ctx,
		workloadfed.ExternalIssuer{
			ID: "wip_reprot_lag", AccountID: string(acc), Name: "reprot-k8s",
			Issuer: "https://reprot-k8s.test", Profile: workloadfed.ProfileKubernetes,
			AssertionAudience: "https://kaname.local/r4/wip_reprot_lag",
		},
		workloadfed.IssuerPolicy{
			TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
			AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		}, string(owner))
	if err != nil {
		return err
	}
	snap1, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: prov.ID, PolicyVersion: pol.Version, ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{{KID: "rot-k1", Algorithm: "ES256", PublicKeyPEM: k1.pem}}, Actor: string(owner),
	})
	if err != nil {
		return err
	}
	k1DBID := snap1.Keys[0].ID

	if _, err := wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID: domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient)), SvaID: saID, CreatedByUserID: owner,
		Name: "reprot-bind", DeclaredAudiences: []string{ownAudience},
		ProviderID: prov.ID, PolicyVersion: pol.Version, PolicyDigest: pol.Digest,
		Subject: "system:serviceaccount:reprot:app", Actor: string(owner),
	}); err != nil {
		return err
	}

	waitStandbyGen := func(wantGen int64) error {
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			var g int64
			if qerr := standbyPool.QueryRow(ctx,
				`SELECT COALESCE(max(generation), 0) FROM kaname.external_issuer_keyset_snapshots WHERE provider_id = $1`, prov.ID).Scan(&g); qerr == nil && g >= wantGen {
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
		return fmt.Errorf("standby did not reach generation %d within 15s", wantGen)
	}
	if err := waitStandbyGen(1); err != nil {
		return err
	}

	jwtK1, err := signWorkloadJWT(k1.priv, "rot-k1", prov.Issuer, "system:serviceaccount:reprot:app", prov.AssertionAudience)
	if err != nil {
		return err
	}
	jwtK2, err := signWorkloadJWT(k2.priv, "rot-k2", prov.Issuer, "system:serviceaccount:reprot:app", prov.AssertionAudience)
	if err != nil {
		return err
	}

	// Baseline: K1 succeeds on both Kaname processes.
	c1, tokK1Active, _, err := clients.exchangeToken(ctx, *r1Iss, jwtK1)
	if err != nil || c1 != http.StatusOK {
		return fmt.Errorf("baseline K1 on replica-1 failed: code=%d err=%v", c1, err)
	}
	c2, _, _, err := clients.exchangeToken(ctx, *r2Iss, jwtK1)
	if err != nil || c2 != http.StatusOK {
		return fmt.Errorf("baseline K1 on replica-2 failed: code=%d err=%v", c2, err)
	}

	// Stage 1: PAUSE WAL replay on Standby, publish K1+K2 (gen 2) on Primary!
	if _, err := standbyPool.Exec(ctx, `SELECT pg_wal_replay_pause()`); err != nil {
		return fmt.Errorf("pg_wal_replay_pause stage 1: %w", err)
	}
	defer func() { _, _ = standbyPool.Exec(context.Background(), `SELECT pg_wal_replay_resume()`) }()

	if _, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: prov.ID, PolicyVersion: pol.Version, ExpectedGeneration: 1,
		Keys: []workloadfed.IssuerKey{
			{KID: "rot-k1", Algorithm: "ES256", PublicKeyPEM: k1.pem},
			{KID: "rot-k2", Algorithm: "ES256", PublicKeyPEM: k2.pem},
		}, Actor: string(owner),
	}); err != nil {
		return err
	}

	var stbyGenDuringStage1 int64
	if err := standbyPool.QueryRow(ctx,
		`SELECT COALESCE(max(generation), 0) FROM kaname.external_issuer_keyset_snapshots WHERE provider_id = $1`, prov.ID).Scan(&stbyGenDuringStage1); err != nil {
		return err
	}
	if stbyGenDuringStage1 != 1 {
		return fmt.Errorf("expected lagging standby to still observe generation=1, got %d", stbyGenDuringStage1)
	}

	// Both K1 AND K2 MUST work on BOTH Kaname instances even while standby lags at gen 1!
	for _, issURL := range []string{*r1Iss, *r2Iss} {
		if sc, _, _, e := clients.exchangeToken(ctx, issURL, jwtK1); e != nil || sc != http.StatusOK {
			return fmt.Errorf("K1 during lagging K1+K2 on %s failed: code=%d err=%v", issURL, sc, e)
		}
		if sc, _, _, e := clients.exchangeToken(ctx, issURL, jwtK2); e != nil || sc != http.StatusOK {
			return fmt.Errorf("K2 during lagging K1+K2 on %s failed: code=%d err=%v", issURL, sc, e)
		}
	}

	// Resume standby and confirm catch-up to gen 2.
	if _, err := standbyPool.Exec(ctx, `SELECT pg_wal_replay_resume()`); err != nil {
		return err
	}
	if err := waitStandbyGen(2); err != nil {
		return err
	}

	// Stage 2: PAUSE WAL replay on Standby again (still holding gen 2 K1+K2 and 0 revoked keys!),
	// publish K2-only (gen 3) on Primary before the separate emergency ban.
	if _, err := standbyPool.Exec(ctx, `SELECT pg_wal_replay_pause()`); err != nil {
		return fmt.Errorf("pg_wal_replay_pause stage 2: %w", err)
	}
	if _, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: prov.ID, PolicyVersion: pol.Version, ExpectedGeneration: 2,
		Keys: []workloadfed.IssuerKey{{KID: "rot-k2", Algorithm: "ES256", PublicKeyPEM: k2.pem}}, Actor: string(owner),
	}); err != nil {
		return err
	}
	replicas := []e03Replica{
		{name: "replica-1", rest: *r1Rest, issuance: *r1Iss, introspection: *r1JWKS},
		{name: "replica-2", rest: *r2Rest, issuance: *r2Iss, introspection: *r2JWKS},
	}
	for _, replica := range replicas {
		probes := clients.e03Probes(replica, string(prj), tokK1Active, jwtK1)
		if allowed, err := probeE03(ctx, probes[e03Exchange]); err != nil || allowed {
			return fmt.Errorf("%s routine removal of K1 must stop new exchange: allow=%v err=%v", replica.name, allowed, err)
		}
		for _, path := range []int{e03Direct, e03Introspect} {
			if allowed, err := probeE03(ctx, probes[path]); err != nil || !allowed {
				return fmt.Errorf("%s routine removal must leave previously issued K1 active on %s: allow=%v err=%v", replica.name, e03Paths[path], allowed, err)
			}
		}
	}
	revokeStart := time.Now()
	if _, err := wfRepo.RevokeIssuerKey(ctx, "wkr_"+strings.TrimPrefix(ids.NewID("wkr"), "wkr"), prov.ID, k1DBID, "compromised_k1", string(owner), 24*time.Hour); err != nil {
		return err
	}

	revocation := commitEvidence{Earliest: revokeStart, Latest: time.Now()}

	// Confirm standby is genuinely lagging (still sees gen=2 and 0 revoked keys).
	var stbyGenDuringBan, stbyRevCnt int64
	if err := standbyPool.QueryRow(ctx,
		`SELECT COALESCE(max(generation), 0) FROM kaname.external_issuer_keyset_snapshots WHERE provider_id = $1`, prov.ID).Scan(&stbyGenDuringBan); err != nil {
		return err
	}
	if err := standbyPool.QueryRow(ctx,
		`SELECT count(*) FROM kaname.external_issuer_key_revocations WHERE provider_id = $1`, prov.ID).Scan(&stbyRevCnt); err != nil {
		return err
	}
	if stbyGenDuringBan != 2 || stbyRevCnt != 0 {
		return fmt.Errorf("expected lagging standby gen=2 revoked=0, got gen=%d revoked=%d", stbyGenDuringBan, stbyRevCnt)
	}

	// CRITICAL SECURITY PROOF: While standby lags with K1 still un-revoked, BOTH Kaname instances
	// MUST immediately reject K1 (fresh exchange, active Project.Get, AND /internal/tokens/introspect),
	// while K2 succeeds cleanly on BOTH instances!
	for _, issURL := range []string{*r1Iss, *r2Iss} {
		if sc, _, _, e := clients.exchangeToken(ctx, issURL, jwtK1); e != nil || (sc != http.StatusBadRequest && sc != http.StatusUnauthorized) {
			return fmt.Errorf("banned K1 exchange on %s during standby lag MUST fail, got code=%d err=%v", issURL, sc, e)
		}
		sc2, tokK2, _, e2 := clients.exchangeToken(ctx, issURL, jwtK2)
		if e2 != nil || sc2 != http.StatusOK || tokK2 == "" {
			return fmt.Errorf("active K2 exchange on %s during standby lag failed: code=%d err=%v", issURL, sc2, e2)
		}
		if gp, gerr := clients.projectGet(ctx, *r2Rest, tokK2, string(prj)); gerr != nil || gp != http.StatusOK {
			return fmt.Errorf("active K2 Project.Get failed: code=%d err=%v", gp, gerr)
		}
	}
	// The just-warmed positive decisions must converge on both listeners.
	for _, replica := range replicas {
		probes := clients.e03Probes(replica, string(prj), tokK1Active, jwtK1)
		for _, path := range []int{e03Direct, e03Introspect} {
			var obs e03Observation
			observeE03(ctx, revocation, &obs, probes[path])
			if obs.ConfirmedAt == nil || obs.ConfirmedAt.Sub(revokeStart) > e03SLALimit || obs.TransportErrors != 0 {
				return fmt.Errorf("%s active K1 ban did not converge on %s: %s (%d probe errors)", replica.name, e03Paths[path], obs.Error, obs.TransportErrors)
			}
		}
	}

	// Resume standby WAL replay and confirm full catch-up (gen=3 & revoked_keys=1).
	if _, err := standbyPool.Exec(ctx, `SELECT pg_wal_replay_resume()`); err != nil {
		return err
	}
	if err := waitStandbyGen(3); err != nil {
		return err
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if err := standbyPool.QueryRow(ctx,
			`SELECT count(*) FROM kaname.external_issuer_key_revocations WHERE provider_id = $1`, prov.ID).Scan(&stbyRevCnt); err == nil && stbyRevCnt == 1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if stbyRevCnt != 1 {
		return fmt.Errorf("standby did not catch up to revoked_keys=1, got %d", stbyRevCnt)
	}

	rep := replicaRotationReport{
		ActiveK1AllowedAfterRoutineExit: true,
		MeasuredAtUTC:                   time.Now().UTC().Format(time.RFC3339),
		GitSHA:                          *gitSHA,
		KanameBinarySHA256:              *binSHA,
		PrimaryInRecovery:               primRec,
		StandbyInRecovery:               stbyRec,
		StandbyLagVerifiedGen1:          true,
		K1AndK2AcceptedDuringLag:        true,
		StandbyCaughtUpGen2:             true,
		StandbyLagVerifiedDuringBan:     true,
		K1DeniedDuringStandbyLag:        true,
		K2AllowedDuringStandbyLag:       true,
		StandbyCaughtUpGen3AndBan:       true,
		Verdict:                         "PASS",
	}
	if *reportPath != "" {
		raw, merr := json.MarshalIndent(rep, "", "  ")
		if merr != nil {
			return merr
		}
		if werr := os.WriteFile(*reportPath, raw, 0o600); werr != nil { // #nosec G304,G703 -- путь отчёта задан флагом --report-path
			return werr
		}
	}
	log.Printf("PASS replica-rotation: lagging PG16 standby verified for K1->K1+K2->K2 + emergency RevokeKey(K1)")
	return nil
}

// ── Subcommands 3-6: Real external PG 16 PITR DR (T1 earlier point & T2) ────

type drStateFile struct {
	AccessTokens    drAccessTokens     `json:"access_tokens"`
	PreRevokeAccess []drAccessEvidence `json:"pre_revoke_access"`
	T2Access        []drAccessEvidence `json:"restored_t2_access"`
	OwnerID         string             `json:"owner_id"`
	AccountID       string             `json:"account_id"`
	ProjectID       string             `json:"project_id"`
	SAID            string             `json:"sa_id"`
	ProviderAID     string             `json:"provider_a_id"`
	ProviderAAud    string             `json:"provider_a_aud"`
	ProviderAIssuer string             `json:"provider_a_issuer"`
	ProviderBID     string             `json:"provider_b_id"`
	ProviderBAud    string             `json:"provider_b_aud"`
	K1DBID          string             `json:"k1_db_id"`
	K1PrivPEM       string             `json:"k1_priv_pem"`
	K1PubPEM        string             `json:"k1_pub_pem"`
	K2PrivPEM       string             `json:"k2_priv_pem"`
	K2PubPEM        string             `json:"k2_pub_pem"`
	CredKeepID      string             `json:"cred_keep_id"`
	CredRevokeID    string             `json:"cred_revoke_id"`
	SubjectKeep     string             `json:"subject_keep"`
	SubjectRevoke   string             `json:"subject_revoke"`
	AuditEventID    string             `json:"audit_event_id"`
	AuditReceiptID  string             `json:"audit_receipt_id"`
	AuditChecksum   string             `json:"audit_checksum"`
	T1Reconciled    bool               `json:"t1_reconciled"`
}

func marshalECPrivPEM(priv *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), nil
}

func parseECPrivPEM(raw string) (*ecdsa.PrivateKey, error) {
	blk, _ := pem.Decode([]byte(raw))
	if blk == nil {
		return nil, errors.New("invalid EC private key PEM")
	}
	return x509.ParseECPrivateKey(blk.Bytes)
}

func runDRPITRSeed(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dr-pitr-seed", flag.ContinueOnError)
	pgDSN := fs.String("pg-dsn", "", "Primary PG DSN")
	stateFile := fs.String("state-file", "", "DR state JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, *pgDSN)
	if err != nil {
		return err
	}
	defer pool.Close()

	wfRepo := kanamepg.NewWorkloadFederationRepo(pool)
	owner, err := seedUser(ctx, pool, "drpitr")
	if err != nil {
		return err
	}
	acc, prj, err := seedAccountAndProject(ctx, pool, owner, "acc-dr-pitr", "prj-dr-pitr")
	if err != nil {
		return err
	}
	saID, err := seedServiceAccountWithProjectRead(ctx, pool, acc, prj, "sa-dr-pitr")
	if err != nil {
		return err
	}

	k1, err := generateEC256()
	if err != nil {
		return err
	}
	k2, err := generateEC256()
	if err != nil {
		return err
	}
	k1PrivPEM, err := marshalECPrivPEM(k1.priv)
	if err != nil {
		return err
	}
	k2PrivPEM, err := marshalECPrivPEM(k2.priv)
	if err != nil {
		return err
	}

	provA, polA, err := wfRepo.CreateIssuerWithPolicy(ctx,
		workloadfed.ExternalIssuer{
			ID: "wip_dr_pitr_a", AccountID: string(acc), Name: "dr-pitr-a",
			Issuer: "https://dr-pitr-a.test", Profile: workloadfed.ProfileKubernetes,
			AssertionAudience: "https://kaname.local/r4/wip_dr_pitr_a",
		},
		workloadfed.IssuerPolicy{
			TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
			AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		}, string(owner))
	if err != nil {
		return err
	}
	snap, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: provA.ID, PolicyVersion: polA.Version, ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{
			{KID: "dr-k1", Algorithm: "ES256", PublicKeyPEM: k1.pem},
			{KID: "dr-k2", Algorithm: "ES256", PublicKeyPEM: k2.pem},
		}, Actor: string(owner),
	})
	if err != nil {
		return err
	}
	var k1DBID string
	for _, sk := range snap.Keys {
		if sk.KID == "dr-k1" {
			k1DBID = sk.ID
		}
	}
	credKeep := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
	credRevoke := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
	if _, err := wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID: credKeep, SvaID: saID, CreatedByUserID: owner,
		Name: "dr-keep", DeclaredAudiences: []string{ownAudience},
		ProviderID: provA.ID, PolicyVersion: polA.Version, PolicyDigest: polA.Digest,
		Subject: "system:serviceaccount:dr:keep", Actor: string(owner),
	}); err != nil {
		return err
	}
	if _, err := wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID: credRevoke, SvaID: saID, CreatedByUserID: owner,
		Name: "dr-revoke", DeclaredAudiences: []string{ownAudience},
		ProviderID: provA.ID, PolicyVersion: polA.Version, PolicyDigest: polA.Digest,
		Subject: "system:serviceaccount:dr:revoke", Actor: string(owner),
	}); err != nil {
		return err
	}

	st := drStateFile{
		OwnerID:         string(owner),
		AccountID:       string(acc),
		ProjectID:       string(prj),
		SAID:            string(saID),
		ProviderAID:     provA.ID,
		ProviderAAud:    provA.AssertionAudience,
		ProviderAIssuer: provA.Issuer,
		K1DBID:          k1DBID,
		K1PrivPEM:       k1PrivPEM,
		K1PubPEM:        k1.pem,
		K2PrivPEM:       k2PrivPEM,
		K2PubPEM:        k2.pem,
		CredKeepID:      string(credKeep),
		CredRevokeID:    string(credRevoke),
		SubjectKeep:     "system:serviceaccount:dr:keep",
		SubjectRevoke:   "system:serviceaccount:dr:revoke",
	}
	return saveDRState(*stateFile, st)
}

func runDRPITRPostT1(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dr-pitr-post-t1", flag.ContinueOnError)
	pgDSN := fs.String("pg-dsn", "", "Primary PG DSN")
	iss := fs.String("issuance-url", "", "Source Kaname token issuance URL")
	rest := fs.String("rest-url", "", "Source Kaname REST URL")
	intro := fs.String("introspection-url", "", "Source Kaname introspection listener URL")
	pkiDir := fs.String("pki-dir", "", "PKI directory")
	stateFile := fs.String("state-file", "", "DR state JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	raw, err := os.ReadFile(*stateFile) // #nosec G304,G703 -- тестовый файл состояния DR
	if err != nil {
		return err
	}
	var st drStateFile
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	if *iss == "" || *rest == "" || *intro == "" || *pkiDir == "" {
		return errors.New("source issuance, REST, introspection and PKI are required for pre-revoke access evidence")
	}
	clients, err := buildOpsClients(*pkiDir)
	if err != nil {
		return err
	}
	source := e03Replica{name: "pre-revoke source", issuance: *iss, rest: *rest, introspection: *intro}
	if err := captureDRAccess(ctx, clients, source, &st); err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, *pgDSN)
	if err != nil {
		return err
	}
	defer pool.Close()

	wfRepo := kanamepg.NewWorkloadFederationRepo(pool)

	// 1. Create Provider B AFTER T1 (so T1 restore will NOT have Provider B).
	provB, _, err := wfRepo.CreateIssuerWithPolicy(ctx,
		workloadfed.ExternalIssuer{
			ID: "wip_dr_pitr_b", AccountID: st.AccountID, Name: "dr-pitr-b",
			Issuer: "https://dr-pitr-b.test", Profile: workloadfed.ProfileKubernetes,
			AssertionAudience: "https://kaname.local/r4/wip_dr_pitr_b",
		},
		workloadfed.IssuerPolicy{
			TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
			AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		}, st.OwnerID)
	if err != nil {
		return err
	}
	st.ProviderBID = provB.ID
	st.ProviderBAud = provB.AssertionAudience

	// 2. Execute emergency RevokeKey(K1) AND RevokeProviderRefBinding(CredRevokeID) AFTER T1!
	if _, err := wfRepo.RevokeIssuerKey(ctx, "wkr_"+strings.TrimPrefix(ids.NewID("wkr"), "wkr"), st.ProviderAID, st.K1DBID, "dr_emergency_k1", st.OwnerID, 24*time.Hour); err != nil {
		return err
	}
	if _, err := wfRepo.RevokeProviderRefBinding(ctx, domain.ServiceAccountID(st.SAID), domain.SAOAuthClientID(st.CredRevokeID), st.OwnerID, 24*time.Hour); err != nil {
		return err
	}

	// 3. Persist one durable SIEM audit receipt into audit_outbox_sink_deliveries AFTER T1!
	var evtID, evType, tenantID string
	var createdAt time.Time
	var payloadRaw []byte
	if err := pool.QueryRow(ctx, `
SELECT id, event_type, COALESCE(tenant_account_id, ''), event_payload, created_at
  FROM kaname.audit_outbox
 ORDER BY created_at DESC LIMIT 1`).Scan(&evtID, &evType, &tenantID, &payloadRaw, &createdAt); err != nil {
		return err
	}
	var payload map[string]any
	_ = json.Unmarshal(payloadRaw, &payload)
	csum, err := auditdelivery.ComputeEventChecksumSHA256(auditdelivery.Record{
		EventID: evtID, EventType: evType, TenantAccountID: tenantID, CreatedAt: createdAt, Payload: payload,
	})
	if err != nil {
		return err
	}
	pgStore := auditdelivery.NewPGOutboxStore(pool)
	rcptID := "dr-siem-rcpt-000001"
	if err := pgStore.MarkDelivered(ctx, map[string]auditdelivery.DeliveryReceipt{
		evtID: {
			Sink:           auditdelivery.DefaultSIEMSinkName,
			Stream:         "kaname-iam-audit-v1",
			ReceiptID:      rcptID,
			ChecksumSHA256: csum,
			AcknowledgedAt: time.Now().UTC(),
		},
	}); err != nil {
		return err
	}
	st.AuditEventID = evtID
	st.AuditReceiptID = rcptID
	st.AuditChecksum = csum

	return saveDRState(*stateFile, st)
}

func runDRPITRCheckT2(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dr-pitr-check-t2", flag.ContinueOnError)
	pgDSN := fs.String("pg-dsn", "", "Restored T2 PG DSN")
	issURL := fs.String("issuance-url", "", "Kaname issuance URL against T2")
	rest := fs.String("rest-url", "", "Restored T2 Kaname REST URL")
	intro := fs.String("introspection-url", "", "Restored T2 Kaname introspection listener URL")
	pkiDir := fs.String("pki-dir", "", "PKI dir")
	stateFile := fs.String("state-file", "", "DR state JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	raw, err := os.ReadFile(*stateFile) // #nosec G304,G703 -- тестовый файл состояния DR
	if err != nil {
		return err
	}
	var st drStateFile
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	clients, err := buildOpsClients(*pkiDir)
	if err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, *pgDSN)
	if err != nil {
		return err
	}
	defer pool.Close()

	// Verify T2 physical PITR restore preserved K1 ban, subject fence, Provider B, AND durable SIEM receipt!
	var revKeyCnt, fenceCnt, provBCnt, rcptCnt int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM kaname.external_issuer_key_revocations WHERE provider_id = $1 AND key_id = $2`, st.ProviderAID, st.K1DBID).Scan(&revKeyCnt); err != nil {
		return err
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM kaname.federation_subject_fences WHERE provider_id = $1 AND subject = $2`, st.ProviderAID, st.SubjectRevoke).Scan(&fenceCnt); err != nil {
		return err
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM kaname.external_issuers WHERE id = $1`, st.ProviderBID).Scan(&provBCnt); err != nil {
		return err
	}
	if err := pool.QueryRow(ctx, `
SELECT count(*) FROM kaname.audit_outbox_sink_deliveries
 WHERE sink_name = $1 AND event_id = $2 AND status = 'sent'
   AND receipt_id = $3 AND receipt_stream = 'kaname-iam-audit-v1' AND receipt_checksum = $4`,
		auditdelivery.DefaultSIEMSinkName, st.AuditEventID, st.AuditReceiptID, st.AuditChecksum).Scan(&rcptCnt); err != nil {
		return err
	}
	if revKeyCnt != 1 || fenceCnt != 1 || provBCnt != 1 || rcptCnt != 1 {
		return fmt.Errorf("T2 PITR state mismatch: revKey=%d fence=%d provB=%d rcpt=%d (want all 1)", revKeyCnt, fenceCnt, provBCnt, rcptCnt)
	}

	k1Priv, err := parseECPrivPEM(st.K1PrivPEM)
	if err != nil {
		return err
	}
	k2Priv, err := parseECPrivPEM(st.K2PrivPEM)
	if err != nil {
		return err
	}
	jwtK1, err := signWorkloadJWT(k1Priv, "dr-k1", st.ProviderAIssuer, st.SubjectKeep, st.ProviderAAud)
	if err != nil {
		return err
	}
	jwtK2Keep, err := signWorkloadJWT(k2Priv, "dr-k2", st.ProviderAIssuer, st.SubjectKeep, st.ProviderAAud)
	if err != nil {
		return err
	}
	jwtK2Revoked, err := signWorkloadJWT(k2Priv, "dr-k2", st.ProviderAIssuer, st.SubjectRevoke, st.ProviderAAud)
	if err != nil {
		return err
	}

	if sc, _, _, e := clients.exchangeToken(ctx, *issURL, jwtK1); e != nil || (sc != http.StatusBadRequest && sc != http.StatusUnauthorized) {
		return fmt.Errorf("T2 restored Kaname must reject banned K1, got HTTP %d (err=%v)", sc, e)
	}
	if sc, _, _, e := clients.exchangeToken(ctx, *issURL, jwtK2Revoked); e != nil || (sc != http.StatusBadRequest && sc != http.StatusUnauthorized) {
		return fmt.Errorf("T2 restored Kaname must reject revoked subject, got HTTP %d (err=%v)", sc, e)
	}
	if sc, tok, _, e := clients.exchangeToken(ctx, *issURL, jwtK2Keep); e != nil || sc != http.StatusOK || tok == "" {
		return fmt.Errorf("T2 restored Kaname must allow active K2 on unaffected binding, got HTTP %d (err=%v)", sc, e)
	}
	restored := e03Replica{name: "restored T2", rest: *rest, introspection: *intro}
	st.T2Access, err = verifyDRAccess(ctx, clients, restored, st, true)
	if err != nil {
		return err
	}
	if err := saveDRState(*stateFile, st); err != nil {
		return err
	}
	log.Printf("PASS dr-pitr-check-t2: restored T2 preserves K1 ban, subject fence, durable SIEM receipt, denies K1/revoked, allows K2")
	return nil
}

func runDRPITRCheckT1(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dr-pitr-check-t1", flag.ContinueOnError)
	pgDSN := fs.String("pg-dsn", "", "Restored earlier-point T1 PG DSN")
	issURL := fs.String("issuance-url", "", "Kaname issuance URL against T1")
	rest := fs.String("rest-url", "", "Restored T1 Kaname REST URL")
	intro := fs.String("introspection-url", "", "Restored T1 Kaname introspection listener URL")
	t1LSN := fs.String("t1-lsn", "", "PostgreSQL T1 restore point LSN")
	t2LSN := fs.String("t2-lsn", "", "PostgreSQL T2 restore point LSN")
	t1Timestamp := fs.String("t1-timestamp", "", "PostgreSQL T1 restore point timestamp")
	t2Timestamp := fs.String("t2-timestamp", "", "PostgreSQL T2 restore point timestamp")
	pkiDir := fs.String("pki-dir", "", "PKI dir")
	stateFile := fs.String("state-file", "", "DR state JSON")
	phase := fs.String("phase", "stopped", "stopped (exchange disabled + reconcile) | serving (re-enabled)")
	reportPath := fs.String("report-path", "", "Final DR PITR JSON report path")
	gitSHA := fs.String("git-sha", "", "Git SHA")
	binSHA := fs.String("kaname-binary-sha256", "", "Kaname binary SHA-256")
	if err := fs.Parse(args); err != nil {
		return err
	}
	raw, err := os.ReadFile(*stateFile) // #nosec G304,G703 -- тестовый файл состояния DR
	if err != nil {
		return err
	}
	var st drStateFile
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	clients, err := buildOpsClients(*pkiDir)
	if err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, *pgDSN)
	if err != nil {
		return err
	}
	defer pool.Close()

	k1Priv, err := parseECPrivPEM(st.K1PrivPEM)
	if err != nil {
		return err
	}
	k2Priv, err := parseECPrivPEM(st.K2PrivPEM)
	if err != nil {
		return err
	}
	jwtK1, err := signWorkloadJWT(k1Priv, "dr-k1", st.ProviderAIssuer, st.SubjectKeep, st.ProviderAAud)
	if err != nil {
		return err
	}
	jwtK2Keep, err := signWorkloadJWT(k2Priv, "dr-k2", st.ProviderAIssuer, st.SubjectKeep, st.ProviderAAud)
	if err != nil {
		return err
	}
	jwtK2Revoked, err := signWorkloadJWT(k2Priv, "dr-k2", st.ProviderAIssuer, st.SubjectRevoke, st.ProviderAAud)
	if err != nil {
		return err
	}

	if *phase == "stopped" {
		// 1. Confirm T1 genuinely rolled back before Provider B and before K1 ban!
		var provBCnt, revKeyCnt int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM kaname.external_issuers WHERE id = $1`, st.ProviderBID).Scan(&provBCnt); err != nil {
			return err
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM kaname.external_issuer_key_revocations WHERE provider_id = $1 AND key_id = $2`, st.ProviderAID, st.K1DBID).Scan(&revKeyCnt); err != nil {
			return err
		}
		if provBCnt != 0 || revKeyCnt != 0 {
			return fmt.Errorf("earlier-point T1 restore expected provB=0 & revKey=0 before reconciliation, got provB=%d revKey=%d", provBCnt, revKeyCnt)
		}

		// 2. Confirm Kaname started in safe stop-exchange posture (WorkloadFederationExchangeEnabled=false)
		//    refuses ALL exchanges (even K1 before reconciliation!) with 400 unsupported_grant_type!
		sc, _, errCode, e := clients.exchangeToken(ctx, *issURL, jwtK1)
		if e != nil || sc != http.StatusBadRequest || errCode != "unsupported_grant_type" {
			return fmt.Errorf("T1 stop-exchange posture expected 400 unsupported_grant_type, got HTTP %d error=%q err=%v", sc, errCode, e)
		}

		// 3. Re-apply external revocation log (K1 ban + subject fence) BEFORE reopening traffic,
		//    and create a new Provider C proving non-colliding ID & assertion_audience vs pre-restore Provider B!
		wfRepo := kanamepg.NewWorkloadFederationRepo(pool)
		if _, err := wfRepo.RevokeIssuerKey(ctx, "wkr_"+strings.TrimPrefix(ids.NewID("wkr"), "wkr"), st.ProviderAID, st.K1DBID, "dr_t1_reconcile_k1", st.OwnerID, 24*time.Hour); err != nil {
			return err
		}
		if _, err := wfRepo.RevokeProviderRefBinding(ctx, domain.ServiceAccountID(st.SAID), domain.SAOAuthClientID(st.CredRevokeID), st.OwnerID, 24*time.Hour); err != nil {
			return err
		}
		newProvID := "wip_" + strings.TrimPrefix(ids.NewID("wip"), "wip")
		provC, _, err := wfRepo.CreateIssuerWithPolicy(ctx,
			workloadfed.ExternalIssuer{
				ID: newProvID, AccountID: st.AccountID, Name: "dr-pitr-c-post-t1",
				Issuer: "https://dr-pitr-b.test", Profile: workloadfed.ProfileKubernetes,
				AssertionAudience: "https://kaname.local/r4/" + newProvID,
			},
			workloadfed.IssuerPolicy{
				TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
				AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
			}, st.OwnerID)
		if err != nil {
			return err
		}
		if provC.ID == st.ProviderBID || provC.AssertionAudience == st.ProviderBAud {
			return fmt.Errorf("post-T1 new provider collided with pre-restore Provider B (%s / %s)", provC.ID, provC.AssertionAudience)
		}
		st.T1Reconciled = true
		if err := saveDRState(*stateFile, st); err != nil {
			return err
		}
		log.Printf("PASS dr-pitr-check-t1 (phase=stopped): verified T1 earlier point, safe stop-exchange 400 unsupported_grant_type, reconciled K1 ban + fence, non-colliding provider %s", provC.ID)
		return nil
	}

	if *phase != "serving" {
		return fmt.Errorf("unrecognized T1 verification phase %q", *phase)
	}
	if !st.T1Reconciled || len(st.PreRevokeAccess) != 3 || len(st.T2Access) != 3 {
		return errors.New("missing proof of T1 reconciliation, source access or restored T2 access")
	}
	// phase == "serving": Kaname restarted with WorkloadFederationExchangeEnabled=true after reconciliation!
	if sc, _, _, e := clients.exchangeToken(ctx, *issURL, jwtK1); e != nil || (sc != http.StatusBadRequest && sc != http.StatusUnauthorized) {
		return fmt.Errorf("T1 serving Kaname MUST reject reconciled K1 ban, got HTTP %d err=%v", sc, e)
	}
	if sc, _, _, e := clients.exchangeToken(ctx, *issURL, jwtK2Revoked); e != nil || (sc != http.StatusBadRequest && sc != http.StatusUnauthorized) {
		return fmt.Errorf("T1 serving Kaname MUST reject reconciled revoked subject, got HTTP %d err=%v", sc, e)
	}
	if sc, tok, _, e := clients.exchangeToken(ctx, *issURL, jwtK2Keep); e != nil || sc != http.StatusOK || tok == "" {
		return fmt.Errorf("T1 serving Kaname MUST allow unaffected K2 binding, got HTTP %d err=%v", sc, e)
	}

	restored := e03Replica{name: "restored T1", rest: *rest, introspection: *intro}
	t1Access, err := verifyDRAccess(ctx, clients, restored, st, true)
	if err != nil {
		return err
	}

	if *reportPath != "" {
		rep := map[string]any{
			"measured_at_utc":                         time.Now().UTC().Format(time.RFC3339),
			"git_sha":                                 *gitSHA,
			"kaname_binary_sha256":                    *binSHA,
			"t1_timestamp_utc":                        *t1Timestamp,
			"t2_timestamp_utc":                        *t2Timestamp,
			"t1_wal_lsn":                              *t1LSN,
			"t2_wal_lsn":                              *t2LSN,
			"source_access_before_revoke":             st.PreRevokeAccess,
			"t1_previously_issued_access":             t1Access,
			"t2_previously_issued_access":             st.T2Access,
			"t2_physical_pitr_bans_fences_receipt_ok": true,
			"t1_earlier_point_verified":               true,
			"t1_stop_exchange_posture_enforced":       true,
			"t1_reconciled_k1_ban_and_fence_denied":   true,
			"t1_new_provider_audience_non_colliding":  true,
			"t1_unaffected_k2_allowed_after_reopen":   true,
			"verdict":                                 "PASS",
		}
		rawRep, merr := json.MarshalIndent(rep, "", "  ")
		if merr != nil {
			return merr
		}
		if werr := os.WriteFile(*reportPath, rawRep, 0o600); werr != nil { // #nosec G304,G703 -- путь отчёта задан флагом --report-path
			return werr
		}
	}
	log.Printf("PASS dr-pitr-check-t1 (phase=serving): reconciled earlier-point T1 rejects K1 & revoked subject, allows K2")
	return nil
}
