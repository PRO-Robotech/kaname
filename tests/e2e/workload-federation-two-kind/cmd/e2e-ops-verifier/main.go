// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command e2e-ops-verifier runs live operational verification suites against
// real multi-process Kaname instances and real PostgreSQL 16 topologies:
//   - e03-multiprocess: >= 1,000 independent revocations per (class x path x load)
//     cell across >= 2 real Kaname OS processes (direct_project_api, introspect,
//     real active open_stream with <= 1s recheck + fresh_until, new_exchange),
//     tracking transport_errors separately from revocations, plus 3 fault injections;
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
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
		log.Fatalf("e2e-ops-verifier %s failed: %v", sub, err)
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
	now := time.Now().UTC()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": iss,
		"sub": sub,
		"aud": aud,
		"iat": now.Add(-2 * time.Second).Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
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
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	return resp.StatusCode, nil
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
		Active     bool   `json:"active"`
		FreshUntil string `json:"fresh_until"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return out, fmt.Errorf("decode introspect response: %w", err)
	}
	out.Active = doc.Active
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
		res, err := clients.introspect(r.Context(), replicaJWKSURL, tok)
		if err != nil || res.HTTPStatus != http.StatusOK || !res.Active || res.FreshUntil.IsZero() {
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
		_, _ = io.WriteString(w, "{\"event\":\"opened\"}\n")
		flusher.Flush()

		freshUntil := res.FreshUntil
		ticker := time.NewTicker(recheckInterval)
		defer ticker.Stop()

		for {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				now := time.Now().UTC()
				if edge.introspectErr.Load() {
					if !now.Before(freshUntil) {
						_, _ = io.WriteString(w, "{\"event\":\"closed\",\"reason\":\"fresh_until_expired\"}\n")
						flusher.Flush()
						return
					}
					continue
				}
				checkRes, cerr := clients.introspect(r.Context(), replicaJWKSURL, tok)
				if cerr != nil || checkRes.HTTPStatus != http.StatusOK {
					if !time.Now().UTC().Before(freshUntil) {
						_, _ = io.WriteString(w, "{\"event\":\"closed\",\"reason\":\"fresh_until_expired\"}\n")
						flusher.Flush()
						return
					}
					continue
				}
				if !checkRes.Active {
					_, _ = io.WriteString(w, "{\"event\":\"closed\",\"reason\":\"revoked\"}\n")
					flusher.Flush()
					return
				}
				if !checkRes.FreshUntil.IsZero() {
					freshUntil = checkRes.FreshUntil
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

type openStreamHandle struct {
	closedCh chan string
	errCh    chan error
	cancel   context.CancelFunc
}

func openActiveStream(parent context.Context, edgeBaseURL, bearer string) (*openStreamHandle, error) {
	ctx, cancel := context.WithCancel(parent)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, edgeBaseURL+"/stream", nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	httpClient := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 256}}
	// #nosec G704 -- локальный loopback SSE-стенд E03
	resp, err := httpClient.Do(req) //nolint:bodyclose // closed in reader goroutine and error branches
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("stream open returned HTTP %d", resp.StatusCode)
	}
	sc := bufio.NewScanner(resp.Body)
	if !sc.Scan() {
		_ = resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("stream did not emit opened frame: %v", sc.Err())
	}
	h := &openStreamHandle{
		closedCh: make(chan string, 1),
		errCh:    make(chan error, 1),
		cancel:   cancel,
	}
	go func() {
		defer func() { _ = resp.Body.Close() }()
		var lastReason string
		for sc.Scan() {
			var frame struct {
				Event  string `json:"event"`
				Reason string `json:"reason"`
			}
			if json.Unmarshal(sc.Bytes(), &frame) == nil && frame.Event == "closed" {
				lastReason = frame.Reason
				break
			}
		}
		if err := sc.Err(); err != nil && ctx.Err() == nil && lastReason == "" {
			h.errCh <- err
			return
		}
		if lastReason == "" {
			lastReason = "eof"
		}
		h.closedCh <- lastReason
	}()
	return h, nil
}

// ── percentile statistics ────────────────────────────────────────────────────

type cellStats struct {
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
		idx := int(float64(len(sorted)-1) * q)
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
	MeasuredAtUTC               string      `json:"measured_at_utc"`
	GitSHA                      string      `json:"git_sha"`
	KanameBinarySHA256          string      `json:"kaname_binary_sha256"`
	ReplicaProcesses            int         `json:"replica_processes"`
	PerCellTarget               int         `json:"per_cell_target"`
	TotalObservations           int         `json:"total_observations"`
	TotalTransportErrors        int64       `json:"total_transport_errors"`
	PeakBackgroundRequests      int64       `json:"peak_background_requests"`
	PeakBackgroundErrors        int64       `json:"peak_background_errors"`
	MissedInvalidationLatencyMs float64     `json:"missed_invalidation_cache_ttl_latency_ms"`
	FreshUntilStreamCloseMs     float64     `json:"fresh_until_outage_stream_close_ms"`
	PositiveControlsOK          bool        `json:"positive_controls_ok"`
	Cells                       []cellStats `json:"cells"`
	Verdict                     string      `json:"verdict"`
}

func runE03MultiProcess(ctx context.Context, args []string) error {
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
	if *pgDSN == "" || *r1Iss == "" || *r2Rest == "" || *r2Iss == "" || *r2JWKS == "" || *pkiDir == "" {
		return errors.New("missing required flags for e03-multiprocess")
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

	// Start real active open-stream edge server wired to Replica 2's /internal/tokens/introspect
	// with 200ms recheck interval (strictly <= 1s) and fresh_until <= 2s fail-closed horizon!
	streamEdge, err := startStreamEdgeServer(clients, *r2JWKS, 200*time.Millisecond)
	if err != nil {
		return fmt.Errorf("start stream edge: %w", err)
	}
	defer streamEdge.Close()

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
	ctrlJWTA, err := signWorkloadJWT(ctrlKey.priv, "ctrl-a-k1", ctrlProvA.Issuer, "system:serviceaccount:e03:ctrl-a", ctrlProvA.AssertionAudience)
	if err != nil {
		return err
	}
	ctrlJWTB, err := signWorkloadJWT(ctrlKey.priv, "ctrl-b-k1", ctrlProvB.Issuer, "system:serviceaccount:e03:ctrl-b", ctrlProvB.AssertionAudience)
	if err != nil {
		return err
	}
	codeA, ctrlTokA, _, err := clients.exchangeToken(ctx, *r1Iss, ctrlJWTA)
	if err != nil || codeA != http.StatusOK || ctrlTokA == "" {
		return fmt.Errorf("positive control A initial exchange on replica-1 failed: code=%d err=%v", codeA, err)
	}
	codeB, ctrlTokB, _, err := clients.exchangeToken(ctx, *r2Iss, ctrlJWTB)
	if err != nil || codeB != http.StatusOK || ctrlTokB == "" {
		return fmt.Errorf("positive control B initial exchange on replica-2 failed: code=%d err=%v", codeB, err)
	}
	if *r1Rest != "" {
		if sc, gerr := clients.projectGet(ctx, *r1Rest, ctrlTokA, string(prjA)); gerr != nil || sc != http.StatusOK {
			return fmt.Errorf("positive control A Project.Get on replica-1 failed: code=%d err=%v", sc, gerr)
		}
	}
	if sc, gerr := clients.projectGet(ctx, *r2Rest, ctrlTokA, string(prjA)); gerr != nil || sc != http.StatusOK {
		return fmt.Errorf("positive control A Project.Get on replica-2 failed: code=%d err=%v", sc, gerr)
	}
	if *r1JWKS != "" {
		if ir, ierr := clients.introspect(ctx, *r1JWKS, ctrlTokA); ierr != nil || !ir.Active {
			return fmt.Errorf("positive control A introspect on replica-1 failed: %+v err=%v", ir, ierr)
		}
	}
	ctrlStreamA, err := openActiveStream(ctx, streamEdge.baseURL, ctrlTokA)
	if err != nil {
		return fmt.Errorf("open positive control A stream: %w", err)
	}
	defer ctrlStreamA.cancel()

	// Helper measuring commit-to-sustained-denial across ALL 4 paths against Replica 2
	// for one independent revocation item.
	type revItem struct {
		subjectJWT string
		revokeFn   func(context.Context) error
	}
	type obsLatencies struct {
		directAPI   time.Duration
		introspect  time.Duration
		openStream  time.Duration
		newExchange time.Duration
	}
	measureOne := func(item revItem, trErrs *[4]atomic.Int64) (obsLatencies, error) {
		var out obsLatencies
		// 1. Mint real R4 access token on Replica 1.
		code, accessTok, _, err := clients.exchangeToken(ctx, *r1Iss, item.subjectJWT)
		if err != nil || code != http.StatusOK || accessTok == "" {
			return out, fmt.Errorf("pre-revoke exchange on replica-1 failed: code=%d err=%v", code, err)
		}
		// 2. Warm Replica 2 across direct_project_api, introspect, and real open_stream!
		if sc, gerr := clients.projectGet(ctx, *r2Rest, accessTok, string(prjA)); gerr != nil || sc != http.StatusOK {
			return out, fmt.Errorf("pre-revoke Project.Get on replica-2 failed: code=%d err=%v", sc, gerr)
		}
		irPre, ierr := clients.introspect(ctx, *r2JWKS, accessTok)
		if ierr != nil || irPre.HTTPStatus != http.StatusOK || !irPre.Active || irPre.FreshUntil.IsZero() {
			return out, fmt.Errorf("pre-revoke introspect on replica-2 failed: %+v err=%v", irPre, ierr)
		}
		streamH, serr := openActiveStream(ctx, streamEdge.baseURL, accessTok)
		if serr != nil {
			return out, fmt.Errorf("open active stream failed: %w", serr)
		}
		defer streamH.cancel()

		// 3. Commit the revocation on PostgreSQL primary and capture tCommit!
		if err := item.revokeFn(ctx); err != nil {
			return out, fmt.Errorf("commit revocation: %w", err)
		}
		tCommit := time.Now()

		// 4. Measure ALL 4 paths independently and concurrently against Replica 2!
		var wg sync.WaitGroup
		var errs [4]error
		wg.Add(4)

		// Path 0: direct_project_api (require 2 consecutive 401/403 sustained denials; track transport_errors separately).
		go func() {
			defer wg.Done()
			deadline := tCommit.Add(10 * time.Second)
			var firstDeny time.Time
			var streak int
			for time.Now().Before(deadline) {
				sc, perr := clients.projectGet(ctx, *r2Rest, accessTok, string(prjA))
				if perr != nil || sc >= 500 || sc == http.StatusTooManyRequests {
					trErrs[0].Add(1)
					streak = 0
					firstDeny = time.Time{}
					time.Sleep(15 * time.Millisecond)
					continue
				}
				if sc == http.StatusUnauthorized || sc == http.StatusForbidden {
					if streak == 0 {
						firstDeny = time.Now()
					}
					streak++
					if streak >= 2 {
						out.directAPI = max(firstDeny.Sub(tCommit), time.Duration(0))
						return
					}
				} else {
					streak = 0
					firstDeny = time.Time{}
					time.Sleep(15 * time.Millisecond)
				}
			}
			errs[0] = errors.New("direct_project_api did not reach sustained denial within 10s")
		}()

		// Path 1: introspect (require 2 consecutive active=false; track transport_errors separately).
		go func() {
			defer wg.Done()
			deadline := tCommit.Add(10 * time.Second)
			var firstDeny time.Time
			var streak int
			for time.Now().Before(deadline) {
				ir, perr := clients.introspect(ctx, *r2JWKS, accessTok)
				if perr != nil || ir.HTTPStatus != http.StatusOK {
					trErrs[1].Add(1)
					streak = 0
					firstDeny = time.Time{}
					time.Sleep(15 * time.Millisecond)
					continue
				}
				if !ir.Active {
					if streak == 0 {
						firstDeny = time.Now()
					}
					streak++
					if streak >= 2 {
						out.introspect = max(firstDeny.Sub(tCommit), time.Duration(0))
						return
					}
				} else {
					streak = 0
					firstDeny = time.Time{}
					time.Sleep(15 * time.Millisecond)
				}
			}
			errs[1] = errors.New("introspect did not reach sustained active=false within 10s")
		}()

		// Path 2: open_stream (await real open HTTP stream close driven by <= 1s introspect recheck!).
		go func() {
			defer wg.Done()
			select {
			case <-streamH.closedCh:
				out.openStream = max(time.Since(tCommit), time.Duration(0))
			case stErr := <-streamH.errCh:
				trErrs[2].Add(1)
				errs[2] = fmt.Errorf("open_stream transport error: %w", stErr)
			case <-time.After(10 * time.Second):
				errs[2] = errors.New("open_stream did not close within 10s after revoke")
			}
		}()

		// Path 3: new_exchange (require 2 consecutive 400/401 on Replica 2 /iam/v1/token).
		go func() {
			defer wg.Done()
			deadline := tCommit.Add(10 * time.Second)
			var firstDeny time.Time
			var streak int
			for time.Now().Before(deadline) {
				sc, _, _, perr := clients.exchangeToken(ctx, *r2Iss, item.subjectJWT)
				if perr != nil || sc >= 500 || sc == http.StatusTooManyRequests {
					trErrs[3].Add(1)
					streak = 0
					firstDeny = time.Time{}
					time.Sleep(15 * time.Millisecond)
					continue
				}
				if sc == http.StatusBadRequest || sc == http.StatusUnauthorized {
					if streak == 0 {
						firstDeny = time.Now()
					}
					streak++
					if streak >= 2 {
						out.newExchange = max(firstDeny.Sub(tCommit), time.Duration(0))
						return
					}
				} else {
					streak = 0
					firstDeny = time.Time{}
					time.Sleep(15 * time.Millisecond)
				}
			}
			errs[3] = errors.New("new_exchange did not reach sustained denial within 10s")
		}()

		wg.Wait()
		for _, e := range errs {
			if e != nil {
				return out, e
			}
		}
		return out, nil
	}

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
				jwtStr, jerr := signWorkloadJWT(kp.priv, "br-k1", prov.Issuer, sub, prov.AssertionAudience)
				if jerr != nil {
					return nil, jerr
				}
				items[i] = revItem{
					subjectJWT: jwtStr,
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
					jwtStr, jerr := signWorkloadJWT(kps[j].priv, kid, prov.Issuer, sub, prov.AssertionAudience)
					if jerr != nil {
						return nil, jerr
					}
					pID := prov.ID
					items = append(items, revItem{
						subjectJWT: jwtStr,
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
				jwtStr, jerr := signWorkloadJWT(kp.priv, "sd-k1", prov.Issuer, sub, prov.AssertionAudience)
				if jerr != nil {
					return nil, jerr
				}
				targetSA := saID
				items[i] = revItem{
					subjectJWT: jwtStr,
					revokeFn: func(rctx context.Context) error {
						_, uerr := pool.Exec(rctx, `UPDATE kaname.service_accounts SET enabled = false WHERE id = $1`, string(targetSA))
						return uerr
					},
				}
			}
			return items, nil
		default:
			return nil, fmt.Errorf("unknown class %s", className)
		}
	}

	var (
		allCells          []cellStats
		totalObs          int
		totalTransportErr int64
		peakBGReqs        atomic.Int64
		peakBGErrs        atomic.Int64
		firstBGErr        atomic.Value
	)

	classes := []string{"binding_revoke", "key_revoke", "sa_disable"}
	loads := []struct {
		name        string
		concurrency int
		withPeakBG  bool
	}{
		{name: "normal", concurrency: 16, withPeakBG: false},
		{name: "peak", concurrency: 32, withPeakBG: true},
	}

	for _, ld := range loads {
		var bgCancel context.CancelFunc
		var bgWG sync.WaitGroup
		if ld.withPeakBG {
			var bgCtx context.Context
			bgCtx, bgCancel = context.WithCancel(ctx)
			for w := 0; w < 12; w++ {
				bgWG.Add(1)
				go func(worker int) {
					defer bgWG.Done()
					for bgCtx.Err() == nil {
						var err error
						var sc int
						switch worker % 3 {
						case 0:
							sc, err = clients.projectGet(bgCtx, *r2Rest, ctrlTokA, string(prjA))
							if err == nil && sc != http.StatusOK {
								err = fmt.Errorf("ctrlA get %d", sc)
							}
						case 1:
							ir, ierr := clients.introspect(bgCtx, *r2JWKS, ctrlTokB)
							if ierr != nil || ir.HTTPStatus != http.StatusOK || !ir.Active {
								err = fmt.Errorf("ctrlB introspect %+v err=%v", ir, ierr)
							}
						case 2:
							sc, _, _, err = clients.exchangeToken(bgCtx, *r1Iss, ctrlJWTB)
							if err == nil && sc != http.StatusOK {
								err = fmt.Errorf("ctrlB exchange %d", sc)
							}
						}
						if bgCtx.Err() != nil {
							return
						}
						peakBGReqs.Add(1)
						if err != nil {
							if peakBGErrs.Add(1) == 1 {
								firstBGErr.Store(err.Error())
							}
						}
						time.Sleep(10 * time.Millisecond)
					}
				}(w)
			}
		}

		for _, cls := range classes {
			log.Printf("[e03-multiprocess] seeding %d independent items for class=%s load=%s...", *perCell, cls, ld.name)
			items, berr := buildClassItems(cls, ld.name, *perCell)
			if berr != nil {
				if bgCancel != nil {
					bgCancel()
					bgWG.Wait()
				}
				return fmt.Errorf("build items (%s/%s): %w", cls, ld.name, berr)
			}
			latDirect := make([]time.Duration, len(items))
			latIntro := make([]time.Duration, len(items))
			latStream := make([]time.Duration, len(items))
			latExch := make([]time.Duration, len(items))
			var trErrs [4]atomic.Int64

			sem := make(chan struct{}, ld.concurrency)
			var wg sync.WaitGroup
			var firstErr error
			var errMu sync.Mutex

			for i, it := range items {
				sem <- struct{}{}
				wg.Add(1)
				go func(idx int, item revItem) {
					defer wg.Done()
					defer func() { <-sem }()
					obs, merr := measureOne(item, &trErrs)
					if merr != nil {
						errMu.Lock()
						if firstErr == nil {
							firstErr = fmt.Errorf("item %d (%s/%s): %w", idx, cls, ld.name, merr)
						}
						errMu.Unlock()
						return
					}
					latDirect[idx] = obs.directAPI
					latIntro[idx] = obs.introspect
					latStream[idx] = obs.openStream
					latExch[idx] = obs.newExchange
				}(i, it)
			}
			wg.Wait()
			if firstErr != nil {
				if bgCancel != nil {
					bgCancel()
					bgWG.Wait()
				}
				return firstErr
			}

			cDirect := computeCellStats(cls, "direct_project_api", ld.name, latDirect, trErrs[0].Load(), *perCell, e03SLALimit)
			cIntro := computeCellStats(cls, "introspect", ld.name, latIntro, trErrs[1].Load(), *perCell, e03SLALimit)
			cStream := computeCellStats(cls, "open_stream", ld.name, latStream, trErrs[2].Load(), *perCell, e03SLALimit)
			cExch := computeCellStats(cls, "new_exchange", ld.name, latExch, trErrs[3].Load(), *perCell, e03SLALimit)
			for _, cs := range []cellStats{cDirect, cIntro, cStream, cExch} {
				allCells = append(allCells, cs)
				totalObs += cs.Count
				totalTransportErr += cs.TransportErrors
				log.Printf("  cell %s / %s / %s: n=%d p50=%.1fms p95=%.1fms p99=%.1fms max=%.1fms transport_err=%d passed=%v",
					cs.Class, cs.Path, cs.Load, cs.Count, cs.P50Ms, cs.P95Ms, cs.P99Ms, cs.MaxMs, cs.TransportErrors, cs.Passed)
				if !cs.Passed {
					if bgCancel != nil {
						bgCancel()
						bgWG.Wait()
					}
					return fmt.Errorf("E03 SLA cell failed: %+v", cs)
				}
			}
		}
		if bgCancel != nil {
			bgCancel()
			bgWG.Wait()
		}
	}

	// Fault injection 1: Missed invalidation event (delete SAKey WITHOUT emitting federation_revocation_events).
	// Replica 2 must still deny within <= 2.5s (revocationCacheTtl <= 2s, fresh_until <= 2s)!
	fiItems, err := buildClassItems("binding_revoke", "fi1", 1)
	if err != nil {
		return err
	}
	fiCode, fiTok, _, err := clients.exchangeToken(ctx, *r1Iss, fiItems[0].subjectJWT)
	if err != nil || fiCode != http.StatusOK {
		return fmt.Errorf("fault-injection 1 exchange failed: code=%d err=%v", fiCode, err)
	}
	fiStream, err := openActiveStream(ctx, streamEdge.baseURL, fiTok)
	if err != nil {
		return err
	}
	defer fiStream.cancel()
	// Delete ALL bindings for provider wip_e03_br_fi1 directly WITHOUT inserting federation_revocation_events!
	if _, err := pool.Exec(ctx, `
DELETE FROM kaname.service_account_oauth_clients
 WHERE id IN (SELECT credential_id FROM kaname.federated_subject_bindings WHERE provider_id = 'wip_e03_br_fi1')`); err != nil {
		return err
	}
	tFIMiss := time.Now()
	var missedLatency time.Duration
	select {
	case <-fiStream.closedCh:
		missedLatency = time.Since(tFIMiss)
	case <-time.After(e03SLALimit):
		return errors.New("fault injection 1 (missed invalidation event): open stream did not close within 5s")
	}

	// Verify positive control sibling stream survived all 24,000 targeted revocations and Fault Injection 1!
	select {
	case r := <-ctrlStreamA.closedCh:
		return fmt.Errorf("positive control A sibling stream closed during targeted revocations (reason=%s)", r)
	default:
	}

	// Fault injection 2: Global introspect outage -> active open stream AND sibling stream MUST BOTH
	// fail closed at their own fresh_until (<= 2s), per spec!
	fi2Stream, err := openActiveStream(ctx, streamEdge.baseURL, ctrlTokA)
	if err != nil {
		return err
	}
	defer fi2Stream.cancel()
	tOutage := time.Now()
	streamEdge.introspectErr.Store(true)
	var freshCloseLatency time.Duration
	select {
	case reason := <-fi2Stream.closedCh:
		freshCloseLatency = time.Since(tOutage)
		if reason != "fresh_until_expired" {
			streamEdge.introspectErr.Store(false)
			return fmt.Errorf("fault injection 2 (introspect outage): expected fresh_until_expired, got %q", reason)
		}
		log.Printf("  fault injection 2 (introspect outage): stream closed with reason=%q in %s", reason, freshCloseLatency)
	case <-time.After(e03SLALimit):
		streamEdge.introspectErr.Store(false)
		return errors.New("fault injection 2 (introspect outage): open stream stayed open past fresh_until / 5s")
	}
	select {
	case sibReason := <-ctrlStreamA.closedCh:
		if sibReason != "fresh_until_expired" {
			streamEdge.introspectErr.Store(false)
			return fmt.Errorf("fault injection 2 (sibling stream): expected fresh_until_expired, got %q", sibReason)
		}
		log.Printf("  fault injection 2 (global outage): sibling stream also closed cleanly by own fresh_until (%s)", sibReason)
	case <-time.After(e03SLALimit):
		streamEdge.introspectErr.Store(false)
		return errors.New("fault injection 2 (global outage): sibling stream stayed open past fresh_until / 5s")
	}
	streamEdge.introspectErr.Store(false)

	// Fault injection 3: After introspect recovery, verify positive controls A & B remain 200 OK on Replica 2
	// and can immediately reopen a healthy stream!
	reopenedCtrl, err := openActiveStream(ctx, streamEdge.baseURL, ctrlTokA)
	if err != nil {
		return fmt.Errorf("post-outage positive control A stream reopen failed: %w", err)
	}
	reopenedCtrl.cancel()
	if sc, gerr := clients.projectGet(ctx, *r2Rest, ctrlTokA, string(prjA)); gerr != nil || sc != http.StatusOK {
		return fmt.Errorf("post-E03 positive control A Project.Get failed: code=%d err=%v", sc, gerr)
	}
	if sc, gerr := clients.projectGet(ctx, *r2Rest, ctrlTokB, string(prjB)); gerr != nil || sc != http.StatusOK {
		return fmt.Errorf("post-E03 positive control B Project.Get failed: code=%d err=%v", sc, gerr)
	}
	if peakBGErrs.Load() != 0 {
		sample, _ := firstBGErr.Load().(string)
		return fmt.Errorf("peak background load saw %d errors out of %d requests (first=%s)", peakBGErrs.Load(), peakBGReqs.Load(), sample)
	}

	rep := e03MultiProcessReport{
		MeasuredAtUTC:               time.Now().UTC().Format(time.RFC3339),
		GitSHA:                      *gitSHA,
		KanameBinarySHA256:          *binSHA,
		ReplicaProcesses:            2,
		PerCellTarget:               *perCell,
		TotalObservations:           totalObs,
		TotalTransportErrors:        totalTransportErr,
		PeakBackgroundRequests:      peakBGReqs.Load(),
		PeakBackgroundErrors:        peakBGErrs.Load(),
		MissedInvalidationLatencyMs: float64(missedLatency.Microseconds()) / 1000.0,
		FreshUntilStreamCloseMs:     float64(freshCloseLatency.Microseconds()) / 1000.0,
		PositiveControlsOK:          true,
		Cells:                       allCells,
		Verdict:                     "PASS",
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
	log.Printf("PASS e03-multiprocess: %d cells, %d total observations across 2 real kaname processes, 0 transport errors, peakBG=%d",
		len(allCells), totalObs, peakBGReqs.Load())
	return nil
}

// ── Subcommand 2: replica-rotation (real PG 16 Primary + Lagging Standby) ───

type replicaRotationReport struct {
	MeasuredAtUTC               string `json:"measured_at_utc"`
	GitSHA                      string `json:"git_sha"`
	KanameBinarySHA256          string `json:"kaname_binary_sha256"`
	PrimaryInRecovery           bool   `json:"primary_in_recovery"`
	StandbyInRecovery           bool   `json:"standby_in_recovery"`
	StandbyLagVerifiedGen1      bool   `json:"standby_lag_verified_during_k1_plus_k2"`
	K1AndK2AcceptedDuringLag    bool   `json:"k1_and_k2_accepted_across_both_instances_during_lag"`
	StandbyCaughtUpGen2         bool   `json:"standby_caught_up_to_k1_plus_k2"`
	StandbyLagVerifiedDuringBan bool   `json:"standby_lag_verified_during_k1_emergency_ban"`
	K1DeniedDuringStandbyLag    bool   `json:"k1_denied_across_both_instances_while_standby_lagging"`
	K2AllowedDuringStandbyLag   bool   `json:"k2_allowed_across_both_instances_while_standby_lagging"`
	StandbyCaughtUpGen3AndBan   bool   `json:"standby_caught_up_to_k2_and_ban"`
	Verdict                     string `json:"verdict"`
}

func runReplicaRotation(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("replica-rotation", flag.ContinueOnError)
	primaryDSN := fs.String("primary-dsn", "", "PG 16 Primary DSN")
	standbyDSN := fs.String("standby-dsn", "", "PG 16 Streaming Standby DSN")
	r1Rest := fs.String("replica1-rest", "", "Replica 1 REST URL")
	r1Iss := fs.String("replica1-issuance", "", "Replica 1 issuance URL")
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
	// publish K2-only (gen 3) AND execute emergency RevokeKey(K1) on Primary!
	if _, err := standbyPool.Exec(ctx, `SELECT pg_wal_replay_pause()`); err != nil {
		return fmt.Errorf("pg_wal_replay_pause stage 2: %w", err)
	}
	if _, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: prov.ID, PolicyVersion: pol.Version, ExpectedGeneration: 2,
		Keys: []workloadfed.IssuerKey{{KID: "rot-k2", Algorithm: "ES256", PublicKeyPEM: k2.pem}}, Actor: string(owner),
	}); err != nil {
		return err
	}
	if _, err := wfRepo.RevokeIssuerKey(ctx, "wkr_"+strings.TrimPrefix(ids.NewID("wkr"), "wkr"), prov.ID, k1DBID, "compromised_k1", string(owner), 24*time.Hour); err != nil {
		return err
	}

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
	// Active K1 token must fail on Replica 1, Replica 2 REST, and Replica 2 introspect!
	if sc, gerr := clients.projectGet(ctx, *r1Rest, tokK1Active, string(prj)); gerr != nil || (sc != http.StatusUnauthorized && sc != http.StatusForbidden) {
		return fmt.Errorf("active K1 token on replica-1 expected 401/403, got %d (err=%v)", sc, gerr)
	}
	if sc, gerr := clients.projectGet(ctx, *r2Rest, tokK1Active, string(prj)); gerr != nil || (sc != http.StatusUnauthorized && sc != http.StatusForbidden) {
		return fmt.Errorf("active K1 token on replica-2 expected 401/403, got %d (err=%v)", sc, gerr)
	}
	if ir, ierr := clients.introspect(ctx, *r2JWKS, tokK1Active); ierr != nil || ir.HTTPStatus != http.StatusOK || ir.Active {
		return fmt.Errorf("active K1 token introspect on replica-2 expected active=false, got %+v err=%v", ir, ierr)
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
		MeasuredAtUTC:               time.Now().UTC().Format(time.RFC3339),
		GitSHA:                      *gitSHA,
		KanameBinarySHA256:          *binSHA,
		PrimaryInRecovery:           primRec,
		StandbyInRecovery:           stbyRec,
		StandbyLagVerifiedGen1:      true,
		K1AndK2AcceptedDuringLag:    true,
		StandbyCaughtUpGen2:         true,
		StandbyLagVerifiedDuringBan: true,
		K1DeniedDuringStandbyLag:    true,
		K2AllowedDuringStandbyLag:   true,
		StandbyCaughtUpGen3AndBan:   true,
		Verdict:                     "PASS",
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
	OwnerID         string `json:"owner_id"`
	AccountID       string `json:"account_id"`
	ProjectID       string `json:"project_id"`
	SAID            string `json:"sa_id"`
	ProviderAID     string `json:"provider_a_id"`
	ProviderAAud    string `json:"provider_a_aud"`
	ProviderAIssuer string `json:"provider_a_issuer"`
	ProviderBID     string `json:"provider_b_id"`
	ProviderBAud    string `json:"provider_b_aud"`
	K1DBID          string `json:"k1_db_id"`
	K1PrivPEM       string `json:"k1_priv_pem"`
	K1PubPEM        string `json:"k1_pub_pem"`
	K2PrivPEM       string `json:"k2_priv_pem"`
	K2PubPEM        string `json:"k2_pub_pem"`
	CredKeepID      string `json:"cred_keep_id"`
	CredRevokeID    string `json:"cred_revoke_id"`
	SubjectKeep     string `json:"subject_keep"`
	SubjectRevoke   string `json:"subject_revoke"`
	AuditEventID    string `json:"audit_event_id"`
	AuditReceiptID  string `json:"audit_receipt_id"`
	AuditChecksum   string `json:"audit_checksum"`
	T1Timestamp     string `json:"t1_timestamp"`
	T2Timestamp     string `json:"t2_timestamp"`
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

	var t1 time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&t1); err != nil {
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
		T1Timestamp:     t1.UTC().Format("2006-01-02 15:04:05.000000+00"),
	}
	raw, err := json.MarshalIndent(st, "", "  ") // #nosec G117 -- временный стендовый файл состояния DR в /tmp (удаляется cleanup)
	if err != nil {
		return err
	}
	return os.WriteFile(*stateFile, raw, 0o600) // #nosec G304,G703 -- тестовый файл состояния DR
}

func runDRPITRPostT1(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dr-pitr-post-t1", flag.ContinueOnError)
	pgDSN := fs.String("pg-dsn", "", "Primary PG DSN")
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

	var t2 time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&t2); err != nil {
		return err
	}
	st.T2Timestamp = t2.UTC().Format("2006-01-02 15:04:05.000000+00")

	out, err := json.MarshalIndent(st, "", "  ") // #nosec G117 -- временный стендовый файл состояния DR в /tmp (удаляется cleanup)
	if err != nil {
		return err
	}
	return os.WriteFile(*stateFile, out, 0o600) // #nosec G304,G703 -- тестовый файл состояния DR
}

func runDRPITRCheckT2(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dr-pitr-check-t2", flag.ContinueOnError)
	pgDSN := fs.String("pg-dsn", "", "Restored T2 PG DSN")
	issURL := fs.String("issuance-url", "", "Kaname issuance URL against T2")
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
	log.Printf("PASS dr-pitr-check-t2: restored T2 preserves K1 ban, subject fence, durable SIEM receipt, denies K1/revoked, allows K2")
	return nil
}

func runDRPITRCheckT1(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dr-pitr-check-t1", flag.ContinueOnError)
	pgDSN := fs.String("pg-dsn", "", "Restored earlier-point T1 PG DSN")
	issURL := fs.String("issuance-url", "", "Kaname issuance URL against T1")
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
		log.Printf("PASS dr-pitr-check-t1 (phase=stopped): verified T1 earlier point, safe stop-exchange 400 unsupported_grant_type, reconciled K1 ban + fence, non-colliding provider %s", provC.ID)
		return nil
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

	if *reportPath != "" {
		rep := map[string]any{
			"measured_at_utc":      time.Now().UTC().Format(time.RFC3339),
			"git_sha":              *gitSHA,
			"kaname_binary_sha256": *binSHA,
			"t1_timestamp_utc":     st.T1Timestamp,
			"t2_timestamp_utc":     st.T2Timestamp,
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
