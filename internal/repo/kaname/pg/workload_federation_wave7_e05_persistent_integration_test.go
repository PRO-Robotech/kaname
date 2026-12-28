// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
)

type e05PersistentReport struct {
	MeasuredAtUTC               string  `json:"measured_at_utc"`
	SinkBinaryPath              string  `json:"sink_binary_name"`
	NormalEvents                int     `json:"normal_events"`
	NormalP50Ms                 float64 `json:"normal_p50_ms"`
	NormalP95Ms                 float64 `json:"normal_p95_ms"`
	NormalMaxMs                 float64 `json:"normal_max_ms"`
	LostAckRecovered            bool    `json:"lost_ack_recovered"`
	LostAckRedeliveredDedupHits int     `json:"lost_ack_redelivered_dedup_hits"`
	PartialAckRecovered         bool    `json:"partial_ack_recovered"`
	CorruptReceiptFailedClosed  bool    `json:"corrupt_receipt_failed_closed"`
	SyncFailureRecovered        bool    `json:"sync_failure_recovered"`
	IntegrityConflictRejected   bool    `json:"integrity_conflict_rejected"`
	RealProcessOutageRestarted  bool    `json:"real_process_outage_restarted"`
	ProcessOutageMs             float64 `json:"process_outage_ms"`
	ReloadedFromDiskWAL         int     `json:"reloaded_from_disk_wal"`
	BufferedDuringOutage        int64   `json:"buffered_during_outage"`
	EmergencyPriorityFirstBatch bool    `json:"emergency_priority_first_batch"`
	PGOutboxTotal               int     `json:"pg_outbox_total"`
	PGSIEMSent                  int     `json:"pg_siem_sent"`
	PGSIEMPending               int     `json:"pg_siem_pending"`
	PGDurableReceiptsVerified   int     `json:"pg_durable_receipts_verified"`
	DiskWALLines                int     `json:"disk_wal_lines"`
	DiskWALUniqueEvents         int     `json:"disk_wal_unique_events"`
	ComputedLogicalDuplicates   int     `json:"computed_logical_duplicates"`
	AccountAReaderVisibleCount  int     `json:"account_a_reader_visible_count"`
	AccountBReaderVisibleCount  int     `json:"account_b_reader_visible_count"`
	CrossAccountLeakCount       int     `json:"cross_account_leak_count"`
	SecretGuardBlocked          bool    `json:"secret_guard_blocked"`
	Verdict                     string  `json:"verdict"`
}

func reserveFreeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

func writeLoopbackSelfSignedTLS(t *testing.T, dir string) (certPath, keyPath string, roots *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certPath = filepath.Join(dir, "sink.crt")
	keyPath = filepath.Join(dir, "sink.key")
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))

	roots = x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(certPEM))
	return certPath, keyPath, roots
}

// TestIntegration_Wave7_E05_PersistentWALOutageRestartReceiptsAndIsolation
// proves E05 end-to-end against a REAL separate e2e-sink OS process backed by
// an fsync disk WAL across normal load, lost ACK, partial ACK, corrupt receipt,
// disk sync failure, integrity conflict, process outage and restart recovery,
// full PG-to-WAL checksum reconciliation, computed logical_duplicates == 0,
// and two-account reader visibility isolation (kaname#1199, ADR-0009, FR-IAM-37).
func TestIntegration_Wave7_E05_PersistentWALOutageRestartReceiptsAndIsolation(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	baseRepo := kanamepg.New(pool, nil)
	ownerA := mustSeedUser(t, ctx, pool, "w7e05a")
	ownerB := mustSeedUser(t, ctx, pool, "w7e05b")
	accA := seedAccount(t, ctx, baseRepo, "acc-w7-e05-a", ownerA)
	accB := seedAccount(t, ctx, baseRepo, "acc-w7-e05-b", ownerB)

	// Compile the REAL e2e-sink binary once into a temp dir.
	_, thisFile, _, ok := runtime.Caller(0)
	require.True(t, ok)
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", "..", ".."))
	workDir := t.TempDir()
	sinkBin := filepath.Join(workDir, "e2e-sink")
	buildCmd := exec.CommandContext(ctx, "go", "build", "-o", sinkBin, "./tests/e2e/workload-federation-two-kind/cmd/e2e-sink") // #nosec G204 -- фиксированный пакет внутри репозитория
	buildCmd.Dir = repoRoot
	buildOut, buildErr := buildCmd.CombinedOutput()
	require.NoError(t, buildErr, "build e2e-sink failed: %s", string(buildOut))

	certPath, keyPath, roots := writeLoopbackSelfSignedTLS(t, workDir)
	stateDir := filepath.Join(workDir, "sink-wal-state")
	siemAddr := reserveFreeLoopbackAddr(t)
	ctrlAddr := reserveFreeLoopbackAddr(t)
	ctrlBase := "http://" + ctrlAddr
	siemURL := "https://" + siemAddr + "/v1/siem/batches"

	startSink := func() *exec.Cmd {
		cmd := exec.Command(sinkBin, // #nosec G204 -- собранный в тесте бинарник e2e-sink
			"--cert", certPath,
			"--key", keyPath,
			"--state-dir", stateDir,
			"--sink-name", auditdelivery.DefaultSIEMSinkName,
			"--stream-name", "kaname-iam-audit-v1",
			"--smtp-addr", "",
			"--redirect-addr", "",
			"--untrusted-addr", "",
			"--siem-addr", siemAddr,
			"--control-addr", ctrlAddr,
		)
		require.NoError(t, cmd.Start())
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			resp, rerr := http.Get(ctrlBase + "/healthz") // #nosec G107 -- локальный loopback контрольный порт
			if rerr == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return cmd
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		_ = cmd.Process.Kill()
		t.Fatalf("e2e-sink did not become healthy on %s", ctrlBase)
		return nil
	}
	stopSink := func(cmd *exec.Cmd) {
		if cmd == nil || cmd.Process == nil {
			return
		}
		_ = cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}

	sinkProc := startSink()
	t.Cleanup(func() { stopSink(sinkProc) })

	postCtrl := func(path string) {
		resp, perr := http.Post(ctrlBase+path, "application/json", nil) // #nosec G107 -- локальный loopback контрольный порт
		require.NoError(t, perr)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)
	}

	type sinkStatsResp struct {
		SinkName             string `json:"sink_name"`
		StreamName           string `json:"stream_name"`
		UniqueEvents         int    `json:"unique_events"`
		WALRowsPersisted     int    `json:"wal_rows_persisted"`
		LogicalDuplicates    int    `json:"logical_duplicates"`
		ReloadedFromDisk     int    `json:"reloaded_from_disk"`
		RedeliveredDedupHits int    `json:"redelivered_dedup_hits"`
		RawSecretMatches     int    `json:"raw_secret_matches"`
		FailedSyncCount      int    `json:"failed_sync_count"`
		UnsyncedWALRows      int    `json:"unsynced_wal_rows"`
		IntegrityConflicts   int    `json:"integrity_conflicts"`
		Events               []struct {
			EventID         string    `json:"event_id"`
			EventType       string    `json:"event_type"`
			TenantAccountID string    `json:"tenant_account_id"`
			ReceiptID       string    `json:"receipt_id"`
			Stream          string    `json:"stream"`
			ChecksumSHA256  string    `json:"checksum_sha256"`
			AcknowledgedAt  time.Time `json:"acknowledged_at"`
		} `json:"events"`
	}
	getStats := func() sinkStatsResp {
		resp, gerr := http.Get(ctrlBase + "/siem/stats") // #nosec G107 -- локальный loopback контрольный порт
		require.NoError(t, gerr)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var out sinkStatsResp
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
		return out
	}

	httpSink, err := auditdelivery.NewHTTPSink(auditdelivery.HTTPSinkConfig{
		EndpointURL:  siemURL,
		ExpectedSink: auditdelivery.DefaultSIEMSinkName,
		HTTPClient: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			},
		},
		StaticHeaders: map[string]string{"X-Source-Cluster": "kaname-w7-e05-persistent"},
	})
	require.NoError(t, err)

	pgStore := auditdelivery.NewPGOutboxStore(pool)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	simNow := time.Now().UTC()
	shipper, err := auditdelivery.NewShipper(auditdelivery.ShipperConfig{
		Store:            pgStore,
		Sink:             httpSink,
		BatchSize:        50,
		BaseBackoff:      10 * time.Millisecond,
		MaxBackoff:       2 * time.Second,
		MaxOutboxDepth:   100,
		EmergencyReserve: 20,
		Clock:            func() time.Time { return simNow },
		Logger:           logger,
	})
	require.NoError(t, err)

	emitEvent := func(evType, tenantID string, payload map[string]any) time.Time {
		wtx, werr := baseRepo.Writer(ctx)
		require.NoError(t, werr)
		require.NoError(t, wtx.EmitAuditEvent(ctx, service.AuditEvent{
			EventType: evType, TenantAccountID: tenantID, Payload: payload,
		}))
		require.NoError(t, wtx.Commit(ctx))
		return time.Now().UTC()
	}

	drainAll := func() int {
		var total int
		for {
			simNow = time.Now().UTC().Add(time.Hour)
			n, serr := shipper.ShipOnce(ctx)
			require.NoError(t, serr)
			if n == 0 {
				break
			}
			total += n
		}
		return total
	}

	// Drain initial account seed events cleanly.
	_ = drainAll()

	// 1. Measure observed commits to the receiver's successful fsync per event
	// under the default runtime batch size and two-second poll interval.
	const normalCount = 200
	commitTimes := make([]time.Time, normalCount)
	for i := 0; i < normalCount; i++ {
		accID := string(accA.ID)
		if i%4 == 0 {
			accID = string(accB.ID)
		}
		commitTimes[i] = emitEvent("iam.workload_federation.token_exchanged", accID, map[string]any{
			"purpose": "WORKLOAD", "seq": i, "phase": "normal",
		})
	}
	normalShipper, err := auditdelivery.NewShipper(auditdelivery.ShipperConfig{Store: pgStore, Sink: httpSink, Logger: logger})
	require.NoError(t, err)
	poll := time.NewTicker(2 * time.Second)
	defer poll.Stop()
	var normalDelivered int
	for normalDelivered < normalCount {
		<-poll.C
		n, serr := normalShipper.ShipOnce(ctx)
		require.NoError(t, serr)
		require.Greater(t, n, 0)
		normalDelivered += n
	}
	poll.Stop()
	ackTimes := make(map[string]time.Time)
	for _, ev := range getStats().Events {
		ackTimes[ev.EventID] = ev.AcknowledgedAt
	}
	normalRows, err := pool.Query(ctx, `
SELECT id, (event_payload->>'seq')::integer
  FROM kaname.audit_outbox WHERE event_payload->>'phase' = 'normal'`)
	require.NoError(t, err)
	defer normalRows.Close()
	latencies := make([]time.Duration, 0, normalCount)
	for normalRows.Next() {
		var eventID string
		var seq int
		require.NoError(t, normalRows.Scan(&eventID, &seq))
		ack, found := ackTimes[eventID]
		require.True(t, found, "missing durable acceptance for %s", eventID)
		require.GreaterOrEqual(t, seq, 0)
		require.Less(t, seq, len(commitTimes))
		latency := ack.Sub(commitTimes[seq])
		require.GreaterOrEqual(t, latency, time.Duration(0), "durable acceptance preceded observed commit for %s", eventID)
		latencies = append(latencies, latency)
	}
	require.NoError(t, normalRows.Err())
	require.Len(t, latencies, normalCount)
	slices.Sort(latencies)
	normP50 := latencies[(len(latencies)*50+99)/100-1]
	normP95 := latencies[(len(latencies)*95+99)/100-1]
	normMax := latencies[len(latencies)-1]
	require.LessOrEqual(t, normP95, 60*time.Second)

	// 2. Real lost ACK after fsync on persistent e2e-sink -> shipper retries -> 0 computed duplicates!
	for i := 0; i < 10; i++ {
		emitEvent("iam.workload_federation.token_exchanged", string(accA.ID), map[string]any{
			"phase": "lost_ack", "seq": i,
		})
	}
	postCtrl("/siem/drop-ack-next?n=1")
	simNow = time.Now().UTC().Add(time.Second)
	nLost, errLost := shipper.ShipOnce(ctx)
	require.Error(t, errLost, "dropped TCP ACK after fsync must fail closed so PG rows stay pending")
	require.Zero(t, nLost)
	pendingLost, err := pgStore.PendingCount(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(10), pendingLost)

	simNow = simNow.Add(10 * time.Second)
	nLostRec, err := shipper.ShipOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 10, nLostRec)
	statsAfterLost := getStats()
	require.GreaterOrEqual(t, statsAfterLost.RedeliveredDedupHits, 10, "e2e-sink must deduplicate all 10 redelivered events against disk WAL")
	require.Zero(t, statsAfterLost.LogicalDuplicates)

	// 3. Real partial ACK -> half sent, half retried cleanly!
	for i := 0; i < 10; i++ {
		emitEvent("iam.workload_federation.token_exchanged", string(accA.ID), map[string]any{
			"phase": "partial_ack", "seq": i,
		})
	}
	postCtrl("/siem/partial-ack-next?n=1")
	simNow = simNow.Add(10 * time.Second)
	nPart1, err := shipper.ShipOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 5, nPart1)
	pendingPart, err := pgStore.PendingCount(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(5), pendingPart)

	simNow = simNow.Add(10 * time.Second)
	nPart2, err := shipper.ShipOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 5, nPart2)

	// 4. Real corrupt receipt -> HTTPSink fails closed (0 sent, pending=1 with invalid_receipt_timestamp), then retry succeeds!
	emitEvent("iam.sa_key.revoked", string(accA.ID), map[string]any{"phase": "corrupt_rcpt"})
	postCtrl("/siem/corrupt-receipt-next?n=1")
	simNow = simNow.Add(10 * time.Second)
	nCorrupt, err := shipper.ShipOnce(ctx)
	require.NoError(t, err)
	require.Zero(t, nCorrupt, "corrupt receipt MUST NOT mark row sent")
	var corruptErrCnt int
	require.NoError(t, pool.QueryRow(ctx, `
SELECT count(*) FROM kaname.audit_outbox_sink_deliveries
 WHERE sink_name = $1 AND status = 'pending' AND last_error = 'invalid_receipt_timestamp'`,
		auditdelivery.DefaultSIEMSinkName).Scan(&corruptErrCnt))
	require.Equal(t, 1, corruptErrCnt)
	simNow = simNow.Add(10 * time.Second)
	nCorruptRec, err := shipper.ShipOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, nCorruptRec)

	// An append followed by two failed syncs must leave one staged WAL row and
	// no durable acknowledgment, including on the retry that writes no new row.
	beforeSyncFailure := getStats()
	emitEvent("iam.workload_federation.token_exchanged", string(accA.ID), map[string]any{"phase": "sync_failure"})
	postCtrl("/siem/fail-sync-next?n=2")
	for i := 1; i <= 2; i++ {
		simNow = simNow.Add(10 * time.Second)
		n, syncErr := shipper.ShipOnce(ctx)
		require.ErrorContains(t, syncErr, "HTTP 500")
		require.Zero(t, n)
		pending, countErr := pgStore.PendingCount(ctx)
		require.NoError(t, countErr)
		require.Equal(t, int64(1), pending)
		stats := getStats()
		require.Equal(t, i, stats.FailedSyncCount)
		require.Equal(t, 1, stats.UnsyncedWALRows)
		require.Equal(t, beforeSyncFailure.UniqueEvents, stats.UniqueEvents)
	}
	simNow = simNow.Add(10 * time.Second)
	nSynced, err := shipper.ShipOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, nSynced)
	afterSync := getStats()
	require.Zero(t, afterSync.UnsyncedWALRows)
	require.Equal(t, beforeSyncFailure.UniqueEvents+1, afterSync.UniqueEvents)
	require.Equal(t, beforeSyncFailure.WALRowsPersisted+1, afterSync.WALRowsPersisted)

	var conflict auditdelivery.Record
	var conflictPayload []byte
	require.NoError(t, pool.QueryRow(ctx, `
SELECT id, event_type, tenant_account_id, created_at, event_payload
  FROM kaname.audit_outbox WHERE event_payload->>'phase' = 'sync_failure'`).Scan(
		&conflict.EventID, &conflict.EventType, &conflict.TenantAccountID, &conflict.CreatedAt, &conflictPayload))
	require.NoError(t, json.Unmarshal(conflictPayload, &conflict.Payload))
	conflict.Payload["phase"] = "changed_content"
	conflictingReceipt, err := httpSink.DeliverBatch(ctx, []auditdelivery.Record{conflict})
	require.NoError(t, err)
	require.Empty(t, conflictingReceipt.Acknowledged)
	require.Equal(t, "event_integrity_conflict", conflictingReceipt.Rejected[conflict.EventID])

	preStopStats := getStats()
	preStopUnique := preStopStats.UniqueEvents
	require.Equal(t, 1, preStopStats.IntegrityConflicts)
	require.Equal(t, afterSync.WALRowsPersisted, preStopStats.WALRowsPersisted)
	require.Zero(t, preStopStats.LogicalDuplicates)

	// Stop the receiver, accumulate the configured routine limit plus emergency
	// events, then start a new process against the same WAL directory.
	_, _, err = pgStore.EnsureSIEMBudget(ctx)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE kaname.workload_siem_budget SET max_depth=100, emergency_reserve=20`)
	require.NoError(t, err)
	outageStart := time.Now()
	stopSink(sinkProc)
	sinkProc = nil

	for i := 0; i < 80; i++ {
		require.NoError(t, shipper.AdmitEnqueue(int64(i), "iam.workload_federation.token_exchanged"))
		emitEvent("iam.workload_federation.token_exchanged", string(accA.ID), map[string]any{
			"phase": "real_outage", "seq": i,
		})
	}
	// Real writes (including an SQL-issued PROVIDER_REF credential) must
	// roll back at the boundary, with no pending debt for a rejected write.
	for _, evType := range []string{"iam.workload_federation.token_exchanged", "iam.sa_key.issued"} {
		_, err = pool.Exec(ctx, `INSERT INTO kaname.audit_outbox(id, event_type, event_payload)
        VALUES ('evt_1234567890123456789012', $1, '{"trust_format":"PROVIDER_REF"}')`, evType)
		require.ErrorContains(t, err, "SQLSTATE 53000")
	}
	require.ErrorIs(t, shipper.AdmitEnqueue(80, "iam.workload_federation.token_exchanged"), auditdelivery.ErrOutboxReserveExhausted)
	require.NoError(t, shipper.AdmitEnqueue(80, "iam.workload_federation.binding_revoked"))

	emitEvent("iam.workload_federation.binding_revoked", string(accA.ID), map[string]any{"phase": "outage_emergency_a1"})
	emitEvent("iam.workload_federation.key_revoked", string(accA.ID), map[string]any{"phase": "outage_emergency_a2"})
	emitEvent("iam.workload_federation.issuer_disabled", string(accB.ID), map[string]any{"phase": "outage_emergency_b1"})

	simNow = time.Now().UTC().Add(time.Minute)
	nDown, errDown := shipper.ShipOnce(ctx)
	require.Error(t, errDown, "shipping against stopped e2e-sink process must fail with connection error")
	require.Zero(t, nDown)
	pendingDuringOutage, err := pgStore.PendingCount(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(83), pendingDuringOutage)

	// Restart brand-new e2e-sink OS process pointing at the EXACT SAME disk WAL directory!
	sinkProc = startSink()
	outageDuration := time.Since(outageStart)
	restartedStats := getStats()
	require.Equal(t, preStopUnique, restartedStats.ReloadedFromDisk, "restarted e2e-sink must reload 100%% of previously fsync-ed events from disk WAL")
	require.Equal(t, preStopUnique, restartedStats.UniqueEvents)
	require.Zero(t, restartedStats.LogicalDuplicates)

	// Drain all 83 pending outage events; verify emergency revocations drain FIRST!
	preRecoveryCount := len(restartedStats.Events)
	simNow = simNow.Add(time.Minute)
	firstRecovN, err := shipper.ShipOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 3, firstRecovN, "first recovery pass at brownout depth must prioritize the 3 emergency revocation events")
	afterFirstRecov := getStats()
	for _, ev := range afterFirstRecov.Events[preRecoveryCount:] {
		require.True(t, auditdelivery.IsEmergencyRevocationEvent(ev.EventType),
			"expected emergency revocation event first after outage, got %s", ev.EventType)
	}
	restDrained := drainAll()
	require.Equal(t, 80, restDrained)

	pendingFinal, err := pgStore.PendingCount(ctx)
	require.NoError(t, err)
	require.Zero(t, pendingFinal)
	var budgetPending int64
	require.NoError(t, pool.QueryRow(ctx, `SELECT pending FROM kaname.workload_siem_budget`).Scan(&budgetPending))
	require.Zero(t, budgetPending)

	// 6. Authoritative PG <-> Disk WAL reconciliation + computed logical_duplicates == 0!
	finalStats := getStats()
	require.Zero(t, finalStats.RawSecretMatches)
	require.Zero(t, finalStats.LogicalDuplicates)

	// Read raw events.wal directly from disk and independently compute duplicates + checksums.
	walRaw, err := os.ReadFile(filepath.Join(stateDir, "events.wal")) // #nosec G304 -- тестовый каталог t.TempDir()
	require.NoError(t, err)
	type walRow struct {
		Source          string `json:"source"`
		Sink            string `json:"sink"`
		Stream          string `json:"stream"`
		ReceiptID       string `json:"receipt_id"`
		EventID         string `json:"event_id"`
		TenantAccountID string `json:"tenant_account_id"`
		ChecksumSHA256  string `json:"checksum_sha256"`
	}
	diskByID := make(map[string]walRow)
	var diskLines int
	sc := bufio.NewScanner(strings.NewReader(string(walRaw)))
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		diskLines++
		var wr walRow
		require.NoError(t, json.Unmarshal([]byte(line), &wr))
		require.Equal(t, "kaname-w7-e05-persistent", wr.Source)
		diskByID[wr.EventID] = wr
	}
	require.NoError(t, sc.Err())
	computedLogicalDupes := diskLines - len(diskByID)
	require.Zero(t, computedLogicalDupes, "computed logical duplicates from raw disk WAL must be 0")

	rows, err := pool.Query(ctx, `
SELECT o.id, o.event_type, COALESCE(o.tenant_account_id, ''), o.created_at, o.event_payload,
       COALESCE(d.status, 'missing'),
       d.sent_at IS NOT NULL,
       COALESCE(d.receipt_id, ''),
       COALESCE(d.receipt_stream, ''),
       COALESCE(d.receipt_checksum, ''),
       COALESCE(d.last_error, '')
  FROM kaname.audit_outbox o
  LEFT JOIN kaname.audit_outbox_sink_deliveries d
    ON d.event_id = o.id AND d.sink_name = $1`, auditdelivery.DefaultSIEMSinkName)
	require.NoError(t, err)
	defer rows.Close()

	var pgTotal, pgSent, pgDurableVerified int
	for rows.Next() {
		var event auditdelivery.Record
		var sourcePayload []byte
		var st, rcptID, rcptStream, rcptSum, lastErr string
		var hasSentAt bool
		require.NoError(t, rows.Scan(&event.EventID, &event.EventType, &event.TenantAccountID, &event.CreatedAt, &sourcePayload,
			&st, &hasSentAt, &rcptID, &rcptStream, &rcptSum, &lastErr))
		require.NoError(t, json.Unmarshal(sourcePayload, &event.Payload))
		sourceChecksum, checksumErr := auditdelivery.ComputeEventChecksumSHA256(event)
		require.NoError(t, checksumErr)
		pgTotal++
		require.Equal(t, "sent", st)
		require.True(t, hasSentAt)
		require.Empty(t, lastErr)
		require.NotEmpty(t, rcptID)
		require.Equal(t, "kaname-iam-audit-v1", rcptStream)
		require.Equal(t, sourceChecksum, rcptSum)
		pgSent++
		wr, onDisk := diskByID[event.EventID]
		require.True(t, onDisk, "PG audit_outbox event %s missing from persistent disk WAL", event.EventID)
		require.Equal(t, auditdelivery.DefaultSIEMSinkName, wr.Sink)
		require.Equal(t, event.TenantAccountID, wr.TenantAccountID)
		require.Equal(t, wr.ReceiptID, rcptID)
		require.Equal(t, wr.Stream, rcptStream)
		require.Equal(t, wr.ChecksumSHA256, rcptSum)
		pgDurableVerified++
	}
	require.NoError(t, rows.Err())
	require.Equal(t, pgTotal, pgSent)
	require.Equal(t, pgTotal, pgDurableVerified)
	require.Equal(t, pgTotal, len(diskByID))

	// 7. Two separately authenticated readers on the SIEM TLS listener. The
	// control port issues the test identities but does not serve these reads.
	registerReader := func(account string) string {
		body, err := json.Marshal(map[string]string{"tenant_account_id": account})
		require.NoError(t, err)
		resp, err := http.Post(ctrlBase+"/siem/readers", "application/json", strings.NewReader(string(body))) // #nosec G107 -- локальный порт оператора стенда
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var result struct {
			Token string `json:"reader_token"`
		}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&result))
		require.NotEmpty(t, result.Token)
		return result.Token
	}
	newReaderClient := func() *http.Client {
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		}}
		t.Cleanup(client.CloseIdleConnections)
		return client
	}
	type readerEvent struct {
		EventID         string `json:"event_id"`
		TenantAccountID string `json:"tenant_account_id"`
		ReceiptID       string `json:"receipt_id"`
	}
	fetchTenantEvents := func(client *http.Client, token, requestedAccount string, wantStatus int) []readerEvent {
		u := url.URL{Scheme: "https", Host: siemAddr, Path: "/v1/siem/events"}
		if requestedAccount != "" {
			u.RawQuery = url.Values{"tenant_account_id": {requestedAccount}}.Encode()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		require.NoError(t, err)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req) // #nosec G704 -- локальный TLS listener тестового приёмника
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, wantStatus, resp.StatusCode)
		if wantStatus != http.StatusOK {
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Empty(t, body)
			return nil
		}
		var out struct {
			Events []readerEvent `json:"events"`
		}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
		return out.Events
	}
	tokenA, tokenB := registerReader(string(accA.ID)), registerReader(string(accB.ID))
	require.True(t, tokenA != tokenB, "test readers must have independent credentials")
	readerA, readerB := newReaderClient(), newReaderClient()
	fetchTenantEvents(readerA, "", "", http.StatusUnauthorized)
	fetchTenantEvents(readerA, tokenA, string(accB.ID), http.StatusForbidden)
	fetchTenantEvents(readerB, tokenB, string(accA.ID), http.StatusForbidden)
	evA := fetchTenantEvents(readerA, tokenA, "", http.StatusOK)
	evB := fetchTenantEvents(readerB, tokenB, "", http.StatusOK)
	require.GreaterOrEqual(t, len(evA), 250)
	require.GreaterOrEqual(t, len(evB), 51)
	var crossLeak int
	for _, e := range evA {
		row := diskByID[e.EventID]
		if e.TenantAccountID != string(accA.ID) || row.TenantAccountID != string(accA.ID) || row.ReceiptID != e.ReceiptID {
			crossLeak++
		}
	}
	for _, e := range evB {
		row := diskByID[e.EventID]
		if e.TenantAccountID != string(accB.ID) || row.TenantAccountID != string(accB.ID) || row.ReceiptID != e.ReceiptID {
			crossLeak++
		}
	}
	require.Zero(t, crossLeak, "two-account reader visibility isolation failed")

	// 8. Secret-leak guard verification.
	secretErr := auditdelivery.ValidatePayloadNoSecrets(map[string]any{
		"note": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlMTIzNDU2",
	})
	require.ErrorIs(t, secretErr, auditdelivery.ErrSecretMaterialDetected)

	t.Logf("Wave7 E05 Persistent WAL: p50=%s p95=%s max=%s reloaded=%d pg_total=%d durable_verified=%d disk_lines=%d computed_dupes=%d accA=%d accB=%d leaks=%d",
		normP50, normP95, normMax, restartedStats.ReloadedFromDisk, pgTotal, pgDurableVerified, diskLines, computedLogicalDupes, len(evA), len(evB), crossLeak)

	if outPath := strings.TrimSpace(os.Getenv("KANAME_E05_PERSISTENT_REPORT_PATH")); outPath != "" {
		rep := e05PersistentReport{
			MeasuredAtUTC:               time.Now().UTC().Format(time.RFC3339),
			SinkBinaryPath:              "e2e-sink",
			NormalEvents:                normalCount,
			NormalP50Ms:                 float64(normP50.Microseconds()) / 1000.0,
			NormalP95Ms:                 float64(normP95.Microseconds()) / 1000.0,
			NormalMaxMs:                 float64(normMax.Microseconds()) / 1000.0,
			LostAckRecovered:            true,
			LostAckRedeliveredDedupHits: statsAfterLost.RedeliveredDedupHits,
			PartialAckRecovered:         true,
			CorruptReceiptFailedClosed:  true,
			SyncFailureRecovered:        true,
			IntegrityConflictRejected:   true,
			RealProcessOutageRestarted:  true,
			ProcessOutageMs:             float64(outageDuration.Microseconds()) / 1000.0,
			ReloadedFromDiskWAL:         restartedStats.ReloadedFromDisk,
			BufferedDuringOutage:        pendingDuringOutage,
			EmergencyPriorityFirstBatch: true,
			PGOutboxTotal:               pgTotal,
			PGSIEMSent:                  pgSent,
			PGSIEMPending:               int(pendingFinal),
			PGDurableReceiptsVerified:   pgDurableVerified,
			DiskWALLines:                diskLines,
			DiskWALUniqueEvents:         len(diskByID),
			ComputedLogicalDuplicates:   computedLogicalDupes,
			AccountAReaderVisibleCount:  len(evA),
			AccountBReaderVisibleCount:  len(evB),
			CrossAccountLeakCount:       crossLeak,
			SecretGuardBlocked:          true,
			Verdict:                     "PASS",
		}
		raw, merr := json.MarshalIndent(rep, "", "  ")
		require.NoError(t, merr)
		require.NoError(t, os.WriteFile(outPath, raw, 0o600))
	}
}
