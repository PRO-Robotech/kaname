// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command e2e-sink provides the in-network test doubles required by the R4
// two-cluster kind E2E test and E05 persistent SIEM verification:
//   - :14465 implicit-TLS SMTP inbox for Kaname Login Lane verification emails;
//   - :18443 HTTPS SIEM batch ingest endpoint backed by an fsync-ed disk WAL
//     returning durable structured receipts (sink, stream, receipt_id,
//     checksum_sha256, acknowledged_at) with injectable 503, lost-ACK, partial-ACK,
//     and corrupt-receipt faults plus secret-absence scanning;
//   - :18444 HTTPS redirect trap proving Pod probes never follow 3xx redirects;
//   - :18445 HTTPS untrusted-CA endpoint proving Pod probes reject rogue TLS;
//   - :18080 control/inspection API consumed exclusively by e2e-driver and tests.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
)

var (
	jwtLikeRE     = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	privateKeyRE  = regexp.MustCompile(`BEGIN [A-Z0-9 ]*PRIVATE KEY`)
	bearerTokenRE = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._-]{16,}`)
)

type mailMessage struct {
	From       string
	To         []string
	Data       string
	ReceivedAt time.Time
}

type siemEventWire struct {
	EventID         string         `json:"event_id"`
	EventType       string         `json:"event_type"`
	TenantAccountID string         `json:"tenant_account_id"`
	CreatedAt       string         `json:"created_at"`
	Payload         map[string]any `json:"payload"`
	ChecksumSHA256  string         `json:"checksum_sha256,omitempty"`
}

type siemReceiptWire struct {
	Sink           string `json:"sink"`
	Stream         string `json:"stream"`
	ReceiptID      string `json:"receipt_id"`
	ChecksumSHA256 string `json:"checksum_sha256"`
	AcknowledgedAt string `json:"acknowledged_at"`
}

type siemEventSummary struct {
	Source          string `json:"source"`
	EventID         string `json:"event_id"`
	EventType       string `json:"event_type"`
	TenantAccountID string `json:"tenant_account_id"`
	CreatedAt       string `json:"created_at"`
	Sink            string `json:"sink"`
	Stream          string `json:"stream"`
	ReceiptID       string `json:"receipt_id"`
	ChecksumSHA256  string `json:"checksum_sha256"`
	AcknowledgedAt  string `json:"acknowledged_at"`
	payload         map[string]any
}

type persistedWALEntry struct {
	Source          string         `json:"source"`
	Sink            string         `json:"sink"`
	Stream          string         `json:"stream"`
	ReceiptID       string         `json:"receipt_id"`
	EventID         string         `json:"event_id"`
	EventType       string         `json:"event_type"`
	TenantAccountID string         `json:"tenant_account_id"`
	CreatedAt       string         `json:"created_at"`
	Payload         map[string]any `json:"payload"`
	ChecksumSHA256  string         `json:"checksum_sha256"`
}

type siemEventKey struct {
	source  string
	eventID string
}

type sinkStore struct {
	mu                  sync.Mutex
	sinkName            string
	streamName          string
	stateDir            string
	walFile             *os.File
	mails               []mailMessage
	siemByID            map[siemEventKey]siemEventSummary
	readerAccounts      map[[sha256.Size]byte]string
	siemOrder           []siemEventKey
	unsyncedWAL         []persistedWALEntry
	unsyncedChecksums   map[siemEventKey]string
	walRowsPersisted    int
	reloadedFromDisk    int
	redeliveredDedupHit int
	siemRawSecretHit    int
	siemFailNext        int
	siemFailed503       int
	siemFailSyncNext    int
	siemFailedSync      int
	siemConflicts       int
	siemDropAckNext     int
	siemDroppedAck      int
	siemPartialAckNext  int
	siemPartialAcked    int
	siemCorruptNext     int
	siemCorrupted       int
	siemBatchesOK       int
	siemSeq             int64

	redirectTrapHits     atomic.Int64
	redirectCapturedHits atomic.Int64
}

func openSinkStore(stateDir, sinkName, streamName string) (*sinkStore, error) {
	if strings.TrimSpace(sinkName) == "" {
		sinkName = auditdelivery.DefaultSIEMSinkName
	}
	if strings.TrimSpace(streamName) == "" {
		streamName = "kaname-iam-audit-v1"
	}
	st := &sinkStore{
		sinkName:          strings.TrimSpace(sinkName),
		streamName:        strings.TrimSpace(streamName),
		stateDir:          strings.TrimSpace(stateDir),
		siemByID:          make(map[siemEventKey]siemEventSummary),
		readerAccounts:    make(map[[sha256.Size]byte]string),
		unsyncedChecksums: make(map[siemEventKey]string),
	}
	if st.stateDir == "" {
		return nil, fmt.Errorf("e2e-sink state directory is required for durable receipts")
	}
	if err := os.MkdirAll(st.stateDir, 0o750); err != nil { // #nosec G703 -- каталог состояния задан явным флагом --state-dir
		return nil, fmt.Errorf("create e2e-sink state dir: %w", err)
	}
	walPath := filepath.Join(st.stateDir, "events.wal")
	var recovered []persistedWALEntry
	if raw, err := os.ReadFile(walPath); err == nil { // #nosec G304,G703 -- файл журнала WAL внутри каталога --state-dir
		scanner := bufio.NewScanner(strings.NewReader(string(raw)))
		scanner.Buffer(make([]byte, 64*1024), 4<<20)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			var entry persistedWALEntry
			if uerr := json.Unmarshal([]byte(line), &entry); uerr != nil {
				return nil, fmt.Errorf("decode persisted WAL line: %w", uerr)
			}
			recovered = append(recovered, entry)
		}
		if serr := scanner.Err(); serr != nil {
			return nil, fmt.Errorf("scan persisted WAL: %w", serr)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read persisted WAL: %w", err)
	}
	f, err := os.OpenFile(walPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304,G703 -- файл журнала WAL внутри каталога --state-dir
	if err != nil {
		return nil, fmt.Errorf("open WAL for append: %w", err)
	}
	// An interrupted process can leave writes visible in the OS buffer. Confirm
	// their durability before issuing any receipt from the recovered index.
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("sync recovered WAL: %w", err)
	}
	st.walFile = f
	st.siemSeq = int64(len(recovered))
	st.reloadedFromDisk = len(recovered)
	st.publishSyncedEntries(recovered, time.Now().UTC().Format(time.RFC3339Nano))
	return st, nil
}

func (s *sinkStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.walFile == nil {
		return nil
	}
	_ = s.walFile.Sync()
	err := s.walFile.Close()
	s.walFile = nil
	return err
}

const siemIntegrityConflict = "event_integrity_conflict"

// appendEventLocked stages an event for the next fsync. Pending and durable
// entries both reserve the event key, but only durable entries can be acknowledged.
func (s *sinkStore) appendEventLocked(key siemEventKey, ev siemEventWire) (string, error) {
	if err := auditdelivery.ValidatePayloadNoSecrets(ev.Payload); err != nil {
		return "secret_material_blocked", nil
	}
	checksum, err := auditdelivery.ComputeEventFieldsChecksumSHA256(
		ev.EventID,
		ev.EventType,
		ev.TenantAccountID,
		ev.CreatedAt,
		ev.Payload,
	)
	if err != nil {
		return "", err
	}
	if ev.ChecksumSHA256 != "" && ev.ChecksumSHA256 != checksum {
		return "event_checksum_mismatch", nil
	}
	existingChecksum, exists := s.unsyncedChecksums[key]
	if durable, ok := s.siemByID[key]; ok {
		existingChecksum, exists = durable.ChecksumSHA256, true
	}
	if exists {
		if existingChecksum != checksum {
			s.siemConflicts++
			return siemIntegrityConflict, nil
		}
		s.redeliveredDedupHit++
		return "", nil
	}

	entry := persistedWALEntry{
		Source:          key.source,
		Sink:            s.sinkName,
		Stream:          s.streamName,
		ReceiptID:       fmt.Sprintf("%s-%s-%06d", s.sinkName, s.streamName, s.siemSeq+1),
		EventID:         ev.EventID,
		EventType:       ev.EventType,
		TenantAccountID: ev.TenantAccountID,
		CreatedAt:       ev.CreatedAt,
		Payload:         ev.Payload,
		ChecksumSHA256:  checksum,
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return "", fmt.Errorf("marshal WAL entry: %w", err)
	}
	if _, err := s.walFile.Write(append(encoded, '\n')); err != nil {
		return "", fmt.Errorf("write WAL entry: %w", err)
	}
	s.siemSeq++
	s.unsyncedWAL = append(s.unsyncedWAL, entry)
	s.unsyncedChecksums[key] = checksum
	return "", nil
}

func (s *sinkStore) publishSyncedEntries(entries []persistedWALEntry, acknowledgedAt string) {
	s.walRowsPersisted += len(entries)
	for _, entry := range entries {
		key := siemEventKey{source: entry.Source, eventID: entry.EventID}
		if _, exists := s.siemByID[key]; exists {
			continue
		}
		s.siemByID[key] = siemEventSummary{
			Source:          entry.Source,
			EventID:         entry.EventID,
			EventType:       entry.EventType,
			TenantAccountID: entry.TenantAccountID,
			CreatedAt:       entry.CreatedAt,
			Sink:            entry.Sink,
			Stream:          entry.Stream,
			ReceiptID:       entry.ReceiptID,
			ChecksumSHA256:  entry.ChecksumSHA256,
			AcknowledgedAt:  acknowledgedAt,
			payload:         entry.Payload,
		}
		s.siemOrder = append(s.siemOrder, key)
	}
}

func (s *sinkStore) syncWALLocked() error {
	if len(s.unsyncedWAL) == 0 {
		return nil
	}
	if s.siemFailSyncNext > 0 {
		s.siemFailSyncNext--
		s.siemFailedSync++
		return fmt.Errorf("injected WAL sync failure")
	}
	if err := s.walFile.Sync(); err != nil {
		return err
	}
	s.publishSyncedEntries(s.unsyncedWAL, time.Now().UTC().Format(time.RFC3339Nano))
	s.unsyncedWAL = s.unsyncedWAL[:0]
	clear(s.unsyncedChecksums)
	return nil
}

func main() {
	certFile := flag.String("cert", "/pki/srv.crt", "TLS server certificate PEM")
	keyFile := flag.String("key", "/pki/srv.key", "TLS server private key PEM")
	stateDir := flag.String("state-dir", "/tmp/e2e-sink-state", "Durable fsync WAL directory for persisted SIEM events")
	sinkName := flag.String("sink-name", auditdelivery.DefaultSIEMSinkName, "Sink identifier returned in durable SIEM receipts")
	streamName := flag.String("stream-name", "kaname-iam-audit-v1", "Stream identifier returned in durable SIEM receipts")
	smtpAddr := flag.String("smtp-addr", ":14465", "Implicit-TLS SMTP listen address (empty to disable)")
	siemAddr := flag.String("siem-addr", ":18443", "HTTPS SIEM ingest listen address")
	redirectAddr := flag.String("redirect-addr", ":18444", "HTTPS redirect trap listen address (empty to disable)")
	untrustedAddr := flag.String("untrusted-addr", ":18445", "HTTPS untrusted CA listen address (empty to disable)")
	controlAddr := flag.String("control-addr", ":18080", "HTTP control/inspection listen address")
	flag.Parse()

	srvCert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatalf("load server keypair: %v", err)
	}
	rogueCert, err := generateRogueCert()
	if err != nil {
		log.Fatalf("generate rogue cert: %v", err)
	}

	store, err := openSinkStore(*stateDir, *sinkName, *streamName)
	if err != nil {
		log.Fatalf("open sink store: %v", err)
	}
	defer func() { _ = store.Close() }()

	errCh := make(chan error, 5)

	if strings.TrimSpace(*smtpAddr) != "" {
		go func() { errCh <- runImplicitTLSSMTP(*smtpAddr, srvCert, store) }()
	}
	go func() { errCh <- runSIEMHTTPS(*siemAddr, srvCert, store) }()
	if strings.TrimSpace(*redirectAddr) != "" {
		go func() { errCh <- runRedirectTrapHTTPS(*redirectAddr, srvCert, store) }()
	}
	if strings.TrimSpace(*untrustedAddr) != "" {
		go func() { errCh <- runUntrustedHTTPS(*untrustedAddr, rogueCert) }()
	}
	go func() { errCh <- runControlHTTP(*controlAddr, store) }()

	log.Printf("e2e-sink started (smtp=%s, siem=%s, redirect=%s, untrusted=%s, control=%s, state_dir=%s, reloaded=%d)",
		*smtpAddr, *siemAddr, *redirectAddr, *untrustedAddr, *controlAddr, *stateDir, store.reloadedFromDisk)
	log.Fatalf("e2e-sink exited: %v", <-errCh)
}

func runImplicitTLSSMTP(addr string, cert tls.Certificate, store *sinkStore) error {
	ln, err := tls.Listen("tcp", addr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		return fmt.Errorf("smtp listen: %w", err)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go handleSMTPConn(conn, store)
	}
}

func handleSMTPConn(conn net.Conn, store *sinkStore) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeLine := func(s string) error {
		if _, err := rw.WriteString(s + "\r\n"); err != nil {
			return err
		}
		return rw.Flush()
	}

	if err := writeLine("220 kaname-r4-sink ESMTP"); err != nil {
		return
	}
	var from string
	var rcpts []string

	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "EHLO "):
			if err := writeLine("250-kaname-r4-sink"); err != nil {
				return
			}
			if err := writeLine("250 8BITMIME"); err != nil {
				return
			}
		case strings.HasPrefix(upper, "HELO "):
			if err := writeLine("250 kaname-r4-sink"); err != nil {
				return
			}
		case strings.HasPrefix(upper, "MAIL FROM:"):
			from = extractAddr(line[len("MAIL FROM:"):])
			rcpts = nil
			if err := writeLine("250 2.1.0 OK"); err != nil {
				return
			}
		case strings.HasPrefix(upper, "RCPT TO:"):
			rcpts = append(rcpts, extractAddr(line[len("RCPT TO:"):]))
			if err := writeLine("250 2.1.5 OK"); err != nil {
				return
			}
		case upper == "DATA":
			if err := writeLine("354 Start mail input; end with <CRLF>.<CRLF>"); err != nil {
				return
			}
			var body strings.Builder
			for {
				dline, derr := rw.ReadString('\n')
				if derr != nil {
					return
				}
				trimmed := strings.TrimRight(dline, "\r\n")
				if trimmed == "." {
					break
				}
				if strings.HasPrefix(trimmed, "..") {
					trimmed = trimmed[1:]
				}
				body.WriteString(trimmed)
				body.WriteByte('\n')
			}
			store.mu.Lock()
			store.mails = append(store.mails, mailMessage{
				From:       from,
				To:         append([]string(nil), rcpts...),
				Data:       body.String(),
				ReceivedAt: time.Now().UTC(),
			})
			store.mu.Unlock()
			from = ""
			rcpts = nil
			if err := writeLine("250 2.0.0 OK"); err != nil {
				return
			}
		case upper == "RSET":
			from = ""
			rcpts = nil
			if err := writeLine("250 OK"); err != nil {
				return
			}
		case upper == "NOOP":
			if err := writeLine("250 OK"); err != nil {
				return
			}
		case upper == "QUIT":
			_ = writeLine("221 Bye")
			return
		default:
			if err := writeLine("502 Command not implemented"); err != nil {
				return
			}
		}
	}
}

func extractAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.IndexByte(s, '<'); i >= 0 {
		if j := strings.IndexByte(s[i+1:], '>'); j >= 0 {
			return strings.ToLower(strings.TrimSpace(s[i+1 : i+1+j]))
		}
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return strings.ToLower(fields[0])
}

func extractVerificationCode(data string) string {
	lines := strings.Split(strings.ReplaceAll(data, "\r\n", "\n"), "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "Код подтверждения:" {
			for _, nxt := range lines[i+1:] {
				if v := strings.TrimSpace(nxt); v != "" {
					return v
				}
			}
		}
	}
	return ""
}

func newSIEMHandler(store *sinkStore) http.Handler {
	mux := http.NewServeMux()
	// This read surface is distinct from the test operator's control port.
	mux.HandleFunc("GET /v1/siem/events", func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		store.mu.Lock()
		account, ok := store.readerAccounts[sha256.Sum256([]byte(token))]
		store.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if requested := r.URL.Query().Get("tenant_account_id"); requested != "" && requested != account {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		store.writeSIEMEvents(w, account, true)
	})
	mux.HandleFunc("/v1/siem/batches", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var batch struct {
			Events []siemEventWire `json:"events"`
		}
		if err := json.Unmarshal(raw, &batch); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		store.mu.Lock()
		if store.siemFailNext > 0 {
			store.siemFailNext--
			store.siemFailed503++
			store.mu.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"injected_transient_outage"}`))
			return
		}
		if jwtLikeRE.Match(raw) || privateKeyRE.Match(raw) || bearerTokenRE.Match(raw) {
			store.siemRawSecretHit++
		}

		lostAck := store.siemDropAckNext > 0
		partialAck := !lostAck && store.siemPartialAckNext > 0
		if partialAck {
			store.siemPartialAckNext--
			store.siemPartialAcked++
		}

		corruptReceipt := !lostAck && store.siemCorruptNext > 0
		if corruptReceipt {
			store.siemCorruptNext--
			store.siemCorrupted++
		}

		source := strings.TrimSpace(r.Header.Get("X-Source-Cluster"))
		accepted := make([]siemEventKey, 0, len(batch.Events))
		rejected := make(map[string]string)
		for i, ev := range batch.Events {
			if partialAck && i%2 == 1 {
				rejected[ev.EventID] = "transient_shard_busy"
				continue
			}
			key := siemEventKey{source: source, eventID: ev.EventID}
			reason, err := store.appendEventLocked(key, ev)
			if err != nil {
				store.mu.Unlock()
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if reason != "" {
				rejected[ev.EventID] = reason
				continue
			}
			accepted = append(accepted, key)
		}
		// Retry fsync even if every accepted event was already staged by an
		// earlier request whose fsync failed.
		if err := store.syncWALLocked(); err != nil {
			store.mu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if lostAck {
			store.siemDropAckNext--
			store.siemDroppedAck++
			store.mu.Unlock()
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			w.WriteHeader(http.StatusBadGateway)
			return
		}

		receipts := make(map[string]siemReceiptWire, len(accepted))
		for _, key := range accepted {
			if _, failed := rejected[key.eventID]; failed {
				continue
			}
			ev := store.siemByID[key]
			rcpt := siemReceiptWire{
				Sink:           ev.Sink,
				Stream:         ev.Stream,
				ReceiptID:      ev.ReceiptID,
				ChecksumSHA256: ev.ChecksumSHA256,
				AcknowledgedAt: ev.AcknowledgedAt,
			}
			if corruptReceipt {
				rcpt.AcknowledgedAt = fmt.Sprintf("rcpt-%d", store.siemSeq)
				rcpt.ChecksumSHA256 = "corrupted"
			}
			receipts[key.eventID] = rcpt
		}
		store.siemBatchesOK++
		store.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"receipts": receipts,
			"rejected": rejected,
		})
	})
	return mux
}

func runSIEMHTTPS(addr string, cert tls.Certificate, store *sinkStore) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           newSIEMHandler(store),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	return srv.ListenAndServeTLS("", "")
}

func runRedirectTrapHTTPS(addr string, cert tls.Certificate, store *sinkStore) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/redirect-trap", func(w http.ResponseWriter, r *http.Request) {
		store.redirectTrapHits.Add(1)
		http.Redirect(w, r, "https://sink.e2e.internal:18444/captured", http.StatusFound)
	})
	mux.HandleFunc("/captured", func(w http.ResponseWriter, _ *http.Request) {
		store.redirectCapturedHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"captured":true}`))
	})
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	return srv.ListenAndServeTLS("", "")
}

func runUntrustedHTTPS(addr string, rogueCert tls.Certificate) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"rogue":true}`))
	})
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{rogueCert}, MinVersion: tls.VersionTLS12},
	}
	return srv.ListenAndServeTLS("", "")
}

func parsePositiveN(r *http.Request) int {
	n := 1
	if raw := strings.TrimSpace(r.URL.Query().Get("n")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			n = parsed
		}
	}
	return n
}

func newControlHandler(store *sinkStore) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /siem/readers", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			AccountID string `json:"tenant_account_id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&request); err != nil || strings.TrimSpace(request.AccountID) == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		token := hex.EncodeToString(secret)
		store.mu.Lock()
		store.readerAccounts[sha256.Sum256([]byte(token))] = request.AccountID
		store.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]string{"reader_token": token})
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/mailbox/latest", func(w http.ResponseWriter, r *http.Request) {
		target := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("to")))
		store.mu.Lock()
		var code string
		var count int
		for _, m := range store.mails {
			for _, rcpt := range m.To {
				if rcpt == target {
					count++
					if c := extractVerificationCode(m.Data); c != "" {
						code = c
					}
				}
			}
		}
		store.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"count": count,
			"code":  code,
		})
	})
	mux.HandleFunc("/siem/fail-next", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		n := parsePositiveN(r)
		store.mu.Lock()
		store.siemFailNext += n
		store.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"armed_failures": n})
	})
	mux.HandleFunc("/siem/fail-sync-next", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		n := parsePositiveN(r)
		store.mu.Lock()
		store.siemFailSyncNext += n
		store.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"armed_sync_failures": n})
	})
	mux.HandleFunc("/siem/drop-ack-next", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		n := parsePositiveN(r)
		store.mu.Lock()
		store.siemDropAckNext += n
		store.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"armed_drop_acks": n})
	})
	mux.HandleFunc("/siem/partial-ack-next", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		n := parsePositiveN(r)
		store.mu.Lock()
		store.siemPartialAckNext += n
		store.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"armed_partial_acks": n})
	})
	mux.HandleFunc("/siem/corrupt-receipt-next", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		n := parsePositiveN(r)
		store.mu.Lock()
		store.siemCorruptNext += n
		store.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"armed_corrupt_receipts": n})
	})
	mux.HandleFunc("/siem/events", func(w http.ResponseWriter, r *http.Request) {
		store.writeSIEMEvents(w, strings.TrimSpace(r.URL.Query().Get("tenant_account_id")), false)
	})
	mux.HandleFunc("/siem/stats", func(w http.ResponseWriter, _ *http.Request) {
		store.mu.Lock()
		events := make([]siemEventSummary, 0, len(store.siemOrder))
		for _, id := range store.siemOrder {
			events = append(events, store.siemByID[id])
		}
		logicalDuplicates := store.walRowsPersisted - len(events)
		resp := map[string]any{
			"sink_name":               store.sinkName,
			"stream_name":             store.streamName,
			"state_dir":               store.stateDir,
			"unique_events":           len(events),
			"wal_rows_persisted":      store.walRowsPersisted,
			"logical_duplicates":      logicalDuplicates,
			"reloaded_from_disk":      store.reloadedFromDisk,
			"redelivered_dedup_hits":  store.redeliveredDedupHit,
			"batches_ok":              store.siemBatchesOK,
			"failed_503_count":        store.siemFailed503,
			"failed_sync_count":       store.siemFailedSync,
			"unsynced_wal_rows":       len(store.unsyncedWAL),
			"integrity_conflicts":     store.siemConflicts,
			"dropped_ack_count":       store.siemDroppedAck,
			"partial_ack_count":       store.siemPartialAcked,
			"corrupted_receipt_count": store.siemCorrupted,
			"raw_secret_matches":      store.siemRawSecretHit,
			"events":                  events,
		}
		store.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/redirect/stats", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"trap_hits":     store.redirectTrapHits.Load(),
			"captured_hits": store.redirectCapturedHits.Load(),
		})
	})
	return mux
}

func (s *sinkStore) writeSIEMEvents(w http.ResponseWriter, account string, includePayload bool) {
	type readEvent struct {
		siemEventSummary
		Payload map[string]any `json:"payload,omitempty"`
	}
	s.mu.Lock()
	var events []readEvent
	for _, key := range s.siemOrder {
		event := s.siemByID[key]
		if account == "" || event.TenantAccountID == account {
			result := readEvent{siemEventSummary: event}
			if includePayload {
				result.Payload = event.payload
			}
			events = append(events, result)
		}
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"tenant_account_id": account, "count": len(events), "events": events})
}

func runControlHTTP(addr string, store *sinkStore) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           newControlHandler(store),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return srv.ListenAndServe()
}

func generateRogueCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9001),
		Subject:      pkix.Name{CommonName: "rogue-untrusted-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"sink.e2e.internal", "kaname-r4-sink", "localhost"},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}
