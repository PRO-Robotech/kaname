// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command e2e-sink provides the in-network test doubles required by the R4
// two-cluster kind E2E test on the shared kind Docker bridge:
//   - :14465 implicit-TLS SMTP inbox for Kaname Login Lane verification emails;
//   - :18443 HTTPS SIEM batch ingest endpoint (with injectable 503 failure and
//     secret-absence scanning) for Kaname's background E05 audit shipper;
//   - :18444 HTTPS redirect trap proving Pod probes never follow 3xx redirects;
//   - :18445 HTTPS untrusted-CA endpoint proving Pod probes reject rogue TLS;
//   - :18080 control/inspection API consumed exclusively by e2e-driver.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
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
}

type siemEventSummary struct {
	EventID         string `json:"event_id"`
	EventType       string `json:"event_type"`
	TenantAccountID string `json:"tenant_account_id"`
	CreatedAt       string `json:"created_at"`
}

type sinkStore struct {
	mu               sync.Mutex
	mails            []mailMessage
	siemByID         map[string]siemEventSummary
	siemOrder        []string
	siemRawSecretHit int
	siemFailNext     int
	siemFailed503    int
	siemCorruptNext  int
	siemCorrupted    int
	siemBatchesOK    int
	siemSeq          int64

	redirectTrapHits     atomic.Int64
	redirectCapturedHits atomic.Int64
}

func newSinkStore() *sinkStore {
	return &sinkStore{
		siemByID: make(map[string]siemEventSummary),
	}
}

func main() {
	certFile := flag.String("cert", "/pki/srv.crt", "TLS server certificate PEM")
	keyFile := flag.String("key", "/pki/srv.key", "TLS server private key PEM")
	flag.Parse()

	srvCert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatalf("load server keypair: %v", err)
	}
	rogueCert, err := generateRogueCert()
	if err != nil {
		log.Fatalf("generate rogue cert: %v", err)
	}

	store := newSinkStore()
	errCh := make(chan error, 5)

	go func() { errCh <- runImplicitTLSSMTP(":14465", srvCert, store) }()
	go func() { errCh <- runSIEMHTTPS(":18443", srvCert, store) }()
	go func() { errCh <- runRedirectTrapHTTPS(":18444", srvCert, store) }()
	go func() { errCh <- runUntrustedHTTPS(":18445", rogueCert) }()
	go func() { errCh <- runControlHTTP(":18080", store) }()

	log.Printf("e2e-sink started (smtp=:14465, siem=:18443, redirect=:18444, untrusted=:18445, control=:18080)")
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
		corruptReceipt := false
		if store.siemCorruptNext > 0 {
			store.siemCorruptNext--
			store.siemCorrupted++
			corruptReceipt = true
		}
		if jwtLikeRE.Match(raw) || privateKeyRE.Match(raw) || bearerTokenRE.Match(raw) {
			store.siemRawSecretHit++
		}
		ackTimestamp := time.Now().UTC().Format(time.RFC3339Nano)
		acked := make(map[string]string, len(batch.Events))
		for _, ev := range batch.Events {
			store.siemSeq++
			if corruptReceipt {
				acked[ev.EventID] = fmt.Sprintf("rcpt-%d", store.siemSeq)
			} else {
				acked[ev.EventID] = ackTimestamp
			}
			if _, exists := store.siemByID[ev.EventID]; !exists {
				store.siemByID[ev.EventID] = siemEventSummary{
					EventID:         ev.EventID,
					EventType:       ev.EventType,
					TenantAccountID: ev.TenantAccountID,
					CreatedAt:       ev.CreatedAt,
				}
				store.siemOrder = append(store.siemOrder, ev.EventID)
			}
		}
		store.siemBatchesOK++
		store.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"acknowledged": acked,
			"rejected":     map[string]string{},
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

func newControlHandler(store *sinkStore) http.Handler {
	mux := http.NewServeMux()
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
		n := 1
		if raw := strings.TrimSpace(r.URL.Query().Get("n")); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
				n = parsed
			}
		}
		store.mu.Lock()
		store.siemFailNext += n
		store.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"armed_failures": n})
	})
	mux.HandleFunc("/siem/corrupt-receipt-next", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		n := 1
		if raw := strings.TrimSpace(r.URL.Query().Get("n")); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
				n = parsed
			}
		}
		store.mu.Lock()
		store.siemCorruptNext += n
		store.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"armed_corrupt_receipts": n})
	})
	mux.HandleFunc("/siem/stats", func(w http.ResponseWriter, _ *http.Request) {
		store.mu.Lock()
		events := make([]siemEventSummary, 0, len(store.siemOrder))
		for _, id := range store.siemOrder {
			events = append(events, store.siemByID[id])
		}
		resp := map[string]any{
			"unique_events":           len(events),
			"batches_ok":              store.siemBatchesOK,
			"failed_503_count":        store.siemFailed503,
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
