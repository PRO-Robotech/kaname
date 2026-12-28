// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// workload_ops.go wires optional R4 background workers into the Kaname
// composition root (OIDC_JWKS periodic syncer and E05 SIEM audit outbox
// shipper). Both workers default to OFF until explicitly enabled by
// deployment configuration so existing profiles stay untouched (ADR-0005).
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

const (
	envOIDCSyncEnabled        = "KANAME_WORKLOAD_FEDERATION_OIDC_SYNC_ENABLED"
	envOIDCSyncInterval       = "KANAME_WORKLOAD_FEDERATION_OIDC_SYNC_INTERVAL"
	envOIDCFreshnessWindow    = "KANAME_WORKLOAD_FEDERATION_OIDC_FRESHNESS_WINDOW"
	envAuditSIEMSinkURL       = "KANAME_AUDIT_SIEM_SINK_URL"
	envAuditSIEMPollInterval  = "KANAME_AUDIT_SIEM_POLL_INTERVAL"
	envAuditSIEMBatchSize     = "KANAME_AUDIT_SIEM_BATCH_SIZE"
	envAuditSIEMTLSCertFile   = "KANAME_AUDIT_SIEM_TLS_CERT_FILE"
	envAuditSIEMTLSKeyFile    = "KANAME_AUDIT_SIEM_TLS_KEY_FILE"
	envAuditSIEMTLSCAFile     = "KANAME_AUDIT_SIEM_TLS_CA_FILE"
	envAuditSIEMSourceCluster = "KANAME_AUDIT_SIEM_SOURCE_CLUSTER"
)

type workloadOpsEnvConfig struct {
	OIDCSyncEnabled     bool
	OIDCSyncInterval    time.Duration
	OIDCFreshnessWindow time.Duration

	AuditSIEMSinkURL       string
	AuditSIEMPollInterval  time.Duration
	AuditSIEMBatchSize     int
	AuditSIEMTLSCertFile   string
	AuditSIEMTLSKeyFile    string
	AuditSIEMTLSCAFile     string
	AuditSIEMSourceCluster string
}

func loadWorkloadOpsEnvConfig(getenv func(string) string) (workloadOpsEnvConfig, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	var cfg workloadOpsEnvConfig

	if raw := strings.TrimSpace(getenv(envOIDCSyncEnabled)); raw != "" {
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return cfg, fmt.Errorf("invalid %s=%q: %w", envOIDCSyncEnabled, raw, err)
		}
		cfg.OIDCSyncEnabled = b
	}
	cfg.OIDCSyncInterval = 5 * time.Minute
	if raw := strings.TrimSpace(getenv(envOIDCSyncInterval)); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < 10*time.Second {
			return cfg, fmt.Errorf("invalid %s=%q (must be duration >= 10s)", envOIDCSyncInterval, raw)
		}
		cfg.OIDCSyncInterval = d
	}
	cfg.OIDCFreshnessWindow = workloadfed.DefaultSnapshotFreshness
	if raw := strings.TrimSpace(getenv(envOIDCFreshnessWindow)); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < time.Minute {
			return cfg, fmt.Errorf("invalid %s=%q (must be duration >= 1m)", envOIDCFreshnessWindow, raw)
		}
		cfg.OIDCFreshnessWindow = d
	}

	cfg.AuditSIEMSinkURL = strings.TrimSpace(getenv(envAuditSIEMSinkURL))
	cfg.AuditSIEMPollInterval = 2 * time.Second
	if raw := strings.TrimSpace(getenv(envAuditSIEMPollInterval)); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < 200*time.Millisecond {
			return cfg, fmt.Errorf("invalid %s=%q (must be duration >= 200ms)", envAuditSIEMPollInterval, raw)
		}
		cfg.AuditSIEMPollInterval = d
	}
	cfg.AuditSIEMBatchSize = 100
	if raw := strings.TrimSpace(getenv(envAuditSIEMBatchSize)); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1000 {
			return cfg, fmt.Errorf("invalid %s=%q (must be integer in [1, 1000])", envAuditSIEMBatchSize, raw)
		}
		cfg.AuditSIEMBatchSize = n
	}
	cfg.AuditSIEMTLSCertFile = strings.TrimSpace(getenv(envAuditSIEMTLSCertFile))
	cfg.AuditSIEMTLSKeyFile = strings.TrimSpace(getenv(envAuditSIEMTLSKeyFile))
	cfg.AuditSIEMTLSCAFile = strings.TrimSpace(getenv(envAuditSIEMTLSCAFile))
	cfg.AuditSIEMSourceCluster = strings.TrimSpace(getenv(envAuditSIEMSourceCluster))
	return cfg, nil
}

func buildSIEMHTTPClient(certFile, keyFile, caFile string) (*http.Client, error) {
	if (certFile == "") != (keyFile == "") {
		return nil, fmt.Errorf("both %s and %s must be set together", envAuditSIEMTLSCertFile, envAuditSIEMTLSKeyFile)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if certFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load SIEM client TLS keypair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile) // #nosec G304,G703 -- путь CA-файла задан явной конфигурацией оператора Kaname
		if err != nil {
			return nil, fmt.Errorf("read SIEM CA bundle %q: %w", caFile, err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("parse SIEM CA bundle %q: no valid PEM certificates", caFile)
		}
		tlsCfg.RootCAs = roots
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:                 nil,
			TLSClientConfig:       tlsCfg,
			ForceAttemptHTTP2:     true,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
		},
	}, nil
}

// buildWorkloadOpsTasks constructs optional background supervisor tasks for R4
// OIDC_JWKS synchronization and E05 SIEM audit outbox shipping.
// Misconfigured HTTPS/TLS settings fail fast at startup before serving traffic.
func buildWorkloadOpsTasks(
	taskCtx context.Context,
	pool *pgxpool.Pool,
	logger *slog.Logger,
	getenv func(string) string,
) ([]func() error, error) {
	if logger == nil {
		logger = slog.Default()
	}
	opsCfg, err := loadWorkloadOpsEnvConfig(getenv)
	if err != nil {
		return nil, fmt.Errorf("workload ops config: %w", err)
	}

	var tasks []func() error

	if opsCfg.OIDCSyncEnabled {
		if pool == nil {
			return nil, fmt.Errorf("workload ops: %s requires an active database pool", envOIDCSyncEnabled)
		}
		syncer, err := workloadfed.NewOIDCSyncer(workloadfed.OIDCSyncConfig{
			Store:           kanamepg.NewWorkloadFederationRepo(pool),
			FreshnessWindow: opsCfg.OIDCFreshnessWindow,
			Logger:          logger.With(slog.String("component", "workload_federation_oidc_sync")),
		})
		if err != nil {
			return nil, fmt.Errorf("workload ops: construct OIDC syncer: %w", err)
		}
		interval := opsCfg.OIDCSyncInterval
		tasks = append(tasks, func() error {
			runOIDCSyncLoop(taskCtx, syncer, interval, logger.With(slog.String("component", "workload_federation_oidc_sync")))
			return nil
		})
		logger.Info("workload federation OIDC_JWKS background sync enabled",
			slog.Duration("interval", interval),
			slog.Duration("freshness_window", opsCfg.OIDCFreshnessWindow))
	}

	if opsCfg.AuditSIEMSinkURL != "" {
		if pool == nil {
			return nil, fmt.Errorf("workload ops: %s requires an active database pool", envAuditSIEMSinkURL)
		}
		httpClient, err := buildSIEMHTTPClient(opsCfg.AuditSIEMTLSCertFile, opsCfg.AuditSIEMTLSKeyFile, opsCfg.AuditSIEMTLSCAFile)
		if err != nil {
			return nil, fmt.Errorf("workload ops: configure SIEM TLS client: %w", err)
		}
		var headers map[string]string
		if opsCfg.AuditSIEMSourceCluster != "" {
			headers = map[string]string{"X-Source-Cluster": opsCfg.AuditSIEMSourceCluster}
		}
		sink, err := auditdelivery.NewHTTPSink(auditdelivery.HTTPSinkConfig{
			EndpointURL:   opsCfg.AuditSIEMSinkURL,
			ExpectedSink:  auditdelivery.DefaultSIEMSinkName,
			HTTPClient:    httpClient,
			StaticHeaders: headers,
		})
		if err != nil {
			return nil, fmt.Errorf("workload ops: configure SIEM HTTP sink: %w", err)
		}
		store := auditdelivery.NewPGOutboxStore(pool)
		setupCtx, cancel := context.WithTimeout(taskCtx, 30*time.Second)
		defer cancel()
		depth, reserve, err := store.EnsureSIEMBudget(setupCtx)
		if err != nil {
			return nil, fmt.Errorf("workload ops: initialize SIEM admission: %w", err)
		}
		shipper, err := auditdelivery.NewShipper(auditdelivery.ShipperConfig{
			Store:            store,
			MaxOutboxDepth:   depth,
			EmergencyReserve: reserve,
			Sink:             sink,
			BatchSize:        opsCfg.AuditSIEMBatchSize,
			Logger:           logger.With(slog.String("component", "audit_siem_shipper")),
		})
		if err != nil {
			return nil, fmt.Errorf("workload ops: construct SIEM audit shipper: %w", err)
		}
		pollInterval := opsCfg.AuditSIEMPollInterval
		tasks = append(tasks, func() error {
			runAuditShipperLoop(taskCtx, shipper, pollInterval, logger.With(slog.String("component", "audit_siem_shipper")))
			return nil
		})
		logger.Info("E05 SIEM audit outbox shipper enabled",
			slog.Duration("poll_interval", pollInterval),
			slog.Int("batch_size", opsCfg.AuditSIEMBatchSize))
	}

	return tasks, nil
}

func runOIDCSyncLoop(ctx context.Context, syncer *workloadfed.OIDCSyncer, interval time.Duration, logger *slog.Logger) {
	tick := func() {
		outcomes, err := syncer.SyncOnce(ctx)
		if err != nil && ctx.Err() == nil {
			logger.Warn("OIDC_JWKS sync pass failed", slog.String("err", err.Error()))
			return
		}
		for _, o := range outcomes {
			if o.Err != nil {
				logger.Warn("OIDC_JWKS policy sync failed",
					slog.String("provider_id", o.ProviderID),
					slog.Int64("policy_version", o.PolicyVersion),
					slog.String("err", o.Err.Error()))
			}
		}
	}
	tick()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick()
		}
	}
}

func runAuditShipperLoop(ctx context.Context, shipper *auditdelivery.Shipper, interval time.Duration, logger *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := shipper.ShipOnce(ctx); err != nil && ctx.Err() == nil {
				logger.Warn("E05 audit outbox ship pass failed", slog.String("err", err.Error()))
			}
		}
	}
}
