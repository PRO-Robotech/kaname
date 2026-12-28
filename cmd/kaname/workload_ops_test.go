// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"log/slog"
	"testing"
	"time"
)

func TestWorkloadOpsEnvConfig_DefaultsAndValidation(t *testing.T) {
	t.Parallel()

	// Unconfigured environment yields zero tasks and no error.
	tasks, err := buildWorkloadOpsTasks(context.Background(), nil, slog.Default(), func(string) string { return "" })
	if err != nil {
		t.Fatalf("expected nil error when ops workers are unconfigured, got %v", err)
	}
	if len(tasks) != 0 {
		t.Fatalf("expected 0 background tasks by default, got %d", len(tasks))
	}

	// Plain HTTP SIEM URL fails fast.
	_, err = buildWorkloadOpsTasks(context.Background(), nil, slog.Default(), func(k string) string {
		if k == envAuditSIEMSinkURL {
			return "http://siem.insecure.local/ingest"
		}
		return ""
	})
	if err == nil {
		t.Fatal("expected error for plain HTTP SIEM URL / missing pool")
	}

	// Invalid duration rejected.
	_, err = loadWorkloadOpsEnvConfig(func(k string) string {
		if k == envOIDCSyncInterval {
			return "2s"
		}
		return ""
	})
	if err == nil {
		t.Fatal("expected OIDC sync interval < 10s to be rejected")
	}

	// Valid env parsing succeeds.
	cfg, err := loadWorkloadOpsEnvConfig(func(k string) string {
		switch k {
		case envOIDCSyncEnabled:
			return "true"
		case envOIDCSyncInterval:
			return "1m"
		case envOIDCFreshnessWindow:
			return "12h"
		case envAuditSIEMSinkURL:
			return "https://siem.platform.internal/v1/batches"
		case envAuditSIEMPollInterval:
			return "1s"
		case envAuditSIEMBatchSize:
			return "50"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("expected valid ops config, got %v", err)
	}
	if !cfg.OIDCSyncEnabled || cfg.OIDCSyncInterval != time.Minute || cfg.OIDCFreshnessWindow != 12*time.Hour ||
		cfg.AuditSIEMSinkURL != "https://siem.platform.internal/v1/batches" ||
		cfg.AuditSIEMPollInterval != time.Second || cfg.AuditSIEMBatchSize != 50 {
		t.Fatalf("unexpected parsed ops config: %+v", cfg)
	}

	// Mismatched TLS cert without key fails fast.
	if _, err := buildSIEMHTTPClient("/tmp/cert.pem", "", ""); err == nil {
		t.Fatal("expected mismatched cert/key files to fail")
	}
}
