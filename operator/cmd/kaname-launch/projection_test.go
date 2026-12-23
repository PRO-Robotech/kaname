// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
)

func TestAuthnMarkerWaitsForTrue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "ready")
		if err := os.WriteFile(file, []byte("false"), 0600); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- waitForAuthnReady(t.Context(), file) }()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("wait finished with marker set to false: %v", err)
		default:
		}
		if err := os.WriteFile(file, []byte("true"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestAuthnKeyringsWaitForBothFiles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		directory := t.TempDir()
		if err := os.WriteFile(filepath.Join(directory, "jwks-keyring"), []byte("dummy-jwks"), 0600); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- waitForAuthnKeyrings(t.Context(), directory) }()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("wait finished with one missing keyring: %v", err)
		default:
		}
		if err := os.WriteFile(filepath.Join(directory, "second-factor-keyring"), []byte("dummy-second-factor"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestAuthnProjectionTimeoutExplainsMissingInput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		directory := t.TempDir()
		err := waitForAuthnKeyrings(t.Context(), directory)
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "both generated authentication keyring files") {
			t.Fatalf("expected authentication projection timeout, got %v", err)
		}
	})
}
