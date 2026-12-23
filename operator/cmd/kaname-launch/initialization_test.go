// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInitializationChecksRuntimeRoleBeforeOpeningCredentials(t *testing.T) {
	t.Setenv("KANAME_PG_RUNTIME_ROLE", "unchecked-env-role")
	err := initialize(t.Context(), filepath.Join(t.TempDir(), "runtime-role"))
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "checked PostgreSQL runtime role") {
		t.Fatalf("expected missing runtime role, got %v", err)
	}
}

func TestInitializationWaitsForAuthnBeforeOpeningCredentials(t *testing.T) {
	directory := t.TempDir()
	roleFile := filepath.Join(directory, "runtime-role")
	if err := os.WriteFile(roleFile, []byte("checked-runtime"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KANAME_AUTHN_READY_FILE", filepath.Join(directory, "ready"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := initialize(ctx, roleFile)
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "authentication readiness marker") {
		t.Fatalf("expected cancellation while waiting for the readiness marker, got %v", err)
	}
}

func TestInitializationLockLossCancelsActiveWork(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	work, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	finished, monitored := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(monitored)
		monitorInitializationLock(work, finished, time.Millisecond, func(context.Context) error {
			return errors.New("database transport failed")
		}, cancel)
	}()

	<-work.Done()
	<-monitored
	if !errors.Is(context.Cause(work), errInitializationLockLost) {
		t.Fatalf("expected initialization lock loss, got %v", context.Cause(work))
	}
}

func TestInitializationMonitorStopsAfterWorkFinishes(t *testing.T) {
	work, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	finished := make(chan struct{})
	close(finished)
	monitorInitializationLock(work, finished, time.Hour, func(context.Context) error {
		t.Fatal("lock check ran after initialization finished")
		return nil
	}, cancel)
	if err := context.Cause(work); err != nil {
		t.Fatalf("finished work was canceled: %v", err)
	}
}
