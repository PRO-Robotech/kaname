// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMaintenancePollChecksMarkersBeforeNextFullInterval(t *testing.T) {
	require.Equal(t, 5*time.Minute, maintenancePollInterval(""))
	require.Equal(t, 30*time.Second, maintenancePollInterval("release"))
}

func TestMaintenancePollStopsCleanlyDuringPass(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	signalCtx, stopSignal := context.WithCancel(ctx)
	defer stopSignal()
	root := newRootShutdown(signalCtx, func() {})
	defer root.Stop()
	ticks := make(chan time.Time, 1)
	started := make(chan struct{}, 1)
	shutdown := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- pollMaintenance(root.Context(), func() { shutdown <- struct{}{} }, ticks, func(ctx context.Context) error {
			started <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	ticks <- time.Now()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("the maintenance pass did not start")
	}
	stopSignal()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("the maintenance pass did not stop")
	}
	require.Empty(t, shutdown, "context cancellation is a normal shutdown result")
}
