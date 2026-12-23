// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package installruntime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAwaitReadyPreservesExitAndDeadline(t *testing.T) {
	t.Run("exit during successful probe", func(t *testing.T) {
		exited := &exec.ExitError{}
		p := &Process{done: make(chan struct{}), err: exited}
		err := p.AwaitReady(t.Context(), func(context.Context) error { close(p.done); return nil })
		require.ErrorIs(t, err, exited)
	})
	t.Run("exit during failed probe", func(t *testing.T) {
		exited := &exec.ExitError{}
		p := &Process{done: make(chan struct{}), err: exited}
		err := p.AwaitReady(t.Context(), func(context.Context) error { close(p.done); return errors.New("not ready") })
		require.ErrorIs(t, err, exited)
	})
	t.Run("late success", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := &Process{done: make(chan struct{})}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			err := p.AwaitReady(ctx, func(attempt context.Context) error { <-attempt.Done(); return nil })
			require.ErrorIs(t, err, context.DeadlineExceeded)
		})
	})
}

func TestNativeListenersShareAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ports := DefaultNativePorts()
		p := &Process{done: make(chan struct{})}
		ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		defer cancel()
		calls := make(chan int, 8)
		attempts := 0
		err := p.AwaitReady(ctx, func(attempt context.Context) error {
			attempts++
			return checkNativeListeners(attempt, ports, func(ctx context.Context, port int) error {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(150 * time.Millisecond):
					if attempts == 1 {
						calls <- port
					}
					return nil
				}
			})
		})
		require.NoError(t, err)
		require.Equal(t, 1, attempts)
		close(calls)
		var got []int
		for port := range calls {
			got = append(got, port)
		}
		require.ElementsMatch(t, ports.All(), got)
	})
	t.Run("one failed listener prevents readiness", func(t *testing.T) {
		ports := DefaultNativePorts()
		missing := errors.New("listener absent")
		err := checkNativeListeners(t.Context(), ports, func(_ context.Context, port int) error {
			if port == ports.Login {
				return missing
			}
			return nil
		})
		require.ErrorIs(t, err, missing)
	})
}

// Квитанция относится к исходу до очистки и не переносит текст транспортной ошибки.
func TestCatalogReadyReceipt(t *testing.T) {
	for _, tc := range []struct {
		name, outcome, stage string
		cause                error
	}{
		{"clean exit", "process-exited", "not-probed", nil},
		{"early failure", "process-exited", "tls", &exec.ExitError{}},
		{"deadline", "deadline", "readyz", context.DeadlineExceeded},
		{"cancellation", "canceled", "jwks", context.Canceled},
		{"successful readiness", "", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				p := &Process{cmd: &exec.Cmd{Process: &os.Process{Pid: 123}}, done: make(chan struct{}), StdoutPath: filepath.Join(dir, "stdout.jsonl")}
				if tc.stage == "not-probed" {
					close(p.done)
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				err := p.awaitCatalogReady(ctx, func(context.Context) error {
					switch tc.outcome {
					case "process-exited":
						p.err = tc.cause
						close(p.done)
					case "canceled":
						cancel()
					case "":
						return nil
					}
					return &probeError{tc.stage, errors.New("private transport detail")}
				})
				path := filepath.Join(dir, "catalog-only-await.json")
				if tc.outcome == "" {
					require.NoError(t, err)
					require.NoFileExists(t, path)
					return
				}
				require.Error(t, err)
				if tc.cause != nil {
					require.ErrorIs(t, err, tc.cause)
				}
				data, readErr := os.ReadFile(path)
				require.NoError(t, readErr)
				require.JSONEq(t, fmt.Sprintf(`{"pid":123,"outcome":%q,"stage":%q}`, tc.outcome, tc.stage), string(data))
				if tc.outcome == "canceled" {
					again := p.awaitCatalogReady(ctx, func(context.Context) error { return nil })
					require.ErrorIs(t, again, context.Canceled)
					require.ErrorIs(t, again, os.ErrExist)
					original, readErr := os.ReadFile(path)
					require.NoError(t, readErr)
					require.Equal(t, data, original)
				}
			})
		})
	}
}
