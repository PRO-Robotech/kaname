// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRID01BindingConvergenceReady(t *testing.T) {
	const census = `{"component":"p8_backfill","msg":"перепись сводящего прохода по выдачам",`
	const success = census + `"bindings_examined":3,"bindings_reconciled":3,"bindings_failed":0}`
	const failed = `{"component":"p8_backfill","msg":"перепись сводящего прохода по выдачам: свёл не все — отказавшие повторит следующий такт","bindings_examined":3,"bindings_reconciled":2,"bindings_failed":1}`
	for _, tc := range []struct {
		name, log string
		ready     bool
	}{
		{name: "other component", log: `{"component":"other","msg":"перепись сводящего прохода по выдачам","bindings_examined":3,"bindings_reconciled":3,"bindings_failed":0}`},
		{name: "configuration output", log: `{"msg":"configuration","config":` + success + `}`},
		{name: "zero census", log: census + `"bindings_examined":0,"bindings_reconciled":0,"bindings_failed":0}`},
		{name: "unreconciled", log: census + `"bindings_examined":3,"bindings_reconciled":2,"bindings_failed":0}`},
		{name: "missing failure count", log: census + `"bindings_examined":3,"bindings_reconciled":3}`},
		{name: "nonzero failure count", log: census + `"bindings_examined":3,"bindings_reconciled":3,"bindings_failed":1}`},
		{name: "failed pass", log: failed},
		{name: "completed pass", log: success, ready: true},
		{name: "completed after retry", log: failed + "\n" + success, ready: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "stdout.log")
			require.NoError(t, os.WriteFile(path, []byte(tc.log+"\n"), 0600))
			err := rid01BindingConvergenceReady(t.Context(), path)
			if tc.ready {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
	t.Run("unfinished census is diagnostic only", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "stdout.log")
		require.NoError(t, os.WriteFile(path, []byte(failed+"\n"), 0600))
		last, err := rid01ReadBindingConvergence(t.Context(), path)
		require.Error(t, err)
		require.Equal(t, &ridBindingConvergenceCensus{Examined: 3, Reconciled: 2, Failed: 1}, last)
	})
}
