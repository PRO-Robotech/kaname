// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestBindingStageCommandSpoolOrdinals(t *testing.T) {
	const regular = bindingStageSpoolRows*2 + 3
	commands := make([]reconcile.BindingCommand, 0, regular+3)
	for i := range regular {
		kind := "record"
		if i%2 == 0 {
			kind = "delete"
		}
		commands = append(commands, reconcile.BindingCommand{Kind: kind, RuleFP: fmt.Sprint(i)})
	}
	large := reconcile.BindingCommand{Kind: "delete", RuleFP: strings.Repeat("x", bindingStageSpoolBytes)}
	medium := reconcile.BindingCommand{Kind: "record", RuleFP: strings.Repeat("y", bindingStageSpoolBytes/2)}
	commands = append(commands, large, medium, medium)

	for _, tc := range []struct {
		name     string
		commands []reconcile.BindingCommand
		sizes    []int
	}{
		{"batch row and byte limits", commands, []int{bindingStageSpoolRows, bindingStageSpoolRows, 3, 1, 1, 1}},
		{"fresh capture starts with oversized row", []reconcile.BindingCommand{large, commands[0]}, []int{1, 1}},
		{"empty capture", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sizes []int
			inserted := 0
			checkRow := func(seq int64, phase int32, body []byte) {
				require.Less(t, inserted, len(tc.commands))
				require.Equal(t, int64(inserted+1), seq)
				var command reconcile.BindingCommand
				require.NoError(t, json.Unmarshal(body, &command))
				require.Equal(t, tc.commands[inserted], command)
				if command.Kind == "delete" {
					require.EqualValues(t, 1, phase)
				} else {
					require.Zero(t, phase)
				}
				inserted++
			}
			spool := bindingStageCommandSpool{
				exec: func(_ context.Context, query string, args ...any) (pgconn.CommandTag, error) {
					require.Contains(t, query, "INSERT INTO pg_temp.kaname_binding_stage(seq,phase,body)")
					require.Len(t, args, 3)
					base := args[0].(int64)
					if phases, batch := args[1].([]int32); batch {
						require.Contains(t, query, "SELECT $1::bigint + item.ord, item.phase, item.body::jsonb")
						require.Contains(t, query, "WITH ORDINALITY AS item(phase, body, ord)")
						require.Contains(t, query, "ORDER BY item.ord")
						bodies := args[2].([]string)
						require.Len(t, bodies, len(phases))
						sizes = append(sizes, len(bodies))
						for i, body := range bodies {
							checkRow(base+int64(i)+1, phases[i], []byte(body))
						}
					} else {
						require.Contains(t, query, "VALUES($1::bigint,$2,$3::jsonb)")
						body := args[2].([]byte)
						require.Greater(t, len(body), bindingStageSpoolBytes)
						sizes = append(sizes, 1)
						checkRow(base, args[1].(int32), body)
					}
					return pgconn.CommandTag{}, nil
				},
			}
			for _, c := range tc.commands {
				require.NoError(t, spool.emit(t.Context(), c))
			}
			require.NoError(t, spool.flush(t.Context()))
			require.NoError(t, spool.flush(t.Context()))
			require.Equal(t, tc.sizes, sizes)
			require.Equal(t, len(tc.commands), inserted)
			require.Equal(t, int64(inserted), spool.lastSeq)
		})
	}
}

func TestBindingStageCommandSpoolAdvanceOnlyOnSuccess(t *testing.T) {
	injected := errors.New("synthetic insert failure")
	ctx := t.Context()
	regular := reconcile.BindingCommand{Kind: "record"}
	large := reconcile.BindingCommand{Kind: "delete", RuleFP: strings.Repeat("x", bindingStageSpoolBytes)}
	var attempts []int64
	fail := false
	spool := bindingStageCommandSpool{
		exec: func(_ context.Context, _ string, args ...any) (pgconn.CommandTag, error) {
			attempts = append(attempts, args[0].(int64))
			if fail {
				return pgconn.CommandTag{}, injected
			}
			return pgconn.CommandTag{}, nil
		},
	}
	require.NoError(t, spool.emit(ctx, regular))
	require.NoError(t, spool.flush(ctx))
	require.EqualValues(t, 1, spool.lastSeq)

	require.NoError(t, spool.emit(ctx, regular))
	fail = true
	require.ErrorIs(t, spool.emit(ctx, large), injected)
	require.Equal(t, []int64{0, 1}, attempts, "a failed batch stops the oversized insert")
	require.EqualValues(t, 1, spool.lastSeq)
	require.Len(t, spool.bodies, 1)

	fail = false
	require.NoError(t, spool.flush(ctx))
	require.EqualValues(t, 2, spool.lastSeq)

	fail = true
	require.ErrorIs(t, spool.emit(ctx, large), injected)
	require.EqualValues(t, 2, spool.lastSeq)
	require.Empty(t, spool.bodies)

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, spool.emit(cancelled, large), context.Canceled)
	require.Equal(t, []int64{0, 1, 1, 3}, attempts)
}
