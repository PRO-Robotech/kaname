// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"testing"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestServiceAccountCreateTraceExhaustedAttempts(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	const privateText = "synthetic-account-id actor-id label-value query-text"
	ctx, trace := startServiceAccountCreateTrace(t.Context())
	require.NotNil(t, trace)
	opened, acted, committed, rolledBack := 0, 0, 0, 0
	err := executePreparedAttempts(ctx, func(ctx context.Context) (*preparedControlTx, error) {
		opened++
		if opened == 1 {
			noteServiceAccountCreatePhase(ctx, saCreateCaptureCensus)
			return nil, &pgconn.PgError{Code: "P1034", Message: privateText}
		}
		return &preparedControlTx{
			commit: func() error {
				committed++
				return &pgconn.PgError{
					Code: "40P01", Message: privateText, Detail: privateText,
					Hint: privateText, Where: privateText, InternalQuery: privateText,
				}
			},
			rollback: func(context.Context) error { rolledBack++; return pgx.ErrTxClosed },
		}, nil
	}, func(ctx context.Context, tx *preparedControlTx) error {
		acted++
		noteServiceAccountCreatePhase(ctx, saCreateSignedEntry)
		noteServiceAccountCreatePhase(ctx, saCreatePrewait)
		if acted == 1 {
			return &pgconn.PgError{
				Code: "40001", Message: "native service account creation registration writer busy",
				Detail: privateText, TableName: privateText, ConstraintName: privateText,
			}
		}
		noteServiceAccountCreatePhase(ctx, saCreateRecordEffect)
		return nil
	})
	require.ErrorIs(t, err, iamerr.ErrAborted)
	require.Equal(t, 3, opened)
	require.Equal(t, 2, acted)
	require.Equal(t, 1, committed)
	require.Equal(t, 2, rolledBack)

	trace.report(ctx, err)
	lines := bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte("\n"))
	require.Len(t, lines, 1)
	require.NotContains(t, string(lines[0]), privateText)
	require.NotContains(t, string(lines[0]), "native service account creation registration writer busy")

	var record map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(lines[0], &record))
	require.Len(t, record, 4)
	require.JSONEq(t, `"WARN"`, string(record["level"]))
	require.JSONEq(t, `"service account create exhausted transaction attempts"`, string(record["msg"]))
	require.Contains(t, record, "time")

	var attempts []map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(record["attempts"], &attempts))
	require.Len(t, attempts, 3)
	for i, want := range []struct{ phase, state, source string }{
		{"capture-census", "P1034", "authority-restart"},
		{"prewait", "40001", "registration-writer-busy"},
		{"commit", "40P01", "deadlock"},
	} {
		attempt := attempts[i]
		require.Len(t, attempt, 4)
		require.JSONEq(t, fmt.Sprintf("%q", want.phase), string(attempt["phase"]))
		require.JSONEq(t, fmt.Sprintf("%q", want.state), string(attempt["sqlstate"]))
		require.JSONEq(t, fmt.Sprintf("%q", want.source), string(attempt["source"]))
		var elapsedNS int64
		require.NoError(t, json.Unmarshal(attempt["elapsed_ns"], &elapsedNS))
		require.GreaterOrEqual(t, elapsedNS, int64(0))
	}
}

func TestServiceAccountCreateTraceDoesNotReportPartialAttempts(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	for _, outcome := range []error{nil, iamerr.ErrPermissionDenied} {
		ctx, trace := startServiceAccountCreateTrace(t.Context())
		require.NotNil(t, trace)
		opened := 0
		err := executePreparedAttempts(ctx, func(context.Context) (*preparedControlTx, error) {
			opened++
			if opened == 1 {
				return nil, &pgconn.PgError{Code: "40P01"}
			}
			return &preparedControlTx{
				commit:   func() error { return nil },
				rollback: func(context.Context) error { return nil },
			}, nil
		}, func(context.Context, *preparedControlTx) error {
			return outcome
		})
		require.ErrorIs(t, err, outcome)
		require.Equal(t, 2, opened)
		trace.report(ctx, err)
	}
	require.Empty(t, logs.String())
}

func TestServiceAccountCreateAttemptClassification(t *testing.T) {
	for message, want := range map[string]string{
		"policy guard missing":                                     "policy-guard-missing",
		"policy source footprint changed":                          "policy-footprint-changed",
		"full policy population changed":                           "full-policy-population-changed",
		"native service account prepared entry changed":            "prepared-entry-changed",
		"native service account creation registration writer busy": "registration-writer-busy",
		"native service account creation keys busy":                "creation-keys-busy",
		"native service account creation event keys changed":       "event-keys-changed",
		"native service account creation changed while preparing":  "prewait-changed",
		"native service account creation insert image differs":     "insert-image-changed",
		"native service account creation quota image differs":      "quota-image-changed",
		"full policy population changed: private data":             "serialization-conflict",
		"native service account creation keys busy: private data":  "serialization-conflict",
		"Gen1 role definition scope is busy":                       "serialization-conflict",
	} {
		state, source := classifyServiceAccountCreateAttempt(fmt.Errorf("private wrapper: %w", &pgconn.PgError{Code: "40001", Message: message}))
		require.Equal(t, "40001", state, message)
		require.Equal(t, want, source, message)
	}
	for _, test := range []struct {
		err           error
		state, source string
	}{
		{nil, "", "committed"},
		{pgx.ErrTxCommitRollback, "", "commit-rolled-back"},
		{kaname.ErrAuthorityClassificationChanged, "", "authority-classification-changed"},
		{iamerr.ErrAborted, "", "aborted"},
		{&pgconn.PgError{Code: "40P01", Message: "private text"}, "40P01", "deadlock"},
		{&pgconn.PgError{Code: "P1034", Message: "private text"}, "P1034", "authority-restart"},
		{&pgconn.PgError{Code: "arbitrary", Message: "policy guard missing"}, "", "other"},
		{errors.New("private text"), "", "other"},
	} {
		state, source := classifyServiceAccountCreateAttempt(test.err)
		require.Equal(t, test.state, state)
		require.Equal(t, test.source, source)
	}
}
