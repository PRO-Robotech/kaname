// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestResourceOpenErrorRetainsOutageAndCancellationCauses(t *testing.T) {
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	outage := errors.Join(errors.New("pool connection acquisition failed"), dial)
	got := resourceOpenError(context.Background(), outage)
	require.ErrorIs(t, got, iamerr.ErrUnavailable)
	require.ErrorIs(t, got, outage)
	require.ErrorIs(t, got, dial)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got = resourceOpenError(ctx, outage)
	require.ErrorIs(t, got, context.Canceled)
	require.ErrorIs(t, got, outage)
	require.False(t, errors.Is(got, iamerr.ErrUnavailable))
	unknown := errors.New("unclassified open failure")
	got = resourceOpenError(context.Background(), unknown)
	require.ErrorIs(t, got, unknown)
	require.False(t, errors.Is(got, iamerr.ErrUnavailable))
}

func TestResourceRunRejectsMissingRunnerBeforePoolAccess(t *testing.T) {
	var runner *ResourceDecisionRunner
	_, err := runner.RunResourceDecision(context.Background(), kaname.ResourceDecisionIntent{})
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = runner.RunResourceDecision(ctx, kaname.ResourceDecisionIntent{})
	require.ErrorIs(t, err, context.Canceled)
}

func TestResourceAttemptRollbackOutlivesCanceledRequestWithDeadline(t *testing.T) {
	raw := &resourceLifecycleTx{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	require.NoError(t, rollbackResourceAttempt(ctx, raw))
	require.Equal(t, 1, raw.rollbacks)
	deadline, ok := raw.cleanup.Deadline()
	require.True(t, ok)
	require.WithinDuration(t, started.Add(5*time.Second), deadline, time.Second)
}

func TestResourceRunRejectsProtectedInitialIntent(t *testing.T) {
	// JSON — тот же образ намерения, который входит в resource decision proposal.
	var in kaname.ResourceDecisionIntent
	require.NoError(t, json.Unmarshal([]byte(`{"InitialAccessLabels":{"team":"protected"}}`), &in))
	// Закрытый pool исключает сетевое обращение и различает отказ по полю от ошибки БД.
	pool, err := pgxpool.New(context.Background(), "host=127.0.0.1 sslmode=disable pool_min_conns=0")
	require.NoError(t, err)
	pool.Close()
	runner := &ResourceDecisionRunner{repo: New(pool, nil), bundle: nativeBoundaryBundle(t),
		gate: &authzguard.RelationWriteGate{}, facts: &catalog.Facts{}}
	for _, action := range []kaname.ResourceDecisionAction{
		kaname.ResourceDecisionRegister, kaname.ResourceDecisionUnregister, kaname.ResourceDecisionPublish,
		kaname.ResourceDecisionUnpublish, kaname.ResourceDecisionRecordRefusal,
	} {
		in.Action = action
		result, err := runner.RunResourceDecision(context.Background(), in)
		require.ErrorIs(t, err, iamerr.ErrFailedPrecondition, "action %d", action)
		require.Zero(t, result)
	}
	for _, input := range []string{`{}`, `{"InitialAccessLabels":{}}`} {
		var ordinary kaname.ResourceDecisionIntent
		require.NoError(t, json.Unmarshal([]byte(input), &ordinary))
		ordinary.Action = kaname.ResourceDecisionRegister
		_, want := pool.Acquire(context.Background())
		_, got := runner.RunResourceDecision(context.Background(), ordinary)
		require.ErrorIs(t, got, want, "пустой запрос проходит к обычному открытию транзакции")
	}
}

func TestResourceDecisionInitialLabelSnapshot(t *testing.T) {
	var in kaname.ResourceDecisionIntent
	require.NoError(t, json.Unmarshal([]byte(`{"InitialAccessLabels":{"team":"protected"},"Mirror":{"Labels":{"team":"ordinary"}}}`), &in))
	snapshot := in.Snapshot()
	// Unmarshal обновляет существующие карты экземпляра.
	require.NoError(t, json.Unmarshal([]byte(`{"InitialAccessLabels":{"team":"later"},"Mirror":{"Labels":{"team":"later"}}}`), &in))
	encoded, err := json.Marshal(snapshot)
	require.NoError(t, err)
	var fields struct {
		InitialAccessLabels map[string]string
		Mirror              struct{ Labels map[string]string }
	}
	require.NoError(t, json.Unmarshal(encoded, &fields))
	require.Equal(t, map[string]string{"team": "protected"}, fields.InitialAccessLabels)
	require.Equal(t, map[string]string{"team": "ordinary"}, fields.Mirror.Labels)
	for _, input := range []string{`{}`, `{"InitialAccessLabels":{}}`} {
		var ordinary kaname.ResourceDecisionIntent
		require.NoError(t, json.Unmarshal([]byte(input), &ordinary))
		encoded, err := json.Marshal(ordinary.Snapshot())
		require.NoError(t, err)
		require.NotContains(t, string(encoded), "InitialAccessLabels")
	}
}
