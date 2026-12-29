// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package role

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type roleConflictFactory struct {
	kaname.RoleAuthorityWriterFactory
	fail func(context.Context, kaname.RoleMutationRequest, domain.Subject) error
}

func (f roleConflictFactory) RoleMutationWriter(ctx context.Context, request kaname.RoleMutationRequest, actor domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	return nil, f.fail(ctx, request, actor)
}

func TestRoleMutationWaitsOnlyAfterStalePopulation(t *testing.T) {
	for _, tc := range []struct {
		phase, source, code              string
		create, globalBindingEpoch, wait bool
	}{
		{"hold-policy", "full-policy-population-changed", "40001", false, false, true},
		{"recheck-policy", "full-policy-population-changed", "40001", true, false, true},
		{"hold-policy", "full-policy-population-changed", "40P01", true, false, false},
		{"hold-policy", "policy-footprint-changed", "40001", true, false, false},
		{"hold-binding-epoch", "full-policy-population-changed", "40001", true, false, false},
		{"hold-binding-epoch", "role-binding-stage-changed", "40001", true, true, true},
		{"recheck-binding-epoch", "role-binding-stage-changed", "40001", true, true, true},
		{"hold-binding-epoch", "role-binding-stage-changed", "40001", true, false, false},
		{"recheck-binding-epoch", "role-binding-stage-changed", "40001", true, false, false},
		{"recheck-binding-epoch", "role-binding-stage-changed", "40001", false, true, false},
		{"hold-binding-epoch", "role-binding-stage-changed", "40P01", true, true, false},
		{"hold-binding-epoch", "role-binding-epoch-disappeared", "40001", true, false, false},
		{"recheck-binding-epoch", "role-binding-epoch-uninitialized", "40001", true, false, false},
	} {
		ctx, conflict := kaname.WithRoleMutationConflict(t.Context())
		var waits []bool
		_, err := roleMutationAttempts(ctx, tc.create, func(attempt context.Context) (domain.Role, error) {
			waits = append(waits, kaname.RolePopulationRetry(attempt))
			switch len(waits) {
			case 1:
				*conflict = kaname.RoleMutationConflict{
					Phase: tc.phase, Source: tc.source, GlobalBindingEpoch: tc.globalBindingEpoch,
				}
				return domain.Role{}, &pgconn.PgError{Code: tc.code}
			case 2:
				return domain.Role{}, &pgconn.PgError{Code: "40001"}
			}
			return domain.Role{}, nil
		})
		require.NoError(t, err)
		require.Equal(t, []bool{false, tc.wait, false}, waits, "%+v", tc)
	}
}

func TestRoleMutationAttemptsLogClosedCreateConflict(t *testing.T) {
	testRoleMutationAttemptsLogClosedConflict(t, true)
}

func TestRoleMutationAttemptsLogClosedUpdateConflict(t *testing.T) {
	testRoleMutationAttemptsLogClosedConflict(t, false)
}

func testRoleMutationAttemptsLogClosedConflict(t *testing.T, create bool) {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	want := [3]kaname.RoleMutationConflict{
		{Phase: "hold-policy", Source: "policy-footprint-changed"},
		{Phase: "recheck-binding-epoch", Source: "role-binding-stage-changed"},
		{Phase: "open-role-writer"},
	}
	calls := 0
	const actorID = "sva00000000000000001"
	const roleID = "rol00000000000000001"
	const version = "private-role-version"
	ctx := operations.WithPrincipal(t.Context(), operations.Principal{Type: "service_account", ID: actorID})
	factory := roleConflictFactory{fail: func(ctx context.Context, request kaname.RoleMutationRequest, actor domain.Subject) error {
		require.Equal(t, create, request.Create)
		require.Equal(t, !create, request.Update)
		require.Equal(t, create, request.Rules)
		if !create {
			require.Equal(t, []string{"description"}, request.UpdateMask)
			require.Equal(t, version, request.ExpectedVersion)
		}
		require.Equal(t, domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: actorID}, actor)
		conflict := kaname.RoleMutationConflictFromContext(ctx)
		require.NotNil(t, conflict)
		if calls < 2 {
			*conflict = want[calls]
			conflict.GlobalBindingEpoch = calls == 1
		}
		calls++
		return &pgconn.PgError{Code: "40001", Message: "private SQL text", Detail: "private SQL detail"}
	}}
	selection := rolePolicySelection{configured: true, factory: factory}
	mutate := func(context.Context, Writer, catalog.Source) (domain.Role, error) {
		t.Fatal("an exhausted writer must not run the mutation")
		return domain.Role{}, nil
	}
	var err error
	if create {
		_, err = selection.run(ctx, nil, nil, domain.Role{ID: roleID}, true, true, mutate)
	} else {
		_, err = selection.runUpdate(ctx, nil, nil, domain.Role{ID: roleID}, false, []string{"description"}, version, nil, mutate)
	}
	require.Equal(t, 3, calls)
	require.Equal(t, codes.Aborted, status.Code(err))
	require.Equal(t, iamerr.SerializationConflictSyncText, status.Convert(err).Message())
	require.NotContains(t, logs.String(), "private SQL")
	require.NotContains(t, logs.String(), actorID)
	require.NotContains(t, logs.String(), roleID)
	require.NotContains(t, logs.String(), version)

	var record struct {
		Message      string                         `json:"msg"`
		RetryClasses [3]string                      `json:"retry_classes"`
		Conflicts    [3]kaname.RoleMutationConflict `json:"serialization_conflicts"`
	}
	require.NoError(t, json.Unmarshal(logs.Bytes(), &record))
	require.Equal(t, "role mutation retry budget exhausted", record.Message)
	require.Equal(t, [3]string{"40001", "40001", "40001"}, record.RetryClasses)
	require.Equal(t, want, record.Conflicts)
}

// Повтор включает ошибки, пришедшие уже из тела/Commit; mapped repo conflict
// теряет PgError, поэтому одного errors.As на драйвер было бы недостаточно.
func TestRoleMutationAttemptsRestartAfterReturnedWriterConflict(t *testing.T) {
	for _, failure := range []error{
		&pgconn.PgError{Code: "40P01"}, &pgconn.PgError{Code: "40001"},
		kaname.ErrAuthorityClassificationChanged, kaname.ErrCapturedProducerInsufficient, iamerr.Wrapf(iamerr.ErrAborted, "retry"),
	} {
		t.Run(failure.Error(), func(t *testing.T) {
			calls := 0
			got, err := roleMutationAttempts(context.Background(), true, func(context.Context) (domain.Role, error) {
				calls++
				if calls == 1 {
					return domain.Role{}, fmt.Errorf("body or commit: %w", failure)
				}
				return domain.Role{ID: "rol00000000000000001"}, nil
			})
			require.NoError(t, err)
			require.Equal(t, 2, calls)
			require.Equal(t, domain.RoleID("rol00000000000000001"), got.ID)
		})
	}
}
func TestRoleMutationAttemptsBoundedAndPreservesTerminalFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure error
		calls   int
	}{
		{"denied", iamerr.ErrPermissionDenied, 1},
		{"backend", iamerr.ErrUnavailable, 1},
		{"budget", kaname.ErrSourceReadLimit, 1},
		{"occ", iamerr.ErrFailedPrecondition, 1},
		{"cleanup", errors.Join(errRoleMutationCleanup, &pgconn.PgError{Code: "40P01"}), 1},
		{"exhausted", &pgconn.PgError{Code: "40001", Message: "private SQL diagnostic"}, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			_, err := roleMutationAttempts(context.Background(), true, func(context.Context) (domain.Role, error) { calls++; return domain.Role{}, tc.failure })
			require.Equal(t, tc.calls, calls)
			if tc.name == "exhausted" {
				require.ErrorIs(t, err, iamerr.ErrAborted)
				require.Equal(t, iamerr.SerializationConflictSyncText, iamerr.StripSentinel(err))
				require.NotContains(t, err.Error(), "private SQL diagnostic")
			} else {
				require.ErrorIs(t, err, tc.failure)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	_, err := roleMutationAttempts(ctx, true, func(context.Context) (domain.Role, error) {
		calls++
		cancel()
		return domain.Role{}, &pgconn.PgError{Code: "40001"}
	})
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 1, calls)
}
