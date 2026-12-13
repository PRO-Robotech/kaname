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

func TestRoleMutationAttemptsLogClosedCreateConflict(t *testing.T) {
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
	ctx := operations.WithPrincipal(t.Context(), operations.Principal{Type: "service_account", ID: actorID})
	factory := roleConflictFactory{fail: func(ctx context.Context, request kaname.RoleMutationRequest, actor domain.Subject) error {
		require.True(t, request.Create && request.Rules)
		require.Equal(t, domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: actorID}, actor)
		conflict := kaname.RoleMutationConflictFromContext(ctx)
		require.NotNil(t, conflict)
		if calls < 2 {
			*conflict = want[calls]
		}
		calls++
		return &pgconn.PgError{Code: "40001", Message: "private SQL text", Detail: "private SQL detail"}
	}}
	selection := rolePolicySelection{configured: true, factory: factory}
	_, err := selection.run(ctx, nil, domain.Role{ID: roleID}, true, true, func(context.Context, Writer) (domain.Role, error) {
		t.Fatal("an exhausted writer must not run the mutation")
		return domain.Role{}, nil
	})
	require.Equal(t, 3, calls)
	require.Equal(t, codes.Aborted, status.Code(err))
	require.Equal(t, iamerr.SerializationConflictSyncText, status.Convert(err).Message())
	require.NotContains(t, logs.String(), "private SQL")
	require.NotContains(t, logs.String(), actorID)
	require.NotContains(t, logs.String(), roleID)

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

func TestRoleUpdateRetryExhaustionLogsClosedPhases(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	const actorID = "sva00000000000000001"
	const roleID = "rol00000000000000001"
	ctx := operations.WithPrincipal(t.Context(), operations.Principal{Type: "service_account", ID: actorID})
	phases := [3]string{"hold-policy", "recheck-binding-epoch", "commit-role"}
	calls := 0
	factory := roleConflictFactory{fail: func(ctx context.Context, request kaname.RoleMutationRequest, actor domain.Subject) error {
		require.True(t, request.Update)
		require.False(t, request.Create || request.Rules)
		require.Equal(t, []string{"description"}, request.UpdateMask)
		require.Equal(t, domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: actorID}, actor)
		conflict := kaname.RoleMutationConflictFromContext(ctx)
		require.NotNil(t, conflict)
		*conflict = kaname.RoleMutationConflict{Phase: phases[calls], Source: "private source"}
		calls++
		return &pgconn.PgError{Code: "40001", Message: "private SQL text", Detail: "private detail"}
	}}
	selection := rolePolicySelection{configured: true, factory: factory}
	_, err := selection.runUpdate(ctx, nil, domain.Role{ID: roleID}, false, []string{"description"}, "private-version", nil,
		func(context.Context, Writer) (domain.Role, error) {
			t.Fatal("an exhausted writer must not run the mutation")
			return domain.Role{}, nil
		})
	require.Equal(t, len(phases), calls)
	require.Equal(t, codes.Aborted, status.Code(err))
	require.Equal(t, iamerr.SerializationConflictSyncText, status.Convert(err).Message())
	require.NotContains(t, logs.String(), "private")
	require.NotContains(t, logs.String(), actorID)
	require.NotContains(t, logs.String(), roleID)

	var record struct {
		Message      string                         `json:"msg"`
		RetryClasses [3]string                      `json:"retry_classes"`
		Conflicts    [3]kaname.RoleMutationConflict `json:"serialization_conflicts"`
	}
	require.NoError(t, json.Unmarshal(logs.Bytes(), &record))
	require.Equal(t, "role update retry budget exhausted", record.Message)
	require.Equal(t, [3]string{"40001", "40001", "40001"}, record.RetryClasses)
	require.Equal(t, [3]kaname.RoleMutationConflict{
		{Phase: phases[0]},
		{Phase: phases[1]},
		{Phase: phases[2]},
	}, record.Conflicts)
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
			got, err := roleMutationAttempts(context.Background(), false, func() (domain.Role, error) {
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
			_, err := roleMutationAttempts(context.Background(), false, func() (domain.Role, error) { calls++; return domain.Role{}, tc.failure })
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
	_, err := roleMutationAttempts(ctx, false, func() (domain.Role, error) { calls++; cancel(); return domain.Role{}, &pgconn.PgError{Code: "40001"} })
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 1, calls)
}
