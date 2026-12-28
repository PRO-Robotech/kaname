// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestAuthorityNeedsActivation(t *testing.T) {
	for _, test := range []struct {
		phase string
		want  bool
		valid bool
	}{
		{"prepared", true, true},
		{"active", false, true},
		{"uninitialized", false, false},
		{"transition", false, false},
		{"", false, false},
	} {
		t.Run(test.phase, func(t *testing.T) {
			got, err := authorityNeedsActivation(test.phase)
			if got != test.want || (err == nil) != test.valid {
				t.Fatalf("activation = %v, error = %v", got, err)
			}
		})
	}
}

func TestAuthorityCommandPassesCredentialsOnlyInEnvironment(t *testing.T) {
	t.Setenv("MIGRATOR_DSN", "stale-owner")
	t.Setenv(authorityExecutorDSNEnv, "stale-executor")
	t.Setenv(managedUpEnv, "stale-up")
	t.Setenv(managedAuthorityEnv, "stale-authority")
	const ownerDSN = "postgres://migration:owner-password@db/kaname"
	const executorDSN = "postgres://executor:executor-password@db/kaname"

	command := migratorCommand(t.Context(), ownerDSN, executorDSN, "authority-bundle", "enroll-module-seed",
		"--executor-dsn-from-env", authorityExecutorDSNEnv)
	want := []string{migratorPath, "authority-bundle", "enroll-module-seed", "--executor-dsn-from-env", authorityExecutorDSNEnv}
	if !slices.Equal(command.Args, want) {
		t.Fatal("authority command arguments included unexpected data")
	}
	for _, key := range []string{managedUpEnv, managedAuthorityEnv} {
		if slices.ContainsFunc(command.Environ(), func(entry string) bool { return strings.HasPrefix(entry, key+"=") }) {
			t.Fatalf("authority command inherited %s", key)
		}
	}
	for key, value := range map[string]string{"MIGRATOR_DSN": ownerDSN, authorityExecutorDSNEnv: executorDSN} {
		values := command.Environ()
		if !slices.Contains(values, key+"="+value) || slices.ContainsFunc(values, func(entry string) bool {
			return strings.HasPrefix(entry, key+"=stale-")
		}) {
			t.Fatalf("authority command did not bind %s to the requested value", key)
		}
	}
}

func TestInvalidAuthorityVerifierFailsBeforeConnecting(t *testing.T) {
	t.Setenv(bootstrapVerifierSHAEnv, strings.Repeat("E", 64))
	err := prepareAuthority(t.Context(), "owner", "executor", "user", "writer")
	if err == nil || !strings.Contains(err.Error(), "bootstrap verifier digest") {
		t.Fatalf("expected invalid verifier error, got %v", err)
	}
}

type authorityTestRow func(...any) error

func (r authorityTestRow) Scan(destinations ...any) error { return r(destinations...) }

type authorityTestReader func(context.Context, string, ...any) pgx.Row

func (r authorityTestReader) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	return r(ctx, query, args...)
}

func TestNoAuthorityCompletionResumesPreparation(t *testing.T) {
	reader := authorityTestReader(func(context.Context, string, ...any) pgx.Row {
		return authorityTestRow(func(...any) error { return pgx.ErrNoRows })
	})
	completed, err := readAuthorityCompletion(t.Context(), reader, "runtime", "executor", "")
	if completed != nil || err != nil {
		t.Fatalf("an absent receipt must permit preparation, got %+v and %v", completed, err)
	}
}

func TestAuthorityCompletionUsesEnrolledRolesAndVerifier(t *testing.T) {
	verified := authorityCompletion{runtimeOID: 1001, executorOID: 1002, modelID: "model", catalogID: "catalog", projector: "projector", projectEnrolled: true, roleEnrolled: true}
	verifier := strings.Repeat("e", 64)
	reader := authorityTestReader(func(_ context.Context, _ string, args ...any) pgx.Row {
		if !slices.Equal(args, []any{"runtime", "executor", verifier}) {
			t.Fatal("authority completion did not select the requested role pair and verifier pin")
		}
		return authorityTestRow(func(destinations ...any) error {
			*destinations[0].(*uint32), *destinations[1].(*uint32) = verified.runtimeOID, verified.executorOID
			*destinations[2].(*string), *destinations[3].(*string), *destinations[4].(*string) = verified.modelID, verified.catalogID, verified.projector
			*destinations[5].(*bool), *destinations[6].(*bool) = verified.projectEnrolled, verified.roleEnrolled
			return nil
		})
	})
	completed, err := readAuthorityCompletion(t.Context(), reader, "runtime", "executor", verifier)
	if completed == nil || *completed != verified || err != nil {
		t.Fatalf("authority completion = %+v, error = %v", completed, err)
	}
}

func TestProjectAuthorityRequiresTheBoundExecutor(t *testing.T) {
	for _, ready := range []bool{false, true} {
		reader := authorityTestReader(func(_ context.Context, query string, args ...any) pgx.Row {
			if !strings.Contains(query, "authority_project_create_gen1_ready_v1") ||
				!slices.Equal(args, []any{`"Mixed""Role"`, `Mixed"Role`}) {
				t.Fatal("expected the product readiness probe with the exact runtime role")
			}
			return authorityTestRow(func(destinations ...any) error {
				*destinations[0].(*bool) = ready
				return nil
			})
		})
		if err := requireProjectAuthority(t.Context(), reader, `Mixed"Role`); (err == nil) != ready {
			t.Fatalf("project enrollment ready=%t, error=%v", ready, err)
		}
	}
}

func TestGroupAuthorityRequiresTheBoundRestrictedExecutor(t *testing.T) {
	for _, ready := range []bool{false, true} {
		reader := authorityTestReader(func(_ context.Context, query string, args ...any) pgx.Row {
			if !strings.Contains(query, "authority_group_create_ready_v1") ||
				!strings.Contains(query, "session_user::text=$3") ||
				!strings.Contains(query, "NOT has_any_column_privilege(current_user, 'kaname.groups', 'INSERT')") ||
				!slices.Equal(args, []any{`"Mixed""Role"`, `Mixed"Role`, "executor"}) {
				t.Fatal("expected the signed group command for the exact runtime and restricted executor")
			}
			return authorityTestRow(func(destinations ...any) error {
				*destinations[0].(*bool) = ready
				return nil
			})
		})
		if err := requireGroupAuthority(t.Context(), reader, `Mixed"Role`, "executor"); (err == nil) != ready {
			t.Fatalf("group enrollment ready=%t, error=%v", ready, err)
		}
	}
}

func TestAuthorityCompletionReadFailureStopsPreparation(t *testing.T) {
	reader := authorityTestReader(func(context.Context, string, ...any) pgx.Row {
		return authorityTestRow(func(...any) error { return errors.New("private database diagnostic") })
	})
	completed, err := readAuthorityCompletion(t.Context(), reader, "runtime", "executor", "")
	if completed != nil || err == nil || strings.Contains(err.Error(), "private database diagnostic") {
		t.Fatalf("receipt read failure should stop safely, got %+v and %v", completed, err)
	}
}

func TestUpgradeEnrollsOnlyMissingGen1Writers(t *testing.T) {
	for _, tc := range []struct {
		complete authorityCompletion
		actions  []string
	}{
		{authorityCompletion{}, []string{"enroll-project-create-gen1", "enroll-role-gen1"}},
		{authorityCompletion{projectEnrolled: true}, []string{"enroll-role-gen1"}},
		{authorityCompletion{roleEnrolled: true}, []string{"enroll-project-create-gen1"}},
		{authorityCompletion{projectEnrolled: true, roleEnrolled: true}, nil},
	} {
		if got := tc.complete.missingWriters(); !slices.Equal(got, tc.actions) {
			t.Fatalf("upgrade actions %q, want %q", got, tc.actions)
		}
	}
}
