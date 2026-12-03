// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"
	"errors"
	"fmt"
	"testing"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

type bindingCreateTestDriverError struct{ code string }

func (e bindingCreateTestDriverError) Error() string    { return "driver detail with a secret" }
func (e bindingCreateTestDriverError) SQLState() string { return e.code }

func TestBindingCreateFailureRecordsOnlyClosedDiagnostics(t *testing.T) {
	cases := []struct {
		name  string
		err   error
		class string
		state string
	}{
		{"driver", fmt.Errorf("driver context: %w", bindingCreateTestDriverError{"42501"}), "sqlstate", "42501"},
		{"mapped driver", iamerr.Wrapf(iamerr.ErrInternal, "database error: sqlstate %s", "P1035"), "sqlstate", "P1035"},
		{"invalid driver code", bindingCreateTestDriverError{"42501\nsecret"}, "other", ""},
		{"invalid mapped code", iamerr.Wrapf(iamerr.ErrInternal, "database error: sqlstate %s", "42501 secret"), "repository-internal", ""},
		{"opaque internal message", iamerr.Wrapf(iamerr.ErrInternal, "%s", "ABCDE"), "repository-internal", ""},
		{"closed provenance", fmt.Errorf("private source detail: %w", ErrSourceUnconfirmed), "source-unconfirmed", ""},
		{"unknown", errors.New("opaque private detail"), "other", ""},
	}
	ctx, failure := WithBindingCreateFailure(t.Context())
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			BindingCreateFailureFromContext(ctx).Record("commit-write", tc.err)
			want := BindingCreateFailure{Stage: "commit-write", Class: tc.class, SQLState: tc.state}
			if *failure != want {
				t.Errorf("diagnostic = %+v, want %+v", *failure, want)
			}
		})
	}
	if unexpected := BindingCreateFailureFromContext(context.Background()); unexpected != nil {
		t.Fatal("diagnostic leaked outside the worker context")
	}
}
