// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"
	"errors"
	"regexp"
	"strings"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

// BindingCreateFailure carries only fixed stages, closed classes and a validated SQLSTATE.
// The create admission or async worker owns it. Each synchronous writer attempt resets it.
type BindingCreateFailure struct {
	Stage               string
	Class               string
	SQLState            string
	SerializationSource string // Fixed adapter label for a known admission conflict.
}

type bindingCreateFailureKey struct{}

func WithBindingCreateFailure(ctx context.Context) (context.Context, *BindingCreateFailure) {
	failure := new(BindingCreateFailure)
	return context.WithValue(ctx, bindingCreateFailureKey{}, failure), failure
}

func BindingCreateFailureFromContext(ctx context.Context) *BindingCreateFailure {
	failure, _ := ctx.Value(bindingCreateFailureKey{}).(*BindingCreateFailure)
	return failure
}

var repoDiagnosticSQLStatePattern = regexp.MustCompile(`^[A-Z0-9]{5}$`)

// RepoDiagnosticSQLState returns a validated SQLSTATE for server diagnostics when available.
func RepoDiagnosticSQLState(err error) string {
	var state interface{ SQLState() string }
	var code string
	if errors.As(err, &state) {
		code = state.SQLState()
	} else if errors.Is(err, iamerr.ErrInternal) {
		// The PostgreSQL adapter keeps this exact code-only form for an unmapped SQLSTATE.
		if mapped, ok := strings.CutPrefix(iamerr.StripSentinel(err), "database error: sqlstate "); ok {
			code = mapped
		}
	}
	if repoDiagnosticSQLStatePattern.MatchString(code) {
		return code
	}
	return ""
}

// Record is called before public error mapping with a stage owned by the caller.
func (f *BindingCreateFailure) Record(stage string, err error) {
	if f == nil {
		return
	}
	*f = BindingCreateFailure{Stage: stage, Class: "other"}
	if code := RepoDiagnosticSQLState(err); code != "" {
		f.Class, f.SQLState = "sqlstate", code
		return
	}
	switch {
	case errors.Is(err, ErrAuthorityClassificationChanged):
		f.Class = "authority-classification-changed"
	case errors.Is(err, ErrSourceUnconfirmed):
		f.Class = "source-unconfirmed"
	case errors.Is(err, ErrInvalidAuthorityFencePlan):
		f.Class = "invalid-fence-plan"
	case errors.Is(err, ErrSemanticIdentityUnavailable):
		f.Class = "semantic-identity-unavailable"
	case errors.Is(err, iamerr.ErrInternal):
		f.Class = "repository-internal"
	}
}
