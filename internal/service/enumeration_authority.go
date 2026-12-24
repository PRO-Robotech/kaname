// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

type enumerationAuthorityKey struct{}

// EnumerationCallerAuthority checks the caller's authority on the relation
// reader that will answer the enumeration itself.
type EnumerationCallerAuthority func(context.Context, authzguard.RelationChecker, ResourceRef) error

// WithEnumerationCallerAuthority places the transport gate on the enumeration snapshot.
func WithEnumerationCallerAuthority(ctx context.Context, authorize EnumerationCallerAuthority) context.Context {
	return context.WithValue(ctx, enumerationAuthorityKey{}, authorize)
}

func enumerationCallerAuthority(ctx context.Context) EnumerationCallerAuthority {
	authorize, _ := ctx.Value(enumerationAuthorityKey{}).(EnumerationCallerAuthority)
	return authorize
}

func enumerationLogin(ctx context.Context, sessions authzguard.OperationSessions) (authzguard.ReadLogin, error) {
	if _, named := authzguard.PrincipalSubject(ctx); !named {
		// The transport admits module peers before they reach the service.
		return authzguard.ReadLogin{}, nil
	}
	login, ok, err := authzguard.ResolveReadLogin(ctx, sessions)
	if err != nil {
		return authzguard.ReadLogin{}, err
	}
	if !ok {
		return authzguard.ReadLogin{}, iamerr.ErrPermissionDenied
	}
	return login, nil
}

func authorizeEnumeration(ctx context.Context, reader DecisionReader, target ResourceRef, active bool) (authzguard.ReadLogin, TargetScope, error) {
	login, err := enumerationLogin(ctx, reader)
	if err != nil {
		return authzguard.ReadLogin{}, TargetScope{}, err
	}
	if !active {
		return authzguard.ReadLogin{}, TargetScope{}, iamerr.ErrPermissionDenied
	}
	scope := reader.TargetScope(target)
	if !scope.Active {
		return authzguard.ReadLogin{}, TargetScope{}, iamerr.ErrPermissionDenied
	}
	switch scope.Kind {
	case TargetScopeAccount:
		if scope.AccountID == "" || (login.Account != "" && !login.Allows(scope.AccountID)) {
			return authzguard.ReadLogin{}, TargetScope{}, iamerr.ErrPermissionDenied
		}
	case TargetScopeGlobal:
		if scope.AccountID != "" || login.Account != "" {
			return authzguard.ReadLogin{}, TargetScope{}, iamerr.ErrPermissionDenied
		}
	default:
		return authzguard.ReadLogin{}, TargetScope{}, iamerr.ErrPermissionDenied
	}
	if authorize := enumerationCallerAuthority(ctx); authorize != nil {
		if err := authorize(ctx, reader, target); err != nil {
			return authzguard.ReadLogin{}, TargetScope{}, err
		}
	}
	return login, scope, nil
}

func enumerationVisibility(ctx context.Context, reader DecisionReader, scope TargetScope, kind string) (string, error) {
	// A global user's holders can include account administrators and
	// grantees projected from account or project bindings.
	globalProfile := scope.Kind == TargetScopeGlobal && (kind == "iam_user" || kind == "user")
	if scope.Kind != TargetScopeAccount && scope.Kind != TargetScopeGlobal {
		return "", iamerr.ErrUnavailable
	}
	source, ok := reader.(interface {
		ResourceVisibility(context.Context, domain.AccountID, string, []string, []string, bool) (string, error)
	})
	if !ok {
		return "", iamerr.ErrUnavailable
	}
	stamp, err := source.ResourceVisibility(ctx, scope.AccountID, kind, nil, nil, globalProfile)
	if err != nil || stamp == "" {
		return "", iamerr.ErrUnavailable
	}
	return stamp, nil
}
