// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"context"

	"github.com/PRO-Robotech/corelib/authz"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type bindingScopeRequest interface {
	GetScopeType() string
	GetScopeId() string
	GetResourceType() string
	GetResourceId() string
}

func bindingScopeRequestFor(method string, req any) (bindingScopeRequest, bool) {
	switch method {
	case iamv1.AccessBindingService_ListByScope_FullMethodName:
		binding, ok := req.(*iamv1.ListAccessBindingsByScopeRequest)
		return binding, ok
	case iamv1.AccessBindingService_ListAssignableRoles_FullMethodName:
		binding, ok := req.(*iamv1.ListAssignableRolesRequest)
		return binding, ok
	default:
		return nil, false
	}
}

func withCanonicalBindingScope(m authz.RPCMap) authz.RPCMap {
	for _, method := range []string{
		iamv1.AccessBindingService_ListByScope_FullMethodName,
		iamv1.AccessBindingService_ListAssignableRoles_FullMethodName,
	} {
		entry, ok := m[method]
		if !ok || entry.Extract == nil {
			continue
		}
		derived := entry.Extract
		entry.Extract = func(req any) (string, string, error) {
			binding, ok := bindingScopeRequestFor(method, req)
			if !ok {
				return derived(req)
			}
			return domain.NormalizeBindingScopeCoordinate(binding.GetScopeType(), binding.GetScopeId(),
				binding.GetResourceType(), binding.GetResourceId())
		}
		m[method] = entry
	}
	return m
}

// bindingScopeForm preserves the request error for an unknown dotted kind.
func (d *OwnDoor) bindingScopeForm(ctx context.Context, method string, req any) error {
	binding, ok := bindingScopeRequestFor(method, req)
	if !ok || binding.GetScopeType() == "" || !callerNamed(ctx) {
		return nil
	}
	extract := d.full[method].Extract
	if extract == nil {
		return nil
	}
	if _, _, err := extract(req); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	return nil
}
