// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package resource_metadata

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestUnconfirmedOperationCarriesResourceInfo(t *testing.T) {
	const operation = "iop00000000000000001"
	result := status.Convert(unconfirmedOperation(operation))
	require.Equal(t, codes.Unavailable, result.Code())
	require.Equal(t, shared.UnavailableMessage, result.Message())
	details := result.Details()
	require.Len(t, details, 1)
	resource, ok := details[0].(*errdetails.ResourceInfo)
	require.True(t, ok)
	require.Equal(t, "operation", resource.GetResourceType())
	require.Equal(t, operation, resource.GetResourceName())
}
