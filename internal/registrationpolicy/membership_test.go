// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package registrationpolicy

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestMembershipCannotBeRegistered(t *testing.T) {
	const ref = "membership:mbr-00000000000000000"
	require.False(t, NamedPointerSubjectType("membership"))
	for _, module := range []string{"iam", "vpc"} {
		for _, tuple := range [][3]string{
			{"account:acc-x", "account", ref},
			{"user:usr-x", "subject", ref},
			{"user:usr-x", "profile_grantee", ref},
			{"user:usr-x", "profile_reader", ref},
			{ref, "parent", "vpc_network:n"},
		} {
			require.Equal(t, codes.PermissionDenied, status.Code(ValidateShape(module, tuple[0], tuple[1], tuple[2])))
		}
	}
}
