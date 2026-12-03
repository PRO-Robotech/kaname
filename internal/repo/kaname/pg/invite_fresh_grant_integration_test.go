// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"fmt"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestFreshInviteGrantThroughBothDoors(t *testing.T) {
	for _, membership := range []bool{false, true} {
		for _, admin := range []bool{false, true} {
			for _, existing := range []bool{false, true} {
				t.Run(fmt.Sprintf("membership_%t_delegated_admin_%t_existing_%t", membership, admin, existing), func(t *testing.T) {
					f := newInviteDecisionFixture(t)
					r := f.r
					email := domain.Email("fresh-grant-" + ids.NewID("tst") + "@example.invalid")
					if existing {
						target := seedMemberUser(t, r.ctx, r.admin, r.b, "existing-invite-grant")
						require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT email FROM kaname.users WHERE id=$1`, target).Scan(&email))
					}
					if admin {
						grantInviteAccountAdmin(t, f)
					}
					door := delegationNativeDoor{r: r}
					scopeAdmin, err := door.Check(r.ctx, "user:"+f.actor, "admin", "account:"+r.a)
					require.NoError(t, err)
					require.Equal(t, admin, scopeAdmin)
					clusterAdmin, err := door.Check(r.ctx, "user:"+f.actor, "system_admin", "cluster:"+domain.ClusterSingletonID)
					require.NoError(t, err)
					require.False(t, clusterAdmin)
					require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
					before := inviteArtifacts(t, r, email)
					op := f.execute(t, email, membership, false)
					done := awaitDelegatedOperation(t, r.ctx, f.ops, op.ID)
					if !admin {
						require.NotNil(t, done.Error)
						require.EqualValues(t, codes.PermissionDenied, done.Error.Code)
						require.Equal(t, before, inviteArtifacts(t, r, email))
						return
					}
					require.Nil(t, done.Error)
					require.NotEqual(t, before, inviteArtifacts(t, r, email))
				})
			}
		}
	}
}
