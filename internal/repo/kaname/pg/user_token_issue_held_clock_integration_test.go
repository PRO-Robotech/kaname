// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	usertokens "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user_tokens"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func requireUserTokenIssueAdminSourceExpiresOnWait(t *testing.T, r protocolRig, handler *usertokens.Handler,
	presentation *userTokenIssuePresentation, req *iamv1.IssueUserTokenRequest, admin, seat string,
) {
	t.Helper()
	owner := req.GetUserId()
	call := operations.WithPrincipal(r.ctx, operations.Principal{Type: "user", ID: admin})
	var grantExpires time.Time
	require.NoError(t, r.admin.QueryRow(r.ctx, `UPDATE ONLY kaname.cluster_admin_grants
 SET granted_until=clock_timestamp()+interval '90 seconds'
 WHERE cluster_id=$1 AND subject_type='user' AND subject_id=$2
 RETURNING granted_until`, domain.ClusterSingletonID, admin).Scan(&grantExpires))
	method, err := presentation.checker.Check(call, "user:"+admin, "system_admin", "cluster:"+domain.ClusterSingletonID)
	require.NoError(t, err)
	require.True(t, method, "the cloud administrator must pass the existing Issue method")
	issued, err := handler.Issue(call, req)
	require.NoError(t, err)
	require.True(t, issued.GetDone())
	require.Nil(t, issued.GetError())
	var response iamv1.IssueUserTokenResponse
	require.NoError(t, issued.GetResponse().UnmarshalTo(&response))
	require.Equal(t, admin, response.GetToken().GetCreatedByUserId())
	require.NotNil(t, response.GetToken().GetExpiresAt())
	require.True(t, response.GetToken().GetExpiresAt().AsTime().After(grantExpires))
	presentation.requirePortableHolder(t, r, &response, owner)
	var committed bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(
 SELECT FROM ONLY kaname.user_oauth_clients c JOIN ONLY kaname.audit_outbox a
   ON a.event_type='iam.user_token.issued' AND a.event_payload->>'token_id'=c.id AND a.xmin=c.xmin
 WHERE c.id=$1 AND c.user_id=$2 AND a.event_payload->>'user_id'=c.user_id AND a.event_payload->>'actor'=$3)`,
		response.GetToken().GetId(), owner, admin).Scan(&committed))
	require.True(t, committed)

	snapshot := func() [3]int64 {
		t.Helper()
		var effects [3]int64
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
 (SELECT count(*) FROM ONLY kaname.user_oauth_clients WHERE user_id=$1),
 (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.user_token.issued' AND event_payload->>'user_id'=$1),
 (SELECT used FROM ONLY kaname.project_resource_quotas WHERE carrier_type='iam.user'
    AND carrier_id=$1 AND kind='iam.user.credential')`, owner).Scan(&effects[0], &effects[1], &effects[2]))
		return effects
	}
	before := snapshot()
	blocker := tokenStorageTx(t, r.ctx, r.admin)
	defer blocker.Rollback(context.WithoutCancel(r.ctx))
	var used int64
	require.NoError(t, blocker.QueryRow(r.ctx, `SELECT used FROM ONLY kaname.project_resource_quotas
 WHERE carrier_type='iam.user' AND carrier_id=$1 AND kind='iam.user.credential' FOR UPDATE`, owner).Scan(&used))
	require.Equal(t, before[2], used)
	blockerPID := backendPID(t, r.ctx, blocker)

	var expires time.Time
	require.NoError(t, r.admin.QueryRow(r.ctx, `UPDATE ONLY kaname.cluster_admin_grants
 SET granted_until=clock_timestamp()+interval '8 seconds'
 WHERE cluster_id=$1 AND subject_type='user' AND subject_id=$2
 RETURNING granted_until`, domain.ClusterSingletonID, admin).Scan(&expires))
	ctx, cancel := context.WithTimeout(call, 25*time.Second)
	defer cancel()
	var failed *operationpb.Operation
	done := lifecycleAsync(t, ctx, func(ctx context.Context) error {
		var err error
		failed, err = handler.Issue(ctx, req)
		return err
	})
	pid := awaitBlockedBy(t, ctx, r.admin, blockerPID, "signed user token prewait")
	var query, login string
	var observed time.Time
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT query,usename,clock_timestamp() FROM pg_stat_activity WHERE pid=$1`,
		pid).Scan(&query, &login, &observed))
	require.Equal(t, seat, login)
	require.Contains(t, query, "authority_user_token_issue_prewait_v1")
	require.True(t, observed.Before(expires), "live source must expire during the confirmed wait")
	require.Eventually(t, func() bool {
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&observed))
		return !observed.Before(expires)
	}, 9*time.Second, 20*time.Millisecond)
	require.True(t, stillBlockedBy(t, ctx, r.admin, pid, blockerPID))
	require.NoError(t, blocker.Rollback(ctx))

	require.NoError(t, lifecycleResult(t, ctx, done))
	require.True(t, failed.GetDone())
	require.EqualValues(t, codes.PermissionDenied, failed.GetError().GetCode())
	require.Nil(t, failed.GetResponse())
	require.Equal(t, before, snapshot(), "denial must leave credential, audit, and quota unchanged")
	var projected bool
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.relation_fact
 WHERE subject=$1 AND object_type='cluster' AND object_id=$2 AND relation='system_admin')`,
		"user:"+admin, domain.ClusterSingletonID).Scan(&projected))
	require.True(t, projected, "source expiry must suffice while the materialized method fact remains")
}
