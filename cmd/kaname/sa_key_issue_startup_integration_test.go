// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
)

func TestPublishedStartupSAKeyIssueRequiresPinnedEnrolledWriter(t *testing.T) {
	t.Setenv(catalogSnapshotRefreshKnob, "30000")
	f := prepareFullCRUDStartup(t, true, fullCRUDStartupOptions{enroll: func(ctx context.Context, tx pgx.Tx, runtime, seat string) error {
		_, err := tx.Exec(ctx, `SELECT kaname.authority_sa_key_issue_install_v1($1::regrole,$2::regrole,NULL)`, runtime, seat)
		return err
	}})
	require.NoError(t, f.services.wireSAKeyIssueAdmission(f.ctx, f.profile.primary, f.profile, nil, nil, nil))
	account := f.createAccount(t)
	sa := f.createServiceAccount(t, account.GetAccountId())
	request := &iamv1.IssueSAKeyRequest{
		ServiceAccountId: sa.GetId(), Name: "published-startup", TtlSeconds: 120,
		CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_SECRET,
	}
	counts := func() [2]int {
		t.Helper()
		var counts [2]int
		require.NoError(t, f.runtime.QueryRow(f.ctx, `SELECT
			(SELECT count(*) FROM kaname.service_account_oauth_clients WHERE sva_id=$1),
			(SELECT count(*) FROM kaname.audit_outbox
			WHERE event_type='iam.sa_key.issued' AND event_payload->>'service_account_id'=$1)`, sa.GetId()).
			Scan(&counts[0], &counts[1]))
		return counts
	}
	before := counts()
	denied, err := f.services.saKeysHandler.Issue(f.actorContext(), request)
	require.NoError(t, err)
	require.True(t, denied.GetDone())
	require.EqualValues(t, codes.Unavailable, denied.GetError().GetCode())
	require.Nil(t, denied.GetResponse())
	require.Equal(t, before, counts())

	pin, err := authorizeapp.PublicationUnary(f.profile.publication.store)
	require.NoError(t, err)
	response, err := pin(f.actorContext(), request, &grpc.UnaryServerInfo{FullMethod: iamv1.SAKeyService_Issue_FullMethodName},
		func(ctx context.Context, req any) (any, error) {
			return f.services.saKeysHandler.Issue(ctx, req.(*iamv1.IssueSAKeyRequest))
		})
	require.NoError(t, err)
	accepted, ok := response.(*operationpb.Operation)
	require.True(t, ok)
	require.Nil(t, accepted.GetError())
	issued := new(iamv1.IssueSAKeyResponse)
	require.NoError(t, accepted.GetResponse().UnmarshalTo(issued))
	require.NotEmpty(t, issued.GetSecret())
	durable := fullStartupAwait(t, f.ctx, f.ops, accepted.GetId())
	require.NoError(t, durable.Response.UnmarshalTo(issued))
	require.Empty(t, issued.GetSecret())
	require.Equal(t, [2]int{before[0] + 1, before[1] + 1}, counts())
}
