// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	gateway "github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestPublishedServiceAccountStatePublicGRPCAndGateway(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	var db *pgxpool.Pool
	var home string
	startup := prepareFullCRUDStartup(t, true, fullCRUDStartupOptions{
		publicOperations: true,
		seed: func(ctx context.Context, pool *pgxpool.Pool, actor, account string) {
			db, home = pool, account
		},
	})
	ctx := startup.ctx
	account := startup.createAccount(t).GetAccountId()
	require.NotEqual(t, home, account)
	sa := startup.createServiceAccount(t, account)
	const redirect = "https://sa-state.example.test/callback"
	clientID := ids.NewHyphenID(ids.PrefixInteractiveClientHyphen)
	_, err := db.Exec(ctx, `INSERT INTO kaname.interactive_clients(id,name,redirect_uris,client_id,token_endpoint_auth_method)
 VALUES($1,'sa-state-startup-client',ARRAY[$2::text],$1,'none')`, clientID, redirect)
	require.NoError(t, err)
	reader, mint := chainMintWithRevocations(t, kanamepg.NewMintedTokenRevocationRepo(db))
	scoped := membershipStartupBearer(t, ctx, db, mint, startup.actor, account, clientID, redirect)
	neighbor := membershipStartupLoginWithFactor(t, ctx, db, mint, startup.actor, home, clientID, redirect)
	ops, ok := startup.ops.(*kanamepg.OperationRepo)
	require.True(t, ok)
	decisions := kanamepg.NewPrimaryAccountDecisions(startup.runtime, startup.profile.model.plans)
	pin, err := authorizeapp.PublicationUnary(startup.profile.publication.store)
	require.NoError(t, err)
	conn := membershipStartupConnection(t, ctx, startup.runtime, startup.services, ops, decisions, pin, slog.Default(), reader)
	client := iamv1.NewServiceAccountServiceClient(conn)
	mux := gateway.NewServeMux()
	require.NoError(t, iamv1.RegisterServiceAccountServiceHandlerClient(ctx, mux, client))
	post := func(token, verb string, expected int) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/iam/v1/serviceAccounts/"+sa.GetId()+":"+verb, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		reply := httptest.NewRecorder()
		mux.ServeHTTP(reply, req)
		require.Equal(t, expected, reply.Code, "%s", reply.Body.String())
		if expected != http.StatusOK {
			return ""
		}
		var receipt operationpb.Operation
		require.NoError(t, protojson.Unmarshal(reply.Body.Bytes(), &receipt))
		require.NotEmpty(t, receipt.GetId())
		return receipt.GetId()
	}
	done := func(id string, want bool) {
		t.Helper()
		result := fullStartupAwait(t, ctx, ops, id)
		var data iamv1.ServiceAccount
		require.NoError(t, result.Response.UnmarshalTo(&data))
		require.Equal(t, sa.GetId(), data.GetId())
		require.Equal(t, account, data.GetAccountId())
		require.Equal(t, want, data.GetEnabled())
		var ok bool
		require.NoError(t, db.QueryRow(ctx, `SELECT EXISTS (SELECT FROM ONLY kaname.operations o
 JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id AND a.xmin=o.xmin AND a.sa_window IS NOT NULL
 JOIN ONLY kaname.service_accounts s ON s.id=a.target_id AND s.account_id=a.account_id AND s.xmin=o.xmin
 JOIN ONLY kaname.audit_outbox e ON e.xmin=o.xmin AND e.event_payload->>'operation_id'=o.id
 WHERE o.id=$1 AND o.done AND o.error_code IS NULL AND s.enabled=$2 AND a.account_id=$3 AND a.target_id=$4)`,
			id, want, account, sa.GetId()).Scan(&ok))
		require.True(t, ok)
	}
	request := &iamv1.DisableServiceAccountRequest{ServiceAccountId: sa.GetId()}
	foreign, err := client.Disable(membershipProfileBearer(ctx, neighbor), request)
	require.Nil(t, foreign)
	require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	disable, err := client.Disable(membershipProfileBearer(ctx, scoped), request)
	require.NoError(t, err)
	done(disable.GetId(), false)
	post(neighbor, "enable", http.StatusForbidden)
	done(post(scoped, "enable", http.StatusOK), true)
	var records int
	require.NoError(t, db.QueryRow(ctx, `SELECT count(*) FROM ONLY kaname.operation_admissions
 WHERE target_id=$1 AND target_type='iam.serviceAccount' AND metadata_type IN
 ('type.googleapis.com/kaname.cloud.iam.v1.EnableServiceAccountMetadata',
  'type.googleapis.com/kaname.cloud.iam.v1.DisableServiceAccountMetadata')`, sa.GetId()).Scan(&records))
	require.Equal(t, 2, records)
}
