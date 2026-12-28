// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func TestReplicaReadinessTracksPublishedOperationAuthority(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	dsn := bootRolesTestDSN(t)
	primary, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer primary.Close()

	// A second pool lets the test interrupt just the authority read while
	// the other readiness dependencies can still reach the same database.
	authority, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer authority.Close()
	repo, err := kanamepg.NewOperationRepo(authority, operations.NewRepo(authority, "kaname"))
	require.NoError(t, err)

	operations.Start()
	var binding string
	require.NoError(t, primary.QueryRow(ctx, "SELECT operation_attachment FROM ONLY kaname.delivery_protocol WHERE singleton").Scan(&binding))
	require.Len(t, binding, 64)
	published := buildReadiness(primary, metrics.NewRegistry(), repo.OperationReadiness(binding))
	other := buildReadiness(primary, metrics.NewRegistry(), nil)
	check := func(t *testing.T, handler http.Handler, path string, code int, body string) {
		t.Helper()
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil))
		require.Equal(t, code, response.Code, response.Body.String())
		if body != "" {
			require.JSONEq(t, body, response.Body.String())
		}
	}
	checkReady := func(t *testing.T) {
		t.Helper()
		check(t, published.ReadyHandler(), "/readyz", http.StatusOK, `{"status":"ready"}`)
	}
	checkClosed := func(t *testing.T) {
		t.Helper()
		check(t, published.ReadyHandler(), "/readyz", http.StatusServiceUnavailable,
			`{"status":"not_ready","dependencies":[{"name":"lro-worker","status":"down"}]}`)
		check(t, published.LiveHandler(), "/healthz", http.StatusOK, "")
		check(t, other.ReadyHandler(), "/readyz", http.StatusOK, `{"status":"ready"}`)
	}

	checkReady(t)
	setProtocol := func(t *testing.T, change string) {
		t.Helper()
		tag, err := primary.Exec(ctx, "UPDATE ONLY kaname.delivery_protocol SET "+change+" WHERE singleton")
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}
	const reactivate = `leased=true, pending=false, response_review_pending=false, operation_approved_epoch=operation_epoch,
		operation_seal=NULL, (operation_instance, operation_timeline)=
			(SELECT instance_id, primary_timeline FROM kaname.operation_execution_instance)`
	for _, tc := range []struct {
		name, change string
	}{
		{"pending approval", "response_review_pending=true, operation_approved_epoch=NULL"},
		{"closed source", "leased=false, response_review_pending=true, operation_approved_epoch=NULL, operation_seal=pg_catalog.gen_random_uuid()"},
		{"different instance", "operation_instance=pg_catalog.gen_random_uuid()"},
		{"different timeline", "operation_timeline=CASE WHEN operation_timeline='FFFFFFFF' THEN 'FFFFFFFE' ELSE 'FFFFFFFF' END"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setProtocol(t, tc.change)
			checkClosed(t)
			setProtocol(t, reactivate)
			checkReady(t)
		})
	}

	t.Run("managed read handoff", func(t *testing.T) {
		defer setProtocol(t, reactivate)
		for _, mode := range []string{"leased=true,pending=false", "leased=false,pending=true", "leased=false,pending=false"} {
			setProtocol(t, mode+",response_review_pending=true,operation_approved_epoch=NULL")
			checkClosed(t)
			fresh := repo.OperationReadiness(binding)
			require.NoError(t, fresh(ctx))
			require.Error(t, repo.OperationReadiness("")(ctx))
			wrong := strings.Repeat("a", 64)
			if wrong == binding {
				wrong = strings.Repeat("b", 64)
			}
			require.Error(t, repo.OperationReadiness(wrong)(ctx))
			setProtocol(t, reactivate)
			require.NoError(t, fresh(ctx))
			setProtocol(t, mode+",response_review_pending=true,operation_approved_epoch=NULL")
			require.Error(t, fresh(ctx))
		}
		setProtocol(t, "leased=false,pending=false,response_review_pending=true,operation_approved_epoch=NULL,operation_seal=gen_random_uuid()")
		require.Error(t, repo.OperationReadiness(binding)(ctx))
	})
	checkReady(t)
	authority.Close()
	checkClosed(t)
}
